-- Who owns a record, workspaces of employees, and corporate access recovery. See ADR 0021.

-- The recovery of ADR 0019 opened whole accounts, with their personal vaults. It is switched
-- off: nothing reads these tables any more, except to erase an agreement. The sealed account
-- keys stay, because an update must not destroy means of recovery on its own.
DROP TRIGGER members_dismiss_officer ON members;
DROP FUNCTION dismiss_officer;
DROP VIEW valid_requests;
DROP VIEW active_officers;
DROP TABLE recovery_requests;

-- Existing installations stay as they are.
ALTER TABLE policies
    ADD COLUMN profile text NOT NULL DEFAULT 'personal'
        CHECK (profile IN ('personal', 'enterprise')),
    ADD COLUMN personal_vaults boolean NOT NULL DEFAULT true;

ALTER TABLE organizations
    ADD COLUMN workspaces boolean NOT NULL DEFAULT false,
    ADD COLUMN personal_vaults boolean NOT NULL DEFAULT true,
    -- Otherwise there would be no place for the records of a person.
    ADD CHECK (personal_vaults OR workspaces);

-- The strictest rule wins. Also for suspended members: a pause must not open a way out.
CREATE FUNCTION personal_vault_allowed(account uuid) RETURNS boolean
LANGUAGE sql STABLE PARALLEL SAFE AS $$
    SELECT (SELECT personal_vaults FROM policies) AND NOT EXISTS (
        SELECT 1 FROM members m JOIN organizations o ON o.id = m.organization_id
        WHERE m.account_id = account AND NOT o.personal_vaults)
$$;

-- Tasks in addition to a role. Neither contains a key.
ALTER TABLE members
    ADD COLUMN security_officer boolean NOT NULL DEFAULT false,
    ADD COLUMN auditor boolean NOT NULL DEFAULT false;
-- What administrators could do before. An owner can take it away.
UPDATE members SET security_officer = true, auditor = true WHERE role = 'administrator';

-- A workspace belongs to the organization and is assigned to one person. Without a foreign
-- key: it outlives membership and account.
ALTER TABLE collections
    ADD COLUMN workspace_of uuid,
    -- Whether the assigned person still belongs to the organization. Never true again.
    ADD COLUMN workspace_open boolean NOT NULL DEFAULT false,
    ADD CHECK (workspace_of IS NULL OR (organization_id IS NOT NULL AND parent_id IS NULL)),
    ADD CHECK (workspace_of IS NOT NULL OR NOT workspace_open);
CREATE UNIQUE INDEX collections_workspace ON collections (organization_id, workspace_of)
    WHERE workspace_open;

CREATE FUNCTION protect_workspace() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM collections WHERE workspace_of IS NOT NULL
        AND id = CASE TG_TABLE_NAME WHEN 'grants' THEN (to_jsonb(NEW) ->> 'collection_id')::uuid
            ELSE (to_jsonb(NEW) ->> 'parent_id')::uuid END)
    THEN
        RAISE EXCEPTION 'a workspace has no list and nothing below it';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER grants_protect_workspace BEFORE INSERT OR UPDATE ON grants
    FOR EACH ROW EXECUTE FUNCTION protect_workspace();
CREATE TRIGGER collections_protect_workspace BEFORE INSERT OR UPDATE OF parent_id ON collections
    FOR EACH ROW EXECUTE FUNCTION protect_workspace();

-- Key pairs of an organization, one for each choice of trustees. Earlier ones stay, because
-- collections may still be sealed to them.
CREATE TABLE corporate_recoveries (
    id uuid PRIMARY KEY,
    organization_id uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
    public_key bytea NOT NULL CHECK (octet_length(public_key) = 32),
    -- Besides the trustee who asks.
    approvals smallint NOT NULL CHECK (approvals BETWEEN 0 AND 4),
    previous_id uuid REFERENCES corporate_recoveries,
    -- Of the organization, over everything above and the trustees. Only clients can check it.
    signature bytea NOT NULL CHECK (octet_length(signature) = 64),
    active boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX corporate_recoveries_active ON corporate_recoveries (organization_id)
    WHERE active;

-- Everyone who received the private key, also after leaving: the signature covers them.
CREATE TABLE trustees (
    recovery_id uuid NOT NULL REFERENCES corporate_recoveries ON DELETE CASCADE,
    account_id uuid NOT NULL,
    sender_id uuid NOT NULL,
    sealed_key bytea NOT NULL CHECK (octet_length(sealed_key) = 145),
    -- Whoever left does not become a trustee again by joining again.
    dismissed boolean NOT NULL DEFAULT false,
    PRIMARY KEY (recovery_id, account_id)
);

-- An earlier private key, sealed to a later public one.
CREATE TABLE recovery_links (
    recovery_id uuid NOT NULL REFERENCES corporate_recoveries ON DELETE CASCADE,
    previous_id uuid NOT NULL REFERENCES corporate_recoveries ON DELETE CASCADE,
    sender_id uuid NOT NULL,
    sealed_key bytea NOT NULL CHECK (octet_length(sealed_key) = 145),
    PRIMARY KEY (recovery_id, previous_id),
    CHECK (recovery_id <> previous_id)
);

-- Keys of collections, sealed to a recovery key. Never of a personal vault.
CREATE TABLE collection_escrows (
    organization_id uuid NOT NULL,
    collection_id uuid PRIMARY KEY,
    key_version bigint NOT NULL CHECK (key_version > 0),
    recovery_id uuid NOT NULL REFERENCES corporate_recoveries ON DELETE CASCADE,
    sender_id uuid NOT NULL,
    sealed_key bytea NOT NULL CHECK (octet_length(sealed_key) = 145),
    -- Personal vaults have no organization, so the database refuses them here.
    FOREIGN KEY (organization_id, collection_id) REFERENCES collections (organization_id, id)
        ON DELETE CASCADE
);

-- The only definition of who may act as a trustee, for any version.
CREATE VIEW able_trustees AS
SELECT r.organization_id, r.active, t.recovery_id, t.account_id, t.sender_id, t.sealed_key
FROM trustees t
JOIN corporate_recoveries r ON r.id = t.recovery_id
JOIN members m ON m.organization_id = r.organization_id AND m.account_id = t.account_id
JOIN accounts a ON a.id = t.account_id
WHERE NOT t.dismissed AND NOT m.suspended AND NOT a.disabled;

-- Versions whose private key the present trustees can open.
CREATE VIEW reachable_recoveries AS
WITH RECURSIVE reachable AS (
    SELECT organization_id, id FROM corporate_recoveries WHERE active
    UNION
    SELECT reachable.organization_id, l.previous_id
    FROM reachable JOIN recovery_links l ON l.recovery_id = reachable.id
)
SELECT organization_id, id FROM reachable;

-- Everyone who holds a key that leads to a collection, even if they cannot act now: a pause
-- ends, and an owner can name other trustees who get the key from them. Without anybody
-- here, a closed workspace is lost for ever.
CREATE VIEW escrow_holders AS
WITH RECURSIVE way AS (
    SELECT id AS held, id AS opened FROM corporate_recoveries
    UNION
    SELECT way.held, l.previous_id FROM way JOIN recovery_links l ON l.recovery_id = way.opened
)
SELECT DISTINCT c.organization_id, e.collection_id, t.account_id
FROM collection_escrows e
JOIN collections c ON c.id = e.collection_id AND c.key_version = e.key_version
JOIN way ON way.opened = e.recovery_id
JOIN trustees t ON t.recovery_id = way.held
WHERE NOT t.dismissed AND t.account_id IS DISTINCT FROM c.workspace_of;

-- Collections that the present trustees could open, without the person whose workspace it is.
CREATE VIEW recoverable_collections AS
SELECT c.id FROM collections c
JOIN collection_escrows e ON e.collection_id = c.id AND e.key_version = c.key_version
JOIN reachable_recoveries reachable ON reachable.id = e.recovery_id
JOIN corporate_recoveries r ON r.organization_id = c.organization_id AND r.active
WHERE r.approvals < (SELECT count(*) FROM able_trustees t
    WHERE t.recovery_id = r.id AND t.account_id IS DISTINCT FROM c.workspace_of);

-- Requests of trustees, each for one collection. Finished ones stay for the overview.
CREATE TABLE access_recoveries (
    id uuid PRIMARY KEY,
    organization_id uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
    collection_id uuid NOT NULL REFERENCES collections ON DELETE CASCADE,
    recovery_id uuid NOT NULL REFERENCES corporate_recoveries ON DELETE CASCADE,
    requester_id uuid NOT NULL,
    reason text NOT NULL CHECK (reason IN ('departure', 'absence', 'lostAccess', 'compromise',
        'continuity', 'other')),
    note text NOT NULL CHECK (length(note) BETWEEN 1 AND 500),
    -- How long the access lasts once it is opened.
    hours smallint NOT NULL CHECK (hours BETWEEN 1 AND 72),
    created_at timestamptz NOT NULL DEFAULT now(),
    -- Every approval starts it again.
    expires_at timestamptz NOT NULL DEFAULT now() + interval '1 day',
    access_until timestamptz,
    finished_at timestamptz,
    UNIQUE (id, requester_id)
);
CREATE UNIQUE INDEX access_recoveries_open ON access_recoveries (collection_id)
    WHERE finished_at IS NULL;

CREATE TABLE access_recovery_approvals (
    request_id uuid NOT NULL,
    requester_id uuid NOT NULL,
    approver_id uuid NOT NULL,
    at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (request_id, approver_id),
    FOREIGN KEY (request_id, requester_id) REFERENCES access_recoveries (id, requester_id)
        ON DELETE CASCADE,
    CHECK (approver_id <> requester_id)
);

-- Requests that still count: not over, for the present trustees, asked by one of them who is
-- not the person concerned. Approvals of people who are no trustees any more disappear.
CREATE VIEW valid_access_recoveries AS
SELECT q.*, r.approvals <= (SELECT count(*) FROM access_recovery_approvals p
        JOIN able_trustees t ON t.recovery_id = q.recovery_id AND t.account_id = p.approver_id
        WHERE p.request_id = q.id AND p.approver_id IS DISTINCT FROM c.workspace_of) AS approved
FROM access_recoveries q
JOIN corporate_recoveries r ON r.id = q.recovery_id AND r.active
JOIN collections c ON c.id = q.collection_id AND c.organization_id = q.organization_id
WHERE q.finished_at IS NULL AND coalesce(q.access_until, q.expires_at) > now()
    AND q.requester_id IS DISTINCT FROM c.workspace_of
    AND EXISTS (SELECT 1 FROM able_trustees t
        WHERE t.recovery_id = q.recovery_id AND t.account_id = q.requester_id);

-- Three reasons to use a collection: a list, the own workspace, an opened recovery.
CREATE OR REPLACE VIEW access_reasons AS
SELECT c.organization_id, c.id AS collection_id, g.collection_id AS source_id,
    m.account_id, g.group_id,
    g.writes AND m.role <> 'readOnly' AS writes,
    g.shares AND m.role <> 'readOnly' AS shares,
    'list' AS kind
FROM collections c
JOIN grants g ON g.collection_id = access_source(c.id)
LEFT JOIN group_members gm ON gm.group_id = g.group_id
JOIN members m ON m.organization_id = c.organization_id
    AND m.account_id = coalesce(g.account_id, gm.account_id)
JOIN accounts a ON a.id = m.account_id
WHERE NOT m.suspended AND NOT a.disabled
UNION ALL
SELECT c.organization_id, c.id, c.id, m.account_id, NULL,
    m.role <> 'readOnly',
    -- Replaces and seals the key. The server refuses to change who has access.
    m.role <> 'readOnly',
    'workspace'
FROM collections c
JOIN members m ON m.organization_id = c.organization_id AND m.account_id = c.workspace_of
JOIN accounts a ON a.id = m.account_id
WHERE c.workspace_open AND NOT m.suspended AND NOT a.disabled
UNION ALL
SELECT q.organization_id, q.collection_id, q.collection_id, q.requester_id, NULL,
    true, true, 'recovery'
FROM valid_access_recoveries q
WHERE q.approved AND q.access_until IS NOT NULL;

-- Who leaves closes the workspace for ever, and stops being a trustee for ever.
CREATE FUNCTION leave_organization() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE collections SET workspace_open = false
    WHERE organization_id = OLD.organization_id AND workspace_of = OLD.account_id
        AND workspace_open;
    UPDATE trustees t SET dismissed = true FROM corporate_recoveries r
    WHERE r.organization_id = OLD.organization_id AND t.recovery_id = r.id
        AND t.account_id = OLD.account_id;
    RETURN NULL;
END
$$;
CREATE TRIGGER members_leave AFTER DELETE ON members
    FOR EACH ROW EXECUTE FUNCTION leave_organization();

-- What a trustee started or approved does not come back to life when a pause ends.
CREATE FUNCTION end_recoveries_of(organization uuid, trustee uuid) RETURNS void
LANGUAGE sql AS $$
    UPDATE access_recoveries SET finished_at = now()
    WHERE finished_at IS NULL AND requester_id = trustee
        AND (organization IS NULL OR organization_id = organization);
    DELETE FROM access_recovery_approvals p USING access_recoveries q
    WHERE q.id = p.request_id AND q.finished_at IS NULL AND p.approver_id = trustee
        AND (organization IS NULL OR q.organization_id = organization);
$$;
CREATE FUNCTION end_recoveries_of_member() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM end_recoveries_of(OLD.organization_id, OLD.account_id);
    RETURN NULL;
END
$$;
CREATE TRIGGER members_end_recoveries AFTER DELETE ON members
    FOR EACH ROW EXECUTE FUNCTION end_recoveries_of_member();
CREATE TRIGGER members_suspend_recoveries AFTER UPDATE OF suspended ON members
    FOR EACH ROW WHEN (NEW.suspended AND NOT OLD.suspended)
    EXECUTE FUNCTION end_recoveries_of_member();
CREATE FUNCTION end_recoveries_of_account() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM end_recoveries_of(NULL, OLD.id);
    RETURN NULL;
END
$$;
CREATE TRIGGER accounts_disable_recoveries AFTER UPDATE OF disabled ON accounts
    FOR EACH ROW WHEN (NEW.disabled AND NOT OLD.disabled)
    EXECUTE FUNCTION end_recoveries_of_account();

-- The oldest key version under which a secret of the record was already the same, as the
-- client claims. Older than the key of the collection: somebody who lost access may know it.
-- NULL means that the record has no secrets. Nobody knows that about present records.
ALTER TABLE records ADD COLUMN secrets_key_version bigint CHECK (secrets_key_version >= 0);
UPDATE records SET secrets_key_version = key_version;

-- `manages` only follows from a list. Neither the person of a workspace nor a trustee with
-- limited time may decide who else has access. `recovered`: only the limited time allows to
-- write.
CREATE OR REPLACE VIEW effective_access AS
SELECT organization_id, collection_id, account_id,
    bool_or(writes) AS writes, bool_or(shares) AS shares,
    bool_or(shares AND kind = 'list') AS manages,
    bool_or(writes) AND NOT bool_or(writes AND kind <> 'recovery') AS recovered
FROM access_reasons
GROUP BY organization_id, collection_id, account_id;
