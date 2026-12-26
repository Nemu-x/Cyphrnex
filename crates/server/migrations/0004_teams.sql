-- Organizations, groups, shared collections and the event log.
--
-- Every table repeats the organization, and foreign keys include it. So the database
-- itself refuses to connect anything across organizations.

CREATE TABLE organizations (
    id uuid PRIMARY KEY,
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    created_at timestamptz NOT NULL DEFAULT now(),
    -- Encrypted with the key that all administrators share.
    wrapped_signing_key bytea NOT NULL CHECK (octet_length(wrapped_signing_key) = 73)
);

-- Only confirmed members.
CREATE TABLE members (
    organization_id uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
    account_id uuid NOT NULL REFERENCES accounts ON DELETE CASCADE,
    role text NOT NULL
        CHECK (role IN ('owner', 'administrator', 'manager', 'member', 'readOnly')),
    suspended boolean NOT NULL DEFAULT false,
    -- Public key of the organization, encrypted by the member so that nobody replaces it.
    pin bytea NOT NULL CHECK (octet_length(pin) = 73),
    joined_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, account_id)
);
CREATE INDEX members_account ON members (account_id);

-- Whose keys are whose, signed by an administrator. Kept after someone leaves, because
-- their signatures on older records must stay verifiable.
CREATE TABLE certificates (
    organization_id uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
    account_id uuid NOT NULL REFERENCES accounts ON DELETE CASCADE,
    key_version bigint NOT NULL CHECK (key_version > 0),
    email text NOT NULL,
    sealing_public_key bytea NOT NULL CHECK (octet_length(sealing_public_key) = 32),
    signing_public_key bytea NOT NULL CHECK (octet_length(signing_public_key) = 32),
    signature bytea NOT NULL CHECK (octet_length(signature) = 64),
    PRIMARY KEY (organization_id, account_id, key_version)
);

CREATE TABLE organization_invitations (
    id uuid PRIMARY KEY,
    organization_id uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
    email text NOT NULL CHECK (email = lower(email) AND length(email) <= 254),
    role text NOT NULL
        CHECK (role IN ('owner', 'administrator', 'manager', 'member', 'readOnly')),
    access_hash bytea NOT NULL CHECK (octet_length(access_hash) = 32),
    -- The invitation is only as good as the rights of whoever sent it.
    inviter_id uuid NOT NULL,
    -- Only administrators can open it, to check who accepted.
    wrapped_secret bytea NOT NULL CHECK (octet_length(wrapped_secret) = 73),
    created_at timestamptz NOT NULL DEFAULT now(),
    -- Set once accepted. An administrator's client confirms the rest.
    account_id uuid REFERENCES accounts ON DELETE CASCADE,
    vouch bytea CHECK (octet_length(vouch) = 32),
    pin bytea CHECK (octet_length(pin) = 73),
    UNIQUE (organization_id, email),
    FOREIGN KEY (organization_id, inviter_id) REFERENCES members ON DELETE CASCADE,
    CHECK ((account_id IS NULL) = (vouch IS NULL) AND (vouch IS NULL) = (pin IS NULL))
);

-- Invitations that still count: not too old, and sent by someone who may still do so.
CREATE VIEW valid_invitations AS
SELECT i.* FROM organization_invitations i
JOIN members m ON m.organization_id = i.organization_id AND m.account_id = i.inviter_id
JOIN accounts a ON a.id = i.inviter_id
WHERE NOT m.suspended AND NOT a.disabled
    AND (m.role = 'owner'
        OR (m.role = 'administrator' AND i.role NOT IN ('owner', 'administrator')))
    AND i.created_at > now()
        - CASE WHEN i.account_id IS NULL THEN interval '7 days' ELSE interval '30 days' END;

-- The key that administrators share, sealed to each of them.
CREATE TABLE management_keys (
    organization_id uuid NOT NULL,
    account_id uuid NOT NULL,
    sender_id uuid NOT NULL,
    sealed_key bytea NOT NULL CHECK (octet_length(sealed_key) = 145),
    -- The recipient could not open it, so it counts as missing.
    unusable boolean NOT NULL DEFAULT false,
    PRIMARY KEY (organization_id, account_id),
    FOREIGN KEY (organization_id, account_id) REFERENCES members ON DELETE CASCADE
);

CREATE TABLE groups (
    id uuid PRIMARY KEY,
    organization_id uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    UNIQUE (organization_id, id),
    UNIQUE (organization_id, name)
);

CREATE TABLE group_members (
    organization_id uuid NOT NULL,
    group_id uuid NOT NULL,
    account_id uuid NOT NULL,
    PRIMARY KEY (group_id, account_id),
    FOREIGN KEY (organization_id, group_id) REFERENCES groups (organization_id, id)
        ON DELETE CASCADE,
    FOREIGN KEY (organization_id, account_id) REFERENCES members ON DELETE CASCADE
);

ALTER TABLE collections
    ALTER COLUMN owner_account_id DROP NOT NULL,
    ALTER COLUMN wrapped_key DROP NOT NULL,
    ADD COLUMN organization_id uuid REFERENCES organizations ON DELETE CASCADE,
    ADD COLUMN parent_id uuid,
    -- Uses the list of the parent. Otherwise the own list is complete.
    ADD COLUMN inherits boolean NOT NULL DEFAULT false,
    ADD UNIQUE (organization_id, id),
    ADD FOREIGN KEY (organization_id, parent_id) REFERENCES collections (organization_id, id),
    ADD CHECK ((owner_account_id IS NULL) <> (organization_id IS NULL)),
    -- Personal keys are encrypted with the account key, shared ones are in collection_keys.
    ADD CHECK ((owner_account_id IS NULL) = (wrapped_key IS NULL)),
    ADD CHECK (organization_id IS NOT NULL OR parent_id IS NULL),
    ADD CHECK (parent_id IS NOT NULL OR NOT inherits),
    -- This identifier stands for the key of the administrators.
    ADD CHECK (id <> organization_id);
CREATE INDEX collections_organization ON collections (organization_id);
CREATE INDEX collections_parent ON collections (parent_id);

-- Current collection keys, sealed to each reader. Without a foreign key to members:
-- a row that remains after someone lost access shows that the key must be replaced.
CREATE TABLE collection_keys (
    collection_id uuid NOT NULL REFERENCES collections ON DELETE CASCADE,
    account_id uuid NOT NULL,
    sender_id uuid NOT NULL,
    sealed_key bytea NOT NULL CHECK (octet_length(sealed_key) = 145),
    -- The recipient could not open it, so somebody has to seal it again.
    unusable boolean NOT NULL DEFAULT false,
    PRIMARY KEY (collection_id, account_id)
);

-- Each earlier key, encrypted with its successor.
CREATE TABLE previous_keys (
    collection_id uuid NOT NULL REFERENCES collections ON DELETE CASCADE,
    key_version bigint NOT NULL CHECK (key_version > 0),
    wrapped_key bytea NOT NULL CHECK (octet_length(wrapped_key) = 73),
    PRIMARY KEY (collection_id, key_version)
);

-- Whoever is listed may read.
CREATE TABLE grants (
    organization_id uuid NOT NULL,
    collection_id uuid NOT NULL,
    account_id uuid,
    group_id uuid,
    writes boolean NOT NULL,
    shares boolean NOT NULL,
    CHECK ((account_id IS NULL) <> (group_id IS NULL)),
    -- Whoever manages access replaces keys, which is as powerful as changing records.
    CHECK (writes OR NOT shares),
    UNIQUE (collection_id, account_id),
    UNIQUE (collection_id, group_id),
    FOREIGN KEY (organization_id, collection_id) REFERENCES collections (organization_id, id)
        ON DELETE CASCADE,
    FOREIGN KEY (organization_id, account_id) REFERENCES members ON DELETE CASCADE,
    FOREIGN KEY (organization_id, group_id) REFERENCES groups (organization_id, id)
        ON DELETE CASCADE
);

-- The collection whose list applies to the given one.
CREATE FUNCTION access_source(start uuid) RETURNS uuid
LANGUAGE sql STABLE PARALLEL SAFE AS $$
    WITH RECURSIVE up AS (
        SELECT id, parent_id, inherits FROM collections WHERE id = start
        UNION
        SELECT c.id, c.parent_id, c.inherits
        FROM up JOIN collections c ON c.id = up.parent_id WHERE up.inherits
    )
    SELECT id FROM up WHERE NOT inherits
$$;

-- Every reason why someone may use a collection. The only definition of access.
CREATE VIEW access_reasons AS
SELECT c.organization_id, c.id AS collection_id, g.collection_id AS source_id,
    m.account_id, g.group_id,
    g.writes AND m.role <> 'readOnly' AS writes,
    g.shares AND m.role <> 'readOnly' AS shares
FROM collections c
JOIN grants g ON g.collection_id = access_source(c.id)
LEFT JOIN group_members gm ON gm.group_id = g.group_id
JOIN members m ON m.organization_id = c.organization_id
    AND m.account_id = coalesce(g.account_id, gm.account_id)
JOIN accounts a ON a.id = m.account_id
WHERE NOT m.suspended AND NOT a.disabled;

CREATE VIEW effective_access AS
SELECT organization_id, collection_id, account_id,
    bool_or(writes) AS writes, bool_or(shares) AS shares
FROM access_reasons
GROUP BY organization_id, collection_id, account_id;

-- Outlives what it describes, so nothing is referenced. Never contains secrets.
CREATE TABLE events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at timestamptz NOT NULL DEFAULT now(),
    -- None for events of the whole server.
    organization_id uuid,
    actor_id uuid,
    -- Email address at that time. Empty for commands on the server itself.
    actor text NOT NULL,
    kind text NOT NULL,
    collection_id uuid,
    subject_id uuid,
    -- Email address or name, never of a collection or record: those are encrypted.
    subject text NOT NULL DEFAULT '',
    detail text NOT NULL DEFAULT ''
);
CREATE INDEX events_organization ON events (organization_id, id DESC);
CREATE INDEX events_at ON events (at);

ALTER TABLE policies
    ADD COLUMN event_days integer NOT NULL DEFAULT 365 CHECK (event_days BETWEEN 1 AND 3650);
