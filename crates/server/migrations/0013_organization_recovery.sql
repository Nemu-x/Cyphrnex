-- Restoring access with the help of an organization, and new account keys.

-- At most one for each organization. New officers need a new one.
CREATE TABLE recoveries (
    organization_id uuid PRIMARY KEY REFERENCES organizations ON DELETE CASCADE,
    id uuid NOT NULL UNIQUE,
    public_key bytea NOT NULL CHECK (octet_length(public_key) = 32),
    -- Of the organization, over the key and the officers. Only clients can check it.
    signature bytea NOT NULL CHECK (octet_length(signature) = 64)
);

-- Everyone who received the private key, also after leaving: the signature covers them.
CREATE TABLE recovery_officers (
    recovery_id uuid NOT NULL REFERENCES recoveries (id) ON DELETE CASCADE,
    account_id uuid NOT NULL,
    sender_id uuid NOT NULL,
    sealed_key bytea NOT NULL CHECK (octet_length(sealed_key) = 145),
    -- Whoever left does not become an officer again by joining again.
    dismissed boolean NOT NULL DEFAULT false,
    PRIMARY KEY (recovery_id, account_id)
);

CREATE FUNCTION dismiss_officer() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE recovery_officers o SET dismissed = true FROM recoveries r
    WHERE r.organization_id = OLD.organization_id AND o.recovery_id = r.id
        AND o.account_id = OLD.account_id;
    DELETE FROM recovery_requests
    WHERE organization_id = OLD.organization_id
        AND OLD.account_id IN (requester_id, approver_id);
    RETURN NULL;
END
$$;
CREATE TRIGGER members_dismiss_officer AFTER DELETE ON members
    FOR EACH ROW EXECUTE FUNCTION dismiss_officer();

-- The only definition of who may act as an officer.
CREATE VIEW active_officers AS
SELECT r.organization_id, o.recovery_id, o.account_id, o.sender_id, o.sealed_key
FROM recovery_officers o
JOIN recoveries r ON r.id = o.recovery_id
JOIN members m ON m.organization_id = r.organization_id AND m.account_id = o.account_id
JOIN accounts a ON a.id = o.account_id
WHERE NOT o.dismissed AND NOT m.suspended AND NOT a.disabled;

-- Members who agreed, with their account key sealed to the recovery key.
CREATE TABLE recovery_enrolments (
    organization_id uuid NOT NULL,
    account_id uuid NOT NULL,
    recovery_id uuid NOT NULL REFERENCES recoveries (id) ON DELETE CASCADE,
    key_version bigint NOT NULL CHECK (key_version > 0),
    sealed_key bytea NOT NULL CHECK (octet_length(sealed_key) = 145),
    PRIMARY KEY (organization_id, account_id),
    FOREIGN KEY (organization_id, account_id) REFERENCES members ON DELETE CASCADE
);

-- At most one for each member.
CREATE TABLE recovery_requests (
    id uuid PRIMARY KEY,
    organization_id uuid NOT NULL,
    account_id uuid NOT NULL,
    requester_id uuid NOT NULL,
    approver_id uuid,
    -- Every step starts it again.
    expires_at timestamptz NOT NULL DEFAULT now() + interval '1 day',
    -- The code for the member, which works like a recovery code, but once.
    verifier bytea CHECK (octet_length(verifier) = 32),
    wrapped_key bytea CHECK (octet_length(wrapped_key) = 73),
    UNIQUE (organization_id, account_id),
    FOREIGN KEY (organization_id, account_id) REFERENCES recovery_enrolments ON DELETE CASCADE,
    -- Two officers, neither of them the member.
    CHECK (requester_id <> account_id),
    CHECK (approver_id <> requester_id AND approver_id <> account_id),
    CHECK ((verifier IS NULL) = (wrapped_key IS NULL)),
    CHECK (verifier IS NULL OR approver_id IS NOT NULL)
);
CREATE INDEX recovery_requests_account ON recovery_requests (account_id);

-- Requests that still count, also with a code: not too old, both officers may still act,
-- and the member still has access that can be restored.
CREATE VIEW valid_requests AS
SELECT q.* FROM recovery_requests q
JOIN members m ON m.organization_id = q.organization_id AND m.account_id = q.account_id
JOIN accounts a ON a.id = q.account_id
WHERE q.expires_at > now() AND NOT m.suspended AND NOT a.disabled
    AND EXISTS (SELECT 1 FROM active_officers o
        WHERE o.organization_id = q.organization_id AND o.account_id = q.requester_id)
    AND (q.approver_id IS NULL OR EXISTS (SELECT 1 FROM active_officers o
        WHERE o.organization_id = q.organization_id AND o.account_id = q.approver_id));
