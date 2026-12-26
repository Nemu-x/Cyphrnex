ALTER TABLE accounts
    -- Increases whenever the master password, the recovery code or a second factor
    -- changes. Attempts that started before then must fail.
    ADD COLUMN credentials_version bigint NOT NULL DEFAULT 1,
    -- Secret of the authenticator app, encrypted with the server secret.
    ADD COLUMN totp_secret bytea,
    -- Time step of the last accepted code: each code works once.
    ADD COLUMN totp_last_step bigint NOT NULL DEFAULT 0;

CREATE TABLE passkeys (
    id uuid PRIMARY KEY,
    account_id uuid NOT NULL REFERENCES accounts ON DELETE CASCADE,
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    -- Public key, identifier and counter. Contains no secret.
    credential text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz
);
CREATE INDEX passkeys_account ON passkeys (account_id);

-- Replace a lost second factor. Each works once.
CREATE TABLE backup_codes (
    account_id uuid NOT NULL REFERENCES accounts ON DELETE CASCADE,
    code_hash bytea NOT NULL CHECK (octet_length(code_hash) = 32),
    PRIMARY KEY (account_id, code_hash)
);

ALTER TABLE sessions
    ADD COLUMN id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    -- Rough description such as "Firefox, Windows", never the full header.
    ADD COLUMN client text NOT NULL DEFAULT '',
    -- When the person last proved to know the master password.
    ADD COLUMN confirmed_at timestamptz NOT NULL DEFAULT now();
-- An update is no proof of the master password.
UPDATE sessions SET confirmed_at = created_at;

CREATE TABLE policies (
    only_row boolean PRIMARY KEY DEFAULT true CHECK (only_row),
    -- Administrators always need one.
    second_factor_required boolean NOT NULL DEFAULT false,
    min_password_length integer NOT NULL DEFAULT 12 CHECK (min_password_length BETWEEN 12 AND 128),
    -- Longest time without input until clients lock.
    max_lock_minutes integer NOT NULL DEFAULT 60 CHECK (max_lock_minutes BETWEEN 1 AND 480),
    -- After this time, deleted records are erased.
    trash_days integer NOT NULL DEFAULT 30 CHECK (trash_days BETWEEN 1 AND 3650),
    -- Older revisions kept for each record.
    history_limit integer NOT NULL DEFAULT 20 CHECK (history_limit BETWEEN 0 AND 100)
);
INSERT INTO policies DEFAULT VALUES;

ALTER TABLE records ADD COLUMN deleted_at timestamptz;
CREATE INDEX records_deleted ON records (deleted_at) WHERE deleted_at IS NOT NULL;

-- Earlier revisions, exactly as they were encrypted and signed.
CREATE TABLE record_revisions (
    record_id uuid NOT NULL REFERENCES records ON DELETE CASCADE,
    revision bigint NOT NULL,
    key_version bigint NOT NULL,
    author_id uuid NOT NULL,
    data bytea NOT NULL,
    saved_at timestamptz NOT NULL,
    PRIMARY KEY (record_id, revision)
);

CREATE VIEW second_factors AS
SELECT a.id AS account_id,
    a.totp_secret IS NOT NULL
        OR EXISTS (SELECT 1 FROM passkeys WHERE passkeys.account_id = a.id) AS enrolled,
    a.administrator OR p.second_factor_required AS required
FROM accounts a CROSS JOIN policies p;
