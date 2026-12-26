-- Administrators manage people and settings. They get no access to any vault.
ALTER TABLE accounts
    ADD COLUMN administrator boolean NOT NULL DEFAULT false,
    ADD COLUMN disabled boolean NOT NULL DEFAULT false;

CREATE TABLE invitations (
    id uuid PRIMARY KEY,
    -- An invitation is personal: the code works for this address only.
    email text NOT NULL UNIQUE CHECK (email = lower(email) AND length(email) <= 254),
    code_hash bytea NOT NULL CHECK (octet_length(code_hash) = 32),
    administrator boolean NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
