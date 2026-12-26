-- The server stores ciphertext, public keys and what it needs to decide access.

-- Detects a missing or wrong server secret before it locks everyone out.
CREATE TABLE installation (
    only_row boolean PRIMARY KEY DEFAULT true CHECK (only_row),
    secret_fingerprint bytea NOT NULL CHECK (octet_length(secret_fingerprint) = 32)
);

CREATE TABLE accounts (
    id uuid PRIMARY KEY,
    email text NOT NULL UNIQUE CHECK (email = lower(email) AND length(email) <= 254),
    created_at timestamptz NOT NULL DEFAULT now(),
    -- Master password.
    password_record bytea NOT NULL,
    kdf_memory_kib bigint NOT NULL,
    kdf_passes bigint NOT NULL,
    kdf_lanes bigint NOT NULL,
    password_wrapped_key bytea NOT NULL,
    -- Recovery code.
    recovery_verifier bytea NOT NULL CHECK (octet_length(recovery_verifier) = 32),
    recovery_wrapped_key bytea NOT NULL,
    -- Account keys.
    key_version bigint NOT NULL CHECK (key_version > 0),
    sealing_public_key bytea NOT NULL CHECK (octet_length(sealing_public_key) = 32),
    wrapped_sealing_key bytea NOT NULL,
    signing_public_key bytea NOT NULL CHECK (octet_length(signing_public_key) = 32),
    wrapped_signing_key bytea NOT NULL
);

CREATE TABLE sessions (
    -- Only a hash: a stolen database must not contain usable sessions.
    token_hash bytea PRIMARY KEY CHECK (octet_length(token_hash) = 32),
    account_id uuid NOT NULL REFERENCES accounts ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX sessions_account ON sessions (account_id);

CREATE TABLE collections (
    id uuid PRIMARY KEY,
    owner_account_id uuid NOT NULL REFERENCES accounts ON DELETE CASCADE,
    key_version bigint NOT NULL CHECK (key_version > 0),
    wrapped_key bytea NOT NULL,
    name bytea NOT NULL,
    name_revision bigint NOT NULL CHECK (name_revision > 0)
);
CREATE INDEX collections_owner ON collections (owner_account_id);

CREATE TABLE records (
    id uuid PRIMARY KEY,
    collection_id uuid NOT NULL REFERENCES collections ON DELETE CASCADE,
    key_version bigint NOT NULL CHECK (key_version > 0),
    revision bigint NOT NULL CHECK (revision > 0),
    author_id uuid NOT NULL,
    data bytea NOT NULL CHECK (octet_length(data) <= 307200),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX records_collection ON records (collection_id);
