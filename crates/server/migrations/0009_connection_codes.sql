-- Codes that bring a signed-in person to another client, such as the browser extension.
-- At most one for each account, for a few minutes.

CREATE TABLE connection_codes (
    account_id uuid PRIMARY KEY REFERENCES accounts ON DELETE CASCADE,
    code_hash bytea NOT NULL CHECK (octet_length(code_hash) = 32),
    -- A code does not outlive the session that asked for it.
    session_id uuid NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now()
);
