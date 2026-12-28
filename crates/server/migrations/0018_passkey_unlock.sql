-- The account key, encrypted with a key that only this passkey can compute, see ADR 0024. It
-- belongs to the current account key and is removed when that is replaced.
ALTER TABLE passkeys ADD COLUMN wrapped_account_key bytea
    CHECK (octet_length(wrapped_account_key) = 73);
