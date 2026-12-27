-- Signing in at the mail server as an application, with OAuth 2.0 client credentials. Then
-- `password` contains the secret of the application. Empty for a user name and password.
ALTER TABLE mail_settings
    ADD COLUMN token_address text CHECK (length(token_address) BETWEEN 1 AND 500),
    ADD COLUMN client_id text CHECK (length(client_id) BETWEEN 1 AND 200),
    ADD COLUMN scope text CHECK (length(scope) BETWEEN 1 AND 500),
    ADD CHECK (num_nulls(token_address, client_id, scope) IN (0, 3)),
    ADD CHECK (token_address IS NULL OR (username <> '' AND password IS NOT NULL));
