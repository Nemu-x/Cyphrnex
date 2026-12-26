-- Directories (LDAP, Active Directory) as a second kind of identity provider. For them,
-- issuer is the address, client_id the name and client_secret the password of the account
-- that the server uses for searching.

ALTER TABLE identity_providers
    ADD COLUMN directory_base text CHECK (length(directory_base) BETWEEN 1 AND 500),
    ADD COLUMN directory_filter text CHECK (length(directory_filter) BETWEEN 1 AND 1000),
    -- Disable accounts whose person is missing or disabled in the directory.
    ADD COLUMN directory_disables boolean NOT NULL DEFAULT false,
    ADD CHECK ((directory_base IS NULL) = (directory_filter IS NULL));
