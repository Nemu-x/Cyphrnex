-- Signing in through an identity provider, in addition to the master password.

CREATE TABLE identity_providers (
    id uuid PRIMARY KEY,
    name text NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 100),
    issuer text NOT NULL CHECK (length(issuer) <= 500),
    client_id text NOT NULL CHECK (length(client_id) BETWEEN 1 AND 500),
    -- Encrypted with a key derived from the server secret.
    client_secret bytea NOT NULL,
    -- Only addresses of these domains are accepted.
    domains text[] NOT NULL CHECK (cardinality(domains) BETWEEN 1 AND 50),
    -- Believe addresses that the provider does not say it has verified.
    trusts_email boolean NOT NULL,
    -- People without an account may create one.
    registers boolean NOT NULL,
    enabled boolean NOT NULL
);

-- Who somebody is at a provider. Never decided by the address alone.
CREATE TABLE identities (
    provider_id uuid NOT NULL REFERENCES identity_providers ON DELETE CASCADE,
    subject text NOT NULL CHECK (length(subject) BETWEEN 1 AND 255),
    account_id uuid NOT NULL REFERENCES accounts ON DELETE CASCADE,
    linked_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (provider_id, subject),
    UNIQUE (provider_id, account_id)
);
CREATE INDEX identities_account ON identities (account_id);

ALTER TABLE policies ADD COLUMN company_sign_in_required boolean NOT NULL DEFAULT false;
