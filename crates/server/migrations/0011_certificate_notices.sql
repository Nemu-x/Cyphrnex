-- Which administrators already heard by email that a certificate expires.

CREATE TABLE certificate_notices (
    account_id uuid NOT NULL REFERENCES accounts ON DELETE CASCADE,
    expires_at timestamptz NOT NULL,
    -- 1 soon, 2 very soon, 3 expired.
    urgency smallint NOT NULL CHECK (urgency BETWEEN 1 AND 3),
    PRIMARY KEY (account_id, expires_at, urgency)
);
