-- Notices that people get by email. Each one waits for itself, so that a single mailbox
-- cannot hold up the others.

CREATE TABLE mail_notices (
    event_id bigint PRIMARY KEY REFERENCES events ON DELETE CASCADE,
    account_id uuid NOT NULL REFERENCES accounts ON DELETE CASCADE,
    kind text NOT NULL,
    -- When it happened.
    at timestamptz NOT NULL,
    sent_at timestamptz,
    attempts integer NOT NULL DEFAULT 0,
    next_attempt timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX mail_notices_of_account ON mail_notices (account_id, at);
