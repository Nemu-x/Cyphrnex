-- Sending email through the server of the company. Without a row, nothing is sent.

CREATE TABLE mail_settings (
    single boolean PRIMARY KEY DEFAULT true CHECK (single),
    host text NOT NULL CHECK (length(host) BETWEEN 1 AND 253),
    port integer NOT NULL CHECK (port BETWEEN 1 AND 65535),
    -- Encrypted from the first byte, or after STARTTLS. Never without encryption.
    starts_plain boolean NOT NULL,
    -- Empty if the server accepts mail without signing in.
    username text NOT NULL CHECK (length(username) <= 320),
    -- Encrypted with a key derived from the server secret.
    password bytea,
    sender text NOT NULL CHECK (length(sender) BETWEEN 3 AND 320),
    language text NOT NULL CHECK (language IN ('en', 'ru')),
    -- Events up to this one were handled.
    last_event bigint NOT NULL,
    -- Whether the last message was not accepted.
    failed boolean NOT NULL DEFAULT false
);
