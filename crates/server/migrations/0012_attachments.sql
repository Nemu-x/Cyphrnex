-- Encrypted files, see ADR 0018. Names, types and keys stand in the encrypted records.

CREATE TABLE attachments (
    id uuid PRIMARY KEY,
    collection_id uuid NOT NULL REFERENCES collections ON DELETE CASCADE,
    uploader_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    size integer NOT NULL CHECK (size = octet_length(data)),
    data bytea NOT NULL
);
CREATE INDEX attachments_collection ON attachments (collection_id);
-- Encrypted data cannot be compressed.
ALTER TABLE attachments ALTER COLUMN data SET STORAGE EXTERNAL;

-- Which revisions use a file, the present one and those of the history.
CREATE TABLE record_attachments (
    record_id uuid NOT NULL REFERENCES records ON DELETE CASCADE,
    revision bigint NOT NULL,
    attachment_id uuid NOT NULL REFERENCES attachments ON DELETE CASCADE,
    PRIMARY KEY (record_id, revision, attachment_id)
);
CREATE INDEX record_attachments_file ON record_attachments (attachment_id);

ALTER TABLE policies
    -- Largest file in MiB. No files at all with 0.
    ADD COLUMN attachment_mib integer NOT NULL DEFAULT 10
        CHECK (attachment_mib BETWEEN 0 AND 25),
    -- Space for the files of each collection in MiB.
    ADD COLUMN attachment_space_mib integer NOT NULL DEFAULT 1024
        CHECK (attachment_space_mib BETWEEN 1 AND 102400);
