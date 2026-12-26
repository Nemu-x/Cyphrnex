-- Who may save records of an organization in a file. Only honest clients can follow this:
-- whoever reads a record can also copy it by hand.

ALTER TABLE organizations ADD COLUMN export_rule text NOT NULL DEFAULT 'everyone'
    CHECK (export_rule IN ('everyone', 'managers', 'nobody'));
