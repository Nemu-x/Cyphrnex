-- Groups that are prepared for an invitation, and groups that follow a group of a directory
-- or identity provider. See ADR 0022.

CREATE TABLE invitation_groups (
    invitation_id uuid NOT NULL REFERENCES organization_invitations ON DELETE CASCADE,
    organization_id uuid NOT NULL,
    group_id uuid NOT NULL,
    PRIMARY KEY (invitation_id, group_id),
    FOREIGN KEY (organization_id, group_id) REFERENCES groups (organization_id, id)
        ON DELETE CASCADE
);

-- Whether the provider has ever said something about groups. Only then does silence mean
-- that somebody has none.
ALTER TABLE identity_providers ADD COLUMN names_groups boolean NOT NULL DEFAULT false;

CREATE TABLE group_links (
    group_id uuid PRIMARY KEY,
    organization_id uuid NOT NULL,
    provider_id uuid NOT NULL REFERENCES identity_providers ON DELETE CASCADE,
    -- Stays the same when the group there gets another name.
    external_id text NOT NULL CHECK (length(external_id) BETWEEN 1 AND 500),
    -- What people see. In a directory, where the group was found last.
    external_name text NOT NULL CHECK (length(external_name) BETWEEN 1 AND 500),
    -- Without it, new people are only suggested.
    automatic boolean NOT NULL,
    -- Joining is only as good as the rights of whoever arranged it.
    linked_by uuid NOT NULL,
    UNIQUE (group_id, provider_id),
    FOREIGN KEY (organization_id, group_id) REFERENCES groups (organization_id, id)
        ON DELETE CASCADE
);
CREATE INDEX group_links_provider ON group_links (provider_id);

-- What a provider said last about somebody who is linked with it. Without a row, nothing is
-- known, and nothing changes.
CREATE TABLE group_statements (
    group_id uuid NOT NULL,
    provider_id uuid NOT NULL,
    account_id uuid NOT NULL,
    belongs boolean NOT NULL,
    -- When the question was asked, in microseconds since 1970. Answers may arrive in another
    -- order, and an old one must not give access back.
    asked_at bigint NOT NULL,
    PRIMARY KEY (group_id, account_id),
    FOREIGN KEY (group_id, provider_id) REFERENCES group_links (group_id, provider_id)
        ON DELETE CASCADE,
    FOREIGN KEY (provider_id, account_id) REFERENCES identities (provider_id, account_id)
        ON DELETE CASCADE
);
CREATE INDEX group_statements_identity ON group_statements (provider_id, account_id);

-- Links whose new people join without anybody being asked.
CREATE VIEW automatic_links AS
SELECT l.* FROM group_links l
JOIN identity_providers p ON p.id = l.provider_id
JOIN members m ON m.organization_id = l.organization_id AND m.account_id = l.linked_by
JOIN accounts a ON a.id = l.linked_by
WHERE l.automatic AND p.enabled AND NOT m.suspended AND NOT a.disabled
    AND m.role IN ('owner', 'administrator');

-- Members of the organization whose group should be changed without a question. Leaving never
-- needs one, because it takes access away.
CREATE VIEW due_group_changes AS
SELECT l.organization_id, l.group_id, s.account_id, l.linked_by, s.belongs AS joins
FROM group_links l
JOIN group_statements s ON s.group_id = l.group_id
JOIN members m ON m.organization_id = l.organization_id AND m.account_id = s.account_id
LEFT JOIN group_members gm ON gm.group_id = l.group_id AND gm.account_id = s.account_id
WHERE (NOT s.belongs AND gm.account_id IS NOT NULL)
    -- Nobody adds themselves, also not through an own link.
    OR (s.belongs AND gm.account_id IS NULL AND s.account_id <> l.linked_by
        AND l.group_id IN (SELECT group_id FROM automatic_links));
