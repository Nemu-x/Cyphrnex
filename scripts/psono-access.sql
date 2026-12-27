-- Who has access to what in Psono, for the import into Cyphrnex. See docs/migration/psono.md.
--
-- Only reads. The result has names of people and groups, and random identifiers. It has no
-- passwords, keys or titles, not even encrypted ones. Keep it private nevertheless.
--
--   psql --no-psqlrc --quiet --tuples-only --no-align --set ON_ERROR_STOP=1 \
--     --file psono-access.sql "$DATABASE" > psono-access.json
BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;

SELECT json_build_object(
  'format', 'psono-access',
  'version', 1,
  'created', floor(extract(epoch FROM now())),
  'people', (
    SELECT coalesce(json_agg(json_build_object(
      'id', id, 'name', username, 'active', is_active
    )), '[]') FROM restapi_user
  ),
  'groups', (
    SELECT coalesce(json_agg(json_build_object('id', id, 'name', name)), '[]')
    FROM restapi_group
  ),
  'memberships', (
    SELECT coalesce(json_agg(json_build_object(
      'user', user_id, 'group', group_id, 'accepted', coalesce(accepted, false)
    )), '[]') FROM restapi_user_group_membership
  ),
  'rights', (
    SELECT coalesce(json_agg(json_build_object(
      'share', share_id, 'user', user_id, 'group', group_id,
      'read', "read", 'write', "write", 'grant', "grant", 'accepted', accepted,
      'expires', floor(extract(epoch FROM expiration_date))
    )), '[]') FROM (
      SELECT share_id, user_id, NULL::uuid AS group_id, "read", "write", "grant",
        coalesce(accepted, false) AS accepted, expiration_date
      FROM restapi_user_share_right
      UNION ALL
      SELECT share_id, NULL::uuid, group_id, "read", "write", "grant", true, expiration_date
      FROM restapi_group_share_right
    ) AS every_right
  ),
  -- Every place of every share, from the outermost share to itself.
  'paths', (
    SELECT coalesce(json_agg(shares), '[]') FROM (
      SELECT json_agg(above.share_id ORDER BY nlevel(above.path)) AS shares
      FROM restapi_share_tree AS place
      JOIN restapi_share_tree AS above ON above.path @> place.path
      GROUP BY place.id
    ) AS every_place
  ),
  -- Where each record is: in a share, or in what belongs to one person alone.
  'records', (
    SELECT coalesce(json_agg(json_build_object(
      'id', link.secret_id, 'share', link.parent_share_id, 'owner', store.user_id
    )), '[]')
    FROM restapi_secret_link AS link
    LEFT JOIN restapi_data_store AS store ON store.id = link.parent_datastore_id
  )
);

ROLLBACK;
