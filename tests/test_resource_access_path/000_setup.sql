-- ============================================================================
-- SETUP: callers, users, groups, a second tenant, path-using resource types
--   actor   - resources.grant_access / deny_access / revoke_access / get_grants in
--             tenant 1, nothing else (not user 1); gives out access
--   admin_b - the same permissions, but only in tenant2 (011)
--   user2 is in the editors group, user3 in the viewers group; neither holds a
--   permission, so user2 is also the "caller without the permission"
-- user 1 is called only where a case tests the user-1 shortcut
--
-- context keys: actor, admin_b, user2, user3, editors, viewers, tenant2
-- ============================================================================
do $$
declare
    __tenant_2   integer := pg_temp.new_tenant('tenant2');
    __user_2     bigint  := pg_temp.new_user('user2');
    __user_3     bigint  := pg_temp.new_user('user3');
    __editors_id integer := pg_temp.new_group('editors', 1);
    __viewers_id integer := pg_temp.new_group('viewers', 1);
begin
    perform pg_temp.new_admin('actor', 1
        , array ['resources.grant_access', 'resources.deny_access', 'resources.revoke_access', 'resources.get_grants']);
    perform pg_temp.new_admin('admin_b', __tenant_2
        , array ['resources.grant_access', 'resources.deny_access', 'resources.revoke_access', 'resources.get_grants']);

    perform pg_temp.add_member(__editors_id, __user_2, 1);
    perform pg_temp.add_member(__viewers_id, __user_3, 1);

    -- 'fsitem' path-first type (empty key_schema, paths are identity), 'fsitem.file' its child,
    -- 'proj' composite-key type (coexistence)
    insert into const.resource_type (code, source, path, key_schema)
    values ('fsitem', 'test', 'fsitem'::ext.ltree, '{}'::jsonb),
           ('fsitem.file', 'test', 'fsitem.file'::ext.ltree, '{}'::jsonb),
           ('proj', 'test', 'proj'::ext.ltree, '{"project_id": "bigint"}'::jsonb);

    insert into const.resource_type_flag (resource_type_code, access_flag_code)
    values ('fsitem', 'read'), ('fsitem', 'write'), ('fsitem', 'delete'), ('fsitem', 'share'),
           ('fsitem.file', 'read'), ('fsitem.file', 'write'), ('fsitem.file', 'delete'), ('fsitem.file', 'share'),
           ('proj', 'read'), ('proj', 'write');

    -- role on fsitem for the role path cases
    insert into const.resource_role (code, resource_type, source, is_active)
    values ('fsitem_editor', 'fsitem', 'test', true);

    insert into const.resource_role_flag (resource_role_code, access_flag_code)
    values ('fsitem_editor', 'read'), ('fsitem_editor', 'write');

    perform unsecure.ensure_resource_access_partition('fsitem');
    perform unsecure.ensure_resource_access_partition('proj');
end $$;
