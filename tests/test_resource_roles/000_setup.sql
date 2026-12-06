-- ============================================================================
-- SETUP: callers, users, groups, a second tenant, resource types and roles
--   admin      - resources.grant_access / deny_access / revoke_access / get_grants in
--                tenant 1, nothing else (not user 1); assigns roles and access
--   role_admin - resources.create_resource_type in tenant 1 (global role CRUD, 001)
--   admin_b    - every resources.* permission, but only in tenant_2 (006, 008)
--   user_2 is in the editors group (group_1), user_3 in the viewers group (group_2);
--   neither holds a permission, so user_3 is also the "caller without the permission"
--
-- context keys: admin, role_admin, admin_b, user_2, user_3, group_1, group_2, tenant_2,
--               role_1 (001), assign_user, assign_group, revoked (002), share_before (005)
-- ============================================================================
do $$
declare
    __tenant_2 integer := pg_temp.new_tenant('tenant_2');
    __user_2   bigint  := pg_temp.new_user('user_2');
    __user_3   bigint  := pg_temp.new_user('user_3');
    __group_1  integer := pg_temp.new_group('group_1', 1);  -- (simulating Entra editors)
    __group_2  integer := pg_temp.new_group('group_2', 1);  -- (simulating Entra viewers)
begin
    perform pg_temp.new_admin('admin', 1
        , array ['resources.grant_access', 'resources.deny_access', 'resources.revoke_access', 'resources.get_grants']);
    perform pg_temp.new_admin('role_admin', 1, array ['resources.create_resource_type']);
    perform pg_temp.new_admin('admin_b', __tenant_2
        , array ['resources.grant_access', 'resources.deny_access', 'resources.revoke_access', 'resources.get_grants'
               , 'resources.create_resource_type']);

    -- user 2 in editors, user 3 in viewers
    perform pg_temp.add_member(__group_1, __user_2, 1);
    perform pg_temp.add_member(__group_2, __user_3, 1);

    -- resource types
    insert into const.resource_type (code, source, path, key_schema)
    values ('asset', 'test_roles', 'asset'::ext.ltree, '{"id": "bigint"}'::jsonb);

    insert into const.resource_type (code, source, path, key_schema)
    values ('asset.file', 'test_roles', 'asset.file'::ext.ltree, '{"id": "bigint", "file_id": "bigint"}'::jsonb);

    insert into const.resource_type_flag (resource_type_code, access_flag_code) values
        ('asset', 'read'), ('asset', 'write'), ('asset', 'delete'), ('asset', 'export'), ('asset', 'share');

    insert into const.resource_type_flag (resource_type_code, access_flag_code) values
        ('asset.file', 'read'), ('asset.file', 'write'), ('asset.file', 'delete'), ('asset.file', 'export');

    perform unsecure.ensure_resource_access_partition('asset');

    -- resource roles
    insert into const.resource_role (code, resource_type, source) values
        ('asset_reader', 'asset', 'test_roles'),
        ('asset_editor', 'asset', 'test_roles'),
        ('asset_file_viewer', 'asset.file', 'test_roles');

    insert into const.resource_role_flag (resource_role_code, access_flag_code) values
        ('asset_reader', 'read'),
        ('asset_editor', 'read'),
        ('asset_editor', 'write'),
        ('asset_editor', 'delete'),
        ('asset_editor', 'export'),
        ('asset_file_viewer', 'read');
end $$;
