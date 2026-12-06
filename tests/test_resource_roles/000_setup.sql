-- ============================================================================
-- SETUP: test users, groups, a second tenant, resource types and roles
--   admin (test user 1 with system_admin, not user 1) is the acting user
--
-- context keys: admin, user_2, user_3, group_1, group_2, tenant_2, role_1 (001),
--               assign_user, assign_group, revoked (002), share_before (005)
-- ============================================================================
do $$
declare
    __user_id_1   bigint;
    __user_id_2   bigint;
    __user_id_3   bigint;
    __group_id_1  integer;
    __group_id_2  integer;
    __tenant_id_2 integer;
begin
    insert into auth.user_info (created_by, updated_by, display_name, code, username, original_username, email, can_login)
    values ('test', 'test', 'RR Test User 1', 'rr_test_user_1', 'rr_test_user_1@test.com', 'rr_test_user_1@test.com', 'rr_test_user_1@test.com', true)
    returning user_id into __user_id_1;

    insert into auth.user_info (created_by, updated_by, display_name, code, username, original_username, email, can_login)
    values ('test', 'test', 'RR Test User 2', 'rr_test_user_2', 'rr_test_user_2@test.com', 'rr_test_user_2@test.com', 'rr_test_user_2@test.com', true)
    returning user_id into __user_id_2;

    insert into auth.user_info (created_by, updated_by, display_name, code, username, original_username, email, can_login)
    values ('test', 'test', 'RR Test User 3', 'rr_test_user_3', 'rr_test_user_3@test.com', 'rr_test_user_3@test.com', 'rr_test_user_3@test.com', true)
    returning user_id into __user_id_3;

    -- test groups (simulating Entra groups)
    insert into auth.user_group (created_by, updated_by, tenant_id, title, code, is_active, is_assignable)
    values ('test', 'test', 1, 'RR Test Entra Editors', 'rr_test_entra_editors', true, true)
    returning user_group_id into __group_id_1;

    insert into auth.user_group (created_by, updated_by, tenant_id, title, code, is_active, is_assignable)
    values ('test', 'test', 1, 'RR Test Entra Viewers', 'rr_test_entra_viewers', true, true)
    returning user_group_id into __group_id_2;

    -- user 2 in editors, user 3 in viewers
    insert into auth.user_group_member (created_by, user_group_id, user_id, member_type_code)
    values ('test', __group_id_1, __user_id_2, 'manual');

    insert into auth.user_group_member (created_by, user_group_id, user_id, member_type_code)
    values ('test', __group_id_2, __user_id_3, 'manual');

    -- second tenant for isolation tests
    insert into auth.tenant (created_by, updated_by, title, code)
    values ('test', 'test', 'RR Test Tenant 2', 'rr_test_tenant_2')
    returning tenant_id into __tenant_id_2;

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

    -- system admin for test user 1 (the acting user, ctx 'admin')
    perform unsecure.assign_permission_as_system(null::integer, __user_id_1, 'system_admin');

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

    perform pg_temp.ctx_set('admin', __user_id_1);
    perform pg_temp.ctx_set('user_2', __user_id_2);
    perform pg_temp.ctx_set('user_3', __user_id_3);
    perform pg_temp.ctx_set('group_1', __group_id_1);
    perform pg_temp.ctx_set('group_2', __group_id_2);
    perform pg_temp.ctx_set('tenant_2', __tenant_id_2);
end $$;
