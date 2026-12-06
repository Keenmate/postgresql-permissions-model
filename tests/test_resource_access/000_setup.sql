-- ============================================================================
-- SETUP: users, groups, second tenant, resource types
-- user_1 (system_admin, a test user, not user 1) is the acting user;
-- user 1 itself is called only where a case tests the user-1 shortcut;
-- user_2 is in the editors group, user_3 in the viewers group
--
-- context keys: user_1, user_2, user_3, group_1, group_2, tenant_2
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
    values ('test', 'test', 'RA Test User 1', 'ra_test_user_1', 'ra_test_user_1@test.com', 'ra_test_user_1@test.com', 'ra_test_user_1@test.com', true)
    returning user_id into __user_id_1;

    insert into auth.user_info (created_by, updated_by, display_name, code, username, original_username, email, can_login)
    values ('test', 'test', 'RA Test User 2', 'ra_test_user_2', 'ra_test_user_2@test.com', 'ra_test_user_2@test.com', 'ra_test_user_2@test.com', true)
    returning user_id into __user_id_2;

    insert into auth.user_info (created_by, updated_by, display_name, code, username, original_username, email, can_login)
    values ('test', 'test', 'RA Test User 3', 'ra_test_user_3', 'ra_test_user_3@test.com', 'ra_test_user_3@test.com', 'ra_test_user_3@test.com', true)
    returning user_id into __user_id_3;

    insert into auth.user_group (created_by, updated_by, tenant_id, title, code, is_active, is_assignable)
    values ('test', 'test', 1, 'RA Test Group Editors', 'ra_test_group_editors', true, true)
    returning user_group_id into __group_id_1;

    insert into auth.user_group (created_by, updated_by, tenant_id, title, code, is_active, is_assignable)
    values ('test', 'test', 1, 'RA Test Group Viewers', 'ra_test_group_viewers', true, true)
    returning user_group_id into __group_id_2;

    insert into auth.user_group_member (created_by, user_group_id, user_id, member_type_code)
    values ('test', __group_id_1, __user_id_2, 'manual');

    insert into auth.user_group_member (created_by, user_group_id, user_id, member_type_code)
    values ('test', __group_id_2, __user_id_3, 'manual');

    -- second tenant for isolation tests
    insert into auth.tenant (created_by, updated_by, title, code)
    values ('test', 'test', 'RA Test Tenant 2', 'ra_test_tenant_2')
    returning tenant_id into __tenant_id_2;

    -- resource types; key_schema defines the expected jsonb structure for resource_id
    insert into const.resource_type (code, source, path, key_schema)
    values ('document', 'test', 'document'::ext.ltree, '{"id": "bigint"}'::jsonb);

    insert into const.resource_type (code, source, path, key_schema)
    values ('folder', 'test', 'folder'::ext.ltree, '{"id": "bigint"}'::jsonb);

    -- 'document' allows: read, write, delete, share, export
    insert into const.resource_type_flag (resource_type_code, access_flag_code)
    values ('document', 'read'), ('document', 'write'), ('document', 'delete'), ('document', 'share'), ('document', 'export');

    -- 'folder' allows: read, write, delete, share
    insert into const.resource_type_flag (resource_type_code, access_flag_code)
    values ('folder', 'read'), ('folder', 'write'), ('folder', 'delete'), ('folder', 'share');

    perform unsecure.ensure_resource_access_partition('document');
    perform unsecure.ensure_resource_access_partition('folder');

    perform unsecure.assign_permission_as_system(null::integer, __user_id_1, 'system_admin');

    perform pg_temp.ctx_set('user_1', __user_id_1);
    perform pg_temp.ctx_set('user_2', __user_id_2);
    perform pg_temp.ctx_set('user_3', __user_id_3);
    perform pg_temp.ctx_set('group_1', __group_id_1);
    perform pg_temp.ctx_set('group_2', __group_id_2);
    perform pg_temp.ctx_set('tenant_2', __tenant_id_2);
end $$;
