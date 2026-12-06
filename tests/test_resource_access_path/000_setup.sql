-- ============================================================================
-- SETUP: users, groups, second tenant, path-using resource types
-- actor (system_admin in tenant 1, a test user, not user 1) gives out access,
-- user2 is in the editors group; user 1 is called only where a case tests the
-- user-1 shortcut
--
-- context keys: actor, user2, editors, tenant2, t2_granter (004)
-- ============================================================================
do $$
declare
    __actor_id   bigint;
    __user_2     bigint;
    __user_3     bigint;
    __editors_id integer;
    __viewers_id integer;
    __tenant_2   integer;
begin
    insert into auth.user_info (created_by, updated_by, display_name, code, username, original_username, email, can_login)
    values ('test', 'test', 'RAP Test User 1', 'rap_test_user_1', 'rap_test_user_1@test.com', 'rap_test_user_1@test.com', 'rap_test_user_1@test.com', true)
    returning user_id into __actor_id;

    insert into auth.user_info (created_by, updated_by, display_name, code, username, original_username, email, can_login)
    values ('test', 'test', 'RAP Test User 2', 'rap_test_user_2', 'rap_test_user_2@test.com', 'rap_test_user_2@test.com', 'rap_test_user_2@test.com', true)
    returning user_id into __user_2;

    insert into auth.user_info (created_by, updated_by, display_name, code, username, original_username, email, can_login)
    values ('test', 'test', 'RAP Test User 3', 'rap_test_user_3', 'rap_test_user_3@test.com', 'rap_test_user_3@test.com', 'rap_test_user_3@test.com', true)
    returning user_id into __user_3;

    insert into auth.user_group (created_by, updated_by, tenant_id, title, code, is_active, is_assignable)
    values ('test', 'test', 1, 'RAP Test Group Editors', 'rap_test_group_editors', true, true)
    returning user_group_id into __editors_id;

    insert into auth.user_group (created_by, updated_by, tenant_id, title, code, is_active, is_assignable)
    values ('test', 'test', 1, 'RAP Test Group Viewers', 'rap_test_group_viewers', true, true)
    returning user_group_id into __viewers_id;

    insert into auth.user_group_member (created_by, user_group_id, user_id, member_type_code)
    values ('test', __editors_id, __user_2, 'manual'),
           ('test', __viewers_id, __user_3, 'manual');

    insert into auth.tenant (created_by, updated_by, title, code)
    values ('test', 'test', 'RAP Test Tenant 2', 'rap_test_tenant_2')
    returning tenant_id into __tenant_2;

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

    -- acting user needs resources.* permissions
    perform unsecure.assign_permission_as_system(null::integer, __actor_id, 'system_admin');

    perform pg_temp.ctx_set('actor', __actor_id);
    perform pg_temp.ctx_set('user2', __user_2);
    perform pg_temp.ctx_set('editors', __editors_id);
    perform pg_temp.ctx_set('tenant2', __tenant_2);
end $$;
