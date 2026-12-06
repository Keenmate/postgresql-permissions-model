-- ============================================================================
-- SETUP: target user and test group; the caller is the system user (id=1)
-- ============================================================================
do $$
declare
    __target_id bigint;
    __group_id  int;
begin
    insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name, email)
    values ('test_agmt', 'test_agmt', 'normal', 'agmt_target_user', 'agmt_target_user', 'AGMT Target User', 'agmt_target@test.com')
    on conflict (username) do update set display_name = 'AGMT Target User'
    returning user_id into __target_id;

    -- non-system, assignable, active
    insert into auth.user_group (created_by, updated_by, tenant_id, title, code, is_assignable, is_active, is_external, is_system)
    values ('test_agmt', 'test_agmt', 1, 'AGMT Test Group', 'agmt_test_group', true, true, false, false)
    on conflict do nothing;

    select user_group_id into __group_id from auth.user_group where code = 'agmt_test_group';

    -- the group must grant something, or its members are not tenant members (v2.19)
    perform unsecure.assign_permission('test_agmt', 1, null, __group_id, null, 'tenant_member', _tenant_id := 1);

    perform pg_temp.ctx_set('caller', 1);
    perform pg_temp.ctx_set('target', __target_id);
    perform pg_temp.ctx_set('group', __group_id);
end $$;
