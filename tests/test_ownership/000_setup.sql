-- ============================================================================
-- SETUP: owner-to-be, tenant and group (the owner calls run as user 1)
-- ============================================================================
do $$
declare
    __user_id   bigint;
    __tenant_id integer;
    __group_id  integer;
begin
    insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name, email)
    values ('test_own', 'test_own', 'normal', 'own_test_user', 'own_test_user', 'Ownership Test User', 'own_test@test.com')
    on conflict (username) do update set display_name = 'Ownership Test User'
    returning user_id into __user_id;

    insert into auth.tenant (created_by, updated_by, title, code, is_removable, is_assignable)
    values ('test_own', 'test_own', 'Ownership Test Tenant', 'own_test_tenant', true, true)
    on conflict do nothing;
    select tenant_id into __tenant_id from auth.tenant where code = 'own_test_tenant';

    insert into auth.user_group (created_by, updated_by, tenant_id, title, code, is_assignable, is_active, is_external, is_system)
    values ('test_own', 'test_own', __tenant_id, 'Ownership Test Group', 'own_test_group', true, true, false, false)
    on conflict do nothing;
    select user_group_id into __group_id from auth.user_group where code = 'own_test_group';

    perform pg_temp.ctx_set('user_id', __user_id);
    perform pg_temp.ctx_set('tenant_id', __tenant_id);
    perform pg_temp.ctx_set('group_id', __group_id);
end $$;
