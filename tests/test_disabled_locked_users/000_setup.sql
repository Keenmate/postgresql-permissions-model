-- ============================================================================
-- SETUP: Create test users and populate permission cache
-- ============================================================================
do $$
declare
    __disable_user bigint;
    __lock_user    bigint;
begin
    -- user to be disabled
    insert into auth.user_info (created_by, updated_by, username, original_username, email, display_name, user_type_code, is_active, is_locked, can_login)
    values ('test', 'test', 'test_disable_user', 'test_disable_user', 'test_disable@test.com', 'Test Disable User', 'normal', true, false, true)
    returning user_id into __disable_user;

    -- user to be locked
    insert into auth.user_info (created_by, updated_by, username, original_username, email, display_name, user_type_code, is_active, is_locked, can_login)
    values ('test', 'test', 'test_lock_user', 'test_lock_user', 'test_lock@test.com', 'Test Lock User', 'normal', true, false, true)
    returning user_id into __lock_user;

    perform pg_temp.ctx_set('disable_user', __disable_user);
    perform pg_temp.ctx_set('lock_user', __lock_user);

    -- pre-populate the cache (simulating a cached session)
    insert into auth.user_permission_cache (created_by, user_id, tenant_id, tenant_uuid, groups, permissions, expiration_date)
    select 'test', u.user_id, 1, t.uuid, array['test_group'], array['areas.public'], now() + interval '1 hour'
    from auth.tenant t
             cross join (values (__disable_user), (__lock_user)) u(user_id)
    where t.tenant_id = 1;
end $$;
