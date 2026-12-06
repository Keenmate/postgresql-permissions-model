-- ============================================================================
-- SETUP: two tenants, a user with an email identity (member of tenant A) and the callers
--
-- context keys:
--   a, b          tenants A and B; a_uuid, b_uuid: their uuids
--   user          test user with an email identity, member of tenant A (direct grant)
--   other         second plain user (target of the forged event)
--   auditor       tenant-1 admin: authentication.read_all_user_events, create_auth_event
--   auditor_b     tenant-B admin: authentication.read_user_events, authentication.read_all_user_events in B
--   useradmin     tenant-1 admin: users.change_password, users.update_user_data, users.get_data,
--                 users.update_last_selected_tenant
--   useradmin_b   tenant-B admin with the same user permissions in tenant B only
--   nobody        user without any permission
-- ============================================================================
do $$
declare
    __a int := pg_temp.new_tenant('a');
    __b int := pg_temp.new_tenant('b');
    __user_id bigint := pg_temp.new_user('user', 'audit_test@test.com');
begin
    -- email identity, needed for the password update
    insert into auth.user_identity (created_by, updated_by, user_id, provider_code, uid, provider_oid, password_hash, is_active)
    values ('audit_test', 'audit_test', __user_id, 'email', 'audit_test@test.com', 'audit_test_oid', 'initial_hash', true);

    -- member of tenant A, so update_user_last_selected_tenant finds them there
    perform pg_temp.grant_user(__user_id, __a, null, 'users.read_users');

    perform pg_temp.ctx_set('a_uuid', (select t.uuid::text from auth.tenant t where t.tenant_id = __a));
    perform pg_temp.ctx_set('b_uuid', (select t.uuid::text from auth.tenant t where t.tenant_id = __b));

    perform pg_temp.new_user('other');
    perform pg_temp.new_admin('auditor', 1, array['authentication.read_all_user_events', 'authentication.create_auth_event']);
    perform pg_temp.new_admin('auditor_b', __b, array['authentication.read_user_events', 'authentication.read_all_user_events']);
    perform pg_temp.new_admin('useradmin', 1, array['users.change_password', 'users.update_user_data', 'users.get_data'
        , 'users.update_last_selected_tenant']);
    perform pg_temp.new_admin('useradmin_b', __b, array['users.change_password', 'users.update_user_data', 'users.get_data'
        , 'users.update_last_selected_tenant']);
    perform pg_temp.new_user('nobody');end $$;
