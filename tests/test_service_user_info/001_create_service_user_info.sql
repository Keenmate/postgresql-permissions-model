-- ============================================================================
-- auth.create_service_user_info must pass _email/_display_name to
-- unsecure.create_service_user_info (_username, _display_name, _email) by name;
-- a positional mismatch swaps the two columns.
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('created',
        (select jsonb_build_object('user', r.__user_id, 'username', r.__username, 'email', r.__email, 'display_name', r.__display_name)
         from auth.create_service_user_info('svc_regr_test', pg_temp.ctx_bigint('svcadmin'), 'svc-regr-corr',
                  _username := 'Svc_Regr_User', _email := 'svc.regr@example.com', _display_name := 'Service Regression') r));
    perform pg_temp.ctx_set('svc_user', pg_temp.ctx_jsonb('created') ->> 'user');
end $$;

select pg_temp.expect_eq(pg_temp.ctx_jsonb('created') - 'user'
    , '{"username": "svc_regr_user", "email": "svc.regr@example.com", "display_name": "Service Regression"}'::jsonb
    , 'tenant-1 admin creates a service user; returned columns');

select pg_temp.expect_eq((select email from auth.user_info where user_id = pg_temp.ctx_bigint('svc_user'))
    , 'svc.regr@example.com', 'email stored in email column');

select pg_temp.expect_eq((select display_name from auth.user_info where user_id = pg_temp.ctx_bigint('svc_user'))
    , 'Service Regression', 'display_name stored in display_name column');

select pg_temp.expect_eq(
    (select jsonb_build_object('type', user_type_code, 'reserved_range', user_id < 1000)
     from auth.user_info where user_id = pg_temp.ctx_bigint('svc_user'))
    , '{"type": "service", "reserved_range": true}'::jsonb, 'stored as a service user in the reserved id range');

-- ============================================================================
-- denials
-- ============================================================================
select pg_temp.expect_raises('select * from auth.create_service_user_info(''t'', {nobody}, ''svc-n'', _username := ''svc_denied'', _display_name := ''Denied'')'
    , '32001', 'a user without permission cannot create a service user');

select pg_temp.expect_raises('select * from auth.create_service_user_info(''t'', {admin_b}, ''svc-b1'', _username := ''svc_denied'', _display_name := ''Denied'')'
    , '32001', 'tenant-B admin cannot create a service user in tenant 1');

select pg_temp.expect_count('select from auth.user_info where username = ''svc_denied'''
    , 0, 'no service user created by the denied calls');

-- backlog B-13: create_service_user_info checks users.create_service_user in _tenant_id, but service users
-- are global (no tenant); expected: the permission in tenant 1 (as ensure_user_info, D-04), so 32001 here
select pg_temp.expect_eq(
    (select r.__username from auth.create_service_user_info('t', pg_temp.ctx_bigint('admin_b'), 'svc-b2'
                                                          , _username := 'svc_from_b', _display_name := 'From B', _tenant_id := pg_temp.ctx_int('b')) r)
    , 'svc_from_b', 'tenant-B admin creates a global service user from tenant B (current behaviour)');
