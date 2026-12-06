-- ============================================================================
-- SETUP: Create test user with email identity for auto-lockout tests
-- ============================================================================
do $$
declare
    __test_user_id bigint;
begin
    insert into auth.user_info (created_by, updated_by, username, original_username, email, display_name, user_type_code, is_active, is_locked, can_login)
    values ('test', 'test', 'test_autolock_user', 'test_autolock_user', 'autolock@test.com', 'Test AutoLock User', 'normal', true, false, true)
    returning user_id into __test_user_id;

    insert into auth.user_identity (created_by, updated_by, provider_code, user_id, uid, provider_oid, is_active, password_hash, password_salt)
    values ('test', 'test', 'email', __test_user_id, 'autolock@test.com', 'autolock@test.com', true, 'fakehash', 'fakesalt');

    perform pg_temp.ctx_set('user', __test_user_id);
    -- login functions are called by the authenticator service, not user 1
    perform pg_temp.ctx_set('auth_svc', (select user_id from auth.user_info where username = 'svc_authenticator'));
end $$;

select pg_temp.expect_eq(
    (select string_agg(full_code::text, ',' order by full_code::text)
     from auth.permission
     where full_code::text in ('authentication', 'authentication.get_data', 'authentication.create_user_login_attempt'))
    , 'authentication,authentication.create_user_login_attempt,authentication.get_data'
    , 'All required permissions exist');

select pg_temp.expect_eq(
    (select string_agg(code, ',' order by code)
     from const.event_code
     where code in ('user_login_failed', 'user_auto_locked', 'mfa_challenge_failed'))
    , 'mfa_challenge_failed,user_auto_locked,user_login_failed'
    , 'All required event codes exist');
