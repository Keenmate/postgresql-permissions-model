-- ============================================================================
-- user with an email identity (hash 'fakehash'); auth_svc holds exactly the two login permissions in
-- tenant 1 (login attempts change global lockout state, D-20), auth_b the same only in tenant B,
-- nobody no permissions
-- ============================================================================
do $$
declare
    __b    int    := pg_temp.new_tenant('b');
    __user bigint := pg_temp.new_user('user', 'autolock@test.com');
begin
    insert into auth.user_identity (created_by, updated_by, provider_code, user_id, uid, provider_oid, is_active, password_hash, password_salt)
    values ('test', 'test', 'email', __user, 'autolock@test.com', 'autolock@test.com', true, 'fakehash', 'fakesalt');

    perform pg_temp.new_admin('auth_svc', 1, array['authentication.create_user_login_attempt', 'authentication.get_data']);
    perform pg_temp.new_admin('auth_b', __b, array['authentication.create_user_login_attempt', 'authentication.get_data']);
    perform pg_temp.new_user('nobody');
end $$;

select pg_temp.expect_eq(
    (select string_agg(code, ',' order by code)
     from const.event_code
     where code in ('user_login_failed', 'user_auto_locked', 'mfa_challenge_failed'))
    , 'mfa_challenge_failed,user_auto_locked,user_login_failed'
    , 'All required event codes exist');
