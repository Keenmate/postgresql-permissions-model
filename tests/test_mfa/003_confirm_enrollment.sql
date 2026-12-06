-- ============================================================================
-- Confirmed enrollment state (confirmed in 002)
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('is_confirmed', um.is_confirmed, 'is_enabled', um.is_enabled)
     from auth.user_mfa um
     where um.user_id = pg_temp.ctx_bigint('mfa_user') and um.mfa_type_code = 'totp')
    , jsonb_build_object('is_confirmed', true, 'is_enabled', true), 'MFA is confirmed and enabled');

select pg_temp.expect_true(
    (select um.confirmed_at is not null
     from auth.user_mfa um
     where um.user_id = pg_temp.ctx_bigint('mfa_user') and um.mfa_type_code = 'totp')
    , 'confirmed_at is set');

select pg_temp.expect_true(exists(select from auth.user_event ue
                                  where ue.target_user_id = pg_temp.ctx_bigint('mfa_user')
                                    and ue.event_type_code = 'mfa_enrollment_confirmed')
    , 'mfa_enrollment_confirmed event logged');

-- ============================================================================
-- Confirm with invalid code raises 38004
-- ============================================================================
do $$
declare
    __user_id bigint;
begin
    insert into auth.user_info (created_by, updated_by, username, original_username, email, display_name, user_type_code, is_active, is_locked, can_login)
    values ('test', 'test', 'test_mfa_confirm_fail', 'test_mfa_confirm_fail', 'mfa_confirm_fail@test.com', 'Test', 'normal', true, false, true)
    returning user_id into __user_id;
    perform pg_temp.ctx_set('confirm_fail_user', __user_id);

    perform auth.enroll_mfa('test', 1, 'test-corr-mfa-03b', __user_id, 'totp', 'some_secret');
end $$;

select pg_temp.expect_raises('select auth.confirm_mfa_enrollment(''test'', 1, ''test-corr-mfa-03b2'', {confirm_fail_user}, ''totp'', false)'
    , '38004', 'Invalid confirmation code rejected');
