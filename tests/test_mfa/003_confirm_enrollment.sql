-- ============================================================================
-- Confirmed enrollment state (confirmed in 002)
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('id', um.user_mfa_id, 'is_confirmed', um.is_confirmed, 'is_enabled', um.is_enabled)
     from auth.user_mfa um
     where um.user_id = pg_temp.ctx_bigint('mfa_user') and um.mfa_type_code = 'totp')
    , jsonb_build_object('id', pg_temp.ctx_bigint('user_mfa_id'), 'is_confirmed', true, 'is_enabled', true)
    , 'MFA is confirmed and enabled');

select pg_temp.expect_true(
    (select um.confirmed_at is not null
     from auth.user_mfa um
     where um.user_mfa_id = pg_temp.ctx_bigint('user_mfa_id'))
    , 'confirmed_at is set');

select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('requester', ue.requester_user_id, 'target', ue.target_user_id, 'data', ue.event_data))
     from auth.user_event ue
     where ue.correlation_id = 'test-corr-mfa-02b' and ue.event_type_code = 'mfa_enrollment_confirmed')
    , jsonb_build_array(jsonb_build_object('requester', pg_temp.ctx_bigint('mfa_admin'), 'target', pg_temp.ctx_bigint('mfa_user')
        , 'data', jsonb_build_object('mfa_type', 'totp', 'user_mfa_id', pg_temp.ctx_bigint('user_mfa_id'))))
    , 'one mfa_enrollment_confirmed event: admin -> user, with type and user_mfa_id');

-- ============================================================================
-- Confirm with invalid code raises 38004
-- ============================================================================
do $$
begin
    perform auth.enroll_mfa('test', pg_temp.ctx_bigint('mfa_admin'), 'test-corr-mfa-03b', pg_temp.ctx_bigint('mfa_other'), 'totp', 'some_secret');
end $$;

select pg_temp.expect_raises('select auth.confirm_mfa_enrollment(''test'', {mfa_admin}, ''test-corr-mfa-03b2'', {mfa_other}, ''totp'', false)'
    , '38004', 'Invalid confirmation code rejected');

select pg_temp.expect_eq(
    (select um.is_confirmed from auth.user_mfa um where um.user_id = pg_temp.ctx_bigint('mfa_other') and um.mfa_type_code = 'totp')
    , false, 'enrollment stays pending after the invalid code');
