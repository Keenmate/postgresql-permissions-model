-- ============================================================================
-- Verify MFA challenge with recovery code, count decrements
-- ============================================================================
do $$
declare
    __token_uid text := (select c.__token_uid
                         from auth.create_mfa_challenge('test', 1, 'test-corr-mfa-06', pg_temp.ctx_bigint('mfa_user'), 'totp') c);
begin
    perform pg_temp.ctx_set('token_uid', __token_uid);
    -- code_is_valid = false, recovery code provided
    perform auth.create_mfa_challenge_attempt('test', 1, 'test-corr-mfa-06v', pg_temp.ctx_bigint('mfa_user')
        , __token_uid, false, pg_temp.ctx_get('recovery_code'));
end $$;

select pg_temp.expect_eq((select t.token_state_code from auth.token t where t.uid = pg_temp.ctx_get('token_uid'))
    , 'used', 'Token marked as used after recovery code verification');

select pg_temp.expect_eq(
    (select s.__recovery_codes_remaining::int from auth.get_mfa_status(1, 'test-corr-mfa-06s', pg_temp.ctx_bigint('mfa_user')) s limit 1)
    , 9, 'Recovery codes decremented to 9');

select pg_temp.expect_true(exists(select from auth.user_event ue
                                  where ue.target_user_id = pg_temp.ctx_bigint('mfa_user')
                                    and ue.event_type_code = 'mfa_recovery_used')
    , 'mfa_recovery_used event logged');
