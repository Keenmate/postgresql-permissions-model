-- ============================================================================
-- Create MFA challenge and verify with TOTP code
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('token_uid', (select c.__token_uid
                                          from auth.create_mfa_challenge('test', 1, 'test-corr-mfa-05', pg_temp.ctx_bigint('mfa_user'), 'totp') c));
end $$;

select pg_temp.expect_true(pg_temp.ctx_get('token_uid') is not null, 'MFA challenge created');

select pg_temp.expect_eq(
    (select jsonb_build_object('type', t.token_type_code, 'state', t.token_state_code) from auth.token t where t.uid = pg_temp.ctx_get('token_uid'))
    , jsonb_build_object('type', 'mfa', 'state', 'valid'), 'Token exists with type=mfa, state=valid');

do $$
begin
    perform auth.create_mfa_challenge_attempt('test', 1, 'test-corr-mfa-05v', pg_temp.ctx_bigint('mfa_user'), pg_temp.ctx_get('token_uid'), true);
end $$;

select pg_temp.expect_eq((select t.token_state_code from auth.token t where t.uid = pg_temp.ctx_get('token_uid'))
    , 'used', 'Token marked as used after verification');

select pg_temp.expect_true(exists(select from auth.user_event ue
                                  where ue.target_user_id = pg_temp.ctx_bigint('mfa_user')
                                    and ue.event_type_code = 'mfa_challenge_passed')
    , 'mfa_challenge_passed event logged');
