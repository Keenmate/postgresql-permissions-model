-- ============================================================================
-- Verify MFA challenge with recovery code, count decrements
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('token_uid', (select c.__token_uid
                                          from auth.create_mfa_challenge('test', pg_temp.ctx_bigint('mfa_admin'), 'test-corr-mfa-06'
                                              , pg_temp.ctx_bigint('mfa_user'), 'totp') c));
end $$;

-- code_is_valid = false, recovery code provided
do $$
begin
    perform pg_temp.ctx_set('r', (select to_jsonb(r)
                                  from auth.create_mfa_challenge_attempt('test', pg_temp.ctx_bigint('mfa_admin'), 'test-corr-mfa-06v'
                                      , pg_temp.ctx_bigint('mfa_user'), pg_temp.ctx_get('token_uid'), false, pg_temp.ctx_get('recovery_code')) r));
end $$;

select pg_temp.expect_eq(
    pg_temp.ctx_jsonb('r') - '__user_event_id' - '__locked_until'
    , jsonb_build_object('__event_id', 10094, '__outcome_code', 'mfa_recovery_used', '__recovery_codes_remaining', 9, '__failed_login_count', 0)
    , 'recovery code: outcome 10094 mfa_recovery_used, 9 codes left, failures reset');

select pg_temp.expect_eq((select t.token_state_code from auth.token t where t.uid = pg_temp.ctx_get('token_uid'))
    , 'used', 'Token marked as used after recovery code verification');

select pg_temp.expect_eq(
    (select jsonb_build_object('count', coalesce(array_length(um.recovery_codes, 1), 0)
                             , 'has_used', encode(ext.digest(pg_temp.ctx_get('recovery_code'), 'sha256'), 'hex') = any(um.recovery_codes))
     from auth.user_mfa um where um.user_mfa_id = pg_temp.ctx_bigint('user_mfa_id'))
    , jsonb_build_object('count', 9, 'has_used', false), 'the used recovery code hash is removed, 9 left');

select pg_temp.expect_eq(
    (select s.__recovery_codes_remaining::int
     from auth.get_mfa_status(pg_temp.ctx_bigint('mfa_admin'), 'test-corr-mfa-06s', pg_temp.ctx_bigint('mfa_user')) s
     where s.__mfa_type_code = 'totp')
    , 9, 'get_mfa_status shows 9 recovery codes');

select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('id', ue.user_event_id, 'target', ue.target_user_id
                                       , 'remaining', (ue.event_data ->> 'recovery_codes_remaining')::int))
     from auth.user_event ue
     where ue.correlation_id = 'test-corr-mfa-06v' and ue.event_type_code = 'mfa_recovery_used')
    , jsonb_build_array(jsonb_build_object('id', (pg_temp.ctx_jsonb('r') ->> '__user_event_id')::bigint
        , 'target', pg_temp.ctx_bigint('mfa_user'), 'remaining', 9))
    , 'one mfa_recovery_used event (the returned user_event_id) with 9 remaining');

-- ============================================================================
-- G-12: a recovery code passes only once
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('token_uid', (select c.__token_uid
                                          from auth.create_mfa_challenge('test', pg_temp.ctx_bigint('mfa_admin'), 'test-corr-mfa-06r'
                                              , pg_temp.ctx_bigint('mfa_user'), 'totp') c));
end $$;

do $$
begin
    perform pg_temp.ctx_set('r', (select to_jsonb(r)
                                  from auth.create_mfa_challenge_attempt('test', pg_temp.ctx_bigint('mfa_admin'), 'test-corr-mfa-06rv'
                                      , pg_temp.ctx_bigint('mfa_user'), pg_temp.ctx_get('token_uid'), false, pg_temp.ctx_get('recovery_code')) r));
end $$;

select pg_temp.expect_eq(
    jsonb_build_object('event_id', pg_temp.ctx_jsonb('r') -> '__event_id', 'remaining', pg_temp.ctx_jsonb('r') -> '__recovery_codes_remaining'
                     , 'token_state', (select t.token_state_code from auth.token t where t.uid = pg_temp.ctx_get('token_uid')))
    , jsonb_build_object('event_id', 38004, 'remaining', 9, 'token_state', 'failed')
    , 'a reused recovery code is refused: outcome 38004, still 9 codes, token failed');
