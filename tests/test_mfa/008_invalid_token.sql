-- ============================================================================
-- Non-existent token -> outcome 30005 (since v2.6 an outcome, not an exception)
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('event_id', r.__event_id, 'outcome_code', r.__outcome_code)
     from auth.create_mfa_challenge_attempt('test', pg_temp.ctx_bigint('mfa_admin'), 'test-corr-mfa-08a', pg_temp.ctx_bigint('mfa_user'), 'NONEXISTENT_UID', true) r)
    , jsonb_build_object('event_id', 30005, 'outcome_code', 'err_token_not_found'), 'Non-existent token rejected with outcome 30005');

-- ============================================================================
-- Invalid code + no recovery code -> outcome 38004, token persisted as failed
-- ============================================================================
-- re-enroll so a challenge can be created
do $$
begin
    perform auth.enroll_mfa('test', pg_temp.ctx_bigint('mfa_admin'), 'test-corr-mfa-08b-e', pg_temp.ctx_bigint('mfa_user'), 'totp', 'secret_for_test_8');
    perform auth.confirm_mfa_enrollment('test', pg_temp.ctx_bigint('mfa_admin'), 'test-corr-mfa-08b-c', pg_temp.ctx_bigint('mfa_user'), 'totp', true);
end $$;

do $$
begin
    perform pg_temp.ctx_set('token_uid', (select c.__token_uid
                                          from auth.create_mfa_challenge('test', pg_temp.ctx_bigint('mfa_admin'), 'test-corr-mfa-08b'
                                              , pg_temp.ctx_bigint('mfa_user'), 'totp') c));
end $$;

do $$
begin
    perform pg_temp.ctx_set('r', (select to_jsonb(r)
                                  from auth.create_mfa_challenge_attempt('test', pg_temp.ctx_bigint('mfa_admin'), 'test-corr-mfa-08b-v'
                                      , pg_temp.ctx_bigint('mfa_user'), pg_temp.ctx_get('token_uid'), false, null) r));
end $$;

-- before v2.6 the raise rolled the token state change back
select pg_temp.expect_eq(
    jsonb_build_object('event_id', pg_temp.ctx_jsonb('r') -> '__event_id', 'outcome_code', pg_temp.ctx_jsonb('r') -> '__outcome_code'
                     , 'token_state', (select t.token_state_code from auth.token t where t.uid = pg_temp.ctx_get('token_uid')))
    , jsonb_build_object('event_id', 38004, 'outcome_code', 'err_mfa_invalid_code', 'token_state', 'failed')
    , 'Invalid code without recovery: outcome 38004, token persisted as failed');

-- ============================================================================
-- G-12: a token of another user, an expired token and a token of another type
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('token_uid', (select c.__token_uid
                                          from auth.create_mfa_challenge('test', pg_temp.ctx_bigint('mfa_admin'), 'test-corr-mfa-08e'
                                              , pg_temp.ctx_bigint('mfa_user'), 'totp') c));
end $$;

select pg_temp.expect_eq(
    (select jsonb_build_object('event_id', r.__event_id, 'outcome_code', r.__outcome_code)
     from auth.create_mfa_challenge_attempt('test', pg_temp.ctx_bigint('mfa_admin'), 'test-corr-mfa-08e-w'
         , pg_temp.ctx_bigint('mfa_other'), pg_temp.ctx_get('token_uid'), true) r)
    , jsonb_build_object('event_id', 30003, 'outcome_code', 'err_token_wrong_user'), 'another user''s token is refused with outcome 30003');

-- let the token run out (expire_tokens has not run, the state is still valid)
update auth.token set expires_at = now() - interval '1 minute' where uid = pg_temp.ctx_get('token_uid');

do $$
begin
    perform pg_temp.ctx_set('r', (select to_jsonb(r)
                                  from auth.create_mfa_challenge_attempt('test', pg_temp.ctx_bigint('mfa_admin'), 'test-corr-mfa-08e-x'
                                      , pg_temp.ctx_bigint('mfa_user'), pg_temp.ctx_get('token_uid'), true) r));
end $$;

select pg_temp.expect_eq(
    jsonb_build_object('event_id', pg_temp.ctx_jsonb('r') -> '__event_id', 'outcome_code', pg_temp.ctx_jsonb('r') -> '__outcome_code'
                     , 'token_state', (select t.token_state_code from auth.token t where t.uid = pg_temp.ctx_get('token_uid')))
    , jsonb_build_object('event_id', 30002, 'outcome_code', 'err_token_invalid', 'token_state', 'expired')
    , 'an expired token is refused with outcome 30002 and marked expired');

do $$
begin
    perform pg_temp.ctx_set('token_uid', (select c.__token_uid
                                          from auth.create_mfa_challenge('test', pg_temp.ctx_bigint('mfa_admin'), 'test-corr-mfa-08f'
                                              , pg_temp.ctx_bigint('mfa_user'), 'totp') c));
end $$;

-- the same token as another type
update auth.token set token_type_code = 'password_reset' where uid = pg_temp.ctx_get('token_uid');

select pg_temp.expect_eq(
    (select jsonb_build_object('event_id', r.__event_id, 'outcome_code', r.__outcome_code)
     from auth.create_mfa_challenge_attempt('test', pg_temp.ctx_bigint('mfa_admin'), 'test-corr-mfa-08f-v'
         , pg_temp.ctx_bigint('mfa_user'), pg_temp.ctx_get('token_uid'), true) r)
    , jsonb_build_object('event_id', 30005, 'outcome_code', 'err_token_not_found'), 'a token of another type is refused with outcome 30005');

-- ============================================================================
-- Challenge for a non-enrolled user raises 38002
-- ============================================================================
select pg_temp.expect_raises('select auth.create_mfa_challenge(''test'', {mfa_admin}, ''test-corr-mfa-08c'', {mfa_no_enroll}, ''totp'')'
    , '38002', 'Challenge for non-enrolled user rejected');

-- ============================================================================
-- Invalid MFA type raises 38006
-- ============================================================================
select pg_temp.expect_raises('select auth.enroll_mfa(''test'', {mfa_admin}, ''test-corr-mfa-08d'', {mfa_user}, ''sms_otp'', ''some_secret'')'
    , '38006', 'Invalid MFA type rejected');
