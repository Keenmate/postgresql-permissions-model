-- ============================================================================
-- Non-existent token -> outcome 30005 (since v2.6 an outcome, not an exception)
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('event_id', r.__event_id, 'outcome_code', r.__outcome_code)
     from auth.create_mfa_challenge_attempt('test', 1, 'test-corr-mfa-08a', pg_temp.ctx_bigint('mfa_user'), 'NONEXISTENT_UID', true) r)
    , jsonb_build_object('event_id', 30005, 'outcome_code', 'err_token_not_found'), 'Non-existent token rejected with outcome 30005');

-- ============================================================================
-- Invalid code + no recovery code -> outcome 38004, token persisted as failed
-- ============================================================================
do $$
declare
    __token_uid text;
begin
    -- re-enroll so a challenge can be created
    perform auth.enroll_mfa('test', 1, 'test-corr-mfa-08b-e', pg_temp.ctx_bigint('mfa_user'), 'totp', 'secret_for_test_8');
    perform auth.confirm_mfa_enrollment('test', 1, 'test-corr-mfa-08b-c', pg_temp.ctx_bigint('mfa_user'), 'totp', true);

    select c.__token_uid into __token_uid
    from auth.create_mfa_challenge('test', 1, 'test-corr-mfa-08b', pg_temp.ctx_bigint('mfa_user'), 'totp') c;
    perform pg_temp.ctx_set('token_uid', __token_uid);

    perform pg_temp.ctx_set('attempt_event_id', (select r.__event_id
                                                 from auth.create_mfa_challenge_attempt('test', 1, 'test-corr-mfa-08b-v', pg_temp.ctx_bigint('mfa_user')
                                                     , __token_uid, false, null) r));
end $$;

-- before v2.6 the raise rolled the token state change back
select pg_temp.expect_eq(
    jsonb_build_object('event_id', pg_temp.ctx_int('attempt_event_id')
                     , 'token_state', (select t.token_state_code from auth.token t where t.uid = pg_temp.ctx_get('token_uid')))
    , jsonb_build_object('event_id', 38004, 'token_state', 'failed'), 'Invalid code without recovery: outcome 38004, token persisted as failed');

-- ============================================================================
-- Challenge for a non-enrolled user raises 38002
-- ============================================================================
do $$
declare
    __user_id bigint;
begin
    insert into auth.user_info (created_by, updated_by, username, original_username, email, display_name, user_type_code, is_active, is_locked, can_login)
    values ('test', 'test', 'test_mfa_no_enroll', 'test_mfa_no_enroll', 'mfa_noenroll@test.com', 'Test', 'normal', true, false, true)
    returning user_id into __user_id;
    perform pg_temp.ctx_set('no_enroll_user', __user_id);
end $$;

select pg_temp.expect_raises('select auth.create_mfa_challenge(''test'', 1, ''test-corr-mfa-08c'', {no_enroll_user}, ''totp'')'
    , '38002', 'Challenge for non-enrolled user rejected');

-- ============================================================================
-- Invalid MFA type raises 38006
-- ============================================================================
select pg_temp.expect_raises('select auth.enroll_mfa(''test'', 1, ''test-corr-mfa-08d'', {mfa_user}, ''sms_otp'', ''some_secret'')'
    , '38006', 'Invalid MFA type rejected');
