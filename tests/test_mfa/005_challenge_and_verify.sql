-- ============================================================================
-- Create MFA challenge: denials first, nothing created
-- ============================================================================
select pg_temp.expect_raises('select * from auth.create_mfa_challenge(''t'', {mfa_nobody}, ''test-corr-mfa-05x'', {mfa_user}, ''totp'')'
    , '32001', 'caller without mfa.create_mfa_challenge cannot create a challenge');

-- create_mfa_challenge checks _tenant_id, but its token is created through auth.create_token,
-- which checks tokens.create_token in tenant 1 - that is what stops the tenant-B admin
select pg_temp.expect_raises('select * from auth.create_mfa_challenge(''t'', {mfa_admin_b}, ''test-corr-mfa-05y'', {mfa_user}, ''totp'', null, {mfa_b})'
    , '32001', 'tenant-B admin cannot create a challenge for a tenant-A user');

select pg_temp.expect_count('select from auth.token where user_id = {mfa_user} and token_type_code = ''mfa'''
    , 0, 'denied challenges created no token');

-- ============================================================================
-- Create MFA challenge and verify with TOTP code
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('token_uid', (select c.__token_uid
                                          from auth.create_mfa_challenge('test', pg_temp.ctx_bigint('mfa_admin'), 'test-corr-mfa-05'
                                              , pg_temp.ctx_bigint('mfa_user'), 'totp') c));
end $$;

select pg_temp.expect_eq(
    (select jsonb_build_object('user', t.user_id, 'type', t.token_type_code, 'state', t.token_state_code
                             , 'user_mfa_id', (t.token_data ->> 'user_mfa_id')::bigint)
     from auth.token t where t.uid = pg_temp.ctx_get('token_uid'))
    , jsonb_build_object('user', pg_temp.ctx_bigint('mfa_user'), 'type', 'mfa', 'state', 'valid', 'user_mfa_id', pg_temp.ctx_bigint('user_mfa_id'))
    , 'challenge token: the user''s, type mfa, valid, carrying user_mfa_id');

select pg_temp.expect_eq(
    (select count(*) from auth.user_event ue
     where ue.correlation_id = 'test-corr-mfa-05' and ue.event_type_code = 'mfa_challenge_created'
       and ue.target_user_id = pg_temp.ctx_bigint('mfa_user') and ue.event_data ->> 'token_uid' = pg_temp.ctx_get('token_uid'))
    , 1::bigint, 'one mfa_challenge_created event for the token');

select pg_temp.expect_raises('select * from auth.create_mfa_challenge_attempt(''t'', {mfa_nobody}, ''test-corr-mfa-05z'', {mfa_user}, ''{token_uid}'', true)'
    , '32001', 'caller without mfa.verify_mfa_challenge cannot verify');

select pg_temp.expect_eq((select t.token_state_code from auth.token t where t.uid = pg_temp.ctx_get('token_uid'))
    , 'valid', 'denied verification left the token valid');

do $$
begin
    perform pg_temp.ctx_set('r', (select to_jsonb(r)
                                  from auth.create_mfa_challenge_attempt('test', pg_temp.ctx_bigint('mfa_admin'), 'test-corr-mfa-05v'
                                      , pg_temp.ctx_bigint('mfa_user'), pg_temp.ctx_get('token_uid'), true) r));
end $$;

select pg_temp.expect_eq(
    pg_temp.ctx_jsonb('r') - '__user_event_id' - '__locked_until'
    , jsonb_build_object('__event_id', 10093, '__outcome_code', 'mfa_challenge_passed', '__recovery_codes_remaining', 10, '__failed_login_count', 0)
    , 'valid TOTP: outcome 10093 mfa_challenge_passed, 10 codes left, no failures');

select pg_temp.expect_eq((select t.token_state_code from auth.token t where t.uid = pg_temp.ctx_get('token_uid'))
    , 'used', 'Token marked as used after verification');

select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('id', ue.user_event_id, 'requester', ue.requester_user_id, 'target', ue.target_user_id
                                       , 'method', ue.event_data ->> 'method'))
     from auth.user_event ue
     where ue.correlation_id = 'test-corr-mfa-05v' and ue.event_type_code = 'mfa_challenge_passed')
    , jsonb_build_array(jsonb_build_object('id', (pg_temp.ctx_jsonb('r') ->> '__user_event_id')::bigint, 'requester', pg_temp.ctx_bigint('mfa_admin')
        , 'target', pg_temp.ctx_bigint('mfa_user'), 'method', 'totp'))
    , 'one mfa_challenge_passed event (the returned user_event_id), method totp');

-- G-12: a used token does not pass again
select pg_temp.expect_eq(
    (select jsonb_build_object('event_id', r.__event_id, 'outcome', r.__outcome_code)
     from auth.create_mfa_challenge_attempt('test', pg_temp.ctx_bigint('mfa_admin'), 'test-corr-mfa-05u'
         , pg_temp.ctx_bigint('mfa_user'), pg_temp.ctx_get('token_uid'), true) r)
    , jsonb_build_object('event_id', 30004, 'outcome', 'err_token_already_used'), 'a used token is refused with outcome 30004');

-- ============================================================================
-- Tenant-B admin verifies a tenant-A user's challenge
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('token_uid', (select c.__token_uid
                                          from auth.create_mfa_challenge('test', pg_temp.ctx_bigint('mfa_admin'), 'test-corr-mfa-05b'
                                              , pg_temp.ctx_bigint('mfa_user'), 'totp') c));
end $$;

-- a challenge attempt changes the user's global lockout state: mfa.verify_mfa_challenge in tenant 1
-- (B-14, v2.27), so the admin of tenant B can't spend a tenant-A user's challenge
select pg_temp.expect_raises('select * from auth.create_mfa_challenge_attempt(''t'', {mfa_admin_b}, ''test-corr-mfa-05w'', {mfa_user}, ''{token_uid}'', false, null, null, {mfa_b})'
    , '32001', 'tenant-B admin cannot attempt a tenant-A user''s challenge');

select pg_temp.expect_eq(
    (select jsonb_build_object('state', t.token_state_code, 'failed_login_count', coalesce(ls.failed_login_count, 0))
     from auth.token t
              left join auth.user_login_state ls on ls.user_id = t.user_id
     where t.uid = pg_temp.ctx_get('token_uid'))
    , '{"state": "valid", "failed_login_count": 0}'::jsonb
    , 'the refused attempt left the token valid and counted no failure');
