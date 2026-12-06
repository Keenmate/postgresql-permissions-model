-- ============================================================================
-- a successful email login (step 1 read, step 2 create_user_login_attempt)
--   fires exactly one user_logged_in event, from step 2
-- ============================================================================
do $$
declare
    __user_id  bigint;
    __event_id integer;
    __corr_id  text := 'login-test-' || gen_random_uuid()::text;
begin
    select r.__user_id into __user_id
    from auth.get_user_by_email_for_authentication(pg_temp.ctx_bigint('svc'), __corr_id, 'regtest_user1@test.com') r;

    perform pg_temp.assert_eq(
        (select count(*) from auth.user_event where event_type_code = 'user_logged_in' and correlation_id = __corr_id)
        , 0::bigint, 'step 1 must not log user_logged_in');

    select a.__event_id into __event_id
    from auth.create_user_login_attempt('reg_test', pg_temp.ctx_bigint('svc'), __corr_id, 'email', 'regtest_user1@test.com', __user_id, true) a;

    perform pg_temp.expect_eq(
        jsonb_build_object('event_id', __event_id
            , 'logged_in_events', (select count(*)
                                   from auth.user_event
                                   where event_type_code = 'user_logged_in'
                                     and target_user_id = __user_id
                                     and correlation_id = __corr_id))
        , '{"event_id": 10010, "logged_in_events": 1}'::jsonb
        , 'user_logged_in event created by create_user_login_attempt');
end $$;

-- ============================================================================
-- Login passes request_context to success event
-- ============================================================================
do $$
declare
    __ctx     jsonb;
    __corr_id text := 'login-meta-' || gen_random_uuid()::text;
begin
    perform auth.create_user_login_attempt('reg_test', pg_temp.ctx_bigint('svc'), __corr_id, 'email', 'regtest_user1@test.com'
        , pg_temp.ctx_bigint('reg_user1'), true,
        _request_context := '{"ip_address": "10.0.0.1", "user_agent": "LoginAgent/2.0", "origin": "https://app.test.com"}'::jsonb);

    select ue.request_context into __ctx
    from auth.user_event ue
    where event_type_code = 'user_logged_in'
      and correlation_id = __corr_id;

    perform pg_temp.expect_eq(
        jsonb_build_object('ip_address', __ctx->>'ip_address', 'user_agent', __ctx->>'user_agent', 'origin', __ctx->>'origin')
        , '{"ip_address": "10.0.0.1", "user_agent": "LoginAgent/2.0", "origin": "https://app.test.com"}'::jsonb
        , 'login passes request_context to the user_logged_in event');
end $$;

-- ============================================================================
-- a caller without authentication.create_user_login_attempt is refused
-- ============================================================================
select pg_temp.expect_raises('select * from auth.create_user_login_attempt(''reg_test'', {nobody}, ''login-denied'', ''email'', ''regtest_user1@test.com'', {reg_user1}, true)'
    , '32001', 'a user without authentication.create_user_login_attempt cannot report a login');
