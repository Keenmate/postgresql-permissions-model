-- ============================================================================
-- auth.register_user fires user_registered event
-- ============================================================================
do $$
declare
    __corr_id text := 'reg-test-' || gen_random_uuid()::text;
begin
    perform pg_temp.ctx_set('reg_user1', (select r.__user_id
        from auth.register_user('reg_test', pg_temp.ctx_bigint('svc'), __corr_id, 'regtest_user1@test.com', '$hash$test123', 'RegTest User 1') r));
    perform pg_temp.ctx_set('reg_corr', __corr_id);
end $$;

select pg_temp.expect_eq(
    (select count(*)
     from auth.user_event
     where event_type_code = 'user_registered'
       and target_user_id = pg_temp.ctx_bigint('reg_user1')
       and correlation_id = pg_temp.ctx_get('reg_corr'))
    , 1::bigint, 'user_registered event created');

-- ============================================================================
-- Password hash stored in correct column (not provider_oid, the old bug)
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('password_hash', uid.password_hash, 'provider_oid', uid.provider_oid)
     from auth.user_identity uid
     where uid.user_id = pg_temp.ctx_bigint('reg_user1')
       and uid.provider_code = 'email')
    , '{"password_hash": "$hash$test123", "provider_oid": "regtest_user1@test.com"}'::jsonb
    , 'password_hash stored in password_hash, not provider_oid');

-- ============================================================================
-- register_user event contains request_context
-- ============================================================================
do $$
declare
    __user_id bigint;
    __ctx     jsonb;
    __corr_id text := 'reg-test-meta-' || gen_random_uuid()::text;
begin
    select r.__user_id into __user_id
    from auth.register_user('reg_test', pg_temp.ctx_bigint('svc'), __corr_id, 'regtest_meta@test.com', '$hash$meta', 'RegTest Meta',
        _request_context := '{"ip_address": "192.168.1.1", "user_agent": "TestBrowser/1.0", "origin": "https://test.com"}'::jsonb) r;

    select ue.request_context into __ctx
    from auth.user_event ue
    where event_type_code = 'user_registered'
      and target_user_id = __user_id
      and correlation_id = __corr_id;

    perform pg_temp.expect_eq(
        jsonb_build_object('ip_address', __ctx->>'ip_address', 'user_agent', __ctx->>'user_agent', 'origin', __ctx->>'origin')
        , '{"ip_address": "192.168.1.1", "user_agent": "TestBrowser/1.0", "origin": "https://test.com"}'::jsonb
        , 'register_user passes request_context to the user_registered event');
end $$;

-- ============================================================================
-- register_user event contains email and provider in event_data
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('provider', ue.event_data->>'provider', 'email', ue.event_data->>'email')
     from auth.user_event ue
     where event_type_code = 'user_registered'
       and target_user_id = pg_temp.ctx_bigint('reg_user1')
       and correlation_id = pg_temp.ctx_get('reg_corr'))
    , '{"provider": "email", "email": "regtest_user1@test.com"}'::jsonb
    , 'user_registered event_data contains email and provider');

-- ============================================================================
-- a caller without users.register_user is refused
-- ============================================================================
select pg_temp.expect_raises('select * from auth.register_user(''reg_test'', {nobody}, ''reg-denied'', ''regtest_denied@test.com'', ''$hash$x'', ''RegTest Denied'')'
    , '32001', 'a user without users.register_user cannot register a user');
