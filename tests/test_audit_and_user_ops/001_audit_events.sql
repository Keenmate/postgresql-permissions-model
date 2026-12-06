-- ============================================================================
-- auth.create_user_event stores an event in auth.user_event
-- ============================================================================
do $$
declare
    __corr_id  text := 'audit-test-create-' || gen_random_uuid()::text;
    __event_id bigint;
begin
    select e.___user_event_id into __event_id
    from auth.create_user_event('audit_test', 1, __corr_id, 'user_login', pg_temp.ctx_bigint('user')
        , '{"ip": "127.0.0.1"}'::jsonb, '{"source": "test"}'::jsonb) e;

    perform pg_temp.assert_true(__event_id is not null, 'create_user_event returned an event id');
    perform pg_temp.expect_eq(
        (select jsonb_build_object('type', ue.event_type_code, 'corr', ue.correlation_id)
         from auth.user_event ue where ue.user_event_id = __event_id)
        , jsonb_build_object('type', 'user_login', 'corr', __corr_id)
        , 'Event stored with type and correlation_id');
end $$;

-- ============================================================================
-- auth.create_user_event stores request_context and event_data
-- ============================================================================
do $$
declare
    __event_id bigint;
begin
    select e.___user_event_id into __event_id
    from auth.create_user_event('audit_test', 1, 'audit-test-data-' || gen_random_uuid()::text, 'user_login'
        , pg_temp.ctx_bigint('user')
        , '{"ip": "10.0.0.1", "user_agent": "TestAgent"}'::jsonb, '{"detail": "password_auth"}'::jsonb) e;

    perform pg_temp.expect_eq(
        (select jsonb_build_object('ip', ue.request_context ->> 'ip', 'detail', ue.event_data ->> 'detail')
         from auth.user_event ue where ue.user_event_id = __event_id)
        , '{"ip": "10.0.0.1", "detail": "password_auth"}'::jsonb
        , 'request_context and event_data stored correctly');
end $$;

-- ============================================================================
-- auth.get_user_audit_trail returns events for a target user
-- ============================================================================
do $$
declare
    __corr_id text := 'audit-test-trail-' || gen_random_uuid()::text;
begin
    perform auth.create_user_event('audit_test', 1, __corr_id, 'user_login', pg_temp.ctx_bigint('user'));
    perform auth.create_user_event('audit_test', 1, __corr_id, 'user_login', pg_temp.ctx_bigint('user'));

    perform pg_temp.expect_true(
        (select count(*) from auth.get_user_audit_trail(1, __corr_id
            , jsonb_build_object('target_user_id', pg_temp.ctx_bigint('user')), 1, 50)) > 0
        , 'Audit trail returned rows for the test user');
end $$;

-- ============================================================================
-- auth.get_security_events returns security-related events
-- ============================================================================
do $$
declare
    __corr_id text := 'audit-test-sec-' || gen_random_uuid()::text;
begin
    -- user_login_failed is one of the security event types
    perform auth.create_user_event('audit_test', 1, __corr_id, 'user_login_failed', pg_temp.ctx_bigint('user')
        , '{"ip": "192.168.1.1"}'::jsonb);

    perform pg_temp.expect_true(
        (select count(*) from auth.get_security_events(1, __corr_id, null, 1, 50)) > 0
        , 'Security events returned rows');
end $$;

-- ============================================================================
-- auth.search_user_events filters by event_type_code
-- ============================================================================
do $$
declare
    __corr_id text := 'audit-test-search-' || gen_random_uuid()::text;
begin
    perform auth.create_user_event('audit_test', 1, __corr_id, 'user_login', pg_temp.ctx_bigint('user'));
    perform auth.create_user_event('audit_test', 1, __corr_id, 'user_locked', pg_temp.ctx_bigint('user'));

    perform pg_temp.expect_eq(
        (select count(*) from auth.search_user_events(1, __corr_id
            , jsonb_build_object('event_type_code', 'user_locked', 'correlation_id', __corr_id), 1, 50))
        , 1::bigint, 'search_user_events returned exactly 1 user_locked event');
end $$;
