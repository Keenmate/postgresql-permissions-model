-- ============================================================================
-- ensure_user_from_provider passes request_context to events
-- ============================================================================
do $$
declare
    __ctx     jsonb;
    __corr_id text := 'provider-meta-' || gen_random_uuid()::text;
begin
    perform auth.ensure_user_from_provider('reg_test', 1, __corr_id, 'aad', 'regtest_aad_uid_1', 'regtest_aad_oid_1',
        'regtest_aad_user', 'RegTest AAD User', 'regtest_aad@test.com',
        _request_context := '{"ip_address": "172.16.0.1", "user_agent": "ProviderAgent/3.0", "origin": "https://aad.test.com"}'::jsonb);

    select ue.request_context into __ctx
    from auth.user_event ue
    where event_type_code = 'user_logged_in'
      and correlation_id = __corr_id;

    perform pg_temp.expect_eq(
        jsonb_build_object('ip_address', __ctx->>'ip_address', 'user_agent', __ctx->>'user_agent', 'origin', __ctx->>'origin')
        , '{"ip_address": "172.16.0.1", "user_agent": "ProviderAgent/3.0", "origin": "https://aad.test.com"}'::jsonb
        , 'ensure_user_from_provider passes request_context to the user_logged_in event');
end $$;

-- ============================================================================
-- NULL request_context stored as NULL (backwards compatibility)
-- ============================================================================
do $$
declare
    __corr_id text := 'login-null-meta-' || gen_random_uuid()::text;
begin
    perform auth.get_user_by_email_for_authentication(1, __corr_id, 'regtest_user1@test.com');

    perform pg_temp.expect_eq(
        (select ue.request_context
         from auth.user_event ue
         where event_type_code = 'user_logged_in'
           and correlation_id = __corr_id)
        , null::jsonb, 'request_context is NULL when not provided');
end $$;
