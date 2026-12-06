-- ============================================================================
-- ensure_user_from_provider passes request_context to events
-- ============================================================================
do $$
declare
    __ctx     jsonb;
    __corr_id text := 'provider-meta-' || gen_random_uuid()::text;
begin
    perform auth.ensure_user_from_provider('reg_test', pg_temp.ctx_bigint('svc'), __corr_id, 'fx_aad', 'regtest_aad_uid_1', 'regtest_aad_oid_1',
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
    perform auth.get_user_by_email_for_authentication(pg_temp.ctx_bigint('svc'), __corr_id, 'regtest_user1@test.com');
    perform auth.create_user_login_attempt('reg_test', pg_temp.ctx_bigint('svc'), __corr_id, 'email', 'regtest_user1@test.com'
        , pg_temp.ctx_bigint('reg_user1'), true);
    perform pg_temp.ctx_set('null_meta_corr', __corr_id);
end $$;

select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('type', ue.event_type_code, 'request_context', ue.request_context))
     from auth.user_event ue
     where ue.correlation_id = pg_temp.ctx_get('null_meta_corr'))
    , '[{"type": "user_logged_in", "request_context": null}]'::jsonb
    , 'request_context is NULL when not provided (the login event exists)');
