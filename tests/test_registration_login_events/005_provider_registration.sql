-- ============================================================================
-- ensure_user_from_provider fires user_registered for new user
-- ============================================================================
do $$
declare
    __corr_id text := 'provider-reg-' || gen_random_uuid()::text;
begin
    perform pg_temp.ctx_set('aad_user', (select r.__user_id
        from auth.ensure_user_from_provider('reg_test', pg_temp.ctx_bigint('svc'), __corr_id, 'fx_aad', 'regtest_aad_uid_1', 'regtest_aad_oid_1',
            'regtest_aad_user', 'RegTest AAD User', 'regtest_aad@test.com') r));
    perform pg_temp.ctx_set('aad_corr', __corr_id);
end $$;

select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('provider', ue.event_data->>'provider', 'provider_uid', ue.event_data->>'provider_uid'))
     from auth.user_event ue
     where event_type_code = 'user_registered'
       and target_user_id = pg_temp.ctx_bigint('aad_user')
       and correlation_id = pg_temp.ctx_get('aad_corr'))
    , '[{"provider": "fx_aad", "provider_uid": "regtest_aad_uid_1"}]'::jsonb
    , 'user_registered event with provider=aad, provider_uid=regtest_aad_uid_1');

-- ============================================================================
-- ensure_user_from_provider fires user_logged_in for new user
--   (registration is also a login)
-- ============================================================================
select pg_temp.expect_eq(
    (select count(*)
     from auth.user_event ue
     where event_type_code = 'user_logged_in'
       and target_user_id = pg_temp.ctx_bigint('aad_user')
       and correlation_id = pg_temp.ctx_get('aad_corr')
       and event_data->>'provider' = 'fx_aad')
    , 1::bigint, 'one user_logged_in event also fired for the new provider user');

-- ============================================================================
-- ensure_user_from_provider fires user_logged_in for returning user
-- ============================================================================
do $$
declare
    __corr_id text := 'provider-login-' || gen_random_uuid()::text;
begin
    perform auth.ensure_user_from_provider('reg_test', pg_temp.ctx_bigint('svc'), __corr_id, 'fx_aad', 'regtest_aad_uid_1', 'regtest_aad_oid_1',
        'regtest_aad_user', 'RegTest AAD User', 'regtest_aad@test.com');
    perform pg_temp.ctx_set('aad_corr2', __corr_id);
end $$;

select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('type', ue.event_type_code, 'provider', ue.event_data->>'provider') order by ue.user_event_id)
     from auth.user_event ue
     where ue.target_user_id = pg_temp.ctx_bigint('aad_user')
       and ue.correlation_id = pg_temp.ctx_get('aad_corr2'))
    , '[{"type": "user_logged_in", "provider": "fx_aad"}]'::jsonb
    , 'returning provider user: exactly one user_logged_in event, no user_registered');
