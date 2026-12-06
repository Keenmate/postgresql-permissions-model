-- ============================================================================
-- ensure_user_from_provider fires user_registered for new user
-- ============================================================================
do $$
declare
    __corr_id text := 'provider-reg-' || gen_random_uuid()::text;
begin
    perform pg_temp.ctx_set('aad_user', (select r.__user_id
        from auth.ensure_user_from_provider('reg_test', 1, __corr_id, 'aad', 'regtest_aad_uid_1', 'regtest_aad_oid_1',
            'regtest_aad_user', 'RegTest AAD User', 'regtest_aad@test.com') r));
    perform pg_temp.ctx_set('aad_corr', __corr_id);
end $$;

select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('provider', ue.event_data->>'provider', 'provider_uid', ue.event_data->>'provider_uid'))
     from auth.user_event ue
     where event_type_code = 'user_registered'
       and target_user_id = pg_temp.ctx_bigint('aad_user')
       and correlation_id = pg_temp.ctx_get('aad_corr'))
    , '[{"provider": "aad", "provider_uid": "regtest_aad_uid_1"}]'::jsonb
    , 'user_registered event with provider=aad, provider_uid=regtest_aad_uid_1');

-- ============================================================================
-- ensure_user_from_provider fires user_logged_in for new user
--   (registration is also a login)
-- ============================================================================
select pg_temp.expect_true(
    (select count(*)
     from auth.user_event ue
     where event_type_code = 'user_logged_in'
       and target_user_id = pg_temp.ctx_bigint('aad_user')
       and event_data->>'provider' = 'aad') >= 1
    , 'user_logged_in event also fired for new provider user');

-- ============================================================================
-- ensure_user_from_provider fires user_logged_in for returning user
-- ============================================================================
do $$
declare
    __aad_user_id  bigint := pg_temp.ctx_bigint('aad_user');
    __count_before bigint;
    __corr_id      text := 'provider-login-' || gen_random_uuid()::text;
begin
    select count(*) into __count_before
    from auth.user_event
    where event_type_code = 'user_logged_in'
      and target_user_id = __aad_user_id;

    perform auth.ensure_user_from_provider('reg_test', 1, __corr_id, 'aad', 'regtest_aad_uid_1', 'regtest_aad_oid_1',
        'regtest_aad_user', 'RegTest AAD User', 'regtest_aad@test.com');

    perform pg_temp.expect_true(
        (select count(*) from auth.user_event where event_type_code = 'user_logged_in' and target_user_id = __aad_user_id) > __count_before
        , 'user_logged_in count increased');
end $$;
