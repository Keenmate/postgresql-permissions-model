-- Since v2.6 ensure_user_from_provider returns failures as outcomes (user columns
-- null) instead of raising, so the user_login_failed event persists.

-- ============================================================================
-- user disabled, login disabled, identity disabled, user locked
--   (provider logins of locked users were allowed before v2.6)
-- ============================================================================

-- breaks the aad user with _break, logs in through the provider, repairs with
-- _fix and returns the outcome, the returned user id and the persisted event
create or replace function pg_temp.provider_login_failure(_break text, _fix text, _corr_id text) returns jsonb
    language plpgsql
as
$$
declare
    __r record;
begin
    execute pg_temp.fill(_break);

    select * into __r
    from auth.ensure_user_from_provider('reg_test', pg_temp.ctx_bigint('svc'), _corr_id, 'fx_aad', 'regtest_aad_uid_1', 'regtest_aad_oid_1',
        'regtest_aad_user', 'RegTest AAD User', 'regtest_aad@test.com');

    execute pg_temp.fill(_fix);

    return jsonb_build_object('event_id', __r.__event_id, 'user_id', __r.__user_id
        , 'event', (select jsonb_build_object('type', event_type_code, 'reason', event_data->>'reason')
                    from auth.user_event where user_event_id = __r.__user_event_id));
end;
$$;

select pg_temp.expect_eq(pg_temp.provider_login_failure(
        'update auth.user_info set is_active = false where user_id = {aad_user}'
        , 'update auth.user_info set is_active = true where user_id = {aad_user}', 'fail-provider-17')
    , '{"event_id": 33003, "user_id": null, "event": {"type": "user_login_failed", "reason": "user_disabled"}}'::jsonb
    , 'user disabled: outcome 33003, no user returned, user_disabled event persisted');

select pg_temp.expect_eq(pg_temp.provider_login_failure(
        'update auth.user_info set can_login = false where user_id = {aad_user}'
        , 'update auth.user_info set can_login = true where user_id = {aad_user}', 'fail-provider-18')
    , '{"event_id": 33005, "user_id": null, "event": {"type": "user_login_failed", "reason": "login_disabled"}}'::jsonb
    , 'login disabled: outcome 33005, no user returned, login_disabled event persisted');

select pg_temp.expect_eq(pg_temp.provider_login_failure(
        'update auth.user_identity set is_active = false where provider_code = ''fx_aad'' and user_id = {aad_user}'
        , 'update auth.user_identity set is_active = true where provider_code = ''fx_aad'' and user_id = {aad_user}', 'fail-provider-19')
    , '{"event_id": 33008, "user_id": null, "event": {"type": "user_login_failed", "reason": "identity_disabled"}}'::jsonb
    , 'identity disabled: outcome 33008, no user returned, identity_disabled event persisted');

select pg_temp.expect_eq(pg_temp.provider_login_failure(
        'update auth.user_info set is_locked = true where user_id = {aad_user}'
        , 'update auth.user_info set is_locked = false where user_id = {aad_user}', 'fail-provider-19b')
    , '{"event_id": 33004, "user_id": null, "event": {"type": "user_login_failed", "reason": "user_locked"}}'::jsonb
    , 'user locked: outcome 33004, no user returned, user_locked event persisted');
