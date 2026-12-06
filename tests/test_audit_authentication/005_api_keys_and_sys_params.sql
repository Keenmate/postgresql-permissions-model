-- ============================================================================
-- API-key validation outcomes; failures persist as apikey_validation_failed
-- ============================================================================
do $$
declare
    __admin_id bigint := pg_temp.ctx_bigint('admin');
    __key      text;
    __secret   text;
    __wrong    record;
    __valid    record;
    __disabled record;
    __expired  record;
begin
    select k.__api_key, k.__api_secret
    from auth.create_api_key('audit02', __admin_id, 'audit02-t9', 'Audit02 key', null, null, null) k
    into __key, __secret;

    select * from auth.create_api_key_validation_attempt('audit02', __admin_id, 'audit02-t9', __key, 'wrong-secret') into __wrong;
    select * from auth.create_api_key_validation_attempt('audit02', __admin_id, 'audit02-t9', __key, __secret) into __valid;

    update auth.user_info set is_active = false where user_id = __valid.__user_id;
    select * from auth.create_api_key_validation_attempt('audit02', __admin_id, 'audit02-t9', __key, __secret) into __disabled;
    update auth.user_info set is_active = true where user_id = __valid.__user_id;

    update auth.api_key set expire_at = now() - interval '1 second' where api_key = __key;
    select * from auth.create_api_key_validation_attempt('audit02', __admin_id, 'audit02-t9', __key, __secret) into __expired;

    perform pg_temp.expect_eq(
        jsonb_build_object(
            'wrong', jsonb_build_object('event_id', __wrong.__event_id, 'user_id', __wrong.__user_id
                , 'event_persisted', exists(select from auth.user_event where user_event_id = __wrong.__user_event_id
                                              and event_type_code = 'apikey_validation_failed'
                                              and event_data ->> 'reason' = 'wrong_secret'))
            , 'valid', jsonb_build_object('event_id', __valid.__event_id, 'has_user', __valid.__user_id is not null)
            , 'disabled', __disabled.__event_id
            , 'expired', jsonb_build_object('event_id', __expired.__event_id, 'outcome', __expired.__outcome_code))
        , '{"wrong": {"event_id": 30001, "user_id": null, "event_persisted": true},
            "valid": {"event_id": 14010, "has_user": true}, "disabled": 33003,
            "expired": {"event_id": 30006, "outcome": "err_api_key_expired"}}'::jsonb
        , 'wrong secret 30001 persisted, valid 14010, disabled 33003, expired 30006');
end $$;

-- ============================================================================
-- System sys_params can be updated but not deleted; lockout values are validated
-- ============================================================================
do $$
begin
    perform pg_temp.assert_raises('delete from const.sys_param where group_code = ''login_lockout'' and code = ''lockout_durations_minutes'''
        , '31015', 'delete a system sys_param');
    perform pg_temp.assert_raises('update const.sys_param set is_system = false where group_code = ''login_lockout'' and code = ''window_minutes'''
        , '31015', 'unset is_system');
    perform pg_temp.assert_raises('select auth.update_sys_param(1, ''login_lockout'', ''lockout_durations_minutes'', ''15,1h'')'
        , '31016', 'invalid lockout durations');
    perform pg_temp.assert_raises('select auth.update_sys_param(1, ''login_lockout'', ''max_failed_attempts'', ''0'', 0)'
        , '31016', 'max_failed_attempts 0');

    perform auth.update_sys_param(1, 'login_lockout', 'max_failed_attempts', '7', 7);
    perform pg_temp.expect_eq(
        (select number_value from const.sys_param where group_code = 'login_lockout' and code = 'max_failed_attempts')
        , 7, 'delete 31015, unset is_system 31015, invalid values 31016, valid update applied');
end $$;
