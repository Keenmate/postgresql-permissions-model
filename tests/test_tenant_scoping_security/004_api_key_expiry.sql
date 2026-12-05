-- ============================================================================
-- create_api_key_validation_attempt — future and no expiry validate,
-- past expiry is refused with 30006 (since v2.6; 30001 before)
-- ============================================================================
do $$
declare
    __admin_id   bigint := pg_temp.ctx_bigint('admin');
    __api_key_id int;
    __api_key    text;
    __api_secret text;
    __future     bigint;
    __expired    record;
    __none       bigint;
begin
    select r.__api_key_id, r.__api_key, r.__api_secret
    from auth.create_api_key('tss_test', __admin_id, 'tss-9', 'TSS future key', null, null, null,
                             _expire_at := now() + interval '1 day', _tenant_id := 1) r
    into __api_key_id, __api_key, __api_secret;

    select v.__user_id
    from auth.create_api_key_validation_attempt('tss_test', __admin_id, 'tss-9', __api_key, __api_secret, _tenant_id := 1) v
    into __future;

    -- move the expiry into the past
    perform auth.update_api_key('tss_test', __admin_id, 'tss-9', __api_key_id, 'TSS expired key', null,
                                now() - interval '1 minute', null, 1);

    select * from auth.create_api_key_validation_attempt('tss_test', __admin_id, 'tss-9', __api_key, __api_secret, _tenant_id := 1)
    into __expired;

    -- clear the expiry again
    perform auth.update_api_key('tss_test', __admin_id, 'tss-9', __api_key_id, 'TSS key', null, null, null, 1);

    select v.__user_id
    from auth.create_api_key_validation_attempt('tss_test', __admin_id, 'tss-9', __api_key, __api_secret, _tenant_id := 1) v
    into __none;

    perform pg_temp.expect_eq(
        jsonb_build_object('future_validates', __future is not null,
                           'expired_event', __expired.__event_id, 'expired_user', __expired.__user_id,
                           'none_validates', __none is not null)
        , '{"future_validates": true, "expired_event": 30006, "expired_user": null, "none_validates": true}'::jsonb
        , 'future/none validate, past expiry refused with 30006');
end $$;
