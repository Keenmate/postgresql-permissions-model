-- ============================================================================
-- Admin lock, disabled user and unknown email are outcomes, persisted
-- ============================================================================
do $$
declare
    __auth_svc_id bigint := pg_temp.ctx_bigint('auth_svc');
    __alice_id    bigint := pg_temp.ctx_bigint('alice');
    __locked      record;
    __disabled    record;
    __unknown     record;
begin
    update auth.user_info set is_locked = true where user_id = __alice_id;
    select * from auth.create_user_login_attempt('audit02', __auth_svc_id, 'audit02-t6', 'email'
        , 'alice.audit02@test.com', __alice_id, true) into __locked;
    update auth.user_info set is_locked = false, is_active = false where user_id = __alice_id;

    select * from auth.create_user_login_attempt('audit02', __auth_svc_id, 'audit02-t6', 'email'
        , 'alice.audit02@test.com', __alice_id, true) into __disabled;
    update auth.user_info set is_active = true where user_id = __alice_id;

    select * from auth.create_user_login_attempt('audit02', __auth_svc_id, 'audit02-t6', 'email'
        , 'nobody.audit02@test.com', null, null) into __unknown;

    perform pg_temp.expect_eq(
        jsonb_build_object(
            'admin_lock', jsonb_build_object('event_id', __locked.__event_id, 'locked_until', __locked.__locked_until)
            , 'disabled', jsonb_build_object('event_id', __disabled.__event_id, 'outcome', __disabled.__outcome_code)
            , 'unknown_step1_rows', (select count(*) from auth.get_user_by_email_for_authentication(__auth_svc_id
                                         , 'audit02-t6', 'nobody.audit02@test.com'))
            , 'unknown', jsonb_build_object('event_id', __unknown.__event_id
                , 'event_persisted', exists(select from auth.user_event where user_event_id = __unknown.__user_event_id
                                              and target_user_id is null and event_data ->> 'reason' = 'user_not_found')))
        , '{"admin_lock": {"event_id": 33004, "locked_until": null},
            "disabled": {"event_id": 33003, "outcome": "err_user_not_active"},
            "unknown_step1_rows": 0, "unknown": {"event_id": 33001, "event_persisted": true}}'::jsonb
        , 'admin lock 33004, disabled 33003, unknown email 33001 with event');
end $$;

-- ============================================================================
-- Provider login returns outcomes; locked users (admin or temporary) can no
-- longer log in through a provider
-- ============================================================================
do $$
declare
    __auth_svc_id bigint := pg_temp.ctx_bigint('auth_svc');
    __bob_id      bigint := pg_temp.ctx_bigint('bob');
    __admin_lock  record;
    __temp_lock   record;
    __login       record;
    __taken       record;
begin
    update auth.user_info set is_locked = true where user_id = __bob_id;
    select * from auth.ensure_user_from_provider('audit02', __auth_svc_id, 'audit02-t7', 'audit02_idp'
        , 'uid-bob', 'oid-bob', 'bob.audit02@corp.com', 'Bob', 'bob.audit02@corp.com') into __admin_lock;
    update auth.user_info set is_locked = false where user_id = __bob_id;

    insert into auth.user_login_state (created_by, updated_by, user_id, locked_until)
    values ('audit02', 'audit02', __bob_id, now() + interval '10 minutes');
    select * from auth.ensure_user_from_provider('audit02', __auth_svc_id, 'audit02-t7', 'audit02_idp'
        , 'uid-bob', 'oid-bob', 'bob.audit02@corp.com', 'Bob', 'bob.audit02@corp.com') into __temp_lock;
    delete from auth.user_login_state where user_id = __bob_id;

    select * from auth.ensure_user_from_provider('audit02', __auth_svc_id, 'audit02-t7', 'audit02_idp'
        , 'uid-bob', 'oid-bob', 'bob.audit02@corp.com', 'Bob', 'bob.audit02@corp.com') into __login;

    -- first login of another identity with a taken username: outcome, not exception
    select * from auth.ensure_user_from_provider('audit02', __auth_svc_id, 'audit02-t7', 'audit02_idp'
        , 'uid-mallory', 'oid-mallory', 'bob.audit02@corp.com', 'Mallory', 'bob.audit02@corp.com') into __taken;

    perform pg_temp.expect_eq(
        jsonb_build_object(
            'admin_lock', jsonb_build_object('event_id', __admin_lock.__event_id, 'user_id', __admin_lock.__user_id)
            , 'temp_lock', jsonb_build_object('event_id', __temp_lock.__event_id, 'user_id', __temp_lock.__user_id)
            , 'login', jsonb_build_object('event_id', __login.__event_id, 'is_bob', __login.__user_id = __bob_id
                                          , 'has_event', __login.__user_event_id is not null)
            , 'username_taken', jsonb_build_object('event_id', __taken.__event_id, 'user_id', __taken.__user_id))
        , '{"admin_lock": {"event_id": 33004, "user_id": null}, "temp_lock": {"event_id": 33004, "user_id": null},
            "login": {"event_id": 10010, "is_bob": true, "has_event": true},
            "username_taken": {"event_id": 33024, "user_id": null}}'::jsonb
        , 'admin lock 33004, temporary lock 33004, login 10010, username taken 33024');
end $$;
