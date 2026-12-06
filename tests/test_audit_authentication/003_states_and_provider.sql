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

    perform pg_temp.ctx_set('t6', jsonb_build_object(
        'admin_lock', jsonb_build_object('event_id', __locked.__event_id, 'locked_until', __locked.__locked_until
                                         , 'user_event_id', __locked.__user_event_id)
        , 'disabled', jsonb_build_object('event_id', __disabled.__event_id, 'outcome', __disabled.__outcome_code
                                         , 'user_event_id', __disabled.__user_event_id)
        , 'unknown', jsonb_build_object('event_id', __unknown.__event_id, 'user_event_id', __unknown.__user_event_id)));
end $$;

select pg_temp.expect_eq((pg_temp.ctx_jsonb('t6') -> 'admin_lock') - 'user_event_id'
    , '{"event_id": 33004, "locked_until": null}'::jsonb, 'admin lock: 33004, no temporary lock');

select pg_temp.expect_eq(
    (select e.target_user_id || ':' || e.event_type_code || ':' || (e.event_data ->> 'reason')
     from auth.user_event e
     where e.user_event_id = (pg_temp.ctx_jsonb('t6') -> 'admin_lock' ->> 'user_event_id')::bigint)
    , pg_temp.ctx_get('alice') || ':user_login_failed:user_locked', 'admin lock: failure event persisted');

select pg_temp.expect_eq((pg_temp.ctx_jsonb('t6') -> 'disabled') - 'user_event_id'
    , '{"event_id": 33003, "outcome": "err_user_not_active"}'::jsonb, 'disabled user: 33003');

select pg_temp.expect_eq(
    (select e.target_user_id || ':' || e.event_type_code || ':' || (e.event_data ->> 'reason')
     from auth.user_event e
     where e.user_event_id = (pg_temp.ctx_jsonb('t6') -> 'disabled' ->> 'user_event_id')::bigint)
    , pg_temp.ctx_get('alice') || ':user_login_failed:user_disabled', 'disabled user: failure event persisted');

select pg_temp.expect_count('select from auth.get_user_by_email_for_authentication({auth_svc}, ''audit02-t6'', ''nobody.audit02@test.com'')'
    , 0, 'unknown email: step 1 returns no row');

select pg_temp.expect_eq((pg_temp.ctx_jsonb('t6') -> 'unknown' ->> 'event_id')::int, 33001, 'unknown email: 33001');

select pg_temp.expect_eq(
    (select coalesce(e.target_user_id::text, 'no target') || ':' || e.event_type_code || ':' || (e.event_data ->> 'reason')
     from auth.user_event e
     where e.user_event_id = (pg_temp.ctx_jsonb('t6') -> 'unknown' ->> 'user_event_id')::bigint)
    , 'no target:user_login_failed:user_not_found', 'unknown email: failure event persisted');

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
