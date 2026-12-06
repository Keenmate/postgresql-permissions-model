-- ============================================================================
-- Step 1 (get_user_by_email_for_authentication) is read only
-- ============================================================================
do $$
declare
    __alice_id bigint := pg_temp.ctx_bigint('alice');
    __events   bigint := (select count(*) from auth.user_event where target_user_id = pg_temp.ctx_bigint('alice'));
    __hash     text;
begin
    update auth.user_info set last_used_provider_code = 'audit02_idp' where user_id = __alice_id;

    select u.__password_hash
    from auth.get_user_by_email_for_authentication(pg_temp.ctx_bigint('auth_svc'), 'audit02-t1', ' Alice.Audit02@test.com ') u
    into __hash;

    perform pg_temp.expect_eq(
        jsonb_build_object('hash', __hash
            , 'new_events', (select count(*) from auth.user_event where target_user_id = __alice_id) - __events
            , 'provider', (select last_used_provider_code from auth.user_info where user_id = __alice_id))
        , '{"hash": "HASH_ALICE", "new_events": 0, "provider": "audit02_idp"}'::jsonb
        , 'hash returned, no event, last-used provider untouched');
end $$;

-- ============================================================================
-- 4 wrong passwords -> 33001 with a growing counter; the 5th -> 33004,
-- 15 min lock. Every failure and the auto-lock are recorded.
-- (Before v2.6 record_login_failure raised and rolled all of it back.)
-- ============================================================================
do $$
declare
    __r        record;
    __attempts jsonb := '[]';
begin
    for __i in 1..5 loop
        select * from auth.create_user_login_attempt('audit02', pg_temp.ctx_bigint('auth_svc'), 'audit02-t2', 'email'
            , 'alice.audit02@test.com', pg_temp.ctx_bigint('alice'), false) into __r;
        __attempts := __attempts || jsonb_build_object('event_id', __r.__event_id, 'outcome', __r.__outcome_code
            , 'count', __r.__failed_login_count, 'max', __r.__max_failed_attempts
            , 'has_event', __r.__user_event_id is not null, 'lock', (__r.__locked_until - now())::text);
    end loop;
    perform pg_temp.ctx_set('t2_attempts', __attempts);
end $$;

select pg_temp.expect_eq(
    jsonb_build_object(
        'attempts', (select jsonb_agg(a - 'lock') from jsonb_array_elements(pg_temp.ctx_jsonb('t2_attempts') - 4) a)
        , 'fifth', (pg_temp.ctx_jsonb('t2_attempts') -> 4) - 'count' - 'max' - 'has_event'
        , 'failed_events', (select count(*) from auth.user_event
                            where target_user_id = pg_temp.ctx_bigint('alice') and event_type_code = 'user_login_failed'
                              and event_data ->> 'reason' = 'wrong_password')
        , 'auto_locked', exists(select from auth.user_event
                                where target_user_id = pg_temp.ctx_bigint('alice') and event_type_code = 'user_auto_locked')
        , 'step1_while_locked', (select jsonb_build_object('hash', u.__password_hash, 'locked', u.__locked_until is not null)
                                 from auth.get_user_by_email_for_authentication(pg_temp.ctx_bigint('auth_svc'), 'audit02-t2'
                                     , 'alice.audit02@test.com') u))
    , '{"attempts": [{"event_id": 33001, "outcome": "err_user_not_found", "count": 1, "max": 5, "has_event": true},
                     {"event_id": 33001, "outcome": "err_user_not_found", "count": 2, "max": 5, "has_event": true},
                     {"event_id": 33001, "outcome": "err_user_not_found", "count": 3, "max": 5, "has_event": true},
                     {"event_id": 33001, "outcome": "err_user_not_found", "count": 4, "max": 5, "has_event": true}],
        "fifth": {"event_id": 33004, "outcome": "err_user_locked", "lock": "00:15:00"},
        "failed_events": 5, "auto_locked": true,
        "step1_while_locked": {"hash": null, "locked": true}}'::jsonb
    , '4x 33001 (count 1..4), 5th 33004 until now()+15m, events persisted, no hash while locked');

-- ============================================================================
-- While locked even the right password gets 33004 and is not counted;
-- after the lock expires it logs in and clears the counters
-- ============================================================================
do $$
declare
    __alice_id bigint := pg_temp.ctx_bigint('alice');
    __during   record;
    __after    record;
    __state    jsonb;
begin
    select * from auth.create_user_login_attempt('audit02', pg_temp.ctx_bigint('auth_svc'), 'audit02-t3', 'email'
        , 'alice.audit02@test.com', __alice_id, true) into __during;
    select jsonb_build_object('failed', failed_login_count, 'lockouts', lockout_count)
    from auth.user_login_state where user_id = __alice_id into __state;

    update auth.user_login_state set locked_until = now() - interval '1 second' where user_id = __alice_id;

    select * from auth.create_user_login_attempt('audit02', pg_temp.ctx_bigint('auth_svc'), 'audit02-t3', 'email'
        , 'alice.audit02@test.com', __alice_id, true) into __after;

    perform pg_temp.ctx_set('t3', jsonb_build_object('during_lock', __during.__event_id, 'state_during_lock', __state
        , 'after_expiry', jsonb_build_object('event_id', __after.__event_id, 'outcome', __after.__outcome_code)));
end $$;

select pg_temp.expect_eq(
    pg_temp.ctx_jsonb('t3')
        || jsonb_build_object(
            'logged_during_lock', exists(select from auth.user_event where target_user_id = pg_temp.ctx_bigint('alice')
                                                                     and event_data ->> 'reason' = 'user_temporarily_locked')
            , 'state_after', (select jsonb_build_object('failed', failed_login_count, 'lockouts', lockout_count
                                                       , 'locked_until', locked_until)
                              from auth.user_login_state where user_id = pg_temp.ctx_bigint('alice'))
            , 'provider', (select last_used_provider_code from auth.user_info where user_id = pg_temp.ctx_bigint('alice')))
    , '{"during_lock": 33004, "logged_during_lock": true, "state_during_lock": {"failed": 0, "lockouts": 1},
        "after_expiry": {"event_id": 10010, "outcome": "user_logged_in"},
        "state_after": {"failed": 0, "lockouts": 0, "locked_until": null}, "provider": "email"}'::jsonb
    , '33004 during lock (not counted), 10010 after expiry, counters cleared');
