-- helper for this file: 5 wrong passwords for alice, returns the minutes the last outcome locks her for
create or replace function pg_temp.audit02_fail5() returns text
    language plpgsql
as $$
declare
    __r record;
begin
    for __i in 1..5 loop
        select * from auth.create_user_login_attempt('audit02', pg_temp.ctx_bigint('auth_svc'), 'audit02-esc', 'email'
            , 'alice.audit02@test.com', pg_temp.ctx_bigint('alice'), false) into __r;
    end loop;
    return trim_scale(extract(epoch from __r.__locked_until - now()) / 60)::text;
end $$;

-- ============================================================================
-- Consecutive lockouts escalate 15 -> 60 minutes; the cap repeats the last
-- step; a changed lockout_durations_minutes is honoured
-- ============================================================================
do $$
declare
    __alice_id bigint := pg_temp.ctx_bigint('alice');
    __locks    text[];
begin
    __locks := __locks || pg_temp.audit02_fail5();

    update auth.user_login_state set locked_until = now() - interval '1 second' where user_id = __alice_id;
    __locks := __locks || pg_temp.audit02_fail5();

    -- far past the end of the list: the last step (cap) repeats
    update auth.user_login_state set locked_until = now() - interval '1 second', lockout_count = 9 where user_id = __alice_id;
    __locks := __locks || pg_temp.audit02_fail5();

    -- configured steps are honoured
    perform auth.update_sys_param(pg_temp.ctx_bigint('param_admin'), 'login_lockout', 'lockout_durations_minutes', '5, 10');
    update auth.user_login_state set locked_until = now() - interval '1 second', lockout_count = 0 where user_id = __alice_id;
    __locks := __locks || pg_temp.audit02_fail5();
    perform auth.update_sys_param(pg_temp.ctx_bigint('param_admin'), 'login_lockout', 'lockout_durations_minutes', '15,60,240,960,1440');

    perform pg_temp.ctx_set('t4_locks', array_to_string(__locks, ', ', 'none'));
end $$;

select pg_temp.expect_eq(pg_temp.ctx_get('t4_locks'), '15, 60, 1440, 5'
    , '15m, 60m, cap 1440m, configured 5m');

-- ============================================================================
-- After lockout_reset_hours without a failure the escalation decays, and
-- failures outside the window are forgotten
-- ============================================================================
do $$
declare
    __alice_id bigint := pg_temp.ctx_bigint('alice');
    __r        record;
    __lockouts int;
    __next     text;
begin
    update auth.user_login_state
    set locked_until = null, lockout_count = 3, failed_login_count = 4
      , last_failed_login_at = now() - interval '25 hours'
    where user_id = __alice_id;

    -- the 4 old failures are outside the window: this is failure 1, not 5
    select * from auth.create_user_login_attempt('audit02', pg_temp.ctx_bigint('auth_svc'), 'audit02-t5', 'email'
        , 'alice.audit02@test.com', __alice_id, false) into __r;
    select lockout_count from auth.user_login_state where user_id = __alice_id into __lockouts;

    __next := pg_temp.audit02_fail5();

    -- leave alice unlocked for the next files
    update auth.user_login_state set locked_until = null, lockout_count = 0, failed_login_count = 0 where user_id = __alice_id;

    perform pg_temp.ctx_set('t5', jsonb_build_object('event_id', __r.__event_id, 'failed', __r.__failed_login_count
        , 'lockouts', __lockouts, 'next_lock', __next));
end $$;

select pg_temp.expect_eq(pg_temp.ctx_jsonb('t5')
    , '{"event_id": 33001, "failed": 1, "lockouts": 0, "next_lock": "15"}'::jsonb
    , 'window reset, lockout_count decayed, next lockout at first step');
