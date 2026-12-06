-- defaults: 5 failures within 15 minutes lock; lock lengths 15, 60, 240, 960, 1440 minutes by lockout_count;
-- lockout_count decays after 24 h without a failure. now() is the transaction start, so every attempt in
-- this suite happens at the same now() and timestamps compare exactly.

-- the user's row in auth.user_login_state
create function pg_temp.login_state() returns jsonb
    language sql
as
$$
select jsonb_build_object('failed', ls.failed_login_count, 'lockout', ls.lockout_count
                        , 'last_failed', ls.last_failed_login_at, 'locked_until', ls.locked_until)
from auth.user_login_state ls
where ls.user_id = pg_temp.ctx_bigint('user');
$$;

-- one wrong-password attempt by auth_svc, returns the outcome row
create function pg_temp.fail_login(_correlation_id text) returns jsonb
    language sql
as
$$
select to_jsonb(r)
from auth.create_user_login_attempt('test', pg_temp.ctx_bigint('auth_svc'), _correlation_id, 'email', 'autolock@test.com'
    , pg_temp.ctx_bigint('user'), false) r;
$$;

-- sets the login state by hand (time travel)
create function pg_temp.set_login_state(_failed int, _lockout int, _last_failed timestamptz, _locked_until timestamptz default null) returns void
    language sql
as
$$
update auth.user_login_state
set failed_login_count = _failed, lockout_count = _lockout, last_failed_login_at = _last_failed, locked_until = _locked_until
where user_id = pg_temp.ctx_bigint('user');
$$;

-- ============================================================================
-- A single failure does not lock
-- ============================================================================
select pg_temp.ctx_set('r', pg_temp.fail_login('test-corr-02'));

select pg_temp.expect_eq(pg_temp.ctx_jsonb('r') - '__user_event_id'
    , jsonb_build_object('__event_id', 33001, '__outcome_code', 'err_user_not_found', '__failed_login_count', 1
                       , '__max_failed_attempts', 5, '__locked_until', null)
    , '1 failure counted, not locked (returned row)');

select pg_temp.expect_eq(pg_temp.login_state()
    , jsonb_build_object('failed', 1, 'lockout', 0, 'last_failed', now(), 'locked_until', null)
    , '1 failure counted, not locked (stored state)');

-- ============================================================================
-- Reaching the threshold locks temporarily (not the admin lock) and logs user_auto_locked
-- ============================================================================
do $$
begin
    for __i in 2..5 loop
        perform pg_temp.ctx_set('r', pg_temp.fail_login('test-corr-03'));
    end loop;
end $$;

select pg_temp.expect_eq(pg_temp.ctx_jsonb('r') - '__user_event_id'
    , jsonb_build_object('__event_id', 33004, '__outcome_code', 'err_user_locked', '__failed_login_count', 5
                       , '__max_failed_attempts', 5, '__locked_until', now() + interval '15 minutes')
    , '5th failure returned 33004, locked until now() + 15 min');

select pg_temp.expect_eq(pg_temp.login_state()
    , jsonb_build_object('failed', 0, 'lockout', 1, 'last_failed', now(), 'locked_until', now() + interval '15 minutes')
    , 'lock stored: counter reset, lockout_count 1');

select pg_temp.expect_eq((select is_locked from auth.user_info where user_id = pg_temp.ctx_bigint('user'))
    , false, 'admin lock is_locked untouched');

select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('failed_login_count', (ue.event_data ->> 'failed_login_count')::int
                                       , 'locked_until', (ue.event_data ->> 'locked_until')::timestamptz))
     from auth.user_event ue
     where ue.target_user_id = pg_temp.ctx_bigint('user')
       and ue.event_type_code = 'user_auto_locked'
       and ue.correlation_id = 'test-corr-03')
    , jsonb_build_array(jsonb_build_object('failed_login_count', 5, 'locked_until', now() + interval '15 minutes'))
    , 'one user_auto_locked event with count and lock end');

-- ============================================================================
-- Attempts while locked are logged but not counted (G-13)
-- ============================================================================
do $$
begin
    for __i in 1..3 loop
        perform pg_temp.ctx_set('r', pg_temp.fail_login('test-corr-04'));
    end loop;
end $$;

select pg_temp.expect_eq(pg_temp.ctx_jsonb('r') - '__user_event_id'
    , jsonb_build_object('__event_id', 33004, '__outcome_code', 'err_user_locked', '__failed_login_count', null
                       , '__max_failed_attempts', null, '__locked_until', now() + interval '15 minutes')
    , 'attempt while locked returns 33004 with the running lock, no count');

select pg_temp.expect_eq(pg_temp.login_state()
    , jsonb_build_object('failed', 0, 'lockout', 1, 'last_failed', now(), 'locked_until', now() + interval '15 minutes')
    , 'attempts while locked leave failed_login_count, lockout_count and the lock as they were');

select pg_temp.expect_eq(
    (select jsonb_build_object('failed', count(*) filter (where ue.event_type_code = 'user_login_failed'
                                                              and ue.event_data ->> 'reason' = 'user_temporarily_locked')
                             , 'auto_locked', count(*) filter (where ue.event_type_code = 'user_auto_locked'))
     from auth.user_event ue
     where ue.target_user_id = pg_temp.ctx_bigint('user')
       and ue.correlation_id = 'test-corr-04')
    , jsonb_build_object('failed', 3, 'auto_locked', 0)
    , '3 user_login_failed (user_temporarily_locked) events, no new user_auto_locked');

-- ============================================================================
-- The lock ends at locked_until
-- ============================================================================
select pg_temp.set_login_state(0, 1, now() - interval '15 minutes', now());

select pg_temp.expect_eq(pg_temp.fail_login('test-corr-04b') -> '__event_id', '33001'::jsonb
    , 'at locked_until the lock is over: the attempt is counted as a normal failure');

-- ============================================================================
-- Window edge: failures exactly 15 minutes old still count, older ones don't
-- ============================================================================
select pg_temp.set_login_state(3, 0, now() - interval '15 minutes');

select pg_temp.expect_eq(pg_temp.fail_login('test-corr-05a') -> '__failed_login_count', '4'::jsonb
    , 'last failure exactly 15 minutes ago: counter continues (3 -> 4)');

select pg_temp.set_login_state(3, 0, now() - interval '15 minutes 1 second');

select pg_temp.expect_eq(pg_temp.fail_login('test-corr-05b') -> '__failed_login_count', '1'::jsonb
    , 'last failure 15 min 1 s ago: counter restarts (3 -> 1)');

select pg_temp.set_login_state(4, 0, now() - interval '20 minutes');

select pg_temp.expect_eq(pg_temp.fail_login('test-corr-05c') - '__user_event_id'
    , jsonb_build_object('__event_id', 33001, '__outcome_code', 'err_user_not_found', '__failed_login_count', 1
                       , '__max_failed_attempts', 5, '__locked_until', null)
    , '4 old failures outside the window do not lock on the 5th');

-- ============================================================================
-- Escalation: the next lock lasts longer, capped at the last duration
-- ============================================================================
select pg_temp.set_login_state(4, 1, now() - interval '1 minute');

select pg_temp.expect_eq(pg_temp.fail_login('test-corr-06a') ->> '__locked_until', to_jsonb(now() + interval '60 minutes') #>> '{}'
    , 'second lock (lockout_count 1 -> 2) lasts 60 minutes');

select pg_temp.set_login_state(4, 5, now() - interval '1 minute');

select pg_temp.ctx_set('r', pg_temp.fail_login('test-corr-06b'));

select pg_temp.expect_eq(pg_temp.login_state()
    , jsonb_build_object('failed', 0, 'lockout', 6, 'last_failed', now(), 'locked_until', now() + interval '1440 minutes')
    , 'sixth lock is capped at the last duration (1440 minutes)');

-- ============================================================================
-- 24 h decay of lockout_count
-- ============================================================================
select pg_temp.set_login_state(0, 2, now() - interval '24 hours');

select pg_temp.ctx_set('r', pg_temp.fail_login('test-corr-07a'));

select pg_temp.expect_eq(pg_temp.login_state()
    , jsonb_build_object('failed', 1, 'lockout', 2, 'last_failed', now(), 'locked_until', null)
    , 'last failure exactly 24 h ago: lockout_count kept (2)');

select pg_temp.set_login_state(0, 2, now() - interval '24 hours 1 second');

select pg_temp.ctx_set('r', pg_temp.fail_login('test-corr-07b'));

select pg_temp.expect_eq(pg_temp.login_state()
    , jsonb_build_object('failed', 1, 'lockout', 0, 'last_failed', now(), 'locked_until', null)
    , 'last failure 24 h 1 s ago: lockout_count decays to 0');

do $$
begin
    for __i in 2..5 loop
        perform pg_temp.ctx_set('r', pg_temp.fail_login('test-corr-07c'));
    end loop;
end $$;

select pg_temp.expect_eq(pg_temp.ctx_jsonb('r') ->> '__locked_until', to_jsonb(now() + interval '15 minutes') #>> '{}'
    , 'after the decay the next lock is the first again (15 minutes)');

-- ============================================================================
-- A successful login clears the counters
-- ============================================================================
select pg_temp.set_login_state(3, 2, now() - interval '1 minute');

select pg_temp.expect_eq(
    (select r.__event_id
     from auth.create_user_login_attempt('test', pg_temp.ctx_bigint('auth_svc'), 'test-corr-08', 'email', 'autolock@test.com'
         , pg_temp.ctx_bigint('user'), true) r)
    , 10010, 'correct password logs in');

select pg_temp.expect_eq(pg_temp.login_state()
    , jsonb_build_object('failed', 0, 'lockout', 0, 'last_failed', now() - interval '1 minute', 'locked_until', null)
    , 'success resets failed_login_count and lockout_count');
