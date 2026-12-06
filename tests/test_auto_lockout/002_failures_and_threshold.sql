-- ============================================================================
-- A single failure does not lock
-- ============================================================================
select pg_temp.ctx_set('r', (select to_jsonb(r)
                             from auth.create_user_login_attempt('test', pg_temp.ctx_bigint('auth_svc'), 'test-corr-02', 'email'
                                 , 'autolock@test.com', pg_temp.ctx_bigint('user'), false) r));

select pg_temp.expect_eq(
    jsonb_build_object('event_id', pg_temp.ctx_jsonb('r') -> '__event_id'
                     , 'failed_login_count', pg_temp.ctx_jsonb('r') -> '__failed_login_count'
                     , 'locked_until', pg_temp.ctx_jsonb('r') -> '__locked_until'
                     , 'is_locked', (select is_locked from auth.user_info where user_id = pg_temp.ctx_bigint('user')))
    , jsonb_build_object('event_id', 33001, 'failed_login_count', 1, 'locked_until', null, 'is_locked', false)
    , '1 failure counted, user not locked');

-- ============================================================================
-- Reaching the threshold locks temporarily (not the admin lock) and logs
-- user_auto_locked
-- ============================================================================
do $$
declare
    __r record;
begin
    for __i in 2..5 loop
        select * into __r
        from auth.create_user_login_attempt('test', pg_temp.ctx_bigint('auth_svc'), 'test-corr-03', 'email'
            , 'autolock@test.com', pg_temp.ctx_bigint('user'), false);
    end loop;
    perform pg_temp.ctx_set('r', to_jsonb(__r));
end $$;

select pg_temp.expect_eq(
    jsonb_build_object('event_id', (pg_temp.ctx_jsonb('r') ->> '__event_id')::int
                     , 'locked_until', (pg_temp.ctx_jsonb('r') ->> '__locked_until')::timestamptz)
    , jsonb_build_object('event_id', 33004, 'locked_until', now() + interval '15 minutes')
    , '5th failure returned 33004, locked until now()+15m');

select pg_temp.expect_eq((select is_locked from auth.user_info where user_id = pg_temp.ctx_bigint('user'))
    , false, 'admin lock is_locked untouched');

select pg_temp.expect_true(exists(select
                                  from auth.user_event ue
                                  where ue.target_user_id = pg_temp.ctx_bigint('user')
                                    and ue.event_type_code = 'user_auto_locked'
                                    and ue.correlation_id = 'test-corr-03')
    , 'user_auto_locked event logged');

-- ============================================================================
-- Attempts while locked do not lock again or count
-- ============================================================================
do $$
declare
    __r record;
begin
    for __i in 1..3 loop
        select * into __r
        from auth.create_user_login_attempt('test', pg_temp.ctx_bigint('auth_svc'), 'test-corr-04', 'email'
            , 'autolock@test.com', pg_temp.ctx_bigint('user'), false);
    end loop;
    perform pg_temp.ctx_set('r', to_jsonb(__r));
end $$;

select pg_temp.expect_eq(
    jsonb_build_object('event_id', pg_temp.ctx_jsonb('r') -> '__event_id'
                     , 'auto_locked_events', (select count(*)
                                              from auth.user_event
                                              where target_user_id = pg_temp.ctx_bigint('user')
                                                and event_type_code = 'user_auto_locked')
                     , 'lockout_count', (select lockout_count from auth.user_login_state where user_id = pg_temp.ctx_bigint('user')))
    , jsonb_build_object('event_id', 33004, 'auto_locked_events', 1, 'lockout_count', 1)
    , 'No duplicate user_auto_locked event, lockout not escalated');

-- ============================================================================
-- Old failures outside the window are not counted
-- ============================================================================
update auth.user_login_state
set locked_until = null, failed_login_count = 4, last_failed_login_at = now() - interval '20 minutes'
where user_id = pg_temp.ctx_bigint('user');

select pg_temp.ctx_set('r', (select to_jsonb(r)
                             from auth.create_user_login_attempt('test', pg_temp.ctx_bigint('auth_svc'), 'test-corr-05', 'email'
                                 , 'autolock@test.com', pg_temp.ctx_bigint('user'), false) r));

select pg_temp.expect_eq(
    jsonb_build_object('event_id', pg_temp.ctx_jsonb('r') -> '__event_id'
                     , 'failed_login_count', pg_temp.ctx_jsonb('r') -> '__failed_login_count')
    , jsonb_build_object('event_id', 33001, 'failed_login_count', 1)
    , 'Old failures outside window not counted — user still unlocked');

update auth.user_login_state set failed_login_count = 0, lockout_count = 0 where user_id = pg_temp.ctx_bigint('user');
