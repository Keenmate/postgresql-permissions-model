-- The two-step email login: step 1 get_user_by_email_for_authentication (read
-- only, returns the hash), the app compares the hash, step 2
-- create_user_login_attempt records the result. The stored hash is 'fakehash'.

-- ============================================================================
-- Correct password -> user_logged_in, no failure event
-- ============================================================================
do $$
declare
    __step1 record;
begin
    select * into __step1
    from auth.get_user_by_email_for_authentication(pg_temp.ctx_bigint('auth_svc'), 'test-corr-06', 'autolock@test.com');
    perform pg_temp.ctx_set('step1_user', __step1.__user_id);
    perform pg_temp.ctx_set('r', (select to_jsonb(r)
                                  from auth.create_user_login_attempt('test', pg_temp.ctx_bigint('auth_svc'), 'test-corr-06', 'email'
                                      , 'autolock@test.com', __step1.__user_id, __step1.__password_hash = 'fakehash') r));
end $$;

select pg_temp.expect_eq(
    jsonb_build_object('step1_user', pg_temp.ctx_bigint('step1_user'), 'event_id', pg_temp.ctx_jsonb('r') -> '__event_id')
    , jsonb_build_object('step1_user', pg_temp.ctx_bigint('user'), 'event_id', 10010)
    , 'step 1 returned the user and hash, step 2 returned 10010');

select pg_temp.expect_eq(
    (select jsonb_build_object('logged_in', count(*) filter (where event_type_code = 'user_logged_in')
                             , 'login_failed', count(*) filter (where event_type_code = 'user_login_failed'))
     from auth.user_event
     where correlation_id = 'test-corr-06'
       and target_user_id = pg_temp.ctx_bigint('user'))
    , jsonb_build_object('logged_in', 1, 'login_failed', 0)
    , 'one user_logged_in event, no login failure event');

-- ============================================================================
-- Wrong password -> 33001 and the failure event persists
-- (before v2.6 verify_user_by_email raised and rolled the event back)
-- ============================================================================
do $$
declare
    __step1 record;
begin
    select * into __step1
    from auth.get_user_by_email_for_authentication(pg_temp.ctx_bigint('auth_svc'), 'test-corr-07', 'autolock@test.com');
    perform pg_temp.ctx_set('r', (select to_jsonb(r)
                                  from auth.create_user_login_attempt('test', pg_temp.ctx_bigint('auth_svc'), 'test-corr-07', 'email'
                                      , 'autolock@test.com', __step1.__user_id, __step1.__password_hash = 'wrong_hash') r));
end $$;

select pg_temp.expect_eq(
    jsonb_build_object('event_id', pg_temp.ctx_jsonb('r') -> '__event_id'
                     , 'failure_persisted', exists(select
                                                   from auth.user_event
                                                   where user_event_id = (pg_temp.ctx_jsonb('r') ->> '__user_event_id')::bigint
                                                     and event_type_code = 'user_login_failed'
                                                     and event_data ->> 'reason' = 'wrong_password'))
    , jsonb_build_object('event_id', 33001, 'failure_persisted', true)
    , 'wrong password returned 33001, user_login_failed persisted');

-- ============================================================================
-- Repeated wrong passwords lock; step 1 then returns no hash
-- ============================================================================
do $$
declare
    __step1 record;
    __r     record;
begin
    -- the wrong password case above already counted one failure
    for __i in 2..5 loop
        select * into __step1
        from auth.get_user_by_email_for_authentication(pg_temp.ctx_bigint('auth_svc'), 'test-corr-08', 'autolock@test.com');
        select * into __r
        from auth.create_user_login_attempt('test', pg_temp.ctx_bigint('auth_svc'), 'test-corr-08', 'email', 'autolock@test.com'
            , __step1.__user_id, __step1.__password_hash = 'wrong_hash');
    end loop;
    perform pg_temp.ctx_set('r', to_jsonb(__r));
end $$;

select pg_temp.expect_eq(
    (select jsonb_build_object('event_id', pg_temp.ctx_jsonb('r') -> '__event_id'
                             , 'hash', s.__password_hash
                             , 'locked', s.__locked_until is not null)
     from auth.get_user_by_email_for_authentication(pg_temp.ctx_bigint('auth_svc'), 'test-corr-08', 'autolock@test.com') s)
    , jsonb_build_object('event_id', 33004, 'hash', null, 'locked', true)
    , 'locked after 5 wrong passwords; step 1 returns no hash while locked');

update auth.user_login_state set locked_until = null, failed_login_count = 0, lockout_count = 0
where user_id = pg_temp.ctx_bigint('user');

-- ============================================================================
-- Status outcomes: unknown email, disabled, admin-locked, can_login, identity
-- disabled
-- ============================================================================
select pg_temp.expect_eq(
    (select r.__event_id
     from auth.create_user_login_attempt('test', pg_temp.ctx_bigint('auth_svc'), 'test-corr-09a', 'email', 'nonexistent@test.com', null, null) r)
    , 33001, '9a Non-existent email returned 33001');

update auth.user_info set is_active = false where user_id = pg_temp.ctx_bigint('user');
select pg_temp.expect_eq(
    (select r.__event_id
     from auth.create_user_login_attempt('test', pg_temp.ctx_bigint('auth_svc'), 'test-corr-9b', 'email', 'autolock@test.com', pg_temp.ctx_bigint('user'), true) r)
    , 33003, '9b disabled user returned 33003');
update auth.user_info set is_active = true where user_id = pg_temp.ctx_bigint('user');

update auth.user_info set is_locked = true where user_id = pg_temp.ctx_bigint('user');
select pg_temp.expect_eq(
    (select r.__event_id
     from auth.create_user_login_attempt('test', pg_temp.ctx_bigint('auth_svc'), 'test-corr-9c', 'email', 'autolock@test.com', pg_temp.ctx_bigint('user'), true) r)
    , 33004, '9c admin-locked user returned 33004');
update auth.user_info set is_locked = false where user_id = pg_temp.ctx_bigint('user');

update auth.user_info set can_login = false where user_id = pg_temp.ctx_bigint('user');
select pg_temp.expect_eq(
    (select r.__event_id
     from auth.create_user_login_attempt('test', pg_temp.ctx_bigint('auth_svc'), 'test-corr-9d', 'email', 'autolock@test.com', pg_temp.ctx_bigint('user'), true) r)
    , 33005, '9d can_login false returned 33005');
update auth.user_info set can_login = true where user_id = pg_temp.ctx_bigint('user');

update auth.user_identity set is_active = false where provider_code = 'email' and user_id = pg_temp.ctx_bigint('user');
select pg_temp.expect_eq(
    (select r.__event_id
     from auth.create_user_login_attempt('test', pg_temp.ctx_bigint('auth_svc'), 'test-corr-9e', 'email', 'autolock@test.com', pg_temp.ctx_bigint('user'), true) r)
    , 33008, '9e disabled identity returned 33008');
update auth.user_identity set is_active = true where provider_code = 'email' and user_id = pg_temp.ctx_bigint('user');
