-- Since v2.6 login failures are outcomes of auth.create_user_login_attempt, not
-- exceptions, so the user_login_failed event now persists and is asserted here.

-- ============================================================================
-- unknown email -> no row from step 1, outcome 33001 from step 2
-- ============================================================================
do $$
declare
    __rows integer;
    __r    record;
begin
    select count(*) into __rows
    from auth.get_user_by_email_for_authentication(pg_temp.ctx_bigint('svc'), 'fail-notfound', 'regtest_nonexistent@test.com');

    select * into __r
    from auth.create_user_login_attempt('reg_test', pg_temp.ctx_bigint('svc'), 'fail-notfound', 'email', 'regtest_nonexistent@test.com', null, null);

    perform pg_temp.expect_eq(
        jsonb_build_object('step1_rows', __rows, 'event_id', __r.__event_id
            , 'reason', (select event_data->>'reason' from auth.user_event where user_event_id = __r.__user_event_id))
        , '{"step1_rows": 0, "event_id": 33001, "reason": "user_not_found"}'::jsonb
        , 'no step-1 row, outcome 33001, event persisted');
end $$;

-- ============================================================================
-- disabled / locked / identity disabled / login disabled
--   step 1 returns the state without a password hash, step 2 the outcome
-- ============================================================================

-- breaks regtest_user1 with _break, runs both login steps, repairs with _fix
-- and returns the step-1 hash, the outcome and the persisted event reason
create or replace function pg_temp.email_login_failure(_break text, _fix text, _corr_id text) returns jsonb
    language plpgsql
as
$$
declare
    __user_id bigint := pg_temp.ctx_bigint('reg_user1');
    __step1   record;
    __r       record;
begin
    execute pg_temp.fill(_break);

    select * into __step1
    from auth.get_user_by_email_for_authentication(pg_temp.ctx_bigint('svc'), _corr_id, 'regtest_user1@test.com');

    select * into __r
    from auth.create_user_login_attempt('reg_test', pg_temp.ctx_bigint('svc'), _corr_id, 'email', 'regtest_user1@test.com', __user_id, null);

    execute pg_temp.fill(_fix);

    return jsonb_build_object('step1_hash', __step1.__password_hash, 'event_id', __r.__event_id
        , 'reason', (select event_data->>'reason' from auth.user_event where user_event_id = __r.__user_event_id));
end;
$$;

select pg_temp.expect_eq(pg_temp.email_login_failure(
        'update auth.user_info set is_active = false where user_id = {reg_user1}'
        , 'update auth.user_info set is_active = true where user_id = {reg_user1}', 'fail-10')
    , '{"step1_hash": null, "event_id": 33003, "reason": "user_disabled"}'::jsonb
    , 'disabled user: no hash, outcome 33003, user_disabled event persisted');

select pg_temp.expect_eq(pg_temp.email_login_failure(
        'update auth.user_info set is_locked = true where user_id = {reg_user1}'
        , 'update auth.user_info set is_locked = false where user_id = {reg_user1}', 'fail-11')
    , '{"step1_hash": null, "event_id": 33004, "reason": "user_locked"}'::jsonb
    , 'locked user: no hash, outcome 33004, user_locked event persisted');

select pg_temp.expect_eq(pg_temp.email_login_failure(
        'update auth.user_identity set is_active = false where provider_code = ''email'' and user_id = {reg_user1}'
        , 'update auth.user_identity set is_active = true where provider_code = ''email'' and user_id = {reg_user1}', 'fail-12')
    , '{"step1_hash": null, "event_id": 33008, "reason": "identity_disabled"}'::jsonb
    , 'identity disabled: no hash, outcome 33008, identity_disabled event persisted');

select pg_temp.expect_eq(pg_temp.email_login_failure(
        'update auth.user_info set can_login = false where user_id = {reg_user1}'
        , 'update auth.user_info set can_login = true where user_id = {reg_user1}', 'fail-13')
    , '{"step1_hash": null, "event_id": 33005, "reason": "login_disabled"}'::jsonb
    , 'login disabled: no hash, outcome 33005, login_disabled event persisted');
