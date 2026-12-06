-- Enrollment runs as mfa_admin (mfa.enroll_mfa / confirm_mfa_enrollment in
-- tenant 1); challenges and attempts run as the authenticator service, as in a
-- real login.
-- ============================================================================
select pg_temp.expect_raises('select * from auth.enroll_mfa(''audit02'', {nobody}, ''audit02-t8'', {alice}, ''totp'', ''secret'')'
    , '32001', 'enroll_mfa without mfa.enroll_mfa');

select pg_temp.expect_count('select from auth.user_mfa where user_id = {alice}'
    , 0, 'no MFA enrollment was created for alice');

-- SETUP: alice enrolled and confirmed by mfa_admin; context keys: recovery_codes
do $$
begin
    perform pg_temp.ctx_set('recovery_codes', (select e.__recovery_codes
        from auth.enroll_mfa('audit02', pg_temp.ctx_bigint('mfa_admin'), 'audit02-t8', pg_temp.ctx_bigint('alice'), 'totp', 'secret') e));
    perform auth.confirm_mfa_enrollment('audit02', pg_temp.ctx_bigint('mfa_admin'), 'audit02-t8', pg_temp.ctx_bigint('alice'), 'totp', true);
end $$;

select pg_temp.expect_count('select from auth.user_mfa where user_id = {alice} and mfa_type_code = ''totp'' and is_confirmed'
    , 1, 'mfa_admin enrolled and confirmed alice''s totp');

-- ============================================================================
-- A wrong MFA code persists the failed token state, the token cannot be
-- retried, MFA failures count toward the lockout; recovery code works
-- (Before v2.6 verify_mfa_challenge raised and rolled the failed state back.)
-- ============================================================================
do $$
declare
    __auth_svc_id bigint := pg_temp.ctx_bigint('auth_svc');
    __alice_id    bigint := pg_temp.ctx_bigint('alice');
    __codes       text[];
    __token_uid   text;
    __wrong       record;
    __token_state text;
    __retry       record;
    __fifth       record;
    __recovery    record;
begin
    __codes := pg_temp.ctx_get('recovery_codes')::text[];

    select c.__token_uid from auth.create_mfa_challenge('audit02', __auth_svc_id, 'audit02-t8', __alice_id, 'totp') c
    into __token_uid;
    select * from auth.create_mfa_challenge_attempt('audit02', __auth_svc_id, 'audit02-t8', __alice_id, __token_uid, false)
    into __wrong;
    select token_state_code from auth.token where uid = __token_uid into __token_state;

    select * from auth.create_mfa_challenge_attempt('audit02', __auth_svc_id, 'audit02-t8', __alice_id, __token_uid, true)
    into __retry;

    -- 4 more wrong codes on fresh challenges -> locked
    for __i in 1..4 loop
        select c.__token_uid from auth.create_mfa_challenge('audit02', __auth_svc_id, 'audit02-t8', __alice_id, 'totp') c
        into __token_uid;
        select * from auth.create_mfa_challenge_attempt('audit02', __auth_svc_id, 'audit02-t8', __alice_id, __token_uid, false)
        into __fifth;
    end loop;

    update auth.user_login_state set locked_until = null where user_id = __alice_id;

    select c.__token_uid from auth.create_mfa_challenge('audit02', __auth_svc_id, 'audit02-t8', __alice_id, 'totp') c
    into __token_uid;
    select * from auth.create_mfa_challenge_attempt('audit02', __auth_svc_id, 'audit02-t8', __alice_id, __token_uid
        , false, __codes[1]) into __recovery;

    perform pg_temp.expect_eq(
        jsonb_build_object(
            'wrong', jsonb_build_object('event_id', __wrong.__event_id, 'failed', __wrong.__failed_login_count)
            , 'token_state', __token_state
            , 'retry', __retry.__event_id
            , 'fifth', jsonb_build_object('event_id', __fifth.__event_id, 'locked', __fifth.__locked_until is not null)
            , 'recovery', jsonb_build_object('event_id', __recovery.__event_id
                , 'codes_used', array_length(__codes, 1) - __recovery.__recovery_codes_remaining))
        , '{"wrong": {"event_id": 38004, "failed": 1}, "token_state": "failed", "retry": 30002,
            "fifth": {"event_id": 33004, "locked": true}, "recovery": {"event_id": 10094, "codes_used": 1}}'::jsonb
        , '38004 + failed token persisted, retry 30002, 5th failure 33004, recovery 10094');
end $$;
