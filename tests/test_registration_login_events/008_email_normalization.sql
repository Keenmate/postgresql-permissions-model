-- ============================================================================
-- register_user normalizes email and preserves original_email
--   email          -> lower(trim(...))   (canonical, used for lookups)
--   original_email -> trim(...)          (case preserved, as supplied)
--   user_identity.uid -> lower(trim(...))
-- ============================================================================
do $$
declare
    __user_id bigint;
    __corr_id text := 'reg-email-norm-' || gen_random_uuid()::text;
begin
    -- supplied with mixed case and surrounding whitespace
    select r.__user_id into __user_id
    from auth.register_user('reg_test', pg_temp.ctx_bigint('svc'), __corr_id, '  RegTest.Norm@Test.COM  ', '$hash$norm', 'RegTest Norm') r;

    perform pg_temp.expect_eq(
        (select jsonb_build_object('email', ui.email, 'original_email', ui.original_email
                    , 'uid', (select uid.uid from auth.user_identity uid where uid.user_id = ui.user_id and uid.provider_code = 'email'))
         from auth.user_info ui
         where ui.user_id = __user_id)
        , '{"email": "regtest.norm@test.com", "original_email": "RegTest.Norm@Test.COM", "uid": "regtest.norm@test.com"}'::jsonb
        , 'register_user normalizes email, keeps original_email');
end $$;

-- ============================================================================
-- ensure_user_from_provider update path re-normalizes email
--   Regression guard for the fixed unsecure.update_user_info_basic_data:
--   a returning provider user whose email genuinely changes must store the
--   new email NORMALIZED in the email column and the raw value in original_email.
--   (Previously the update path wrote the raw email into the email column.)
-- ============================================================================

-- first login: create the provider user with an initial email
do $$
declare
    __corr_id text := 'prov-email-norm-' || gen_random_uuid()::text;
begin
    perform pg_temp.ctx_set('norm_user', (select r.__user_id
        from auth.ensure_user_from_provider('reg_test', pg_temp.ctx_bigint('svc'), __corr_id, 'fx_aad',
            'regtest_norm_uid', 'regtest_norm_oid', 'regtest_norm_user', 'RegTest Norm User',
            'first.email@test.com') r));
    perform pg_temp.ctx_set('norm_corr', __corr_id);
end $$;

-- re-login with a genuinely different email (different normalized value),
-- supplied mixed-case -> forces the update path to run
do $$
begin
    perform auth.ensure_user_from_provider('reg_test', pg_temp.ctx_bigint('svc'), pg_temp.ctx_get('norm_corr'), 'fx_aad',
        'regtest_norm_uid', 'regtest_norm_oid', 'regtest_norm_user', 'RegTest Norm User',
        'Second.Email@Test.COM');
end $$;

select pg_temp.expect_eq(
    (select jsonb_build_object('email', ui.email, 'original_email', ui.original_email)
     from auth.user_info ui
     where ui.user_id = pg_temp.ctx_bigint('norm_user'))
    , '{"email": "second.email@test.com", "original_email": "Second.Email@Test.COM"}'::jsonb
    , 'update path normalizes changed email (email column must be normalized)');

-- ============================================================================
-- update path never lets a raw (mixed-case) email leak into email column
--   Force the update to fire via a display_name change while passing a
--   mixed-case email. The email column must stay lower(trim(...)); original_email
--   captures the raw casing. This is the exact path that was previously buggy.
-- ============================================================================
do $$
declare
    __corr_id text := 'prov-email-leak-' || gen_random_uuid()::text;
begin
    -- display_name differs -> update fires; email passed mixed-case
    perform auth.ensure_user_from_provider('reg_test', pg_temp.ctx_bigint('svc'), __corr_id, 'fx_aad',
        'regtest_norm_uid', 'regtest_norm_oid', 'regtest_norm_user', 'RegTest Norm Renamed',
        'Second.Email@Test.COM');

    perform pg_temp.expect_eq(
        (select jsonb_build_object('email', ui.email, 'original_email', ui.original_email)
         from auth.user_info ui
         where ui.user_id = pg_temp.ctx_bigint('norm_user'))
        , '{"email": "second.email@test.com", "original_email": "Second.Email@Test.COM"}'::jsonb
        , 'email stays normalized, raw email does not leak into email column');
end $$;
