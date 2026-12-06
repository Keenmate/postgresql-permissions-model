-- ============================================================================
-- disable_user_identity sets is_active=false
-- ============================================================================
do $$
declare
    __result record;
begin
    select * into __result
    from auth.disable_user_identity('idp_test', 1, 'idp-disable', pg_temp.ctx_bigint('user'), 'test_idp');

    perform pg_temp.ctx_set('disabled', jsonb_build_object('has_id', __result.__user_identity_id is not null
        , 'is_active', __result.__is_active));
end $$;

select pg_temp.expect_eq(pg_temp.ctx_jsonb('disabled'), jsonb_build_object('has_id', true, 'is_active', false)
    , 'identity disabled');

-- ============================================================================
-- verify disabled identity in table
-- ============================================================================
select pg_temp.expect_eq(
    (select is_active from auth.user_identity where user_id = pg_temp.ctx_bigint('user') and provider_code = 'test_idp')
    , false, 'identity is_active=false in table');

-- ============================================================================
-- enable_user_identity sets is_active=true
-- ============================================================================
do $$
declare
    __result record;
begin
    select * into __result
    from auth.enable_user_identity('idp_test', 1, 'idp-enable', pg_temp.ctx_bigint('user'), 'test_idp');

    perform pg_temp.ctx_set('enabled', jsonb_build_object('has_id', __result.__user_identity_id is not null
        , 'is_active', __result.__is_active));
end $$;

select pg_temp.expect_eq(pg_temp.ctx_jsonb('enabled'), jsonb_build_object('has_id', true, 'is_active', true)
    , 'identity enabled');

-- ============================================================================
-- verify enabled identity in table
-- ============================================================================
select pg_temp.expect_eq(
    (select is_active from auth.user_identity where user_id = pg_temp.ctx_bigint('user') and provider_code = 'test_idp')
    , true, 'identity is_active=true in table');

-- ============================================================================
-- verify_user_identity marks identity as verified
-- ============================================================================
-- ensure_user_from_provider already sets is_verified=true, so reset it first
update auth.user_identity
set is_verified = false
where user_id = pg_temp.ctx_bigint('user') and provider_code = 'test_idp';

select pg_temp.assert_eq(
    (select is_verified from auth.user_identity where user_id = pg_temp.ctx_bigint('user') and provider_code = 'test_idp')
    , false, 'is_verified=false after reset');

select auth.verify_user_identity('idp_test', 1, 'idp-verify', pg_temp.ctx_bigint('user'), 'test_idp');

select pg_temp.expect_eq(
    (select is_verified from auth.user_identity where user_id = pg_temp.ctx_bigint('user') and provider_code = 'test_idp')
    , true, 'identity is_verified=true after verify_user_identity');

-- ============================================================================
-- get_user_identity returns correct identity data
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('has_id', r.__user_identity_id is not null, 'provider', r.__provider_code, 'uid', r.__uid
                             , 'user', r.__user_id, 'is_verified', r.__is_verified)
     from auth.get_user_identity(1, 'idp-get-id', pg_temp.ctx_bigint('user'), 'test_idp') r)
    , jsonb_build_object('has_id', true, 'provider', 'test_idp', 'uid', 'idp_test_uid_1'
                       , 'user', pg_temp.ctx_bigint('user'), 'is_verified', true)
    , 'identity returned');
