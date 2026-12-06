-- ============================================================================
-- disable_user_identity: needs users.disable_user_identity in tenant 1
-- ============================================================================
select pg_temp.expect_raises('select * from auth.disable_user_identity(''t'', {nobody}, ''idp-dis-n'', {user}, ''fx_idp'')'
    , '32001', 'a user without permission cannot disable an identity');

select pg_temp.expect_raises('select * from auth.disable_user_identity(''t'', {admin_b}, ''idp-dis-b'', {user}, ''fx_idp'', _tenant_id := {b})'
    , '32001', 'tenant-B admin cannot disable an identity');

select pg_temp.expect_eq(
    (select is_active from auth.user_identity where user_identity_id = pg_temp.ctx_bigint('identity'))
    , true, 'identity still active after the denied calls');

select pg_temp.expect_raises('select * from auth.disable_user_identity(''t'', {idadmin}, ''idp-dis-x'', {user}, ''fx_idp_off'')'
    , '33009', 'disabling an identity the user does not have');

do $$
declare
    __result record;
begin
    select * into __result
    from auth.disable_user_identity('idp_test', pg_temp.ctx_bigint('idadmin'), 'idp-disable', pg_temp.ctx_bigint('user'), 'fx_idp');

    perform pg_temp.ctx_set('disabled', jsonb_build_object('id', __result.__user_identity_id, 'is_active', __result.__is_active));
end $$;

select pg_temp.expect_eq(pg_temp.ctx_jsonb('disabled')
    , jsonb_build_object('id', pg_temp.ctx_bigint('identity'), 'is_active', false)
    , 'tenant-1 admin disables the identity');

select pg_temp.expect_eq(
    (select is_active from auth.user_identity where user_identity_id = pg_temp.ctx_bigint('identity'))
    , false, 'identity is_active=false in table');

-- ============================================================================
-- enable_user_identity: needs users.enable_user_identity in tenant 1
-- ============================================================================
select pg_temp.expect_raises('select * from auth.enable_user_identity(''t'', {nobody}, ''idp-en-n'', {user}, ''fx_idp'')'
    , '32001', 'a user without permission cannot enable an identity');

select pg_temp.expect_raises('select * from auth.enable_user_identity(''t'', {admin_b}, ''idp-en-b'', {user}, ''fx_idp'', _tenant_id := {b})'
    , '32001', 'tenant-B admin cannot enable an identity');

select pg_temp.expect_eq(
    (select is_active from auth.user_identity where user_identity_id = pg_temp.ctx_bigint('identity'))
    , false, 'identity still disabled after the denied calls');

do $$
declare
    __result record;
begin
    select * into __result
    from auth.enable_user_identity('idp_test', pg_temp.ctx_bigint('idadmin'), 'idp-enable', pg_temp.ctx_bigint('user'), 'fx_idp');

    perform pg_temp.ctx_set('enabled', jsonb_build_object('id', __result.__user_identity_id, 'is_active', __result.__is_active));
end $$;

select pg_temp.expect_eq(pg_temp.ctx_jsonb('enabled')
    , jsonb_build_object('id', pg_temp.ctx_bigint('identity'), 'is_active', true)
    , 'tenant-1 admin enables the identity');

select pg_temp.expect_eq(
    (select is_active from auth.user_identity where user_identity_id = pg_temp.ctx_bigint('identity'))
    , true, 'identity is_active=true in table');

-- ============================================================================
-- verify_user_identity: needs users.verify_user_identity in tenant 1
-- ============================================================================
-- ensure_user_from_provider already sets is_verified=true, so reset it first
update auth.user_identity
set is_verified = false
where user_identity_id = pg_temp.ctx_bigint('identity');

select pg_temp.expect_raises('select auth.verify_user_identity(''t'', {nobody}, ''idp-ver-n'', {user}, ''fx_idp'')'
    , '32001', 'a user without permission cannot verify an identity');

select pg_temp.expect_raises('select auth.verify_user_identity(''t'', {admin_b}, ''idp-ver-b'', {user}, ''fx_idp'', _tenant_id := {b})'
    , '32001', 'tenant-B admin cannot verify an identity');

select pg_temp.expect_eq(
    (select is_verified from auth.user_identity where user_identity_id = pg_temp.ctx_bigint('identity'))
    , false, 'identity still unverified after the denied calls');

select auth.verify_user_identity('idp_test', pg_temp.ctx_bigint('idadmin'), 'idp-verify', pg_temp.ctx_bigint('user'), 'fx_idp');

select pg_temp.expect_eq(
    (select is_verified from auth.user_identity where user_identity_id = pg_temp.ctx_bigint('identity'))
    , true, 'identity is_verified=true after verify_user_identity');

-- ============================================================================
-- get_user_identity: needs users.get_user_identity in _tenant_id
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('id', r.__user_identity_id, 'provider', r.__provider_code, 'uid', r.__uid
                             , 'user', r.__user_id, 'is_verified', r.__is_verified)
     from auth.get_user_identity(pg_temp.ctx_bigint('idadmin'), 'idp-get-id', pg_temp.ctx_bigint('user'), 'fx_idp') r)
    , jsonb_build_object('id', pg_temp.ctx_bigint('identity'), 'provider', 'fx_idp', 'uid', 'idp_test_uid_1'
                       , 'user', pg_temp.ctx_bigint('user'), 'is_verified', true)
    , 'tenant-1 admin reads the identity');

select pg_temp.expect_raises('select * from auth.get_user_identity({nobody}, ''idp-get-n'', {user}, ''fx_idp'')'
    , '32001', 'a user without permission cannot read an identity');

-- backlog B-09: a tenant-B admin should not read the identity of a user who is not a member of tenant B
-- (expected: no row or 32001); the function checks the permission in _tenant_id and never scopes the target user
select pg_temp.expect_eq(
    (select r.__user_identity_id
     from auth.get_user_identity(pg_temp.ctx_bigint('admin_b'), 'idp-get-b', pg_temp.ctx_bigint('user'), 'fx_idp'
                               , _tenant_id := pg_temp.ctx_int('b')) r)
    , pg_temp.ctx_bigint('identity'), 'tenant-B admin reads a tenant-A user''s identity (current behaviour)');
