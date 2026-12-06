-- ============================================================================
-- enable_user needs users.enable_user in tenant 1
-- ============================================================================
select pg_temp.expect_raises('select * from auth.enable_user(''t'', {nobody}, ''dlu-en-n'', {disable_user})'
    , '32001', 'a user without permission cannot enable a user');

select pg_temp.expect_raises('select * from auth.enable_user(''t'', {admin_b}, ''dlu-en-b'', {disable_user}, _tenant_id := {b})'
    , '32001', 'tenant-B admin cannot enable a user');

select pg_temp.expect_eq(
    (select ui.is_active from auth.user_info ui where ui.user_id = pg_temp.ctx_bigint('disable_user'))
    , false, 'user still disabled after the denied calls');

select pg_temp.expect_eq(
    (select jsonb_build_object('user', r.__user_id, 'is_active', r.__is_active, 'is_locked', r.__is_locked)
     from auth.enable_user('test', pg_temp.ctx_bigint('useradmin'), 'dlu-en', pg_temp.ctx_bigint('disable_user')) r)
    , jsonb_build_object('user', pg_temp.ctx_bigint('disable_user'), 'is_active', true, 'is_locked', false)
    , 'tenant-1 admin enables the user');

select pg_temp.expect_eq(
    (select r.__permissions from unsecure.recalculate_user_permissions('test', pg_temp.ctx_bigint('disable_user'), pg_temp.ctx_int('a')) r)
    , array['users.read_users'], 'a re-enabled user gets its permissions back from the rebuild');

select pg_temp.expect_true(
    auth.has_permission(pg_temp.ctx_bigint('disable_user'), 'dlu-perm-en', 'users.read_users', pg_temp.ctx_int('a'), _throw_err := false)
    , 'a re-enabled user holds users.read_users again');

-- ============================================================================
-- unlock_user needs users.unlock_user in tenant 1
-- ============================================================================
select pg_temp.expect_raises('select * from auth.unlock_user(''t'', {nobody}, ''dlu-un-n'', {lock_user})'
    , '32001', 'a user without permission cannot unlock a user');

select pg_temp.expect_raises('select * from auth.unlock_user(''t'', {admin_b}, ''dlu-un-b'', {lock_user}, _tenant_id := {b})'
    , '32001', 'tenant-B admin cannot unlock a user');

select pg_temp.expect_eq(
    (select ui.is_locked from auth.user_info ui where ui.user_id = pg_temp.ctx_bigint('lock_user'))
    , true, 'user still locked after the denied calls');

select pg_temp.expect_eq(
    (select jsonb_build_object('user', r.__user_id, 'is_active', r.__is_active, 'is_locked', r.__is_locked)
     from auth.unlock_user('test', pg_temp.ctx_bigint('useradmin'), 'dlu-un', pg_temp.ctx_bigint('lock_user')) r)
    , jsonb_build_object('user', pg_temp.ctx_bigint('lock_user'), 'is_active', true, 'is_locked', false)
    , 'tenant-1 admin unlocks the user');

select pg_temp.expect_eq(
    (select r.__permissions from unsecure.recalculate_user_permissions('test', pg_temp.ctx_bigint('lock_user'), pg_temp.ctx_int('a')) r)
    , array['users.read_users'], 'an unlocked user gets its permissions back from the rebuild');

select pg_temp.expect_true(
    auth.has_permission(pg_temp.ctx_bigint('lock_user'), 'dlu-perm-un', 'users.read_users', pg_temp.ctx_int('a'), _throw_err := false)
    , 'an unlocked user holds users.read_users again');

-- ============================================================================
-- Non-existent user throws error 33001
-- ============================================================================
select pg_temp.expect_raises('select * from unsecure.recalculate_user_permissions(''test'', -1, 1)'
    , '33001', 'non-existent user throws 33001');
