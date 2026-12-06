-- ============================================================================
-- before: cache filled, permission held
-- ============================================================================
select pg_temp.expect_eq(
    (select permissions from auth.user_permission_cache where user_id = pg_temp.ctx_bigint('disable_user') and tenant_id = pg_temp.ctx_int('a'))
    , array['users.read_users'], 'permission cache filled before disable');

select pg_temp.expect_true(
    auth.has_permission(pg_temp.ctx_bigint('disable_user'), 'dlu-perm', 'users.read_users', pg_temp.ctx_int('a'), _throw_err := false)
    , 'user holds users.read_users in A before disable');

-- ============================================================================
-- disable_user needs users.disable_user in tenant 1
-- ============================================================================
select pg_temp.expect_raises('select * from auth.disable_user(''t'', {nobody}, ''dlu-dis-n'', {disable_user})'
    , '32001', 'a user without permission cannot disable a user');

select pg_temp.expect_raises('select * from auth.disable_user(''t'', {admin_b}, ''dlu-dis-b'', {disable_user}, _tenant_id := {b})'
    , '32001', 'tenant-B admin cannot disable a user');

select pg_temp.expect_eq(
    (select jsonb_build_object('is_active', ui.is_active
                             , 'cached', exists(select from auth.user_permission_cache c where c.user_id = ui.user_id))
     from auth.user_info ui where ui.user_id = pg_temp.ctx_bigint('disable_user'))
    , '{"is_active": true, "cached": true}'::jsonb, 'user still active and cached after the denied calls');

-- ============================================================================
-- disable_user clears the permission cache
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('user', r.__user_id, 'is_active', r.__is_active, 'is_locked', r.__is_locked)
     from auth.disable_user('test', pg_temp.ctx_bigint('useradmin'), 'dlu-dis', pg_temp.ctx_bigint('disable_user')) r)
    , jsonb_build_object('user', pg_temp.ctx_bigint('disable_user'), 'is_active', false, 'is_locked', false)
    , 'tenant-1 admin disables the user');

select pg_temp.expect_false(
    exists(select from auth.user_permission_cache where user_id = pg_temp.ctx_bigint('disable_user'))
    , 'permission cache cleared when user disabled');

select pg_temp.expect_false(
    auth.has_permission(pg_temp.ctx_bigint('disable_user'), 'dlu-perm-dis', 'users.read_users', pg_temp.ctx_int('a'), _throw_err := false)
    , 'a disabled user holds no permission');

-- ============================================================================
-- Disabled user blocked from recalculate_user_permissions (error 33003)
-- ============================================================================
select pg_temp.expect_raises('select * from unsecure.recalculate_user_permissions(''test'', {disable_user}, {a})'
    , '33003', 'disabled user blocked from the permission rebuild');
