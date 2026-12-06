-- ============================================================================
-- before: cache filled
-- ============================================================================
select pg_temp.expect_eq(
    (select permissions from auth.user_permission_cache where user_id = pg_temp.ctx_bigint('lock_user') and tenant_id = pg_temp.ctx_int('a'))
    , array['users.read_users'], 'permission cache filled before lock');

-- ============================================================================
-- lock_user needs users.lock_user in tenant 1
-- ============================================================================
select pg_temp.expect_raises('select * from auth.lock_user(''t'', {nobody}, ''dlu-lock-n'', {lock_user})'
    , '32001', 'a user without permission cannot lock a user');

select pg_temp.expect_raises('select * from auth.lock_user(''t'', {admin_b}, ''dlu-lock-b'', {lock_user}, _tenant_id := {b})'
    , '32001', 'tenant-B admin cannot lock a user');

select pg_temp.expect_eq(
    (select jsonb_build_object('is_locked', ui.is_locked
                             , 'cached', exists(select from auth.user_permission_cache c where c.user_id = ui.user_id))
     from auth.user_info ui where ui.user_id = pg_temp.ctx_bigint('lock_user'))
    , '{"is_locked": false, "cached": true}'::jsonb, 'user still unlocked and cached after the denied calls');

-- ============================================================================
-- lock_user clears the permission cache
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('user', r.__user_id, 'is_active', r.__is_active, 'is_locked', r.__is_locked)
     from auth.lock_user('test', pg_temp.ctx_bigint('useradmin'), 'dlu-lock', pg_temp.ctx_bigint('lock_user')) r)
    , jsonb_build_object('user', pg_temp.ctx_bigint('lock_user'), 'is_active', true, 'is_locked', true)
    , 'tenant-1 admin locks the user');

select pg_temp.expect_false(
    exists(select from auth.user_permission_cache where user_id = pg_temp.ctx_bigint('lock_user'))
    , 'permission cache cleared when user locked');

select pg_temp.expect_false(
    auth.has_permission(pg_temp.ctx_bigint('lock_user'), 'dlu-perm-lock', 'users.read_users', pg_temp.ctx_int('a'), _throw_err := false)
    , 'a locked user holds no permission');

-- ============================================================================
-- Locked user blocked from recalculate_user_permissions (error 33004)
-- ============================================================================
select pg_temp.expect_raises('select * from unsecure.recalculate_user_permissions(''test'', {lock_user}, {a})'
    , '33004', 'locked user blocked from the permission rebuild');
