-- ============================================================================
-- Cache exists before lock
-- ============================================================================
select pg_temp.expect_true(
    exists(select from auth.user_permission_cache where user_id = pg_temp.ctx_bigint('lock_user') and tenant_id = 1)
    , 'Permission cache exists before lock');

-- ============================================================================
-- lock_user clears permission cache
-- ============================================================================
select from auth.lock_user('test', 1, null, pg_temp.ctx_bigint('lock_user'));

select pg_temp.expect_false(
    exists(select from auth.user_permission_cache where user_id = pg_temp.ctx_bigint('lock_user') and tenant_id = 1)
    , 'Permission cache cleared when user locked');

-- ============================================================================
-- Locked user blocked from recalculate_user_permissions (error 33004)
-- ============================================================================
select pg_temp.expect_raises('select * from unsecure.recalculate_user_permissions(''test'', {lock_user}, 1)'
    , '33004', 'Locked user blocked');
