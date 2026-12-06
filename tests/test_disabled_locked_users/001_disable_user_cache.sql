-- ============================================================================
-- Cache exists before disable
-- ============================================================================
select pg_temp.expect_true(
    exists(select from auth.user_permission_cache where user_id = pg_temp.ctx_bigint('disable_user') and tenant_id = 1)
    , 'Permission cache exists before disable');

-- ============================================================================
-- disable_user clears permission cache
-- ============================================================================
select from auth.disable_user('test', 1, null, pg_temp.ctx_bigint('disable_user'));

select pg_temp.expect_false(
    exists(select from auth.user_permission_cache where user_id = pg_temp.ctx_bigint('disable_user') and tenant_id = 1)
    , 'Permission cache cleared when user disabled');

-- ============================================================================
-- Disabled user blocked from recalculate_user_permissions (error 33003)
-- ============================================================================
select pg_temp.expect_raises('select * from unsecure.recalculate_user_permissions(''test'', {disable_user}, 1)'
    , '33003', 'Disabled user blocked with appropriate error');
