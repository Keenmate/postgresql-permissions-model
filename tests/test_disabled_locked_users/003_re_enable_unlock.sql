-- ============================================================================
-- Re-enabled user can recalculate permissions
-- ============================================================================
select from auth.enable_user('test', 1, null, pg_temp.ctx_bigint('disable_user'));

select pg_temp.expect_ok('select * from unsecure.recalculate_user_permissions(''test'', {disable_user}, 1)'
    , 'Re-enabled user can recalculate permissions');

-- ============================================================================
-- Unlocked user can recalculate permissions
-- ============================================================================
select from auth.unlock_user('test', 1, null, pg_temp.ctx_bigint('lock_user'));

select pg_temp.expect_ok('select * from unsecure.recalculate_user_permissions(''test'', {lock_user}, 1)'
    , 'Unlocked user can recalculate permissions');

-- ============================================================================
-- Non-existent user throws error 33001
-- ============================================================================
select pg_temp.expect_raises('select * from unsecure.recalculate_user_permissions(''test'', 999999, 1)'
    , '33001', 'Non-existent user throws appropriate error');
