-- ============================================================================
-- Helper functions exist
-- ============================================================================
select pg_temp.expect_eq(
    (select count(*)::int
     from pg_proc
     where proname in ('invalidate_group_members_permission_cache',
                       'invalidate_perm_set_users_permission_cache',
                       'verify_owner_or_permission'))
    , 3, 'All 3 helper functions exist');

-- ============================================================================
-- Parameter mutual exclusivity in assign_permission
-- ============================================================================
select pg_temp.expect_raises('select unsecure.assign_permission(''test'', 1, null, 1, 1000, ''nonexistent'', null, 1)'
    , '22023', 'Correctly threw error when both group and user specified');

-- ============================================================================
-- Provider validation in recalculate_user_groups
-- ============================================================================
select pg_temp.expect_raises('select unsecure.recalculate_user_groups(''test'', 1, ''nonexistent_provider_xyz'')'
    , '22023', 'Correctly threw error for non-existent provider');
