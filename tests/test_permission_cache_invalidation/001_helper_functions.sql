-- ============================================================================
-- Helper functions exist (schema and signature)
-- ============================================================================
select pg_temp.expect_eq(
    (select count(*)::int
     from unnest(array['unsecure.invalidate_group_members_permission_cache(text, integer, integer)',
                       'unsecure.invalidate_perm_set_users_permission_cache(text, integer, integer)',
                       'unsecure.verify_owner_or_permission(bigint, text, integer, integer)']) f
     where to_regprocedure(f) is not null)
    , 3, 'All 3 helper functions exist');

-- ============================================================================
-- Parameter mutual exclusivity in assign_permission
-- ============================================================================
select pg_temp.expect_raises('select unsecure.assign_permission(''test'', 1, null, {group}, {user}, ''ps'', null, {a})'
    , '22023', 'Correctly threw error when both group and user specified');

-- ============================================================================
-- Provider validation in recalculate_user_groups
-- ============================================================================
select pg_temp.expect_raises('select unsecure.recalculate_user_groups(''test'', {user}, ''nonexistent_provider_xyz'')'
    , '22023', 'Correctly threw error for non-existent provider');
