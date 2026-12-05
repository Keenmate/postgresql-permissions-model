-- ============================================================================
-- has_permission — system user always passes
-- ============================================================================
select pg_temp.expect_true(auth.has_permission(1, 'pchk-corr-001', 'pchk_test_perm_a', 1, false)
    , 'System user passed permission check');

-- ============================================================================
-- has_permission — user with permission via perm_set
-- ============================================================================
do $$
begin
    perform unsecure.clear_permission_cache('pchk_test', pg_temp.ctx_bigint('user1'), 1);
    perform pg_temp.expect_true(auth.has_permission(pg_temp.ctx_bigint('user1'), 'pchk-corr-002', 'pchk_test_perm_a', 1, false)
        , 'User with perm_set assignment passed permission check');
end $$;

-- ============================================================================
-- has_permission — user without permission, _throw_err := false
-- ============================================================================
do $$
begin
    perform unsecure.clear_permission_cache('pchk_test', pg_temp.ctx_bigint('user2'), 1);
    perform pg_temp.expect_false(auth.has_permission(pg_temp.ctx_bigint('user2'), 'pchk-corr-003', 'pchk_test_perm_a', 1, false)
        , 'User without permission returned false (no exception)');
end $$;

-- ============================================================================
-- has_permission — user without permission, _throw_err := true
-- ============================================================================
do $$
begin
    perform unsecure.clear_permission_cache('pchk_test', pg_temp.ctx_bigint('user2'), 1);
    perform pg_temp.expect_raises('select auth.has_permission({user2}, ''pchk-corr-004'', ''pchk_test_perm_a'', 1, true)'
        , '32001', 'Permission denied exception thrown correctly');
end $$;

-- ============================================================================
-- has_permissions — all permissions present
-- ============================================================================
do $$
begin
    perform unsecure.clear_permission_cache('pchk_test', pg_temp.ctx_bigint('user1'), 1);
    perform pg_temp.expect_true(auth.has_permissions(pg_temp.ctx_bigint('user1'), 'pchk-corr-005'
        , array['pchk_test_perm_a', 'pchk_test_perm_b'], 1, false), 'User with both permissions passed multi-check');
end $$;

-- ============================================================================
-- has_permissions — one permission missing, _throw_err := false
-- ============================================================================
do $$
begin
    perform unsecure.clear_permission_cache('pchk_test', pg_temp.ctx_bigint('user2'), 1);
    perform pg_temp.expect_false(auth.has_permissions(pg_temp.ctx_bigint('user2'), 'pchk-corr-006'
        , array['pchk_test_perm_a', 'pchk_test_perm_b'], 1, false), 'User missing permissions returned false');
end $$;

-- ============================================================================
-- has_permissions — one permission missing, _throw_err := true
-- ============================================================================
do $$
begin
    perform unsecure.clear_permission_cache('pchk_test', pg_temp.ctx_bigint('user2'), 1);
    perform pg_temp.expect_raises('select auth.has_permissions({user2}, ''pchk-corr-007'', array[''pchk_test_perm_a'', ''pchk_test_perm_b''], 1, true)'
        , '32001', 'Permission denied exception thrown for multi-check');
end $$;
