-- ============================================================================
-- has_permission - user 1 passes straight away (tests the user-1 shortcut on purpose:
-- user 1 holds nothing in tenant A, yet passes)
-- ============================================================================
select pg_temp.expect_true(auth.has_permission(1, 'pchk-corr-001', pg_temp.ctx_get('perm_a'), pg_temp.ctx_int('a'), false)
    , 'System user passed permission check');

-- ============================================================================
-- has_permission - user1 holds perm_a (perm set) and perm_b (group) in tenant A
-- ============================================================================
select pg_temp.expect_true(auth.has_permission(pg_temp.ctx_bigint('user1'), 'pchk-corr-002', pg_temp.ctx_get('perm_a'), pg_temp.ctx_int('a'), false)
    , 'User with perm_set assignment passed permission check');

select pg_temp.expect_true(auth.has_permission(pg_temp.ctx_bigint('user1'), 'pchk-corr-002', pg_temp.ctx_get('perm_b'), pg_temp.ctx_int('a'), false)
    , 'User with the permission through a group passed permission check');

select pg_temp.expect_false(auth.has_permission(pg_temp.ctx_bigint('user1'), 'pchk-corr-002', pg_temp.ctx_get('perm_a'), pg_temp.ctx_int('b'), false)
    , 'User holding perm_a in tenant A does not hold it in tenant B');

-- ============================================================================
-- has_permission - user without permission
-- ============================================================================
select pg_temp.expect_false(auth.has_permission(pg_temp.ctx_bigint('user2'), 'pchk-corr-003', pg_temp.ctx_get('perm_a'), pg_temp.ctx_int('a'), false)
    , 'User without permission returned false (no exception)');

select pg_temp.expect_raises('select auth.has_permission({user2}, ''pchk-corr-004'', ''{perm_a}'', {a}, true)'
    , '32001', 'Permission denied exception thrown correctly');

-- ============================================================================
-- has_permissions
-- ============================================================================
select pg_temp.expect_true(auth.has_permissions(pg_temp.ctx_bigint('user1'), 'pchk-corr-005'
    , array[pg_temp.ctx_get('perm_a'), pg_temp.ctx_get('perm_b')], pg_temp.ctx_int('a'), false), 'User with both permissions passed multi-check');

select pg_temp.expect_false(auth.has_permissions(pg_temp.ctx_bigint('user2'), 'pchk-corr-006'
    , array[pg_temp.ctx_get('perm_a'), pg_temp.ctx_get('perm_b')], pg_temp.ctx_int('a'), false), 'User missing permissions returned false');

select pg_temp.expect_raises('select auth.has_permissions({user2}, ''pchk-corr-007'', array[''{perm_a}'', ''{perm_b}''], {a}, true)'
    , '32001', 'Permission denied exception thrown for multi-check');
