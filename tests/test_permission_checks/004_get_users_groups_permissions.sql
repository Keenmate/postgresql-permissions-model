-- ============================================================================
-- get_users_groups_and_permissions - full resolution by tenant A's resolver
-- ============================================================================
select pg_temp.expect_eq(
    (select string_agg(format('%s|%s|%s', r.__tenant_id = pg_temp.ctx_int('a'), r.__groups, r.__permissions), ';')
     from auth.get_users_groups_and_permissions('pchk_test', pg_temp.ctx_bigint('resolver'), 'pchk-corr-013'
         , pg_temp.ctx_bigint('user1'), pg_temp.ctx_int('a')) r)
    , 't|{fx_pchk_group}|{fx_perm_a,fx_perm_b}', 'user1 resolves to tenant A, its group and both permissions');

select pg_temp.expect_count('select from auth.get_users_groups_and_permissions(''pchk_test'', {resolver}, ''pchk-corr-014'', {user2}, {a})'
    , 0, 'User without assignments resolves to no tenant');

-- ============================================================================
-- denials
-- ============================================================================
select pg_temp.expect_raises('select * from auth.get_users_groups_and_permissions(''pchk_test'', {user2}, ''pchk-corr-015'', {user1}, {a})'
    , '32001', 'User without permission cannot resolve another user');

select pg_temp.expect_raises('select * from auth.get_users_groups_and_permissions(''pchk_test'', {resolver_b}, ''pchk-corr-015'', {user1}, {a})'
    , '32001', 'Tenant-B resolver cannot resolve in tenant A');

-- backlog B-09: a tenant-B caller should see nothing of user1's tenant-A groups and permissions
-- (no row, or an error). The function checks the permission in _tenant_id but then calls
-- unsecure.recalculate_user_permissions(..., null), which returns every tenant of the target.
select pg_temp.expect_eq(
    (select string_agg(format('%s|%s', r.__tenant_id = pg_temp.ctx_int('a'), r.__permissions), ';')
     from auth.get_users_groups_and_permissions('pchk_test', pg_temp.ctx_bigint('resolver_b'), 'pchk-corr-016'
         , pg_temp.ctx_bigint('user1'), pg_temp.ctx_int('b')) r)
    , 't|{fx_perm_a,fx_perm_b}', 'Tenant-B resolver reads user1''s tenant-A permissions (current behaviour, see backlog)');
