-- ============================================================================
-- get_users_groups_and_permissions - full resolution by tenant A's resolver
-- ============================================================================
select pg_temp.expect_eq(
    (select string_agg(format('%s|%s|%s', r.__tenant_id = pg_temp.ctx_int('a'), r.__groups, r.__permissions), ';')
     from auth.get_users_groups_and_permissions('pchk_test', pg_temp.ctx_bigint('resolver'), 'pchk-corr-013'
         , pg_temp.ctx_bigint('user1'), pg_temp.ctx_int('a')) r)
    , 't|{fx_pchk_group}|{fx_perm_a,fx_perm_b}', 'user1 resolves to tenant A, its group and both permissions');

select pg_temp.expect_raises('select from auth.get_users_groups_and_permissions(''pchk_test'', {resolver}, ''pchk-corr-014'', {user2}, {a})'
    , '33001', 'a user who is no member of tenant A is not found there');

-- ============================================================================
-- denials
-- ============================================================================
select pg_temp.expect_raises('select * from auth.get_users_groups_and_permissions(''pchk_test'', {user2}, ''pchk-corr-015'', {user1}, {a})'
    , '32001', 'User without permission cannot resolve another user');

select pg_temp.expect_raises('select * from auth.get_users_groups_and_permissions(''pchk_test'', {resolver_b}, ''pchk-corr-015'', {user1}, {a})'
    , '32001', 'Tenant-B resolver cannot resolve in tenant A');

-- outside tenant 1 only a member of the caller's tenant, and only that tenant's part (B-09, v2.27)
select pg_temp.expect_raises('select * from auth.get_users_groups_and_permissions(''pchk_test'', {resolver_b}, ''pchk-corr-016'', {user1}, {b})'
    , '33001', 'Tenant-B resolver does not find user1, a member of tenant A only');

-- once user1 is also a member of B, the resolver of B sees only B's part
select pg_temp.grant_user(pg_temp.ctx_bigint('user1'), pg_temp.ctx_int('b'), null, pg_temp.ctx_get('perm_a'));

select pg_temp.expect_eq(
    (select string_agg(format('%s|%s', r.__tenant_id = pg_temp.ctx_int('b'), r.__permissions), ';')
     from auth.get_users_groups_and_permissions('pchk_test', pg_temp.ctx_bigint('resolver_b'), 'pchk-corr-017'
         , pg_temp.ctx_bigint('user1'), pg_temp.ctx_int('b')) r)
    , 't|{fx_perm_a}', 'Tenant-B resolver sees only user1''s tenant-B permissions');
