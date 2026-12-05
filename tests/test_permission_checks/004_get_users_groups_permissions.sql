-- ============================================================================
-- get_users_groups_and_permissions — full permission resolution (as system user 1)
-- ============================================================================
do $$
declare
    __tenant_id   int;
    __permissions text[];
begin
    perform unsecure.clear_permission_cache('pchk_test', pg_temp.ctx_bigint('user1'), 1);

    select r.__tenant_id, r.__permissions into __tenant_id, __permissions
    from auth.get_users_groups_and_permissions('pchk_test', 1, 'pchk-corr-013', pg_temp.ctx_bigint('user1'), 1) r;

    perform pg_temp.expect_eq(
        format('tenant=%s perm_a=%s perm_b=%s', __tenant_id is not null
            , 'pchk_test_perm_a' = any (__permissions), 'pchk_test_perm_b' = any (__permissions))
        , 'tenant=t perm_a=t perm_b=t'
        , 'Permissions resolved correctly, perms contain pchk_test_perm_a and pchk_test_perm_b');
end $$;

-- ============================================================================
-- get_users_groups_and_permissions — user without assignments (as system user 1)
-- ============================================================================
do $$
declare
    __permissions text[];
begin
    perform unsecure.clear_permission_cache('pchk_test', pg_temp.ctx_bigint('user2'), 1);

    select r.__permissions into __permissions
    from auth.get_users_groups_and_permissions('pchk_test', 1, 'pchk-corr-014', pg_temp.ctx_bigint('user2'), 1) r;

    perform pg_temp.expect_false('pchk_test_perm_a' = any (coalesce(__permissions, array[]::text[]))
        , 'User without assignments does not have test permission');
end $$;
