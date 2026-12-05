-- ============================================================================
-- create_perm_set_permissions invalidates affected users cache (soft invalidation)
-- ============================================================================
do $$
declare
    __user_id bigint := pg_temp.ctx_bigint('user');
    __before  int;
begin
    insert into auth.permission_assignment (created_by, tenant_id, user_id, perm_set_id)
    values ('test', 1, __user_id, pg_temp.ctx_int('perm_set'))
    on conflict do nothing;

    perform pg_temp.seed_cache(__user_id);
    __before := pg_temp.cache_count(__user_id, true);

    perform unsecure.create_perm_set_permissions('test', 1, null, pg_temp.ctx_int('perm_set'), array['cache_test_perm'], 1);

    perform pg_temp.expect_eq(array[__before, pg_temp.cache_count(__user_id, true)], array[1, 0], 'Perm set users cache soft-invalidated on add');
end $$;

-- ============================================================================
-- delete_perm_set_permissions invalidates affected users cache (soft invalidation)
-- ============================================================================
do $$
declare
    __user_id bigint := pg_temp.ctx_bigint('user');
    __before  int;
begin
    perform pg_temp.seed_cache(__user_id);
    __before := pg_temp.cache_count(__user_id, true);

    perform unsecure.delete_perm_set_permissions('test', 1, null, pg_temp.ctx_int('perm_set'), array['cache_test_perm'], 1);

    perform pg_temp.expect_eq(array[__before, pg_temp.cache_count(__user_id, true)], array[1, 0], 'Perm set users cache soft-invalidated on delete');

    delete from auth.user_permission_cache where user_id = __user_id and tenant_id = 1;
end $$;
