-- ============================================================================
-- create_perm_set_permissions invalidates affected users cache (soft invalidation)
--   user holds ps (empty) from setup; perm is added to it
-- ============================================================================
do $$
declare
    __user_id bigint := pg_temp.ctx_bigint('user');
    __before  int;
begin
    perform pg_temp.seed_cache(__user_id);
    __before := pg_temp.cache_count(__user_id, true);

    perform unsecure.create_perm_set_permissions('test', 1, null, pg_temp.ctx_int('ps'), array[pg_temp.ctx_get('perm')], pg_temp.ctx_int('a'));

    perform pg_temp.expect_eq(array[__before, pg_temp.cache_count(__user_id, true)], array[1, 0], 'Perm set users cache soft-invalidated on add');
end $$;

-- ============================================================================
-- delete_perm_set_permissions invalidates affected users cache (soft invalidation)
--   user holds ps_full (perm) from setup; perm is removed from it
-- ============================================================================
do $$
declare
    __user_id bigint := pg_temp.ctx_bigint('user');
    __before  int;
begin
    perform pg_temp.seed_cache(__user_id);
    __before := pg_temp.cache_count(__user_id, true);

    perform unsecure.delete_perm_set_permissions('test', 1, null, pg_temp.ctx_int('ps_full'), array[pg_temp.ctx_get('perm')], pg_temp.ctx_int('a'));

    perform pg_temp.expect_eq(array[__before, pg_temp.cache_count(__user_id, true)], array[1, 0], 'Perm set users cache soft-invalidated on delete');
end $$;
