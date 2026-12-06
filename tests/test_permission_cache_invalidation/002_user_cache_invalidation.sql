-- ============================================================================
-- clear_permission_cache function
-- ============================================================================
do $$
declare
    __user_id bigint := pg_temp.ctx_bigint('user');
    __before  int;
begin
    perform pg_temp.seed_cache(__user_id);
    __before := pg_temp.cache_count(__user_id, false);

    perform unsecure.clear_permission_cache('test', __user_id, pg_temp.ctx_int('a'));

    perform pg_temp.expect_eq(array[__before, pg_temp.cache_count(__user_id, false)], array[1, 0], 'Cache cleared');
end $$;

-- ============================================================================
-- assign_permission invalidates user cache
-- ============================================================================
do $$
declare
    __user_id       bigint := pg_temp.ctx_bigint('user');
    __before        int;
    __assignment_id bigint;
begin
    perform pg_temp.seed_cache(__user_id);
    __before := pg_temp.cache_count(__user_id, false);

    select assignment_id into __assignment_id
    from unsecure.assign_permission('test', 1, null, null, __user_id, null, pg_temp.ctx_get('perm'), pg_temp.ctx_int('a'));

    perform pg_temp.expect_eq(array[__before, pg_temp.cache_count(__user_id, false)], array[1, 0], 'User cache invalidated on assign');

    delete from auth.permission_assignment where assignment_id = __assignment_id;
end $$;

-- ============================================================================
-- unassign_permission invalidates user cache
-- ============================================================================
do $$
declare
    __user_id       bigint := pg_temp.ctx_bigint('user');
    __before        int;
    __assignment_id bigint;
begin
    select assignment_id into __assignment_id
    from unsecure.assign_permission('test', 1, null, null, __user_id, null, pg_temp.ctx_get('perm'), pg_temp.ctx_int('a'));

    perform pg_temp.seed_cache(__user_id);
    __before := pg_temp.cache_count(__user_id, false);

    perform unsecure.unassign_permission('test', 1, null, __assignment_id, pg_temp.ctx_int('a'));

    perform pg_temp.expect_eq(array[__before, pg_temp.cache_count(__user_id, false)], array[1, 0], 'User cache invalidated on unassign');
end $$;
