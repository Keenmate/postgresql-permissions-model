-- ============================================================================
-- assign_permission to group invalidates member cache (soft invalidation:
-- expiration_date = now(), so only valid rows are counted)
-- ============================================================================
do $$
declare
    __user_id       bigint := pg_temp.ctx_bigint('user');
    __before        int;
    __assignment_id bigint;
begin
    perform pg_temp.seed_cache(__user_id);
    __before := pg_temp.cache_count(__user_id, true);

    select assignment_id into __assignment_id
    from unsecure.assign_permission('test', 1, null, pg_temp.ctx_int('group'), null, null, pg_temp.ctx_get('perm'), pg_temp.ctx_int('a'));

    perform pg_temp.expect_eq(array[__before, pg_temp.cache_count(__user_id, true)], array[1, 0], 'Group member cache soft-invalidated on assign');

    delete from auth.permission_assignment where assignment_id = __assignment_id;
    delete from auth.user_permission_cache where user_id = __user_id and tenant_id = pg_temp.ctx_int('a');
end $$;

-- ============================================================================
-- unassign_permission from group invalidates member cache (soft invalidation)
-- ============================================================================
do $$
declare
    __user_id       bigint := pg_temp.ctx_bigint('user');
    __before        int;
    __assignment_id bigint;
begin
    select assignment_id into __assignment_id
    from unsecure.assign_permission('test', 1, null, pg_temp.ctx_int('group'), null, null, pg_temp.ctx_get('perm'), pg_temp.ctx_int('a'));

    perform pg_temp.seed_cache(__user_id);
    __before := pg_temp.cache_count(__user_id, true);

    perform unsecure.unassign_permission('test', 1, null, __assignment_id, pg_temp.ctx_int('a'));

    perform pg_temp.expect_eq(array[__before, pg_temp.cache_count(__user_id, true)], array[1, 0], 'Group member cache soft-invalidated on unassign');

    delete from auth.user_permission_cache where user_id = __user_id and tenant_id = pg_temp.ctx_int('a');
end $$;
