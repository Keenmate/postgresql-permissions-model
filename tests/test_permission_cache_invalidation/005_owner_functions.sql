-- ============================================================================
-- Owner functions: create_owner (as user 1)
-- ============================================================================
do $$
declare
    __owner_id bigint;
begin
    select co.__owner_id into __owner_id
    from auth.create_owner('test', 1, null, pg_temp.ctx_bigint('user'), pg_temp.ctx_int('group'), 1) co;
    perform pg_temp.ctx_set('owner_id', __owner_id);

    perform pg_temp.expect_true(__owner_id is not null and exists (select 1 from auth.owner where owner_id = __owner_id), 'create_owner worked');
end $$;

-- ============================================================================
-- Owner functions: delete_owner (as user 1)
-- ============================================================================
do $$
begin
    perform auth.delete_owner('test', 1, null, pg_temp.ctx_bigint('user'), pg_temp.ctx_int('group'), 1);

    perform pg_temp.expect_false(exists (select 1 from auth.owner where owner_id = pg_temp.ctx_bigint('owner_id')), 'delete_owner worked (owner removed)');
end $$;
