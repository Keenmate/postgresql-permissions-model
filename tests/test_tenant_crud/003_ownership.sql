-- ============================================================================
-- create_owner assigns the tenant owner
-- ============================================================================
do $$
declare
    __owner_id bigint;
begin
    select co.__owner_id
    from auth.create_owner('tenant_test', 1, 'tenant-test-owner', pg_temp.ctx_bigint('target'), null, pg_temp.ctx_int('ug_tenant')) co
    into __owner_id;

    perform pg_temp.ctx_set('owner', __owner_id);
    perform pg_temp.expect_true(__owner_id is not null, 'owner created');
end $$;

-- ============================================================================
-- owner row exists in auth.owner
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('user_id', user_id, 'tenant_id', tenant_id) from auth.owner where owner_id = pg_temp.ctx_bigint('owner'))
    , jsonb_build_object('user_id', pg_temp.ctx_bigint('target'), 'tenant_id', pg_temp.ctx_int('ug_tenant'))
    , 'owner row verified');

-- ============================================================================
-- is_owner: true for the assigned owner, false for a non-owner
-- ============================================================================
select pg_temp.expect_eq(auth.is_owner(pg_temp.ctx_bigint('target'), null, null, pg_temp.ctx_int('ug_tenant')), true
    , 'is_owner returned true');

select pg_temp.expect_eq(auth.is_owner(pg_temp.ctx_bigint('admin'), null, null, pg_temp.ctx_int('ug_tenant')), false
    , 'is_owner returned false for non-owner');

-- ============================================================================
-- create_owner journals event 11010
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('tenant', (j.keys ->> 'tenant')::int, 'action', j.data_payload ->> 'action')
     from public.journal j
     where j.event_id = 11010
       and j.created_by = 'tenant_test'
       and j.correlation_id = 'tenant-test-owner'
     order by j.created_at desc
     limit 1)
    , jsonb_build_object('tenant', pg_temp.ctx_int('ug_tenant'), 'action', 'owner_added')
    , 'create_owner journal keys and payload');

-- ============================================================================
-- delete_owner removes the ownership
-- ============================================================================
do $$
begin
    perform auth.delete_owner('tenant_test', 1, 'tenant-test-del-owner', pg_temp.ctx_bigint('target'), null, pg_temp.ctx_int('ug_tenant'));
end $$;

select pg_temp.expect_false(exists(select from auth.owner where owner_id = pg_temp.ctx_bigint('owner')), 'owner deleted');

select pg_temp.expect_eq(auth.is_owner(pg_temp.ctx_bigint('target'), null, null, pg_temp.ctx_int('ug_tenant')), false
    , 'is_owner returned false after deletion');
