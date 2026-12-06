-- ============================================================================
-- create_owner: denials (no permission, tenant B's admin)
-- ============================================================================
select pg_temp.expect_raises(
    'select auth.create_owner(''tenant_test'', {plain}, ''tenant-test-owner-deny'', {target}, null, {a})'
    , '32001', 'create_owner without tenants.assign_owner rejected');

select pg_temp.expect_raises(
    'select auth.create_owner(''tenant_test'', {admin_b}, ''tenant-test-owner-deny-b'', {target}, null, {a})'
    , '32001', 'tenant B admin cannot appoint a tenant A owner');

select pg_temp.expect_count('select from auth.owner where tenant_id = {a}', 0, 'no owner of A after the rejected calls');

-- ============================================================================
-- create_owner assigns the tenant owner
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('owner',
        (select co.__owner_id
         from auth.create_owner('tenant_test', pg_temp.ctx_bigint('owner_admin'), 'tenant-test-owner'
             , pg_temp.ctx_bigint('target'), null, pg_temp.ctx_int('a')) co));
end $$;

select pg_temp.expect_eq(
    (select jsonb_build_object('user_id', user_id, 'tenant_id', tenant_id, 'user_group_id', user_group_id)
     from auth.owner where owner_id = pg_temp.ctx_bigint('owner'))
    , jsonb_build_object('user_id', pg_temp.ctx_bigint('target'), 'tenant_id', pg_temp.ctx_int('a'), 'user_group_id', null)
    , 'owner row stored');

-- ============================================================================
-- is_owner: true for the assigned owner, false for a non-owner
-- ============================================================================
select pg_temp.expect_eq(auth.is_owner(pg_temp.ctx_bigint('target'), null, null, pg_temp.ctx_int('a')), true
    , 'is_owner returned true');

select pg_temp.expect_eq(auth.is_owner(pg_temp.ctx_bigint('admin_a'), null, null, pg_temp.ctx_int('a')), false
    , 'is_owner returned false for non-owner');

-- ============================================================================
-- create_owner journals event 11010
-- backlog B-01: username / tenant_title should be names, not ids
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('count', count(*), 'tenant', max((j.keys ->> 'tenant')::int), 'payload', jsonb_agg(j.data_payload))
     from public.journal j
     where j.event_id = 11010
       and j.created_by = 'tenant_test'
       and j.correlation_id = 'tenant-test-owner')
    , jsonb_build_object('count', 1, 'tenant', pg_temp.ctx_int('a')
        , 'payload', jsonb_build_array(jsonb_build_object('username', pg_temp.ctx_get('target')
            , 'tenant_title', pg_temp.ctx_get('a'), 'user_group_id', null, 'action', 'owner_added')))
    , 'create_owner journal keys and payload (B-01)');

-- ============================================================================
-- delete_owner: tenant B's admin is rejected, the tenant's owner admin removes the owner
-- ============================================================================
select pg_temp.expect_raises(
    'select auth.delete_owner(''tenant_test'', {admin_b}, ''tenant-test-del-owner-deny-b'', {target}, null, {a})'
    , '32001', 'tenant B admin cannot remove a tenant A owner');

select pg_temp.expect_count('select from auth.owner where owner_id = {owner}', 1, 'owner kept after the rejected delete');

select auth.delete_owner('tenant_test', pg_temp.ctx_bigint('owner_admin'), 'tenant-test-del-owner', pg_temp.ctx_bigint('target'), null, pg_temp.ctx_int('a'));

select pg_temp.expect_false(exists(select from auth.owner where owner_id = pg_temp.ctx_bigint('owner')), 'owner deleted');

select pg_temp.expect_eq(auth.is_owner(pg_temp.ctx_bigint('target'), null, null, pg_temp.ctx_int('a')), false
    , 'is_owner returned false after deletion');
