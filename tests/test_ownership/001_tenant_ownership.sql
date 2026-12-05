-- ============================================================================
-- create_owner assigns tenant owner (user_group_id = null)
-- ============================================================================
select pg_temp.expect_true(
    (select o.__owner_id
     from auth.create_owner('test_own', 1, 'own-corr-1', pg_temp.ctx_bigint('user_id'), null, pg_temp.ctx_int('tenant_id')) o) is not null
    , 'tenant owner created');

-- ============================================================================
-- is_owner returns true for assigned tenant owner
-- ============================================================================
select pg_temp.expect_eq(auth.is_owner(pg_temp.ctx_bigint('user_id'), 'own-corr-2', null, pg_temp.ctx_int('tenant_id'))
    , true, 'is_owner returned true for tenant owner');

-- ============================================================================
-- has_owner returns true for tenant with owner
-- ============================================================================
select pg_temp.expect_eq(auth.has_owner(null, pg_temp.ctx_int('tenant_id')), true, 'has_owner returned true');

-- ============================================================================
-- owner row exists in auth.owner with correct data
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('user_id', o.user_id, 'tenant_id', o.tenant_id, 'user_group_id', o.user_group_id)
     from auth.owner o
     where o.user_id = pg_temp.ctx_bigint('user_id') and o.tenant_id = pg_temp.ctx_int('tenant_id') and o.user_group_id is null)
    , jsonb_build_object('user_id', pg_temp.ctx_bigint('user_id'), 'tenant_id', pg_temp.ctx_int('tenant_id'), 'user_group_id', null)
    , 'owner row verified');

-- ============================================================================
-- create_owner journals event 11010
-- ============================================================================
select pg_temp.expect_eq(
    (select j.data_payload ->> 'action'
     from public.journal j
     where j.event_id = 11010 and j.created_by = 'test_own' and j.correlation_id = 'own-corr-1'
     order by j.created_at desc
     limit 1)
    , 'owner_added', 'journal entry found with action=owner_added');

-- ============================================================================
-- delete_owner with null group_id removes tenant owner
-- ============================================================================
select auth.delete_owner('test_own', 1, 'own-corr-del-null', pg_temp.ctx_bigint('user_id'), null, pg_temp.ctx_int('tenant_id'));

select pg_temp.expect_count(
    'select from auth.owner where user_id = {user_id} and tenant_id = {tenant_id} and user_group_id is null'
    , 0, 'tenant owner removed via delete_owner');

-- ============================================================================
-- is_owner returns false after owner removed
-- ============================================================================
select pg_temp.expect_eq(auth.is_owner(pg_temp.ctx_bigint('user_id'), 'own-corr-3', null, pg_temp.ctx_int('tenant_id'))
    , false, 'is_owner returned false after removal');

-- ============================================================================
-- has_owner returns false for tenant without owners
-- ============================================================================
select pg_temp.expect_eq(auth.has_owner(null, pg_temp.ctx_int('tenant_id')), false, 'has_owner returned false');
