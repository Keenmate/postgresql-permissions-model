-- ============================================================================
-- create_owner: a caller without tenants.assign_owner is rejected
-- ============================================================================
select pg_temp.expect_raises(
    'select auth.create_owner(''test_own'', {plain}, ''own-corr-deny'', {user_id}, null, {a})'
    , '32001', 'create_owner without tenants.assign_owner rejected');

-- ============================================================================
-- create_owner: tenant B's admin (owner set in B) cannot appoint an owner of A
-- ============================================================================
select pg_temp.expect_raises(
    'select auth.create_owner(''test_own'', {admin_b}, ''own-corr-deny-b'', {user_id}, null, {a})'
    , '32001', 'tenant B admin cannot appoint a tenant A owner');

select pg_temp.expect_eq(auth.has_owner(null, pg_temp.ctx_int('a')), false, 'no tenant A owner after the rejected calls');

-- ============================================================================
-- create_owner assigns the tenant owner (user_group_id = null)
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('owner_id',
        (select o.__owner_id
         from auth.create_owner('test_own', pg_temp.ctx_bigint('own_admin'), 'own-corr-1'
             , pg_temp.ctx_bigint('user_id'), null, pg_temp.ctx_int('a')) o));
end $$;

select pg_temp.expect_eq(
    (select jsonb_build_object('user_id', o.user_id, 'tenant_id', o.tenant_id, 'user_group_id', o.user_group_id
                             , 'created_by', o.created_by)
     from auth.owner o
     where o.owner_id = pg_temp.ctx_bigint('owner_id'))
    , jsonb_build_object('user_id', pg_temp.ctx_bigint('user_id'), 'tenant_id', pg_temp.ctx_int('a'), 'user_group_id', null
                       , 'created_by', 'test_own')
    , 'tenant owner row stored');

select pg_temp.expect_eq(auth.is_owner(pg_temp.ctx_bigint('user_id'), 'own-corr-2', null, pg_temp.ctx_int('a'))
    , true, 'is_owner returned true for tenant owner');

select pg_temp.expect_eq(auth.has_owner(null, pg_temp.ctx_int('a')), true, 'has_owner returned true');

select pg_temp.expect_eq(auth.has_owner(null, pg_temp.ctx_int('b')), false, 'has_owner false for tenant B');

-- ============================================================================
-- create_owner journals event 11010
-- backlog B-01: username and tenant_title carry the user id and tenant id instead of the names
-- (also: owner changes have no event of their own, they reuse 11010)
-- ============================================================================
select pg_temp.known_issue('B-01', $q$
select pg_temp.expect_eq(
    (select jsonb_build_object('count', count(*), 'tenant_id', max(j.tenant_id), 'user_id', max(j.user_id)
                             , 'keys', jsonb_agg(j.keys), 'payload', jsonb_agg(j.data_payload))
     from public.journal j
     where j.event_id = 11010 and j.created_by = 'test_own' and j.correlation_id = 'own-corr-1')
    , jsonb_build_object('count', 1, 'tenant_id', pg_temp.ctx_int('a'), 'user_id', pg_temp.ctx_bigint('own_admin')
        , 'keys', jsonb_build_array(jsonb_build_object('tenant', pg_temp.ctx_int('a')))
        , 'payload', jsonb_build_array(jsonb_build_object(
              'username', (select u.username from auth.user_info u where u.user_id = pg_temp.ctx_bigint('user_id'))
            , 'tenant_title', (select t.title from auth.tenant t where t.tenant_id = pg_temp.ctx_int('a'))
            , 'user_group_id', null, 'action', 'owner_added')))
    , 'create_owner journal carries the user name and tenant title')
$q$, 'create_owner journal carries the user name and tenant title');

-- ============================================================================
-- delete_owner: a caller without tenants.assign_owner and tenant B's admin are rejected
-- ============================================================================
select pg_temp.expect_raises(
    'select auth.delete_owner(''test_own'', {plain}, ''own-corr-del-deny'', {user_id}, null, {a})'
    , '32001', 'delete_owner without tenants.assign_owner rejected');

select pg_temp.expect_raises(
    'select auth.delete_owner(''test_own'', {admin_b}, ''own-corr-del-deny-b'', {user_id}, null, {a})'
    , '32001', 'tenant B admin cannot remove a tenant A owner');

select pg_temp.expect_count('select from auth.owner where owner_id = {owner_id}', 1, 'owner kept after the rejected deletes');

-- ============================================================================
-- delete_owner with null group_id removes the tenant owner
-- ============================================================================
select auth.delete_owner('test_own', pg_temp.ctx_bigint('own_admin'), 'own-corr-del-null', pg_temp.ctx_bigint('user_id'), null, pg_temp.ctx_int('a'));

select pg_temp.expect_count(
    'select from auth.owner where user_id = {user_id} and tenant_id = {a} and user_group_id is null'
    , 0, 'tenant owner removed via delete_owner');

select pg_temp.expect_eq(auth.is_owner(pg_temp.ctx_bigint('user_id'), 'own-corr-3', null, pg_temp.ctx_int('a'))
    , false, 'is_owner returned false after removal');

select pg_temp.expect_eq(auth.has_owner(null, pg_temp.ctx_int('a')), false, 'has_owner returned false');

-- backlog B-01: same ids in the name fields for the removal (11011)
select pg_temp.known_issue('B-01', $q$
select pg_temp.expect_eq(
    (select jsonb_build_object('count', count(*), 'user_id', max(j.user_id), 'payload', jsonb_agg(j.data_payload))
     from public.journal j
     where j.event_id = 11011 and j.created_by = 'test_own' and j.correlation_id = 'own-corr-del-null')
    , jsonb_build_object('count', 1, 'user_id', pg_temp.ctx_bigint('own_admin')
        , 'payload', jsonb_build_array(jsonb_build_object('username', (select u.username from auth.user_info u where u.user_id = pg_temp.ctx_bigint('user_id'))
            , 'tenant_title', (select t.title from auth.tenant t where t.tenant_id = pg_temp.ctx_int('a')), 'user_group_id', null, 'action', 'owner_removed')))
    , 'delete_owner journal carries the user name and tenant title')
$q$, 'delete_owner journal carries the user name and tenant title');
