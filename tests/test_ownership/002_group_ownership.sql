-- ============================================================================
-- create_owner (group): a caller without tenants.assign_group_owner is rejected
-- ============================================================================
select pg_temp.expect_raises(
    'select auth.create_owner(''test_own'', {plain}, ''own-corr-g-deny'', {user_id}, {g}, {a})'
    , '32001', 'group owner without tenants.assign_group_owner rejected');

-- ============================================================================
-- create_owner (group): tenant B's admin passes its own tenant with A's group id
--   -> the group is not found in B (33011), nothing created
-- ============================================================================
select pg_temp.expect_raises(
    'select auth.create_owner(''test_own'', {admin_b}, ''own-corr-g-deny-b'', {user_id}, {g}, {b})'
    , '33011', 'tenant B admin cannot appoint an owner of tenant A''s group');

select pg_temp.expect_count('select from auth.owner where user_group_id = {g}', 0, 'no group owner after the rejected calls');

-- ============================================================================
-- create_owner assigns the group owner
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('group_owner_id',
        (select o.__owner_id
         from auth.create_owner('test_own', pg_temp.ctx_bigint('own_admin'), 'own-corr-4'
             , pg_temp.ctx_bigint('user_id'), pg_temp.ctx_int('g'), pg_temp.ctx_int('a')) o));
end $$;

select pg_temp.expect_eq(
    (select jsonb_build_object('user_id', o.user_id, 'tenant_id', o.tenant_id, 'user_group_id', o.user_group_id)
     from auth.owner o
     where o.owner_id = pg_temp.ctx_bigint('group_owner_id'))
    , jsonb_build_object('user_id', pg_temp.ctx_bigint('user_id'), 'tenant_id', pg_temp.ctx_int('a'), 'user_group_id', pg_temp.ctx_int('g'))
    , 'group owner row stored');

select pg_temp.expect_eq(auth.is_owner(pg_temp.ctx_bigint('user_id'), 'own-corr-5', pg_temp.ctx_int('g'), pg_temp.ctx_int('a'))
    , true, 'is_owner returned true for group owner');

-- ============================================================================
-- a group owner is NOT a tenant-wide owner (null group_id = tenant-wide only)
-- The user owns only a group here. A null group asks "tenant-wide owner?", which
-- auth.has_permissions treats as "passes every check" - it must be false.
-- ============================================================================
select pg_temp.expect_eq(auth.is_owner(pg_temp.ctx_bigint('user_id'), 'own-corr-6', null, pg_temp.ctx_int('a'))
    , false, 'is_owner with null group_id returns false for a group-only owner');

select pg_temp.expect_eq(auth.has_owner(pg_temp.ctx_int('g'), pg_temp.ctx_int('a'))
    , true, 'has_owner returned true for group');

-- ============================================================================
-- create_owner journals event 11010 for the group owner
-- backlog B-01: username / tenant_title carry ids instead of names
-- ============================================================================
select pg_temp.known_issue('B-01', $q$
select pg_temp.expect_eq(
    (select jsonb_build_object('count', count(*), 'tenant_id', max(j.tenant_id), 'payload', jsonb_agg(j.data_payload))
     from public.journal j
     where j.event_id = 11010 and j.created_by = 'test_own' and j.correlation_id = 'own-corr-4')
    , jsonb_build_object('count', 1, 'tenant_id', pg_temp.ctx_int('a')
        , 'payload', jsonb_build_array(jsonb_build_object('username', (select u.username from auth.user_info u where u.user_id = pg_temp.ctx_bigint('user_id'))
            , 'tenant_title', (select t.title from auth.tenant t where t.tenant_id = pg_temp.ctx_int('a')), 'user_group_id', pg_temp.ctx_int('g'), 'action', 'owner_added')))
    , 'group owner journal carries the user name and tenant title')
$q$, 'group owner journal carries the user name and tenant title');

-- ============================================================================
-- delete_owner (group): a caller without the permission and tenant B's admin are rejected
-- ============================================================================
select pg_temp.expect_raises(
    'select auth.delete_owner(''test_own'', {plain}, ''own-corr-g-del-deny'', {user_id}, {g}, {a})'
    , '32001', 'group owner removal without tenants.assign_group_owner rejected');

select pg_temp.expect_raises(
    'select auth.delete_owner(''test_own'', {admin_b}, ''own-corr-g-del-deny-b'', {user_id}, {g}, {b})'
    , '33011', 'tenant B admin cannot remove the owner of tenant A''s group');

select pg_temp.expect_count('select from auth.owner where owner_id = {group_owner_id}', 1
    , 'group owner kept after the rejected deletes');

-- ============================================================================
-- delete_owner removes the group owner and journals event 11011
-- ============================================================================
select auth.delete_owner('test_own', pg_temp.ctx_bigint('own_admin'), 'own-corr-7', pg_temp.ctx_bigint('user_id'), pg_temp.ctx_int('g'), pg_temp.ctx_int('a'));

select pg_temp.expect_eq(auth.is_owner(pg_temp.ctx_bigint('user_id'), 'own-corr-8', pg_temp.ctx_int('g'), pg_temp.ctx_int('a'))
    , false, 'group owner removed');

select pg_temp.expect_eq(
    (select jsonb_build_object('count', count(*), 'payload', jsonb_agg(j.data_payload))
     from public.journal j
     where j.event_id = 11011 and j.created_by = 'test_own' and j.correlation_id = 'own-corr-7')
    , jsonb_build_object('count', 1
        , 'payload', jsonb_build_array(jsonb_build_object('username', pg_temp.ctx_get('user_id')
            , 'tenant_title', pg_temp.ctx_get('a'), 'user_group_id', pg_temp.ctx_int('g'), 'action', 'owner_removed')))
    , 'group owner removal journaled');

select pg_temp.expect_eq(auth.has_owner(pg_temp.ctx_int('g'), pg_temp.ctx_int('a'))
    , false, 'has_owner returned false for group without owners');
