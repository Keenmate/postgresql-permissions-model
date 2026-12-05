-- ============================================================================
-- create_owner assigns group owner
-- ============================================================================
select pg_temp.expect_true(
    (select o.__owner_id
     from auth.create_owner('test_own', 1, 'own-corr-4', pg_temp.ctx_bigint('user_id'), pg_temp.ctx_int('group_id'), pg_temp.ctx_int('tenant_id')) o) is not null
    , 'group owner created');

-- ============================================================================
-- is_owner returns true for group owner
-- ============================================================================
select pg_temp.expect_eq(auth.is_owner(pg_temp.ctx_bigint('user_id'), 'own-corr-5', pg_temp.ctx_int('group_id'), pg_temp.ctx_int('tenant_id'))
    , true, 'is_owner returned true for group owner');

-- ============================================================================
-- a group owner is NOT a tenant-wide owner (null group_id = tenant-wide only)
-- The user owns only a group here. A null group asks "tenant-wide owner?", which
-- auth.has_permissions treats as "passes every check" - it must be false.
-- ============================================================================
select pg_temp.expect_eq(auth.is_owner(pg_temp.ctx_bigint('user_id'), 'own-corr-6', null, pg_temp.ctx_int('tenant_id'))
    , false, 'is_owner with null group_id returns false for a group-only owner');

-- ============================================================================
-- has_owner returns true for group with owner
-- ============================================================================
select pg_temp.expect_eq(auth.has_owner(pg_temp.ctx_int('group_id'), pg_temp.ctx_int('tenant_id'))
    , true, 'has_owner returned true for group');

-- ============================================================================
-- create_owner journals event 11010 for group owner
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('action', j.data_payload ->> 'action', 'user_group_id', (j.data_payload ->> 'user_group_id')::int)
     from public.journal j
     where j.event_id = 11010 and j.created_by = 'test_own' and j.correlation_id = 'own-corr-4'
     order by j.created_at desc
     limit 1)
    , jsonb_build_object('action', 'owner_added', 'user_group_id', pg_temp.ctx_int('group_id'))
    , 'journal entry found with action=owner_added and group_id');

-- ============================================================================
-- delete_owner removes group owner and journals event 11011
-- ============================================================================
select auth.delete_owner('test_own', 1, 'own-corr-7', pg_temp.ctx_bigint('user_id'), pg_temp.ctx_int('group_id'), pg_temp.ctx_int('tenant_id'));

select pg_temp.expect_eq(
    jsonb_build_object(
        'is_owner', auth.is_owner(pg_temp.ctx_bigint('user_id'), 'own-corr-8', pg_temp.ctx_int('group_id'), pg_temp.ctx_int('tenant_id')),
        'journaled', exists(select from public.journal j
                            where j.event_id = 11011 and j.created_by = 'test_own' and j.correlation_id = 'own-corr-7'))
    , jsonb_build_object('is_owner', false, 'journaled', true)
    , 'group owner removed and journal entry found');

-- ============================================================================
-- has_owner returns false after group owner removed
-- ============================================================================
select pg_temp.expect_eq(auth.has_owner(pg_temp.ctx_int('group_id'), pg_temp.ctx_int('tenant_id'))
    , false, 'has_owner returned false for group without owners');
