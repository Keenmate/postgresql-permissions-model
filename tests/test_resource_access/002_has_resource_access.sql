-- ============================================================================
-- Direct user grant - has_resource_access returns true
-- ============================================================================
select from auth.assign_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-corr-hra-1', 'document', '{"id": 500}'::jsonb
    , _target_user_id := pg_temp.ctx_bigint('user_2'), _access_flags := array ['read']);

select pg_temp.expect_true(
    auth.has_resource_access(pg_temp.ctx_bigint('user_2'), 'test-corr-hra-1', 'document', '{"id": 500}'::jsonb, 'read', 1, false)
    , 'User has direct read access');

-- ============================================================================
-- No grant - has_resource_access returns false (no throw)
-- ============================================================================
select pg_temp.expect_false(
    auth.has_resource_access(pg_temp.ctx_bigint('user_3'), 'test-corr-hra-2', 'document', '{"id": 500}'::jsonb, 'read', 1, false)
    , 'No access returns false');

-- ============================================================================
-- No grant - has_resource_access throws error (default)
-- ============================================================================
select pg_temp.expect_raises(
    'select auth.has_resource_access({user_3}, ''test-corr-hra-3'', ''document'', ''{"id": 500}''::jsonb, ''read'', 1, true)'
    , '35001', 'Correct exception thrown: has no access to resource');

-- ============================================================================
-- Group grant - user inherits access via group membership (user_2 is in editors)
-- ============================================================================
select from auth.assign_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-corr-hra-4', 'document', '{"id": 600}'::jsonb
    , _user_group_id := pg_temp.ctx_int('group_1'), _access_flags := array ['read']);

select pg_temp.expect_true(
    auth.has_resource_access(pg_temp.ctx_bigint('user_2'), 'test-corr-hra-4', 'document', '{"id": 600}'::jsonb, 'read', 1, false)
    , 'User inherits read access from group');

-- ============================================================================
-- System user (id=1) bypasses all checks (no grants on document 999)
--   user 1 on purpose: this case tests the user-1 shortcut
-- ============================================================================
select pg_temp.expect_true(
    auth.has_resource_access(1, 'test-corr-hra-5', 'document', '{"id": 999}'::jsonb, 'read', 1, false)
    , 'System user bypasses resource access checks');

-- ============================================================================
-- Tenant owner bypasses all checks (no grants on document 888)
-- ============================================================================
insert into auth.owner (created_by, tenant_id, user_id)
values ('test', 1, pg_temp.ctx_bigint('user_1'));

select pg_temp.expect_true(
    auth.has_resource_access(pg_temp.ctx_bigint('user_1'), 'test-corr-hra-6', 'document', '{"id": 888}'::jsonb, 'delete', 1, false)
    , 'Tenant owner bypasses resource access checks');

delete from auth.owner where user_id = pg_temp.ctx_bigint('user_1') and tenant_id = 1;

-- ============================================================================
-- Wrong flag returns false (user_2 has read on document 500, not write)
-- ============================================================================
select pg_temp.expect_false(
    auth.has_resource_access(pg_temp.ctx_bigint('user_2'), 'test-corr-hra-7', 'document', '{"id": 500}'::jsonb, 'write', 1, false)
    , 'Wrong flag correctly returns false');
