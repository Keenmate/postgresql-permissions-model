-- ============================================================================
-- Grant read flag to a user
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('has_id', __resource_access_id is not null, 'flag', __access_flag)
     from auth.assign_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-corr-1', 'document', '{"id": 100}'::jsonb
         , _target_user_id := pg_temp.ctx_bigint('user_2'), _access_flags := array ['read']))
    , '{"has_id": true, "flag": "read"}'::jsonb, 'Granted read to user_2 on document {"id": 100}');

select pg_temp.expect_eq(
    (select count(*) from auth.resource_access
     where resource_type = 'document' and resource_id = '{"id": 100}'::jsonb and user_id = pg_temp.ctx_bigint('user_2'))
    , 1, 'Row exists in resource_access');

-- ============================================================================
-- Grant multiple flags at once
-- ============================================================================
select from auth.assign_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-corr-2', 'document', '{"id": 200}'::jsonb
    , _target_user_id := pg_temp.ctx_bigint('user_2'), _access_flags := array ['read', 'write', 'delete']);

select pg_temp.expect_eq(
    (select count(*) from auth.resource_access
     where resource_type = 'document' and resource_id = '{"id": 200}'::jsonb and user_id = pg_temp.ctx_bigint('user_2'))
    , 3, '3 flags granted to user');

-- ============================================================================
-- Grant flags to a group
-- ============================================================================
select from auth.assign_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-corr-3', 'document', '{"id": 300}'::jsonb
    , _user_group_id := pg_temp.ctx_int('group_1'), _access_flags := array ['read', 'write']);

select pg_temp.expect_eq(
    (select count(*) from auth.resource_access
     where resource_type = 'document' and resource_id = '{"id": 300}'::jsonb and user_group_id = pg_temp.ctx_int('group_1'))
    , 2, '2 flags granted to group');

-- ============================================================================
-- Revoke specific flag ('delete' on document 200, granted above)
-- ============================================================================
select pg_temp.expect_eq(
    auth.revoke_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-corr-4', 'document', '{"id": 200}'::jsonb
        , _target_user_id := pg_temp.ctx_bigint('user_2'), _access_flags := array ['delete'])
    , 1, 'Revoked 1 flag');

select pg_temp.expect_eq(
    (select count(*) from auth.resource_access
     where resource_type = 'document' and resource_id = '{"id": 200}'::jsonb and user_id = pg_temp.ctx_bigint('user_2'))
    , 2, '2 flags remain after revoking 1');

-- ============================================================================
-- Revoke all flags for a user on a resource (null access_flags)
-- ============================================================================
select pg_temp.expect_eq(
    auth.revoke_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-corr-5', 'document', '{"id": 200}'::jsonb
        , _target_user_id := pg_temp.ctx_bigint('user_2'))
    , 2, 'Revoked all 2 remaining flags');

select pg_temp.expect_eq(
    (select count(*) from auth.resource_access
     where resource_type = 'document' and resource_id = '{"id": 200}'::jsonb and user_id = pg_temp.ctx_bigint('user_2'))
    , 0, 'No flags remain');

-- ============================================================================
-- Revoke all resource access for a resource (document 300 has the group grants)
-- ============================================================================
select pg_temp.expect_eq(
    auth.revoke_all_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-corr-6', 'document', '{"id": 300}'::jsonb)
    , 2, 'Bulk revoked 2 grants');

select pg_temp.expect_eq(
    (select count(*) from auth.resource_access where resource_type = 'document' and resource_id = '{"id": 300}'::jsonb)
    , 0, 'No grants remain for document {"id": 300}');

-- ============================================================================
-- Grant idempotency - re-granting same flag
-- ============================================================================
select from auth.assign_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-corr-7a', 'document', '{"id": 400}'::jsonb
    , _target_user_id := pg_temp.ctx_bigint('user_2'), _access_flags := array ['read']);

select from auth.assign_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-corr-7b', 'document', '{"id": 400}'::jsonb
    , _target_user_id := pg_temp.ctx_bigint('user_2'), _access_flags := array ['read']);

select pg_temp.expect_eq(
    (select count(*) from auth.resource_access
     where resource_type = 'document' and resource_id = '{"id": 400}'::jsonb
       and user_id = pg_temp.ctx_bigint('user_2') and access_flag = 'read')
    , 1, 'Only 1 row after double grant');

-- ============================================================================
-- A caller without resources.grant_access is refused (user_2 holds no permission)
-- ============================================================================
select pg_temp.expect_raises(
    'select auth.assign_resource_access(''test'', {user_2}, ''test-corr-8'', ''document'', ''{"id": 450}''::jsonb
        , _target_user_id := {user_3}, _access_flags := array [''read''])'
    , '32001', 'a user without resources.grant_access cannot grant');
