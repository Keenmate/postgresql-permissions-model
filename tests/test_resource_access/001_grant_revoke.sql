-- ============================================================================
-- Grant read flag to a user
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('has_id', __resource_access_id is not null, 'flag', __access_flag)
     from auth.assign_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-corr-1', 'document', '{"id": 100}'::jsonb
         , _target_user_id := pg_temp.ctx_bigint('user_2'), _access_flags := array ['read']))
    , '{"has_id": true, "flag": "read"}'::jsonb, 'Granted read to user_2 on document {"id": 100}');

select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('tenant', ra.tenant_id, 'flag', ra.access_flag, 'is_deny', ra.is_deny
                                       , 'granted_by', ra.granted_by))
     from auth.resource_access ra
     where ra.resource_type = 'document' and ra.resource_id = '{"id": 100}'::jsonb and ra.user_id = pg_temp.ctx_bigint('user_2'))
    , jsonb_build_array(jsonb_build_object('tenant', 1, 'flag', 'read', 'is_deny', false, 'granted_by', pg_temp.ctx_bigint('user_1')))
    , 'one stored grant: tenant 1, read, not a deny, granted by user_1');

-- ============================================================================
-- Grant multiple flags at once
-- ============================================================================
select pg_temp.expect_eq(
    (select array_agg(r.__access_flag order by r.__access_flag)
     from auth.assign_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-corr-2', 'document', '{"id": 200}'::jsonb
         , _target_user_id := pg_temp.ctx_bigint('user_2'), _access_flags := array ['read', 'write', 'delete']) r)
    , array ['delete', 'read', 'write'], '3 flags granted to user (returned rows)');

select pg_temp.expect_eq(
    (select array_agg(access_flag order by access_flag) from auth.resource_access
     where resource_type = 'document' and resource_id = '{"id": 200}'::jsonb and user_id = pg_temp.ctx_bigint('user_2'))
    , array ['delete', 'read', 'write'], '3 flags stored for user');

-- ============================================================================
-- Grant flags to a group
-- ============================================================================
select from auth.assign_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-corr-3', 'document', '{"id": 300}'::jsonb
    , _user_group_id := pg_temp.ctx_int('group_1'), _access_flags := array ['read', 'write']);

select pg_temp.expect_eq(
    (select array_agg(access_flag order by access_flag) from auth.resource_access
     where resource_type = 'document' and resource_id = '{"id": 300}'::jsonb and user_group_id = pg_temp.ctx_int('group_1')
       and user_id is null and not is_deny)
    , array ['read', 'write'], 'read + write granted to the group');

-- ============================================================================
-- Revoke specific flag ('delete' on document 200, granted above)
-- ============================================================================
select pg_temp.expect_eq(
    auth.revoke_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-corr-4', 'document', '{"id": 200}'::jsonb
        , _target_user_id := pg_temp.ctx_bigint('user_2'), _access_flags := array ['delete'])
    , 1, 'Revoked 1 flag');

select pg_temp.expect_eq(
    (select array_agg(access_flag order by access_flag) from auth.resource_access
     where resource_type = 'document' and resource_id = '{"id": 200}'::jsonb and user_id = pg_temp.ctx_bigint('user_2'))
    , array ['read', 'write'], 'read + write remain after revoking delete');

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
-- (the other functions' denials and the tenant-B admin are in 012)
-- ============================================================================
select pg_temp.expect_raises(
    'select auth.assign_resource_access(''test'', {user_2}, ''test-corr-8'', ''document'', ''{"id": 450}''::jsonb
        , _target_user_id := {user_3}, _access_flags := array [''read''])'
    , '32001', 'a user without resources.grant_access cannot grant');
