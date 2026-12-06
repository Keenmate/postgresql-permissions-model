-- ============================================================================
-- assign_resource_role assigns role to user
-- ============================================================================
select pg_temp.ctx_set('assign_user', (
    select to_jsonb(r)
    from auth.assign_resource_role('test', pg_temp.ctx_bigint('admin'), 'test-rra-1',
        'asset', '{"id": 100}'::jsonb,
        _target_user_id := pg_temp.ctx_bigint('user_2'),
        _role_codes := array['asset_reader']) r));

select pg_temp.expect_eq(
    (select jsonb_build_object('role_code', r ->> '__role_code',
                               'has_assignment_id', (r ->> '__resource_role_assignment_id') is not null)
     from pg_temp.ctx_jsonb('assign_user') r)
    , '{"role_code": "asset_reader", "has_assignment_id": true}'::jsonb
    , 'Role assigned');

-- ============================================================================
-- assign_resource_role assigns role to group
-- ============================================================================
select pg_temp.ctx_set('assign_group', (
    select to_jsonb(r)
    from auth.assign_resource_role('test', pg_temp.ctx_bigint('admin'), 'test-rra-2',
        'asset', '{"id": 200}'::jsonb,
        _user_group_id := pg_temp.ctx_int('group_1'),
        _role_codes := array['asset_editor']) r));

select pg_temp.expect_eq(pg_temp.ctx_jsonb('assign_group') ->> '__role_code', 'asset_editor', 'Role assigned to group');

-- ============================================================================
-- assign_resource_role is idempotent
-- ============================================================================
do $$
begin
    perform auth.assign_resource_role('test', pg_temp.ctx_bigint('admin'), 'test-rra-3',
        'asset', '{"id": 100}'::jsonb,
        _target_user_id := pg_temp.ctx_bigint('user_2'),
        _role_codes := array['asset_reader']);
end $$;

select pg_temp.expect_eq(
    (select count(*) from auth.resource_role_assignment
     where resource_type = 'asset' and resource_id = '{"id": 100}'::jsonb
       and user_id = pg_temp.ctx_bigint('user_2') and role_code = 'asset_reader')
    , 1, 'No duplicate — still 1 assignment');

-- ============================================================================
-- assign_resource_role rejects type mismatch (asset_reader is for 'asset', not 'asset.file')
-- ============================================================================
select pg_temp.expect_raises('select auth.assign_resource_role(''test'', {admin}, ''test-rra-4'',
        ''asset.file'', ''{"id": 100, "file_id": 1}''::jsonb,
        _target_user_id := {user_2}, _role_codes := array[''asset_reader''])'
    , '35009', 'Correct exception for type mismatch');

-- ============================================================================
-- assign multiple roles in one call
-- ============================================================================
do $$
begin
    perform auth.assign_resource_role('test', pg_temp.ctx_bigint('admin'), 'test-rra-5',
        'asset', '{"id": 300}'::jsonb,
        _target_user_id := pg_temp.ctx_bigint('user_3'),
        _role_codes := array['asset_reader', 'asset_editor']);
end $$;

select pg_temp.expect_eq(
    (select array_agg(role_code order by role_code) from auth.resource_role_assignment
     where resource_type = 'asset' and resource_id = '{"id": 300}'::jsonb and user_id = pg_temp.ctx_bigint('user_3'))
    , array ['asset_editor', 'asset_reader'], '2 roles assigned in one call');

-- ============================================================================
-- revoke_resource_role removes specific role
-- ============================================================================
select pg_temp.ctx_set('revoked', auth.revoke_resource_role('test', pg_temp.ctx_bigint('admin'), 'test-rra-6',
    'asset', '{"id": 300}'::jsonb,
    _target_user_id := pg_temp.ctx_bigint('user_3'),
    _role_codes := array['asset_reader']));

select pg_temp.expect_eq(pg_temp.ctx_bigint('revoked'), 1, '1 role revoked');

select pg_temp.expect_eq(
    (select array_agg(role_code) from auth.resource_role_assignment
     where resource_type = 'asset' and resource_id = '{"id": 300}'::jsonb and user_id = pg_temp.ctx_bigint('user_3'))
    , array ['asset_editor'], '1 role remains (asset_editor)');

-- ============================================================================
-- revoke_resource_role null role_codes revokes all
-- ============================================================================
select pg_temp.expect_eq(
    auth.revoke_resource_role('test', pg_temp.ctx_bigint('admin'), 'test-rra-7',
        'asset', '{"id": 300}'::jsonb,
        _target_user_id := pg_temp.ctx_bigint('user_3'))
    , 1::bigint, 'Remaining role revoked');

-- ============================================================================
-- get_resource_role_assignments returns data
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('user_id', a.__user_id, 'group_id', a.__user_group_id, 'role', a.__role_code
                , 'flags', a.__access_flags, 'granted_by', a.__granted_by))
     from auth.get_resource_role_assignments(pg_temp.ctx_bigint('admin'), 'test-rra-8', 'asset', '{"id": 100}'::jsonb) a)
    , jsonb_build_array(jsonb_build_object('user_id', pg_temp.ctx_bigint('user_2'), 'group_id', null, 'role', 'asset_reader'
        , 'flags', array['read'], 'granted_by', pg_temp.ctx_bigint('admin')))
    , 'asset 100 has exactly user_2''s asset_reader assignment');

-- ============================================================================
-- a caller without resources.grant_access cannot assign a role (user_3 holds no permission)
-- (the other denials and the tenant-B admin are in 008)
-- ============================================================================
select pg_temp.expect_raises('select auth.assign_resource_role(''test'', {user_3}, ''test-rra-9'',
        ''asset'', ''{"id": 150}''::jsonb, _target_user_id := {user_3}, _role_codes := array[''asset_editor''])'
    , '32001', 'a user without the permission cannot assign a role');
