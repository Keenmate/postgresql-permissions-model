-- ============================================================================
-- Parent role cascades to child type via hierarchy walk-up (asset.file -> asset)
-- ============================================================================
do $$
begin
    perform auth.assign_resource_role('test', pg_temp.ctx_bigint('admin'), 'test-hier-1',
        'asset', '{"id": 400}'::jsonb,
        _target_user_id := pg_temp.ctx_bigint('user_2'),
        _role_codes := array['asset_reader']);
end $$;

select pg_temp.expect_eq(
    auth.has_resource_access(pg_temp.ctx_bigint('user_2'), 'test-hier-1', 'asset.file',
        '{"id": 400, "file_id": 1}'::jsonb, 'read', 1, false)
    , true, 'asset role on id=400 cascades to asset.file');

-- ============================================================================
-- Deny on child type blocks parent role cascade
-- ============================================================================
do $$
begin
    perform auth.deny_resource_access('test', pg_temp.ctx_bigint('admin'), 'test-hier-2',
        'asset.file', '{"id": 400, "file_id": 1}'::jsonb,
        pg_temp.ctx_bigint('user_2'), array['read']);
end $$;

select pg_temp.expect_eq(
    auth.has_resource_access(pg_temp.ctx_bigint('user_2'), 'test-hier-2', 'asset.file',
        '{"id": 400, "file_id": 1}'::jsonb, 'read', 1, false)
    , false, 'Child deny blocks parent role cascade');

-- ============================================================================
-- auth.delete_resource_role on a role that has assignments: it does not refuse,
-- the assignments go with it (FK on delete cascade), in every tenant
-- ============================================================================
select from auth.create_resource_role('test', pg_temp.ctx_bigint('role_admin'), 'test-hier-3a',
    'temp_role', 'asset', 'Temp Role', _access_flags := array['read'], _source := 'test_roles');

-- user_3 holds temp_role on asset 500 in tenant 1, and in tenant 2 (assigned by tenant 2's admin)
select from auth.assign_resource_role('test', pg_temp.ctx_bigint('admin'), 'test-hier-3b',
    'asset', '{"id": 500}'::jsonb, _target_user_id := pg_temp.ctx_bigint('user_3'), _role_codes := array['temp_role']);

select from auth.assign_resource_role('test', pg_temp.ctx_bigint('admin_b'), 'test-hier-3c',
    'asset', '{"id": 500}'::jsonb, _target_user_id := pg_temp.ctx_bigint('user_3'), _role_codes := array['temp_role']
    , _tenant_id := pg_temp.ctx_int('tenant_2'));

select pg_temp.expect_eq(
    (select jsonb_object_agg(t.k, auth.has_resource_access(pg_temp.ctx_bigint('user_3'), 'test-hier-3d', 'asset', '{"id": 500}'::jsonb
                                                         , 'read', t.tenant_id, false))
     from (values ('t1', 1), ('t2', pg_temp.ctx_int('tenant_2'))) t(k, tenant_id))
    , '{"t1": true, "t2": true}'::jsonb, 'temp_role gives user_3 read on asset 500 in both tenants');

select pg_temp.expect_eq(auth.delete_resource_role('test', pg_temp.ctx_bigint('role_admin'), 'test-hier-3e', 'temp_role')
    , 1::bigint, 'delete_resource_role deletes a role that has assignments (returns 1)');

select pg_temp.expect_eq(
    jsonb_build_object(
        'role', exists(select from const.resource_role where code = 'temp_role'),
        'flags', (select count(*) from const.resource_role_flag where resource_role_code = 'temp_role'),
        'assignments', (select count(*) from auth.resource_role_assignment where role_code = 'temp_role'))
    , '{"role": false, "flags": 0, "assignments": 0}'::jsonb
    , 'role, its flags and its assignments in both tenants are gone');

select pg_temp.expect_eq(
    (select jsonb_object_agg(t.k, auth.has_resource_access(pg_temp.ctx_bigint('user_3'), 'test-hier-3f', 'asset', '{"id": 500}'::jsonb
                                                         , 'read', t.tenant_id, false))
     from (values ('t1', 1), ('t2', pg_temp.ctx_int('tenant_2'))) t(k, tenant_id))
    , '{"t1": false, "t2": false}'::jsonb, 'user_3 lost the read on asset 500 in both tenants');

select pg_temp.expect_raises('select auth.delete_resource_role(''test'', {role_admin}, ''test-hier-3g'', ''temp_role'')'
    , '35007', 'deleting the role again: role not found');

-- ============================================================================
-- get_resource_access_matrix includes role-derived flags
-- (user_2 has asset_editor via group on asset 200 = read, write, delete, export)
-- ============================================================================
select pg_temp.expect_eq(
    (select array_agg(distinct m.__access_flag order by m.__access_flag)
     from auth.get_resource_access_matrix(pg_temp.ctx_bigint('user_2'), 'test-hier-4', 'asset', '{"id": 200}'::jsonb) m
     where m.__resource_type = 'asset')
    , array['delete', 'export', 'read', 'write']
    , 'Matrix has exactly the role-derived flags');
