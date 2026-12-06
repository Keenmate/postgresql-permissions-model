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
-- Deleting a role cascades to assignments (FK)
-- ============================================================================
do $$
declare
    __admin bigint := pg_temp.ctx_bigint('admin');
begin
    insert into const.resource_role (code, resource_type, source) values ('temp_role', 'asset', 'test_roles');
    insert into const.resource_role_flag (resource_role_code, access_flag_code) values ('temp_role', 'read');

    perform auth.assign_resource_role('test', __admin, 'test-hier-3',
        'asset', '{"id": 500}'::jsonb,
        _target_user_id := __admin,
        _role_codes := array['temp_role']);

    perform pg_temp.assert_true(exists(select from auth.resource_role_assignment where role_code = 'temp_role')
        , 'assignment exists before delete');

    delete from const.resource_role where code = 'temp_role';

    perform pg_temp.expect_eq((select count(*) from auth.resource_role_assignment where role_code = 'temp_role')
        , 0, 'Role deletion cascaded to assignments');
end $$;

-- ============================================================================
-- get_resource_access_matrix includes role-derived flags
-- (user_2 has asset_editor via group on asset 200 = read, write, delete, export)
-- ============================================================================
select pg_temp.expect_true(
    (select array_agg(distinct m.__access_flag order by m.__access_flag)
     from auth.get_resource_access_matrix(pg_temp.ctx_bigint('user_2'), 'test-hier-4', 'asset', '{"id": 200}'::jsonb) m
     where m.__resource_type = 'asset')
        @> array['read', 'write', 'delete', 'export']
    , 'Matrix includes role-derived flags');
