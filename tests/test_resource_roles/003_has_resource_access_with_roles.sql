-- ============================================================================
-- User role assignment grants access (user_2 got asset_reader on asset 100 in 002)
-- ============================================================================
select pg_temp.expect_eq(
    auth.has_resource_access(pg_temp.ctx_bigint('user_2'), 'test-hra-1', 'asset', '{"id": 100}'::jsonb, 'read', 1, false)
    , true, 'User has read access via asset_reader role');

-- ============================================================================
-- Flag not in role returns false (asset_reader has only read)
-- ============================================================================
select pg_temp.expect_eq(
    auth.has_resource_access(pg_temp.ctx_bigint('user_2'), 'test-hra-2', 'asset', '{"id": 100}'::jsonb, 'write', 1, false)
    , false, 'Write access denied — not in role');

-- ============================================================================
-- Group role assignment: user_2 is in editors, which has asset_editor on asset 200
-- ============================================================================
select pg_temp.expect_eq(
    auth.has_resource_access(pg_temp.ctx_bigint('user_2'), 'test-hra-3', 'asset', '{"id": 200}'::jsonb, 'write', 1, false)
    , true, 'User has write access via group role');

-- ============================================================================
-- All flags in group role are accessible
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_object_agg(f, auth.has_resource_access(pg_temp.ctx_bigint('user_2'), 'test-hra-4', 'asset', '{"id": 200}'::jsonb, f, 1, false))
     from unnest(array['read', 'write', 'delete', 'export']) f)
    , '{"read": true, "write": true, "delete": true, "export": true}'::jsonb
    , 'All 4 flags (read/write/delete/export) accessible via asset_editor role');

-- ============================================================================
-- No role, no grant: user_3 has nothing on asset 100
-- ============================================================================
select pg_temp.expect_eq(
    auth.has_resource_access(pg_temp.ctx_bigint('user_3'), 'test-hra-5', 'asset', '{"id": 100}'::jsonb, 'read', 1, false)
    , false, 'Access denied for unassigned user');

-- ============================================================================
-- Direct flag + role coexist: direct 'write' next to asset_reader on asset 100
-- ============================================================================
do $$
begin
    perform auth.assign_resource_access('test', pg_temp.ctx_bigint('admin'), 'test-hra-6', 'asset', '{"id": 100}'::jsonb,
        _target_user_id := pg_temp.ctx_bigint('user_2'), _access_flags := array['write']);
end $$;

select pg_temp.expect_eq(
    (select jsonb_object_agg(f, auth.has_resource_access(pg_temp.ctx_bigint('user_2'), 'test-hra-6', 'asset', '{"id": 100}'::jsonb, f, 1, false))
     from unnest(array['read', 'write']) f)
    , '{"read": true, "write": true}'::jsonb
    , 'Read from role, write from direct grant — both work');

-- ============================================================================
-- filter_accessible_resources includes role-derived access
-- (100 via role, 200 via group role, 999 has no grant)
-- ============================================================================
select pg_temp.expect_eq(
    (select array_agg(r.__resource_id order by (r.__resource_id ->> 'id')::int)
     from auth.filter_accessible_resources(
        pg_temp.ctx_bigint('user_2'), 'test-hra-7', 'asset',
        array['{"id": 100}'::jsonb, '{"id": 200}'::jsonb, '{"id": 999}'::jsonb],
        'read') r)
    , array['{"id": 100}'::jsonb, '{"id": 200}'::jsonb], 'assets 100 and 200 accessible, 999 not');

-- ============================================================================
-- get_resource_access_flags includes role sources: read (role) and write (direct)
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('flag', f.__access_flag, 'source', f.__source) order by f.__access_flag, f.__source)
     from auth.get_resource_access_flags(pg_temp.ctx_bigint('user_2'), 'test-hra-8', 'asset', '{"id": 100}'::jsonb) f)
    , '[{"flag": "read", "source": "role:asset_reader"}, {"flag": "write", "source": "direct"}]'::jsonb
    , 'Flags are exactly read (asset_reader role) and write (direct)');
