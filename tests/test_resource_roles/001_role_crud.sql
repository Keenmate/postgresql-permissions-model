-- ============================================================================
-- create_resource_role creates role with flags
-- ============================================================================
select pg_temp.ctx_set('role_1', (
    select to_jsonb(r)
    from auth.create_resource_role('test', pg_temp.ctx_bigint('admin'), 'test-rr-1',
        'test_role_1', 'asset', 'Test Role 1',
        _access_flags := array['read', 'write'],
        _source := 'test_crud') r));

select pg_temp.expect_eq(
    (select jsonb_build_object('code', r ->> '__code', 'resource_type', r ->> '__resource_type',
                               'title', r ->> '__title', 'is_active', (r -> '__is_active')::boolean)
     from pg_temp.ctx_jsonb('role_1') r)
    , '{"code": "test_role_1", "resource_type": "asset", "title": "Test Role 1", "is_active": true}'::jsonb
    , 'Role created with correct fields');

select pg_temp.expect_eq((select count(*) from const.resource_role_flag where resource_role_code = 'test_role_1')
    , 2, 'Role has 2 flags');

-- ============================================================================
-- create_resource_role is idempotent (on conflict do nothing)
-- ============================================================================
do $$
begin
    perform auth.create_resource_role('test', pg_temp.ctx_bigint('admin'), 'test-rr-2',
        'test_role_1', 'asset', 'Test Role 1 Duplicate',
        _access_flags := array['read', 'write', 'delete']);
end $$;

select pg_temp.expect_eq((select count(*) from const.resource_role where code = 'test_role_1')
    , 1, 'Idempotent — no duplicate created');

-- ============================================================================
-- update_resource_role updates mutable fields
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('title', r.__title, 'description', r.__description)
     from auth.update_resource_role('test', pg_temp.ctx_bigint('admin'), 'test-rr-3',
         'test_role_1', _title := 'Updated Title', _description := 'Updated desc') r)
    , '{"title": "Updated Title", "description": "Updated desc"}'::jsonb
    , 'Title and description updated');

-- ============================================================================
-- delete_resource_role removes role and flags
-- ============================================================================
select pg_temp.expect_eq(auth.delete_resource_role('test', pg_temp.ctx_bigint('admin'), 'test-rr-4', 'test_role_1')
    , 1::bigint, '1 role deleted');

select pg_temp.expect_eq((select count(*) from const.resource_role_flag where resource_role_code = 'test_role_1')
    , 0, 'Flags cascaded on delete');

-- ============================================================================
-- ensure_resource_roles bulk-creates roles
-- ============================================================================
do $$
begin
    perform auth.ensure_resource_roles('test', pg_temp.ctx_bigint('admin'), 'test-rr-5', '[
        {"code": "bulk_role_a", "resource_type": "asset", "title": "Bulk A", "access_flags": ["read"]},
        {"code": "bulk_role_b", "resource_type": "asset", "title": "Bulk B", "access_flags": ["read", "write"]}
    ]'::jsonb, 'test_bulk');
end $$;

select pg_temp.expect_eq((select count(*) from const.resource_role where source = 'test_bulk')
    , 2, '2 roles created via ensure');

-- ============================================================================
-- ensure_resource_roles with is_final_state deactivates unlisted
-- ============================================================================
do $$
begin
    -- only bulk_role_a listed, bulk_role_b gets deactivated
    perform auth.ensure_resource_roles('test', pg_temp.ctx_bigint('admin'), 'test-rr-6', '[
        {"code": "bulk_role_a", "resource_type": "asset", "title": "Bulk A", "access_flags": ["read"]}
    ]'::jsonb, 'test_bulk', true);
end $$;

select pg_temp.expect_eq((select r.is_active from const.resource_role r where r.code = 'bulk_role_b')
    , false, 'bulk_role_b deactivated by is_final_state');

-- ============================================================================
-- get_resource_roles returns roles with aggregated flags
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('source', r.__source, 'is_active', r.__is_active
                , 'flags', (select array_agg(x order by x) from unnest(r.__access_flags) x))
     from auth.get_resource_roles(_resource_type := 'asset') r where r.__code = 'asset_editor')
    , '{"source": "test_roles", "is_active": true, "flags": ["delete", "export", "read", "write"]}'::jsonb
    , 'asset_editor has exactly its 4 flags and its source');

-- ============================================================================
-- get_resource_role_flags lists flags in a role
-- ============================================================================
select pg_temp.expect_eq((select count(*) from auth.get_resource_role_flags('asset_reader'))
    , 1, 'asset_reader has 1 flag');

-- ============================================================================
-- ensure_resource_role_flags changes flag set
-- ============================================================================
do $$
begin
    -- asset_reader from [read] to [read, export]
    perform auth.ensure_resource_role_flags('test', pg_temp.ctx_bigint('admin'), 'test-rr-9',
        'asset_reader', array['read', 'export']);
end $$;

select pg_temp.expect_eq((select count(*) from const.resource_role_flag where resource_role_code = 'asset_reader')
    , 2, 'asset_reader now has 2 flags');

-- back to [read] for the remaining tests
do $$
begin
    perform auth.ensure_resource_role_flags('test', pg_temp.ctx_bigint('admin'), 'test-rr-9b',
        'asset_reader', array['read']);
end $$;

-- ============================================================================
-- Invalid flag for resource type is rejected ('approve' is not an asset flag)
-- ============================================================================
select pg_temp.expect_raises('select auth.create_resource_role(''test'', {admin}, ''test-rr-10'',
        ''bad_role'', ''asset'', ''Bad Role'', _access_flags := array[''approve''])'
    , '35008', 'Correct exception for invalid flag');
