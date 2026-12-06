-- ============================================================================
-- permissions: permissions.create_permission in tenant 1 (global objects)
-- ============================================================================
select pg_temp.expect_raises('select * from auth.ensure_permissions(''test_ef'', {nobody}, ''test_ensure_functions''
        , ''[{"title": "Denied Perm"}]''::jsonb, ''test_ef'')'
    , '32001', 'a user without permission cannot ensure permissions');

select pg_temp.expect_raises('select * from auth.ensure_permissions(''test_ef'', {admin_b}, ''test_ensure_functions''
        , ''[{"title": "Denied Perm"}]''::jsonb, ''test_ef'', _tenant_id := {b})'
    , '32001', 'tenant-B admin cannot ensure permissions (global, tenant 1 only)');

select pg_temp.expect_count('select from auth.permission where full_code = ''denied_perm''::ext.ltree'
    , 0, 'no permission created by the denied calls');

-- ============================================================================
-- Create hierarchy of permissions (root + children)
-- ============================================================================
do $$
begin
    perform auth.ensure_permissions('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
        '[
            {"title": "Test Projects", "is_assignable": false},
            {"title": "Create project", "parent_code": "test_projects"},
            {"title": "Read projects", "parent_code": "test_projects"},
            {"title": "Delete project", "parent_code": "test_projects"}
        ]'::jsonb, 'test_ef');
end $$;

select pg_temp.expect_eq(
    jsonb_build_object(
        'count', (select count(*) from auth.permission where full_code::text like 'test_projects%' and source = 'test_ef'),
        'root', exists(select 1 from auth.permission where full_code = 'test_projects'::ltree),
        'create', exists(select 1 from auth.permission where full_code = 'test_projects.create_project'::ltree),
        'read', exists(select 1 from auth.permission where full_code = 'test_projects.read_projects'::ltree))
    , '{"count": 4, "root": true, "create": true, "read": true}'::jsonb
    , 'Created 4 permissions with correct hierarchy');

-- ============================================================================
-- ensure_permissions is idempotent - no duplicates on re-call
-- ============================================================================
do $$
declare
    __before   int := (select count(*) from auth.permission where full_code::text like 'test_projects%');
    __returned int;
begin
    select count(*) into __returned
    from auth.ensure_permissions('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
        '[
            {"title": "Test Projects", "is_assignable": false},
            {"title": "Create project", "parent_code": "test_projects"},
            {"title": "Read projects", "parent_code": "test_projects"},
            {"title": "Delete project", "parent_code": "test_projects"}
        ]'::jsonb, 'test_ef');

    perform pg_temp.expect_eq(
        jsonb_build_object('count', (select count(*) from auth.permission where full_code::text like 'test_projects%'), 'returned', __returned)
        , jsonb_build_object('count', __before, 'returned', 4)
        , 'Idempotent - no duplicates');
end $$;

-- ============================================================================
-- idempotent re-call keeps the existing rows (ids and flags)
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('perm_ids', (select string_agg(permission_id::text, ',' order by full_code)
                                         from auth.permission where full_code <@ 'test_projects'::ext.ltree));
end $$;

select pg_temp.expect_eq(
    (select jsonb_build_object('ids', string_agg(r.__permission_id::text, ',' order by r.__full_code)
                             , 'root_assignable', bool_or(r.__is_assignable) filter (where r.__full_code = 'test_projects'))
     from auth.ensure_permissions('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
        '[
            {"title": "Test Projects", "is_assignable": true},
            {"title": "Create project", "parent_code": "test_projects"},
            {"title": "Read projects", "parent_code": "test_projects"},
            {"title": "Delete project", "parent_code": "test_projects"}
        ]'::jsonb, 'test_ef') r)
    , jsonb_build_object('ids', pg_temp.ctx_get('perm_ids'), 'root_assignable', false)
    , 'idempotent - same ids, the existing root keeps is_assignable=false');

-- ============================================================================
-- Mix of existing and new permissions
-- ============================================================================
do $$
declare
    __returned int;
begin
    select count(*) into __returned
    from auth.ensure_permissions('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
        '[
            {"title": "Test Projects", "is_assignable": false},
            {"title": "Create project", "parent_code": "test_projects"},
            {"title": "Update project", "parent_code": "test_projects"}
        ]'::jsonb, 'test_ef');

    perform pg_temp.expect_eq(
        jsonb_build_object('returned', __returned
            , 'new_update', exists(select 1 from auth.permission where full_code = 'test_projects.update_project'::ltree))
        , '{"returned": 3, "new_update": true}'::jsonb
        , 'Mix of existing+new works');
end $$;

-- ============================================================================
-- Custom short_code and per-item source
-- ============================================================================
do $$
begin
    perform auth.ensure_permissions('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
        '[{"title": "Archive project", "parent_code": "test_projects", "short_code": "prj_arch", "source": "custom_source"}]'::jsonb
        , 'test_ef');
end $$;

select pg_temp.expect_eq(
    (select p.short_code || '/' || p.source from auth.permission p where p.full_code = 'test_projects.archive_project'::ltree)
    , 'prj_arch/custom_source', 'Custom short_code=prj_arch and per-item source=custom_source');

-- ============================================================================
-- Deep hierarchy (grandchild permission)
-- ============================================================================
do $$
declare
    __returned int;
begin
    select count(*) into __returned
    from auth.ensure_permissions('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
        '[{"title": "Read gdpr data", "parent_code": "test_projects.read_projects"}]'::jsonb, 'test_ef');

    perform pg_temp.expect_eq(
        jsonb_build_object('returned', __returned
            , 'exists', exists(select 1 from auth.permission where full_code = 'test_projects.read_projects.read_gdpr_data'::ltree))
        , '{"returned": 1, "exists": true}'::jsonb
        , 'Deep hierarchy grandchild created');
end $$;

-- ============================================================================
-- is_assignable=false is respected
-- ============================================================================
select pg_temp.expect_eq(
    (select p.is_assignable from auth.permission p where p.full_code = 'test_projects'::ltree)
    , false, 'Root permission is_assignable=false as specified');

-- ============================================================================
-- Function-level source used when per-item source not provided
-- ============================================================================
select pg_temp.expect_eq(
    (select p.source from auth.permission p where p.full_code = 'test_projects.create_project'::ltree)
    , 'test_ef', 'Function-level source used as fallback (source=test_ef)');

-- ============================================================================
-- Return set includes all requested items (existing + new)
-- ============================================================================
-- test_projects (existing), create_project (existing), share_project (new)
select pg_temp.expect_eq(
    (select count(*)
     from auth.ensure_permissions('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
        '[
            {"title": "Test Projects", "is_assignable": false},
            {"title": "Create project", "parent_code": "test_projects"},
            {"title": "Share project", "parent_code": "test_projects"}
        ]'::jsonb, 'test_ef'))
    , 3::bigint, 'Returns all requested items including existing');
