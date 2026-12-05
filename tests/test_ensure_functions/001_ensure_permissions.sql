-- ============================================================================
-- Create hierarchy of permissions (root + children)
-- ============================================================================
do $$
begin
    perform auth.ensure_permissions('test_ef', 1, 'test_ensure_functions',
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
    from auth.ensure_permissions('test_ef', 1, 'test_ensure_functions',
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
-- Mix of existing and new permissions
-- ============================================================================
do $$
declare
    __returned int;
begin
    select count(*) into __returned
    from auth.ensure_permissions('test_ef', 1, 'test_ensure_functions',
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
    perform auth.ensure_permissions('test_ef', 1, 'test_ensure_functions',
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
    from auth.ensure_permissions('test_ef', 1, 'test_ensure_functions',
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
     from auth.ensure_permissions('test_ef', 1, 'test_ensure_functions',
        '[
            {"title": "Test Projects", "is_assignable": false},
            {"title": "Create project", "parent_code": "test_projects"},
            {"title": "Share project", "parent_code": "test_projects"}
        ]'::jsonb, 'test_ef'))
    , 3::bigint, 'Returns all requested items including existing');
