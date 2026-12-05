-- ============================================================================
-- Create new perm set with permissions
-- ============================================================================
do $$
declare
    __returned    int;
    __perm_set_id int;
begin
    perform auth.ensure_permissions('test_ef', 1, 'test_ensure_functions',
        '[
            {"title": "Test Projects", "is_assignable": false},
            {"title": "Create project", "parent_code": "test_projects"},
            {"title": "Read projects", "parent_code": "test_projects"}
        ]'::jsonb, 'test_ef');

    select count(*) into __returned
    from auth.ensure_perm_sets('test_ef', 1, 'test_ensure_functions',
        '[{"title": "Test Project User", "permissions": ["test_projects.create_project", "test_projects.read_projects"]}]'::jsonb
        , 'test_ef');

    select ps.perm_set_id into __perm_set_id
    from auth.perm_set ps
    where ps.code = 'test_project_user' and ps.tenant_id = 1;

    perform pg_temp.expect_eq(
        jsonb_build_object('returned', __returned, 'found', __perm_set_id is not null
            , 'perm_count', (select count(*) from auth.perm_set_perm psp where psp.perm_set_id = __perm_set_id))
        , '{"returned": 1, "found": true, "perm_count": 2}'::jsonb
        , 'Created perm set with permissions');
end $$;

-- ============================================================================
-- ensure_perm_sets is idempotent - no duplicate perm sets or permissions
-- ============================================================================
do $$
declare
    __perm_set_id  int := (select ps.perm_set_id from auth.perm_set ps where ps.code = 'test_project_user' and ps.tenant_id = 1);
    __sets_before  int := (select count(*) from auth.perm_set where code = 'test_project_user' and tenant_id = 1);
    __perms_before int := (select count(*) from auth.perm_set_perm where perm_set_id = __perm_set_id);
begin
    perform auth.ensure_perm_sets('test_ef', 1, 'test_ensure_functions',
        '[{"title": "Test Project User", "permissions": ["test_projects.create_project", "test_projects.read_projects"]}]'::jsonb
        , 'test_ef');

    perform pg_temp.expect_eq(
        jsonb_build_object('sets', (select count(*) from auth.perm_set where code = 'test_project_user' and tenant_id = 1)
            , 'perms', (select count(*) from auth.perm_set_perm where perm_set_id = __perm_set_id))
        , jsonb_build_object('sets', __sets_before, 'perms', __perms_before)
        , 'Idempotent - no duplicates');
end $$;

-- ============================================================================
-- Existing perm set with new permissions - adds missing permissions
-- ============================================================================
do $$
begin
    perform auth.ensure_permissions('test_ef', 1, 'test_ensure_functions',
        '[{"title": "Delete project", "parent_code": "test_projects"}]'::jsonb, 'test_ef');

    perform auth.ensure_perm_sets('test_ef', 1, 'test_ensure_functions',
        '[{"title": "Test Project User", "permissions": ["test_projects.create_project", "test_projects.read_projects", "test_projects.delete_project"]}]'::jsonb
        , 'test_ef');
end $$;

-- 2 original + 1 new
select pg_temp.expect_eq(
    (select count(*)
     from auth.perm_set_perm psp
              inner join auth.perm_set ps on ps.perm_set_id = psp.perm_set_id
     where ps.code = 'test_project_user' and ps.tenant_id = 1)
    , 3::bigint, 'New permission added to existing perm set');

-- ============================================================================
-- Multiple perm sets in one call
-- ============================================================================
do $$
declare
    __returned int;
begin
    select count(*) into __returned
    from auth.ensure_perm_sets('test_ef', 1, 'test_ensure_functions',
        '[
            {"title": "Test Project Viewer", "permissions": ["test_projects.read_projects"]},
            {"title": "Test Project Editor", "permissions": ["test_projects.create_project", "test_projects.read_projects", "test_projects.delete_project"]}
        ]'::jsonb, 'test_ef');

    perform pg_temp.expect_eq(
        jsonb_build_object('returned', __returned
            , 'viewer', exists(select 1 from auth.perm_set where code = 'test_project_viewer' and tenant_id = 1)
            , 'editor', exists(select 1 from auth.perm_set where code = 'test_project_editor' and tenant_id = 1))
        , '{"returned": 2, "viewer": true, "editor": true}'::jsonb
        , 'Multiple perm sets created');
end $$;

-- ============================================================================
-- Perm set with is_assignable flag and custom source
-- ============================================================================
do $$
begin
    perform auth.ensure_perm_sets('test_ef', 1, 'test_ensure_functions',
        '[{"title": "Test Internal Set", "is_assignable": false, "source": "internal_module", "permissions": ["test_projects.read_projects"]}]'::jsonb
        , 'test_ef');
end $$;

select pg_temp.expect_eq(
    (select jsonb_build_object('is_assignable', ps.is_assignable, 'source', ps.source)
     from auth.perm_set ps
     where ps.code = 'test_internal_set' and ps.tenant_id = 1)
    , '{"is_assignable": false, "source": "internal_module"}'::jsonb
    , 'Flags respected (is_assignable=f, source=internal_module)');

-- ============================================================================
-- Perm set with empty permissions array
-- ============================================================================
do $$
declare
    __returned    int;
    __perm_set_id int;
begin
    select count(*) into __returned
    from auth.ensure_perm_sets('test_ef', 1, 'test_ensure_functions'
        , '[{"title": "Test Empty Set", "permissions": []}]'::jsonb, 'test_ef');

    select ps.perm_set_id into __perm_set_id
    from auth.perm_set ps
    where ps.code = 'test_empty_set' and ps.tenant_id = 1;

    perform pg_temp.expect_eq(
        jsonb_build_object('returned', __returned, 'found', __perm_set_id is not null
            , 'perm_count', (select count(*) from auth.perm_set_perm psp where psp.perm_set_id = __perm_set_id))
        , '{"returned": 1, "found": true, "perm_count": 0}'::jsonb
        , 'Empty perm set created');
end $$;
