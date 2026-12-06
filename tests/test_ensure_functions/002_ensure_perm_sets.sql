-- ============================================================================
-- D-19: the ensurer must hold what it puts into a perm set; grant the test_projects
-- permissions created in 001 (read_projects covers read_projects.read_gdpr_data)
-- ============================================================================
do $$
begin
    perform pg_temp.grant_user(pg_temp.ctx_bigint('ensurer'), 1, null, 'test_projects.create_project');
    perform pg_temp.grant_user(pg_temp.ctx_bigint('ensurer'), 1, null, 'test_projects.read_projects');
    perform pg_temp.grant_user(pg_temp.ctx_bigint('ensurer'), 1, null, 'test_projects.delete_project');
end $$;

-- ============================================================================
-- permissions: permissions.create_permission_set in _tenant_id, D-19
-- ============================================================================
select pg_temp.expect_raises('select * from auth.ensure_perm_sets(''test_ef'', {nobody}, ''test_ensure_functions''
        , ''[{"title": "Denied Set", "permissions": []}]''::jsonb, ''test_ef'')'
    , '32001', 'a user without permission cannot ensure perm sets');

select pg_temp.expect_raises('select * from auth.ensure_perm_sets(''test_ef'', {admin_b}, ''test_ensure_functions''
        , ''[{"title": "Denied Set", "permissions": []}]''::jsonb, ''test_ef'')'
    , '32001', 'tenant-B admin cannot ensure perm sets in tenant 1');

select pg_temp.expect_raises('select * from auth.ensure_perm_sets(''test_ef'', {ensurer}, ''test_ensure_functions''
        , ''[{"title": "Denied Set", "permissions": ["users.read_users"]}]''::jsonb, ''test_ef'')'
    , '32010', 'the ensurer cannot put a permission it does not hold into a set (D-19)');

select pg_temp.expect_count('select from auth.perm_set where code = ''denied_set'''
    , 0, 'no perm set created by the refused calls');

-- ============================================================================
-- Create new perm set with permissions
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('ps_returned', (select count(*)
        from auth.ensure_perm_sets('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
            '[{"title": "Test Project User", "permissions": ["test_projects.create_project", "test_projects.read_projects"]}]'::jsonb
            , 'test_ef')));
    perform pg_temp.ctx_set('ps_user', (select ps.perm_set_id from auth.perm_set ps where ps.code = 'test_project_user' and ps.tenant_id = 1));
end $$;

select pg_temp.expect_eq(
    jsonb_build_object('returned', pg_temp.ctx_int('ps_returned')
        , 'perms', (select string_agg(p.full_code::text, ',' order by p.full_code)
                    from auth.perm_set_perm psp inner join auth.permission p on p.permission_id = psp.permission_id
                    where psp.perm_set_id = pg_temp.ctx_int('ps_user')))
    , '{"returned": 1, "perms": "test_projects.create_project,test_projects.read_projects"}'::jsonb
    , 'created perm set with its permissions');

-- ============================================================================
-- ensure_perm_sets is idempotent - same set, no duplicate permissions
-- ============================================================================
select pg_temp.expect_eq(
    (select string_agg(r.__perm_set_id::text, ',')
     from auth.ensure_perm_sets('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
        '[{"title": "Test Project User", "permissions": ["test_projects.create_project", "test_projects.read_projects"]}]'::jsonb
        , 'test_ef') r)
    , pg_temp.ctx_get('ps_user'), 'idempotent - returns the existing perm set');

select pg_temp.expect_eq(
    jsonb_build_object('sets', (select count(*) from auth.perm_set where code = 'test_project_user' and tenant_id = 1)
        , 'perms', (select count(*) from auth.perm_set_perm where perm_set_id = pg_temp.ctx_int('ps_user')))
    , '{"sets": 1, "perms": 2}'::jsonb
    , 'idempotent - no duplicate set or permissions');

-- ============================================================================
-- Existing perm set with new permissions - adds missing permissions
-- ============================================================================
select auth.ensure_perm_sets('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
    '[{"title": "Test Project User", "permissions": ["test_projects.create_project", "test_projects.read_projects", "test_projects.delete_project"]}]'::jsonb
    , 'test_ef');

-- 2 original + 1 new
select pg_temp.expect_eq(
    (select string_agg(p.full_code::text, ',' order by p.full_code)
     from auth.perm_set_perm psp inner join auth.permission p on p.permission_id = psp.permission_id
     where psp.perm_set_id = pg_temp.ctx_int('ps_user'))
    , 'test_projects.create_project,test_projects.delete_project,test_projects.read_projects'
    , 'new permission added to the existing perm set');

-- ============================================================================
-- Multiple perm sets in one call
-- ============================================================================
select pg_temp.expect_eq(
    (select string_agg(r.__code, ',' order by r.__code)
     from auth.ensure_perm_sets('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
        '[
            {"title": "Test Project Viewer", "permissions": ["test_projects.read_projects"]},
            {"title": "Test Project Editor", "permissions": ["test_projects.create_project", "test_projects.read_projects", "test_projects.delete_project"]}
        ]'::jsonb, 'test_ef') r)
    , 'test_project_editor,test_project_viewer', 'multiple perm sets created');

-- ============================================================================
-- Perm set with is_assignable flag and custom source
-- ============================================================================
select auth.ensure_perm_sets('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
    '[{"title": "Test Internal Set", "is_assignable": false, "source": "internal_module", "permissions": ["test_projects.read_projects"]}]'::jsonb
    , 'test_ef');

select pg_temp.expect_eq(
    (select jsonb_build_object('is_assignable', ps.is_assignable, 'source', ps.source)
     from auth.perm_set ps
     where ps.code = 'test_internal_set' and ps.tenant_id = 1)
    , '{"is_assignable": false, "source": "internal_module"}'::jsonb
    , 'flags respected (is_assignable=f, source=internal_module)');

-- ============================================================================
-- Perm set with empty permissions array
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('code', r.__code
                             , 'perm_count', (select count(*) from auth.perm_set_perm psp where psp.perm_set_id = r.__perm_set_id))
     from auth.ensure_perm_sets('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
        , '[{"title": "Test Empty Set", "permissions": []}]'::jsonb, 'test_ef') r)
    , '{"code": "test_empty_set", "perm_count": 0}'::jsonb
    , 'empty perm set created');
