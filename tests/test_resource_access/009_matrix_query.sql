-- ============================================================================
-- Matrix returns all sub-types with flags
-- (user_2 has read on project 1000 from 008; read inherited across sub-types)
-- ============================================================================
select pg_temp.expect_true(
    (select count(*)
     from auth.get_resource_access_matrix(pg_temp.ctx_bigint('user_2'), 'test-matrix-1', 'project', '{"project_id": 1000}'::jsonb)
     where __access_flag = 'read') >= 2
    , 'Matrix returned read flag for >= 2 types');

-- ============================================================================
-- Denied flags excluded from matrix
-- 008 denied one specific invoice; that does not deny "invoices of the project"
-- (v2.13). Deny read on every invoice of project 1000 (partial key).
-- ============================================================================
select from auth.deny_resource_access('test', 1, 'test-matrix-2', 'project.invoices'
    , '{"project_id": 1000}'::jsonb, pg_temp.ctx_bigint('user_2'), array ['read']);

select pg_temp.expect_eq(
    (select count(*)
     from auth.get_resource_access_matrix(pg_temp.ctx_bigint('user_2'), 'test-matrix-2', 'project', '{"project_id": 1000}'::jsonb)
     where __resource_type = 'project.invoices' and __access_flag = 'read')
    , 0, 'Denied flag excluded from matrix');

-- ============================================================================
-- System user gets full matrix: all types x valid flags per type
-- (project:4 + project.documents:4 + project.invoices:3 = 11)
-- ============================================================================
select pg_temp.expect_eq(
    (select count(*) from auth.get_resource_access_matrix(1, 'test-matrix-3', 'project', '{"project_id": 9999}'::jsonb))
    , (select count(*)
       from const.resource_type rt
                inner join const.resource_type_flag rtf on rtf.resource_type_code = rt.code
       where rt.path <@ 'project'::ext.ltree and rt.is_active = true)
    , 'System user gets full matrix');

-- ============================================================================
-- Inherited + direct flags combined in matrix
-- The matrix shows what applies to every resource of each type under the asked
-- resource (v2.13). For project 3000:
--   project: read (direct)
--   project.documents: read (inherited from project); the write is for folder 1 only
--   project.invoices: read (inherited from project)
-- ============================================================================
do $$
begin
    perform auth.assign_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-matrix-4a', 'project', '{"project_id": 3000}'::jsonb
        , _target_user_id := pg_temp.ctx_bigint('user_3'), _access_flags := array ['read']);

    perform auth.assign_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-matrix-4b', 'project.documents'
        , '{"project_id": 3000, "folder_id": 1}'::jsonb, _target_user_id := pg_temp.ctx_bigint('user_3'), _access_flags := array ['write']);
end $$;

select pg_temp.expect_eq(
    (select count(*)
     from auth.get_resource_access_matrix(pg_temp.ctx_bigint('user_3'), 'test-matrix-4', 'project', '{"project_id": 3000}'::jsonb))
    , 3, 'Matrix for the project has 3 entries');

select pg_temp.expect_eq(
    (select jsonb_build_object('read', bool_or(__access_flag = 'read'), 'write', bool_or(__access_flag = 'write'))
     from auth.get_resource_access_matrix(pg_temp.ctx_bigint('user_3'), 'test-matrix-4', 'project', '{"project_id": 3000}'::jsonb)
     where __resource_type = 'project.documents')
    , '{"read": true, "write": false}'::jsonb
    , 'project level: documents read inherited, write not (it is for folder 1 only)');

select pg_temp.expect_true(
    exists(select
           from auth.get_resource_access_matrix(pg_temp.ctx_bigint('user_3'), 'test-matrix-4', 'project.documents'
               , '{"project_id": 3000, "folder_id": 1}'::jsonb)
           where __resource_type = 'project.documents' and __access_flag = 'write')
    , 'folder 1 level: documents write');
