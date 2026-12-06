-- ============================================================================
-- Register parent + child types
-- project: read, write, delete, share
-- project.documents: read, write, delete, export
-- project.invoices: read, write, approve
-- ============================================================================
do $$
begin
    insert into const.resource_type (code, source, path, key_schema)
    values ('project', 'test', 'project'::ext.ltree, '{"project_id": "bigint"}'::jsonb)
    on conflict do nothing;

    insert into const.resource_type_flag (resource_type_code, access_flag_code)
    values ('project', 'read'), ('project', 'write'), ('project', 'delete'), ('project', 'share')
    on conflict do nothing;

    perform unsecure.ensure_resource_access_partition('project');

    -- child types with composite key_schema
    insert into const.resource_type (code, source, path, key_schema)
    values ('project.documents', 'test', 'project.documents'::ext.ltree, '{"project_id": "bigint", "folder_id": "bigint"}'::jsonb)
    on conflict do nothing;

    insert into const.resource_type_flag (resource_type_code, access_flag_code)
    values ('project.documents', 'read'), ('project.documents', 'write'), ('project.documents', 'delete'), ('project.documents', 'export')
    on conflict do nothing;

    insert into const.resource_type (code, source, path, key_schema)
    values ('project.invoices', 'test', 'project.invoices'::ext.ltree, '{"project_id": "bigint", "invoice_id": "bigint"}'::jsonb)
    on conflict do nothing;

    insert into const.resource_type_flag (resource_type_code, access_flag_code)
    values ('project.invoices', 'read'), ('project.invoices', 'write'), ('project.invoices', 'approve')
    on conflict do nothing;

    -- children share the parent's partition (root extracted via split_part)
    perform unsecure.ensure_resource_access_partition('project.documents');
    perform unsecure.ensure_resource_access_partition('project.invoices');
end $$;

select pg_temp.expect_eq(
    (select count(*) from const.resource_type where code in ('project', 'project.documents', 'project.invoices'))
    , 3, '3 hierarchical resource types created');

select pg_temp.expect_eq((select count(*) from const.resource_type where path <@ 'project'::ext.ltree)
    , 3, 'ltree hierarchy correct (3 types under project)');

-- ============================================================================
-- Grant on parent, child inherits read access
-- (ancestor key extraction uses the parent's key_schema)
-- ============================================================================
select from auth.assign_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-hier-2', 'project', '{"project_id": 1000}'::jsonb
    , _target_user_id := pg_temp.ctx_bigint('user_2'), _access_flags := array ['read']);

select pg_temp.expect_true(
    auth.has_resource_access(pg_temp.ctx_bigint('user_2'), 'test-hier-2', 'project.documents'
        , '{"project_id": 1000, "folder_id": 1}'::jsonb, 'read', 1, false)
    , 'Child type inherited read from parent grant');

select pg_temp.expect_true(
    auth.has_resource_access(pg_temp.ctx_bigint('user_2'), 'test-hier-2', 'project.invoices'
        , '{"project_id": 1000, "invoice_id": 1}'::jsonb, 'read', 1, false)
    , 'Second child type also inherited read from parent grant');

-- ============================================================================
-- Direct child grant works independently (write on project.documents for user_3)
-- ============================================================================
select from auth.assign_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-hier-3', 'project.documents'
    , '{"project_id": 1000, "folder_id": 1}'::jsonb, _target_user_id := pg_temp.ctx_bigint('user_3'), _access_flags := array ['write']);

select pg_temp.expect_true(
    auth.has_resource_access(pg_temp.ctx_bigint('user_3'), 'test-hier-3', 'project.documents'
        , '{"project_id": 1000, "folder_id": 1}'::jsonb, 'write', 1, false)
    , 'Direct child grant works (write on project.documents)');

select pg_temp.expect_false(
    auth.has_resource_access(pg_temp.ctx_bigint('user_3'), 'test-hier-3', 'project', '{"project_id": 1000}'::jsonb, 'write', 1, false)
    , 'Child grant does NOT propagate up to parent');

-- ============================================================================
-- Deny on child overrides parent grant (user_2 has read on project 1000)
-- ============================================================================
select from auth.deny_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-hier-4', 'project.invoices'
    , '{"project_id": 1000, "invoice_id": 1}'::jsonb, pg_temp.ctx_bigint('user_2'), array ['read']);

select pg_temp.expect_false(
    auth.has_resource_access(pg_temp.ctx_bigint('user_2'), 'test-hier-4', 'project.invoices'
        , '{"project_id": 1000, "invoice_id": 1}'::jsonb, 'read', 1, false)
    , 'Deny on child overrides parent grant');

select pg_temp.expect_true(
    auth.has_resource_access(pg_temp.ctx_bigint('user_2'), 'test-hier-4', 'project.documents'
        , '{"project_id": 1000, "folder_id": 1}'::jsonb, 'read', 1, false)
    , 'Deny on one child does not affect sibling');

-- ============================================================================
-- Group grant on parent cascades to child (write on project 2000 to editors)
-- ============================================================================
select from auth.assign_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-hier-5', 'project', '{"project_id": 2000}'::jsonb
    , _user_group_id := pg_temp.ctx_int('group_1'), _access_flags := array ['write']);

select pg_temp.expect_true(
    auth.has_resource_access(pg_temp.ctx_bigint('user_2'), 'test-hier-5', 'project.documents'
        , '{"project_id": 2000, "folder_id": 1}'::jsonb, 'write', 1, false)
    , 'Group grant on parent cascades to child');
