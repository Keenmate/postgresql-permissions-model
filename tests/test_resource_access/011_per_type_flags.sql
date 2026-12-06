-- ============================================================================
-- Grant with invalid flag for typed resource raises 35006
-- ('folder' allows read, write, delete, share - not approve)
-- ============================================================================
select pg_temp.expect_raises(
    'select auth.assign_resource_access(''test'', {user_1}, ''test-ptf-1'', ''folder'', ''{"id": 500}''::jsonb
        , _target_user_id := {user_2}, _access_flags := array [''approve''])'
    , '35006', 'Grant with invalid flag raised 35006');

-- ============================================================================
-- Deny with invalid flag for typed resource raises 35006 ('folder' does not allow export)
-- ============================================================================
select pg_temp.expect_raises(
    'select auth.deny_resource_access(''test'', {user_1}, ''test-ptf-2'', ''folder'', ''{"id": 500}''::jsonb
        , {user_2}, array [''export''])'
    , '35006', 'Deny with invalid flag raised 35006');

-- ============================================================================
-- Grant with valid flags succeeds ('document' allows read, write, delete, share, export)
-- ============================================================================
select from auth.assign_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-ptf-3', 'document', '{"id": 600}'::jsonb
    , _target_user_id := pg_temp.ctx_bigint('user_2'), _access_flags := array ['read', 'export']);

select pg_temp.expect_eq(
    (select count(*) from auth.resource_access
     where resource_type = 'document' and resource_id = '{"id": 600}'::jsonb
       and user_id = pg_temp.ctx_bigint('user_2') and is_deny = false)
    , 2, 'Grant with valid flags created 2 rows');

select pg_temp.expect_eq(
    auth.revoke_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-ptf-3', 'document', '{"id": 600}'::jsonb
        , _target_user_id := pg_temp.ctx_bigint('user_2'))
    , 2, 'revoke removed both flags of document 600');

-- ============================================================================
-- Mixed valid + invalid flags - entire grant fails, no partial rows
-- ============================================================================
select pg_temp.expect_raises(
    'select auth.assign_resource_access(''test'', {user_1}, ''test-ptf-4'', ''folder'', ''{"id": 700}''::jsonb
        , _target_user_id := {user_2}, _access_flags := array [''read'', ''approve''])'
    , '35006', 'Mixed flags raised 35006');

select pg_temp.expect_eq(
    (select count(*) from auth.resource_access
     where resource_type = 'folder' and resource_id = '{"id": 700}'::jsonb and user_id = pg_temp.ctx_bigint('user_2'))
    , 0, 'No partial grant rows created');

-- ============================================================================
-- Type with no flag mappings allows all flags (backward compat)
-- ============================================================================
do $$
begin
    insert into const.resource_type (code, source, path, key_schema)
    values ('ptf_untyped', 'test', 'ptf_untyped'::ext.ltree, '{"id": "bigint"}'::jsonb);

    perform unsecure.ensure_resource_access_partition('ptf_untyped');
end $$;

select from auth.assign_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-ptf-5', 'ptf_untyped', '{"id": 800}'::jsonb
    , _target_user_id := pg_temp.ctx_bigint('user_2'), _access_flags := array ['read', 'approve', 'export']);

select pg_temp.expect_eq(
    (select count(*) from auth.resource_access
     where resource_type = 'ptf_untyped' and resource_id = '{"id": 800}'::jsonb and user_id = pg_temp.ctx_bigint('user_2'))
    , 3, 'Untyped resource accepted all 3 flags');

select pg_temp.expect_eq(
    auth.revoke_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-ptf-5', 'ptf_untyped', '{"id": 800}'::jsonb
        , _target_user_id := pg_temp.ctx_bigint('user_2'))
    , 3, 'revoke removed all 3 untyped flags');

-- ============================================================================
-- get_resource_types returns access_flags
-- ============================================================================
select pg_temp.expect_eq((select array_length(__access_flags, 1) from auth.get_resource_types() where __code = 'document')
    , 5, 'document type returned 5 access_flags');

select pg_temp.expect_eq((select array_length(__access_flags, 1) from auth.get_resource_types() where __code = 'folder')
    , 4, 'folder type returned 4 access_flags');

select pg_temp.expect_eq((select __access_flags from auth.get_resource_types() where __code = 'ptf_untyped')
    , null::text[], 'Untyped resource returned null access_flags');

-- ============================================================================
-- ensure_resource_types registers per-type flags
-- ============================================================================
select from auth.ensure_resource_types('test', pg_temp.ctx_bigint('type_admin'), 'test-ptf-7', '[
    {"code": "ptf_ensured", "title": "PTF Ensured",
     "key_schema": {"id": "bigint"},
     "access_flags": ["read", "write", "approve"]}
]'::jsonb, _source := 'test');

select pg_temp.expect_eq((select count(*) from const.resource_type_flag where resource_type_code = 'ptf_ensured')
    , 3, 'ensure_resource_types created 3 flag mappings');

select pg_temp.expect_eq((select array_length(__access_flags, 1) from auth.get_resource_types() where __code = 'ptf_ensured')
    , 3, 'get_resource_types returns 3 flags for ensured type');

-- ============================================================================
-- create_resource_type registers per-type flags
-- ============================================================================
select from auth.create_resource_type('test', pg_temp.ctx_bigint('type_admin'), 'test-ptf-8', 'ptf_created', 'PTF Created'
    , _key_schema := '{"id": "bigint"}'::jsonb, _access_flags := array ['read', 'delete'], _source := 'test');

select pg_temp.expect_eq((select count(*) from const.resource_type_flag where resource_type_code = 'ptf_created')
    , 2, 'create_resource_type created 2 flag mappings');

-- ============================================================================
-- Hierarchical types - child type validates its own flags
-- (share is valid for project, not for project.invoices)
-- ============================================================================
select pg_temp.expect_raises(
    'select auth.assign_resource_access(''test'', {user_1}, ''test-ptf-9'', ''project.invoices''
        , ''{"project_id": 9000, "invoice_id": 1}''::jsonb, _target_user_id := {user_2}, _access_flags := array [''share''])'
    , '35006', 'Child type rejects parent-only flag (share on invoices)');

-- ============================================================================
-- Matrix respects per-type flags for system user (4 + 4 + 3 = 11)
--   user 1 on purpose: this case tests the user-1 shortcut
-- ============================================================================
select pg_temp.expect_eq(
    (select count(*) from auth.get_resource_access_matrix(1, 'test-ptf-10', 'project', '{"project_id": 9999}'::jsonb))
    , 11::bigint
    , 'System user matrix has per-type flag count entries');

-- ============================================================================
-- Grant valid child-specific flag succeeds (approve on project.invoices, not on project)
-- ============================================================================
select from auth.assign_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-ptf-11', 'project.invoices'
    , '{"project_id": 9000, "invoice_id": 1}'::jsonb, _target_user_id := pg_temp.ctx_bigint('user_3'), _access_flags := array ['approve']);

select pg_temp.expect_true(
    auth.has_resource_access(pg_temp.ctx_bigint('user_3'), 'test-ptf-11', 'project.invoices'
        , '{"project_id": 9000, "invoice_id": 1}'::jsonb, 'approve', 1, false)
    , 'Grant with child-specific flag (approve on invoices) works');

select pg_temp.expect_eq(
    auth.revoke_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-ptf-11', 'project.invoices'
        , '{"project_id": 9000, "invoice_id": 1}'::jsonb, _target_user_id := pg_temp.ctx_bigint('user_3'))
    , 1, 'revoke removed the approve flag');

-- ============================================================================
-- ensure_access_flags creates new global flags
-- ============================================================================
select from auth.ensure_access_flags('test', pg_temp.ctx_bigint('type_admin'), 'test-ptf-12', '[
    {"code": "ptf_comment", "title": "Comment"},
    {"code": "ptf_subscribe", "title": "Subscribe"}
]'::jsonb, _source := 'test');

select pg_temp.expect_eq((select count(*) from const.resource_access_flag where code in ('ptf_comment', 'ptf_subscribe'))
    , 2, '2 custom flags created');

-- ============================================================================
-- ensure_access_flags is idempotent (same flag + one existing core flag)
-- ============================================================================
select from auth.ensure_access_flags('test', pg_temp.ctx_bigint('type_admin'), 'test-ptf-13', '[
    {"code": "ptf_comment", "title": "Comment"},
    {"code": "read", "title": "Read"}
]'::jsonb, _source := 'test');

select pg_temp.expect_eq((select count(*) from const.resource_access_flag where code in ('ptf_comment', 'ptf_subscribe'))
    , 2, 'Idempotent - no duplicates created');

-- ============================================================================
-- get_access_flags lists all flags (6 core + 2 test = 8)
-- ============================================================================
select pg_temp.expect_eq((select string_agg(__code, ',' order by __code) from auth.get_access_flags())
    , 'approve,delete,export,ptf_comment,ptf_subscribe,read,share,write', 'get_access_flags returned the 6 core + 2 test flags');

select pg_temp.expect_eq((select count(*) from auth.get_access_flags(_source := 'test'))
    , 2, 'get_access_flags filtered by source returned 2');

-- ============================================================================
-- ensure_resource_type_flags sets exact flag set
-- folder: read, write, delete, share -> read, write, approve
-- ============================================================================
select from auth.ensure_resource_type_flags('test', pg_temp.ctx_bigint('type_admin'), 'test-ptf-15', 'folder'
    , array ['read', 'write', 'approve']);

select pg_temp.expect_eq((select count(*) from const.resource_type_flag where resource_type_code = 'folder')
    , 3, 'folder now has exactly 3 flags');

select pg_temp.expect_false(
    exists(select from const.resource_type_flag where resource_type_code = 'folder' and access_flag_code = 'share')
    , 'share was removed from folder');

select pg_temp.expect_true(
    exists(select from const.resource_type_flag where resource_type_code = 'folder' and access_flag_code = 'approve')
    , 'approve was added to folder');

-- restore the original folder flags
select from auth.ensure_resource_type_flags('test', pg_temp.ctx_bigint('type_admin'), 'test-ptf-15r', 'folder'
    , array ['read', 'write', 'delete', 'share']);

-- ============================================================================
-- ensure_resource_type_flags with empty array clears all mappings
-- ============================================================================
do $$
begin
    insert into const.resource_type (code, source, path, key_schema)
    values ('ptf_clearable', 'test', 'ptf_clearable'::ext.ltree, '{"id": "bigint"}'::jsonb);

    perform unsecure.ensure_resource_access_partition('ptf_clearable');
end $$;

select from auth.ensure_resource_type_flags('test', pg_temp.ctx_bigint('type_admin'), 'test-ptf-16a', 'ptf_clearable'
    , array ['read', 'write']);

select pg_temp.expect_eq((select count(*) from const.resource_type_flag where resource_type_code = 'ptf_clearable')
    , 2, 'ptf_clearable has 2 flags initially');

select from auth.ensure_resource_type_flags('test', pg_temp.ctx_bigint('type_admin'), 'test-ptf-16b', 'ptf_clearable'
    , array []::text[]);

select pg_temp.expect_eq((select count(*) from const.resource_type_flag where resource_type_code = 'ptf_clearable')
    , 0, 'All flag mappings cleared - type now allows all flags');

select from auth.assign_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-ptf-16', 'ptf_clearable', '{"id": 900}'::jsonb
    , _target_user_id := pg_temp.ctx_bigint('user_2'), _access_flags := array ['approve', 'export']);

select pg_temp.expect_eq(
    (select count(*) from auth.resource_access
     where resource_type = 'ptf_clearable' and resource_id = '{"id": 900}'::jsonb and user_id = pg_temp.ctx_bigint('user_2'))
    , 2, 'Cleared type accepts any flags');

-- ============================================================================
-- ensure_resource_type_flags with null is no-op
-- ============================================================================
do $$
declare
    __count_before bigint;
begin
    select count(*) from const.resource_type_flag where resource_type_code = 'document' into __count_before;

    perform auth.ensure_resource_type_flags('test', pg_temp.ctx_bigint('type_admin'), 'test-ptf-17', 'document', null);

    perform pg_temp.expect_eq((select count(*) from const.resource_type_flag where resource_type_code = 'document')
        , __count_before, 'Null is no-op (flags unchanged)');
end $$;
