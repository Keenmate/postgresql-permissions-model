-- ============================================================================
-- _is_final_state=true with null source raises error
-- ============================================================================
-- the original block matched the message '_source is required ...' (a plain raise exception, P0001)
select pg_temp.expect_raises('select * from auth.ensure_user_groups(''test_ef'', {ensurer}, ''test_ensure_functions''
        , ''[{"title": "Dummy Group"}]''::jsonb, 1, null, true)'
    , 'P0001', 'Correctly raised error for null source');

-- ============================================================================
-- _is_final_state=false (default) does NOT remove groups
-- ============================================================================
-- 2 groups with source 'fs_grp_test'
select auth.ensure_user_groups('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
    , '[{"title": "FS Group Alpha"}, {"title": "FS Group Beta"}]'::jsonb, 1, 'fs_grp_test');

select pg_temp.expect_eq(
    (select string_agg(ug.code, ',' order by ug.code) from auth.user_group ug where ug.source = 'fs_grp_test' and ug.tenant_id = 1)
    , 'fs_group_alpha,fs_group_beta', '2 groups created with source fs_grp_test');

-- only 1 group, _is_final_state defaults to false
select auth.ensure_user_groups('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
    , '[{"title": "FS Group Alpha"}]'::jsonb, 1, 'fs_grp_test');

select pg_temp.expect_eq(
    (select string_agg(ug.code, ',' order by ug.code) from auth.user_group ug where ug.source = 'fs_grp_test' and ug.tenant_id = 1)
    , 'fs_group_alpha,fs_group_beta', 'Default mode did not remove groups');

-- ============================================================================
-- _is_final_state=true removes unlisted same-source groups
-- ============================================================================
-- only Alpha, final_state=true => Beta is removed
select auth.ensure_user_groups('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
    , '[{"title": "FS Group Alpha"}]'::jsonb, 1, 'fs_grp_test', true);

select pg_temp.expect_eq(
    (select string_agg(ug.code, ',' order by ug.code) from auth.user_group ug where ug.source = 'fs_grp_test' and ug.tenant_id = 1)
    , 'fs_group_alpha', 'Final state removed Beta');

-- ============================================================================
-- _is_final_state=true does NOT remove different-source groups
-- ============================================================================
select auth.ensure_user_groups('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
    , '[{"title": "Other Source Group"}]'::jsonb, 1, 'other_grp_source');

-- final state for the 'fs_grp_test' source, the other-source group exists now
select auth.ensure_user_groups('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
    , '[{"title": "FS Group Alpha"}]'::jsonb, 1, 'fs_grp_test', true);

select pg_temp.expect_eq(
    (select string_agg(ug.code, ',' order by ug.code) from auth.user_group ug where ug.source = 'other_grp_source' and ug.tenant_id = 1)
    , 'other_source_group', 'Different source group untouched');

-- ============================================================================
-- _is_final_state=true cleans up mappings and permission_assignments
-- ============================================================================
select auth.ensure_user_groups('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
    , '[{"title": "FS Doomed Group", "is_external": true}]'::jsonb, 1, 'fs_grp_test');

-- a mapping and a permission assignment for the doomed group (setup as the system)
do $$
declare
    __group_id int := (select ug.user_group_id from auth.user_group ug where ug.code = 'fs_doomed_group' and ug.tenant_id = 1);
begin
    perform pg_temp.ctx_set('doomed_group', __group_id);

    insert into auth.user_group_mapping (created_by, user_group_id, provider_code, mapped_object_id, mapped_object_name)
    values ('test_ef', __group_id, 'fx_prov', 'doom-guid-001', 'Doom AAD Group');

    perform auth.ensure_permissions('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
        , '[{"title": "FS Test Root", "is_assignable": false}, {"title": "FS Child A", "parent_code": "fs_test_root"}]'::jsonb, 'fs_test');
    perform pg_temp.grant_group(__group_id, 1, null, 'fs_test_root.fs_child_a');
end $$;

select pg_temp.expect_eq(
    jsonb_build_object(
        'mappings', (select count(*) from auth.user_group_mapping where user_group_id = pg_temp.ctx_int('doomed_group')),
        'pa', (select count(*) from auth.permission_assignment where user_group_id = pg_temp.ctx_int('doomed_group')))
    , '{"mappings": 1, "pa": 1}'::jsonb
    , 'the doomed group has a mapping and a permission assignment before the final state');

-- the doomed group removed via final_state
select auth.ensure_user_groups('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
    , '[{"title": "FS Group Alpha"}]'::jsonb, 1, 'fs_grp_test', true);

select pg_temp.expect_eq(
    jsonb_build_object(
        'group', exists(select 1 from auth.user_group where user_group_id = pg_temp.ctx_int('doomed_group')),
        'mappings', (select count(*) from auth.user_group_mapping where user_group_id = pg_temp.ctx_int('doomed_group')),
        'pa', (select count(*) from auth.permission_assignment where user_group_id = pg_temp.ctx_int('doomed_group')))
    , '{"group": false, "mappings": 0, "pa": 0}'::jsonb
    , 'References cleaned up');
