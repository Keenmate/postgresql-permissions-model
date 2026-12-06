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
do $$
declare
    __before int;
begin
    -- 2 groups with source 'fs_grp_test'
    perform auth.ensure_user_groups('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
        , '[{"title": "FS Group Alpha"}, {"title": "FS Group Beta"}]'::jsonb, 1, 'fs_grp_test');

    select count(*) into __before from auth.user_group where source = 'fs_grp_test' and tenant_id = 1;

    -- only 1 group, _is_final_state defaults to false
    perform auth.ensure_user_groups('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
        , '[{"title": "FS Group Alpha"}]'::jsonb, 1, 'fs_grp_test');

    perform pg_temp.expect_eq(
        jsonb_build_object('before', __before, 'after', (select count(*) from auth.user_group where source = 'fs_grp_test' and tenant_id = 1))
        , '{"before": 2, "after": 2}'::jsonb
        , 'Default mode did not remove groups');
end $$;

-- ============================================================================
-- _is_final_state=true removes unlisted same-source groups
-- ============================================================================
-- only Alpha, final_state=true => Beta is removed
do $$
begin
    perform auth.ensure_user_groups('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
        , '[{"title": "FS Group Alpha"}]'::jsonb, 1, 'fs_grp_test', true);
end $$;

select pg_temp.expect_eq(
    jsonb_build_object(
        'count', (select count(*) from auth.user_group where source = 'fs_grp_test' and tenant_id = 1),
        'alpha', exists(select 1 from auth.user_group where code = 'fs_group_alpha' and tenant_id = 1),
        'beta', exists(select 1 from auth.user_group where code = 'fs_group_beta' and tenant_id = 1))
    , '{"count": 1, "alpha": true, "beta": false}'::jsonb
    , 'Final state removed Beta');

-- ============================================================================
-- _is_final_state=true does NOT remove different-source groups
-- ============================================================================
do $$
begin
    perform auth.ensure_user_groups('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
        , '[{"title": "Other Source Group"}]'::jsonb, 1, 'other_grp_source');

    -- final state for the 'fs_grp_test' source
    perform auth.ensure_user_groups('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
        , '[{"title": "FS Group Alpha"}]'::jsonb, 1, 'fs_grp_test', true);
end $$;

select pg_temp.expect_eq((select count(*) from auth.user_group where source = 'other_grp_source' and tenant_id = 1)
    , 1::bigint, 'Different source group untouched');

-- ============================================================================
-- _is_final_state=true cleans up mappings and permission_assignments
-- ============================================================================
do $$
declare
    __group_id int;
begin
    perform auth.ensure_user_groups('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
        , '[{"title": "FS Doomed Group", "is_external": true}]'::jsonb, 1, 'fs_grp_test');

    select user_group_id into __group_id
    from auth.user_group where code = 'fs_doomed_group' and tenant_id = 1;

    -- a mapping and a permission assignment for the doomed group
    insert into auth.user_group_mapping (created_by, user_group_id, provider_code, mapped_object_id, mapped_object_name)
    values ('test_ef', __group_id, 'fx_prov', 'doom-guid-001', 'Doom AAD Group');

    perform auth.ensure_permissions('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
        , '[{"title": "FS Test Root", "is_assignable": false}, {"title": "FS Child A", "parent_code": "fs_test_root"}]'::jsonb, 'fs_test');

    insert into auth.permission_assignment (created_by, user_group_id, permission_id, tenant_id)
    select 'test_ef', __group_id, p.permission_id, 1
    from auth.permission p where p.full_code = 'fs_test_root.fs_child_a'::ltree;

    -- the doomed group removed via final_state
    perform auth.ensure_user_groups('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
        , '[{"title": "FS Group Alpha"}]'::jsonb, 1, 'fs_grp_test', true);

    perform pg_temp.expect_eq(
        jsonb_build_object(
            'group', exists(select 1 from auth.user_group where user_group_id = __group_id),
            'mappings', (select count(*) from auth.user_group_mapping where user_group_id = __group_id),
            'pa', (select count(*) from auth.permission_assignment where user_group_id = __group_id))
        , '{"group": false, "mappings": 0, "pa": 0}'::jsonb
        , 'References cleaned up');
end $$;
