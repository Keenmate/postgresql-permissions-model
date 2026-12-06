-- ============================================================================
-- _is_final_state=true with null source raises error
-- ============================================================================
-- the original block matched the message '_source is required ...' (a plain raise exception, P0001)
select pg_temp.expect_raises('select * from auth.ensure_perm_sets(''test_ef'', {ensurer}, ''test_ensure_functions''
        , ''[{"title": "Dummy Set", "permissions": []}]''::jsonb, null, 1, true)'
    , 'P0001', 'Correctly raised error for null source');

-- the permissions the sets carry; D-19: the ensurer must hold them
do $$
begin
    perform auth.ensure_permissions('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
        '[
            {"title": "FS Test Root", "is_assignable": false},
            {"title": "FS Child A", "parent_code": "fs_test_root"}
        ]'::jsonb, 'fs_test');
    perform pg_temp.grant_user(pg_temp.ctx_bigint('ensurer'), 1, null, 'fs_test_root.fs_child_a');
end $$;

-- ============================================================================
-- _is_final_state=false (default) does NOT remove perm sets
-- ============================================================================
do $$
declare
    __before int;
begin
    perform auth.ensure_permissions('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
        '[
            {"title": "FS Test Root", "is_assignable": false},
            {"title": "FS Child A", "parent_code": "fs_test_root"}
        ]'::jsonb, 'fs_test');

    -- 2 perm sets with source 'fs_ps_test'
    perform auth.ensure_perm_sets('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
        '[
            {"title": "FS Set Alpha", "permissions": ["fs_test_root.fs_child_a"]},
            {"title": "FS Set Beta", "permissions": ["fs_test_root.fs_child_a"]}
        ]'::jsonb, 'fs_ps_test');

    select count(*) into __before from auth.perm_set where source = 'fs_ps_test' and tenant_id = 1;

    -- only 1 set, _is_final_state defaults to false
    perform auth.ensure_perm_sets('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
        , '[{"title": "FS Set Alpha", "permissions": ["fs_test_root.fs_child_a"]}]'::jsonb, 'fs_ps_test');

    perform pg_temp.expect_eq(
        jsonb_build_object('before', __before, 'after', (select count(*) from auth.perm_set where source = 'fs_ps_test' and tenant_id = 1))
        , '{"before": 2, "after": 2}'::jsonb
        , 'Default mode did not remove sets');
end $$;

-- ============================================================================
-- _is_final_state=true removes unlisted same-source perm sets
-- ============================================================================
-- only Alpha, final_state=true => Beta is removed
do $$
begin
    perform auth.ensure_perm_sets('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
        , '[{"title": "FS Set Alpha", "permissions": ["fs_test_root.fs_child_a"]}]'::jsonb, 'fs_ps_test', 1, true);
end $$;

select pg_temp.expect_eq(
    jsonb_build_object(
        'count', (select count(*) from auth.perm_set where source = 'fs_ps_test' and tenant_id = 1),
        'alpha', exists(select 1 from auth.perm_set where code = 'fs_set_alpha' and tenant_id = 1),
        'beta', exists(select 1 from auth.perm_set where code = 'fs_set_beta' and tenant_id = 1))
    , '{"count": 1, "alpha": true, "beta": false}'::jsonb
    , 'Final state removed Beta');

-- ============================================================================
-- _is_final_state=true does NOT remove different-source perm sets
-- ============================================================================
do $$
begin
    perform auth.ensure_perm_sets('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
        , '[{"title": "Other Source Set", "permissions": ["fs_test_root.fs_child_a"]}]'::jsonb, 'other_ps_source');

    -- final state for the 'fs_ps_test' source
    perform auth.ensure_perm_sets('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
        , '[{"title": "FS Set Alpha", "permissions": ["fs_test_root.fs_child_a"]}]'::jsonb, 'fs_ps_test', 1, true);
end $$;

select pg_temp.expect_eq((select count(*) from auth.perm_set where source = 'other_ps_source' and tenant_id = 1)
    , 1::bigint, 'Different source perm set untouched');

-- ============================================================================
-- _is_final_state=true syncs permissions within existing set (removes extras)
-- ============================================================================
do $$
begin
    perform auth.ensure_permissions('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
        , '[{"title": "FS Child B", "parent_code": "fs_test_root"}]'::jsonb, 'fs_test');
    perform pg_temp.grant_user(pg_temp.ctx_bigint('ensurer'), 1, null, 'fs_test_root.fs_child_b');
end $$;

do $$
declare
    __perm_set_id int;
begin

    -- an extra permission in Alpha (not final state, so it just adds)
    perform auth.ensure_perm_sets('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
        , '[{"title": "FS Set Alpha", "permissions": ["fs_test_root.fs_child_a", "fs_test_root.fs_child_b"]}]'::jsonb, 'fs_ps_test');

    select ps.perm_set_id into __perm_set_id
    from auth.perm_set ps where ps.code = 'fs_set_alpha' and ps.tenant_id = 1;

    -- setup check, no case of its own
    perform pg_temp.assert_eq((select count(*) from auth.perm_set_perm where perm_set_id = __perm_set_id)
        , 2::bigint, 'Setup - 2 permissions in set');

    -- final state with only child_a => child_b is removed from the set
    perform auth.ensure_perm_sets('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
        , '[{"title": "FS Set Alpha", "permissions": ["fs_test_root.fs_child_a"]}]'::jsonb, 'fs_ps_test', 1, true);

    perform pg_temp.expect_eq(
        jsonb_build_object(
            'count', (select count(*) from auth.perm_set_perm where perm_set_id = __perm_set_id),
            'has_a', exists(select 1
                            from auth.perm_set_perm psp
                                     inner join auth.permission p on p.permission_id = psp.permission_id
                            where psp.perm_set_id = __perm_set_id and p.full_code = 'fs_test_root.fs_child_a'::ltree))
        , '{"count": 1, "has_a": true}'::jsonb
        , 'Within-set permissions synced');
end $$;
