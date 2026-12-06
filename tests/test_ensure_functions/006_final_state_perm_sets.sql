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
            {"title": "FS Child A", "parent_code": "fs_test_root"},
            {"title": "FS Child B", "parent_code": "fs_test_root"}
        ]'::jsonb, 'fs_test');
    perform pg_temp.grant_user(pg_temp.ctx_bigint('ensurer'), 1, null, 'fs_test_root.fs_child_a');
    perform pg_temp.grant_user(pg_temp.ctx_bigint('ensurer'), 1, null, 'fs_test_root.fs_child_b');
end $$;

-- ============================================================================
-- _is_final_state=false (default) does NOT remove perm sets
-- ============================================================================
-- 2 perm sets with source 'fs_ps_test'
select auth.ensure_perm_sets('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
    '[
        {"title": "FS Set Alpha", "permissions": ["fs_test_root.fs_child_a"]},
        {"title": "FS Set Beta", "permissions": ["fs_test_root.fs_child_a"]}
    ]'::jsonb, 'fs_ps_test');

select pg_temp.expect_eq(
    (select string_agg(ps.code, ',' order by ps.code) from auth.perm_set ps where ps.source = 'fs_ps_test' and ps.tenant_id = 1)
    , 'fs_set_alpha,fs_set_beta', '2 perm sets created with source fs_ps_test');

-- only 1 set, _is_final_state defaults to false
select auth.ensure_perm_sets('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
    , '[{"title": "FS Set Alpha", "permissions": ["fs_test_root.fs_child_a"]}]'::jsonb, 'fs_ps_test');

select pg_temp.expect_eq(
    (select string_agg(ps.code, ',' order by ps.code) from auth.perm_set ps where ps.source = 'fs_ps_test' and ps.tenant_id = 1)
    , 'fs_set_alpha,fs_set_beta', 'Default mode did not remove sets');

-- ============================================================================
-- _is_final_state=true removes unlisted same-source perm sets
-- ============================================================================
-- only Alpha, final_state=true => Beta is removed
select auth.ensure_perm_sets('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
    , '[{"title": "FS Set Alpha", "permissions": ["fs_test_root.fs_child_a"]}]'::jsonb, 'fs_ps_test', 1, true);

select pg_temp.expect_eq(
    (select string_agg(ps.code, ',' order by ps.code) from auth.perm_set ps where ps.source = 'fs_ps_test' and ps.tenant_id = 1)
    , 'fs_set_alpha', 'Final state removed Beta');

-- ============================================================================
-- _is_final_state=true does NOT remove different-source perm sets
-- ============================================================================
select auth.ensure_perm_sets('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
    , '[{"title": "Other Source Set", "permissions": ["fs_test_root.fs_child_a"]}]'::jsonb, 'other_ps_source');

-- final state for the 'fs_ps_test' source, the other-source set exists now
select auth.ensure_perm_sets('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
    , '[{"title": "FS Set Alpha", "permissions": ["fs_test_root.fs_child_a"]}]'::jsonb, 'fs_ps_test', 1, true);

select pg_temp.expect_eq(
    (select string_agg(ps.code, ',' order by ps.code) from auth.perm_set ps where ps.source = 'other_ps_source' and ps.tenant_id = 1)
    , 'other_source_set', 'Different source perm set untouched');

-- ============================================================================
-- _is_final_state=true syncs permissions within existing set (removes extras)
-- ============================================================================
-- an extra permission in Alpha (not final state, so it just adds)
select auth.ensure_perm_sets('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
    , '[{"title": "FS Set Alpha", "permissions": ["fs_test_root.fs_child_a", "fs_test_root.fs_child_b"]}]'::jsonb, 'fs_ps_test');

select pg_temp.expect_eq(
    (select string_agg(p.full_code::text, ',' order by p.full_code)
     from auth.perm_set ps
              inner join auth.perm_set_perm psp on psp.perm_set_id = ps.perm_set_id
              inner join auth.permission p on p.permission_id = psp.permission_id
     where ps.code = 'fs_set_alpha' and ps.tenant_id = 1)
    , 'fs_test_root.fs_child_a,fs_test_root.fs_child_b', 'non-final call added child_b to Alpha');

-- final state with only child_a => child_b is removed from the set
select auth.ensure_perm_sets('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
    , '[{"title": "FS Set Alpha", "permissions": ["fs_test_root.fs_child_a"]}]'::jsonb, 'fs_ps_test', 1, true);

select pg_temp.expect_eq(
    (select string_agg(p.full_code::text, ',' order by p.full_code)
     from auth.perm_set ps
              inner join auth.perm_set_perm psp on psp.perm_set_id = ps.perm_set_id
              inner join auth.permission p on p.permission_id = psp.permission_id
     where ps.code = 'fs_set_alpha' and ps.tenant_id = 1)
    , 'fs_test_root.fs_child_a', 'Within-set permissions synced');
