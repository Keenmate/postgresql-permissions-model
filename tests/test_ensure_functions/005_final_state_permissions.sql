-- ============================================================================
-- _is_final_state=true with null source raises error
-- ============================================================================
-- the original block matched the message '_source is required ...' (a plain raise exception, P0001)
select pg_temp.expect_raises('select * from auth.ensure_permissions(''test_ef'', {ensurer}, ''test_ensure_functions''
        , ''[{"title": "Dummy Perm"}]''::jsonb, null, true)'
    , 'P0001', 'Correctly raised error for null source');

-- ============================================================================
-- _is_final_state=false (default) does NOT remove anything
-- ============================================================================
-- 3 permissions with source 'fs_test'
select auth.ensure_permissions('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
    '[
        {"title": "FS Test Root", "is_assignable": false},
        {"title": "FS Child A", "parent_code": "fs_test_root"},
        {"title": "FS Child B", "parent_code": "fs_test_root"}
    ]'::jsonb, 'fs_test');

select pg_temp.expect_eq(
    (select string_agg(p.full_code::text, ',' order by p.full_code) from auth.permission p where p.source = 'fs_test')
    , 'fs_test_root,fs_test_root.fs_child_a,fs_test_root.fs_child_b', '3 permissions created with source fs_test');

-- only 1 item, but _is_final_state defaults to false
select auth.ensure_permissions('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
    , '[{"title": "FS Test Root", "is_assignable": false}]'::jsonb, 'fs_test');

select pg_temp.expect_eq(
    (select string_agg(p.full_code::text, ',' order by p.full_code) from auth.permission p where p.source = 'fs_test')
    , 'fs_test_root,fs_test_root.fs_child_a,fs_test_root.fs_child_b', 'Default mode did not remove anything');

-- ============================================================================
-- _is_final_state=true removes unlisted same-source permissions
-- ============================================================================
-- only root + child_a, final_state=true => child_b is removed
select auth.ensure_permissions('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
    '[
        {"title": "FS Test Root", "is_assignable": false},
        {"title": "FS Child A", "parent_code": "fs_test_root"}
    ]'::jsonb, 'fs_test', true);

select pg_temp.expect_eq(
    (select string_agg(p.full_code::text, ',' order by p.full_code) from auth.permission p where p.source = 'fs_test')
    , 'fs_test_root,fs_test_root.fs_child_a', 'Final state removed child_b');

-- ============================================================================
-- _is_final_state=true does NOT remove different-source permissions
-- ============================================================================
select auth.ensure_permissions('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
    , '[{"title": "Other Source Perm"}]'::jsonb, 'other_source');

-- final state for the 'fs_test' source, the other-source permission exists now
select auth.ensure_permissions('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
    '[
        {"title": "FS Test Root", "is_assignable": false},
        {"title": "FS Child A", "parent_code": "fs_test_root"}
    ]'::jsonb, 'fs_test', true);

select pg_temp.expect_eq(
    (select string_agg(p.full_code::text, ',' order by p.full_code) from auth.permission p where p.source = 'other_source')
    , 'other_source_perm', 'Different source permission untouched');

-- ============================================================================
-- _is_final_state=true cleans up perm_set_perm and permission_assignment
-- ============================================================================
-- a permission that will be removed, in a perm set and assigned directly to holder
select auth.ensure_permissions('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
    , '[{"title": "FS Doomed Perm", "parent_code": "fs_test_root"}]'::jsonb, 'fs_test');

do $$
begin
    perform pg_temp.ctx_set('doomed_perm', (select p.permission_id from auth.permission p
                                            where p.full_code = 'fs_test_root.fs_doomed_perm'::ltree));
    perform pg_temp.new_perm_set('fs_doom_set', 1, array['fs_test_root.fs_doomed_perm']);
    perform pg_temp.grant_user(pg_temp.ctx_bigint('holder'), 1, null, 'fs_test_root.fs_doomed_perm');
end $$;

select pg_temp.expect_eq(
    jsonb_build_object(
        'psp', (select count(*) from auth.perm_set_perm where permission_id = pg_temp.ctx_int('doomed_perm')),
        'pa', (select count(*) from auth.permission_assignment
               where permission_id = pg_temp.ctx_int('doomed_perm') and user_id = pg_temp.ctx_bigint('holder')))
    , '{"psp": 1, "pa": 1}'::jsonb
    , 'the doomed permission is in a perm set and assigned to holder before the final state');

-- fs_doomed_perm removed via final_state
select auth.ensure_permissions('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
    '[
        {"title": "FS Test Root", "is_assignable": false},
        {"title": "FS Child A", "parent_code": "fs_test_root"}
    ]'::jsonb, 'fs_test', true);

select pg_temp.expect_eq(
    jsonb_build_object(
        'perm_exists', exists(select 1 from auth.permission where permission_id = pg_temp.ctx_int('doomed_perm')),
        'psp', (select count(*) from auth.perm_set_perm where permission_id = pg_temp.ctx_int('doomed_perm')),
        'pa', (select count(*) from auth.permission_assignment where permission_id = pg_temp.ctx_int('doomed_perm')),
        'set_kept', exists(select 1 from auth.perm_set where perm_set_id = pg_temp.ctx_int('fs_doom_set')))
    , '{"perm_exists": false, "psp": 0, "pa": 0, "set_kept": true}'::jsonb
    , 'References cleaned up, the perm set itself stays');
