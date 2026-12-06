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
do $$
declare
    __before int;
begin
    -- 3 permissions with source 'fs_test'
    perform auth.ensure_permissions('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
        '[
            {"title": "FS Test Root", "is_assignable": false},
            {"title": "FS Child A", "parent_code": "fs_test_root"},
            {"title": "FS Child B", "parent_code": "fs_test_root"}
        ]'::jsonb, 'fs_test');

    select count(*) into __before from auth.permission where source = 'fs_test';

    -- only 1 item, but _is_final_state defaults to false
    perform auth.ensure_permissions('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
        , '[{"title": "FS Test Root", "is_assignable": false}]'::jsonb, 'fs_test');

    perform pg_temp.expect_eq(
        jsonb_build_object('before', __before, 'after', (select count(*) from auth.permission where source = 'fs_test'))
        , '{"before": 3, "after": 3}'::jsonb
        , 'Default mode did not remove anything');
end $$;

-- ============================================================================
-- _is_final_state=true removes unlisted same-source permissions
-- ============================================================================
do $$
begin
    -- only root + child_a, final_state=true => child_b is removed
    perform auth.ensure_permissions('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
        '[
            {"title": "FS Test Root", "is_assignable": false},
            {"title": "FS Child A", "parent_code": "fs_test_root"}
        ]'::jsonb, 'fs_test', true);
end $$;

select pg_temp.expect_eq(
    jsonb_build_object(
        'count', (select count(*) from auth.permission where source = 'fs_test'),
        'root', exists(select 1 from auth.permission where full_code = 'fs_test_root'::ltree),
        'a', exists(select 1 from auth.permission where full_code = 'fs_test_root.fs_child_a'::ltree),
        'b', exists(select 1 from auth.permission where full_code = 'fs_test_root.fs_child_b'::ltree))
    , '{"count": 2, "root": true, "a": true, "b": false}'::jsonb
    , 'Final state removed child_b');

-- ============================================================================
-- _is_final_state=true does NOT remove different-source permissions
-- ============================================================================
do $$
begin
    perform auth.ensure_permissions('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
        , '[{"title": "Other Source Perm"}]'::jsonb, 'other_source');

    -- final state for the 'fs_test' source
    perform auth.ensure_permissions('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
        '[
            {"title": "FS Test Root", "is_assignable": false},
            {"title": "FS Child A", "parent_code": "fs_test_root"}
        ]'::jsonb, 'fs_test', true);
end $$;

select pg_temp.expect_eq((select count(*) from auth.permission where source = 'other_source')
    , 1::bigint, 'Different source permission untouched');

-- ============================================================================
-- _is_final_state=true cleans up perm_set_perm and permission_assignment
-- ============================================================================
do $$
declare
    __perm_id     int;
    __perm_set_id int;
begin
    -- a permission that will be removed
    perform auth.ensure_permissions('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
        , '[{"title": "FS Doomed Perm", "parent_code": "fs_test_root"}]'::jsonb, 'fs_test');

    select permission_id into __perm_id
    from auth.permission where full_code = 'fs_test_root.fs_doomed_perm'::ltree;

    -- linked to a perm set and assigned directly
    insert into auth.perm_set (created_by, updated_by, tenant_id, code, source)
    values ('test_ef', 'test_ef', 1, 'fs_doom_set', 'fs_test_ref')
    returning perm_set_id into __perm_set_id;

    insert into auth.perm_set_perm (created_by, perm_set_id, permission_id)
    values ('test_ef', __perm_set_id, __perm_id);

    insert into auth.permission_assignment (created_by, permission_id, user_id, tenant_id)
    values ('test_ef', __perm_id, pg_temp.ctx_bigint('holder'), 1);

    -- fs_doomed_perm removed via final_state
    perform auth.ensure_permissions('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
        '[
            {"title": "FS Test Root", "is_assignable": false},
            {"title": "FS Child A", "parent_code": "fs_test_root"}
        ]'::jsonb, 'fs_test', true);

    perform pg_temp.expect_eq(
        jsonb_build_object(
            'perm_exists', exists(select 1 from auth.permission where permission_id = __perm_id),
            'psp', (select count(*) from auth.perm_set_perm where permission_id = __perm_id),
            'pa', (select count(*) from auth.permission_assignment where permission_id = __perm_id))
        , '{"perm_exists": false, "psp": 0, "pa": 0}'::jsonb
        , 'References cleaned up');

    delete from auth.perm_set where perm_set_id = __perm_set_id;
end $$;
