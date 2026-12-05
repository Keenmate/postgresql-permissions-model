-- ============================================================================
-- auth.create_perm_set creates a perm set
-- ============================================================================
do $$
declare
    __perm_set_id   int;
    __perm_set_code text;
begin
    select ps.__perm_set_id, ps.__code
    from auth.create_perm_set('perm_crud_test', 1, 'pc-corr-4', 'PC Test Perm Set',
        false, true, array[pg_temp.ctx_get('child_perm_code')]) ps
    into __perm_set_id, __perm_set_code;

    perform pg_temp.ctx_set('perm_set_id', __perm_set_id);
    perform pg_temp.ctx_set('perm_set_code', __perm_set_code);
    perform pg_temp.assert_not_null(__perm_set_id, 'perm set id');
    perform pg_temp.expect_eq(__perm_set_code, 'pc_test_perm_set', 'perm set created');
end $$;

-- ============================================================================
-- auth.update_perm_set updates the title
-- ============================================================================
select pg_temp.expect_eq(
    (select ps.__perm_set_id
     from auth.update_perm_set('perm_crud_test', 1, 'pc-corr-5', pg_temp.ctx_int('perm_set_id'), 'PC Test Perm Set Updated') ps)
    , pg_temp.ctx_int('perm_set_id'), 'perm set updated');

-- ============================================================================
-- delete perm set by direct SQL (no auth.delete_perm_set function exists)
-- ============================================================================
do $$
declare
    __perm_set_id int := pg_temp.ctx_int('perm_set_id');
begin
    delete from auth.permission_assignment where perm_set_id = __perm_set_id;
    delete from auth.perm_set_perm where perm_set_id = __perm_set_id;
    delete from auth.perm_set where perm_set_id = __perm_set_id;

    perform pg_temp.expect_false(exists(select from auth.perm_set where perm_set_id = __perm_set_id), 'perm set deleted');
end $$;

-- ============================================================================
-- recreate perm set for the assignment tests
-- ============================================================================
do $$
declare
    __perm_set_id   int;
    __perm_set_code text;
begin
    select ps.__perm_set_id, ps.__code
    from auth.create_perm_set('perm_crud_test', 1, 'pc-corr-7', 'PC Test Perm Set 2',
        false, true, array[pg_temp.ctx_get('child_perm_code')]) ps
    into __perm_set_id, __perm_set_code;

    perform pg_temp.ctx_set('perm_set_id', __perm_set_id);
    perform pg_temp.ctx_set('perm_set_code', __perm_set_code);
    perform pg_temp.expect_true(__perm_set_id is not null, 'perm set recreated');
end $$;
