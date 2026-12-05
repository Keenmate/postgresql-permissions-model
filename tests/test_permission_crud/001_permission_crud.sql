-- ============================================================================
-- auth.create_permission creates a root permission
-- ============================================================================
do $$
declare
    __perm_id      int;
    __db_code      text;
    __db_full_code text;
begin
    select p.__permission_id, p.__code, p.__full_code::text
    from auth.create_permission('perm_crud_test', 1, 'pc-corr-1', 'PC Test Root') p
    into __perm_id, __db_code, __db_full_code;

    perform pg_temp.ctx_set('root_perm_code', __db_full_code);
    perform pg_temp.assert_not_null(__perm_id, 'root permission id');
    perform pg_temp.assert_eq(__db_code, 'pc_test_root', 'root permission code');
    perform pg_temp.expect_eq(__db_full_code, 'pc_test_root', 'root permission created');
end $$;

-- ============================================================================
-- auth.create_permission creates a child permission under root
-- ============================================================================
do $$
declare
    __perm_id      int;
    __db_full_code text;
begin
    select p.__permission_id, p.__full_code::text
    from auth.create_permission('perm_crud_test', 1, 'pc-corr-2', 'PC Test Child', pg_temp.ctx_get('root_perm_code')) p
    into __perm_id, __db_full_code;

    perform pg_temp.ctx_set('child_perm_code', __db_full_code);
    perform pg_temp.assert_not_null(__perm_id, 'child permission id');
    perform pg_temp.expect_eq(__db_full_code, 'pc_test_root.pc_test_child', 'child permission created');
end $$;

-- ============================================================================
-- parent permission has children after child creation
-- ============================================================================
select pg_temp.expect_true(exists(
    select from auth.permission
    where full_code <@ pg_temp.ctx_get('root_perm_code')::ltree
      and full_code <> pg_temp.ctx_get('root_perm_code')::ltree), 'parent has children');
