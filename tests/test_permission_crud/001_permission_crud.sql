-- ============================================================================
-- auth.create_permission: the tenant-1 admin creates a root and a child
-- ============================================================================
do $$
declare
    __r record;
begin
    select p.__permission_id, p.__full_code
    from auth.create_permission('perm_crud_test', pg_temp.ctx_bigint('perm_admin'), 'pc-corr-1', 'PC Test Root') p
    into __r;

    perform pg_temp.ctx_set('root_perm_id', __r.__permission_id);
    perform pg_temp.ctx_set('root_perm_code', __r.__full_code);
end $$;

select pg_temp.expect_eq(
    (select format('%s|%s|%s', p.code, p.full_code, p.is_assignable)
     from auth.permission p
     where p.permission_id = pg_temp.ctx_int('root_perm_id'))
    , 'pc_test_root|pc_test_root|t', 'root permission created');

do $$
begin
    perform pg_temp.ctx_set('child_perm_code'
        , (select p.__full_code
           from auth.create_permission('perm_crud_test', pg_temp.ctx_bigint('perm_admin'), 'pc-corr-2', 'PC Test Child'
               , pg_temp.ctx_get('root_perm_code')) p));
end $$;

select pg_temp.expect_eq(pg_temp.ctx_get('child_perm_code'), 'pc_test_root.pc_test_child', 'child permission created under root');

-- ============================================================================
-- has_children follows the tree
-- ============================================================================
select pg_temp.expect_eq(
    (select p.has_children from auth.permission p where p.permission_id = pg_temp.ctx_int('root_perm_id'))
    , true, 'parent has_children is true after the child is created');

select pg_temp.expect_eq(
    (select p.has_children from auth.permission p where p.full_code = 'pc_test_root.pc_test_child'::ext.ltree)
    , false, 'child has_children is false');

-- ============================================================================
-- denials: the permission must be held in tenant 1
-- ============================================================================
select pg_temp.expect_raises('select * from auth.create_permission(''perm_crud_test'', {admin_b}, ''pc-corr-3'', ''PC Denied B'')'
    , '32001', 'tenant-B admin holding permissions.create_permission only in B cannot create a permission');

select pg_temp.expect_raises('select * from auth.create_permission(''perm_crud_test'', {nobody}, ''pc-corr-3'', ''PC Denied Nobody'')'
    , '32001', 'user without permissions cannot create a permission');

select pg_temp.expect_count('select from auth.permission where code in (''pc_denied_b'', ''pc_denied_nobody'')'
    , 0, 'denied calls created no permission');
