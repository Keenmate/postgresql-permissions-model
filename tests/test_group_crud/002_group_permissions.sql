-- ============================================================================
-- auth.assign_permission to group and get_effective_group_permissions
-- ============================================================================
do $$
declare
    __assignment_id bigint;
begin
    select pa.__assignment_id
    from auth.assign_permission('grp_crud_test', 1, 'gc-corr-7',
        pg_temp.ctx_int('group_id'), null, null, 'grp_crud_test_perm') pa
    into __assignment_id;

    perform pg_temp.assert_not_null(__assignment_id, 'assign_permission to group returned an id');
    perform pg_temp.ctx_set('group_assignment_id', __assignment_id);
end $$;

-- bug regression test
select pg_temp.expect_true(
    (select count(*)
     from auth.get_effective_group_permissions('grp_crud_test', 1, 'gc-corr-7', pg_temp.ctx_int('group_id'))) >= 1
    , 'effective group permissions found');

-- ============================================================================
-- auth.get_assigned_group_permissions returns assigned permissions
-- ============================================================================
select pg_temp.expect_true(
    (select count(*)
     from auth.get_assigned_group_permissions('grp_crud_test', 1, 'gc-corr-8', pg_temp.ctx_int('group_id'))) >= 1
    , 'assigned group permissions found');

-- ============================================================================
-- unassign permission from group and verify empty
-- ============================================================================
do $$
begin
    perform auth.unassign_permission('grp_crud_test', 1, 'gc-corr-9', pg_temp.ctx_bigint('group_assignment_id'));

    perform pg_temp.expect_eq(
        (select count(*)::int
         from auth.get_effective_group_permissions('grp_crud_test', 1, 'gc-corr-9', pg_temp.ctx_int('group_id')))
        , 0, 'no effective permissions after unassignment');
end $$;
