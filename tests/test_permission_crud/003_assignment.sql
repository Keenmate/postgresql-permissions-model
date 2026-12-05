-- ============================================================================
-- auth.assign_permission - assign perm set to user
-- ============================================================================
do $$
declare
    __assignment_id bigint;
begin
    select pa.__assignment_id
    from auth.assign_permission('perm_crud_test', 1, 'pc-corr-8', null, pg_temp.ctx_bigint('target'), pg_temp.ctx_get('perm_set_code'), null) pa
    into __assignment_id;

    perform pg_temp.ctx_set('ps_assignment_id', __assignment_id);
    perform pg_temp.expect_true(__assignment_id is not null, 'perm set assigned');
end $$;

-- ============================================================================
-- auth.assign_permission - assign individual permission to user
-- ============================================================================
do $$
declare
    __assignment_id bigint;
begin
    select pa.__assignment_id
    from auth.assign_permission('perm_crud_test', 1, 'pc-corr-9', null, pg_temp.ctx_bigint('target'), null, pg_temp.ctx_get('root_perm_code')) pa
    into __assignment_id;

    perform pg_temp.ctx_set('ind_assignment_id', __assignment_id);
    perform pg_temp.expect_true(__assignment_id is not null, 'individual permission assigned');
end $$;

-- ============================================================================
-- auth.get_user_permissions shows both assignments
-- ============================================================================
select pg_temp.expect_true(
    (select count(*) from auth.get_user_permissions(1, 'pc-corr-10', pg_temp.ctx_bigint('target'))) >= 2
    , 'found at least 2 permissions for target user');

-- ============================================================================
-- auth.unassign_permission - unassign perm set
-- ============================================================================
select pg_temp.expect_eq(
    (select pa.__assignment_id
     from auth.unassign_permission('perm_crud_test', 1, 'pc-corr-11', pg_temp.ctx_bigint('ps_assignment_id')) pa)
    , pg_temp.ctx_bigint('ps_assignment_id'), 'perm set unassigned');

-- ============================================================================
-- auth.unassign_permission - unassign individual permission
-- ============================================================================
select pg_temp.expect_eq(
    (select pa.__assignment_id
     from auth.unassign_permission('perm_crud_test', 1, 'pc-corr-12', pg_temp.ctx_bigint('ind_assignment_id')) pa)
    , pg_temp.ctx_bigint('ind_assignment_id'), 'individual permission unassigned');

-- ============================================================================
-- auth.get_user_permissions returns nothing after unassignment
-- ============================================================================
select pg_temp.expect_count('select * from auth.get_user_permissions(1, ''pc-corr-13'', {target})'
    , 0, 'target user has 0 permissions after unassignment');
