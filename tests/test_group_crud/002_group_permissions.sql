-- ============================================================================
-- auth.assign_permission to a group
-- ============================================================================
select pg_temp.expect_raises('select auth.assign_permission(''grp_crud_test'', {reader}, ''gc-corr-7d'', {group_id}, null, null, ''{perm}'', {a})'
    , '32001', 'assign_permission without permissions.assign_permission');

select pg_temp.expect_raises('select auth.assign_permission(''grp_crud_test'', {admin_b}, ''gc-corr-7e'', {group_id}, null, null, ''{perm}'', {b})'
    , '33011', 'assign_permission to A''s group by the admin of B');

select pg_temp.expect_count('select from auth.permission_assignment where user_group_id = {group_id}'
    , 0, 'denied assignments left the group without permissions');

select pg_temp.ctx_set('r', (select to_jsonb(pa)
    from auth.assign_permission('grp_crud_test', pg_temp.ctx_bigint('admin'), 'gc-corr-7'
             , pg_temp.ctx_int('group_id'), null, null, pg_temp.ctx_get('perm'), pg_temp.ctx_int('a')) pa));

select pg_temp.ctx_set('group_assignment_id', pg_temp.ctx_jsonb('r') ->> '__assignment_id');

select pg_temp.expect_eq(
    jsonb_build_object('tenant_id', (pg_temp.ctx_jsonb('r') ->> '__tenant_id')::int
        , 'group_id', (pg_temp.ctx_jsonb('r') ->> '__user_group_id')::int
        , 'user_id', pg_temp.ctx_jsonb('r') -> '__user_id'
        , 'perm_set_id', pg_temp.ctx_jsonb('r') -> '__perm_set_id'
        , 'permission_id', (pg_temp.ctx_jsonb('r') ->> '__permission_id')::int)
    , jsonb_build_object('tenant_id', pg_temp.ctx_int('a'), 'group_id', pg_temp.ctx_int('group_id')
        , 'user_id', null, 'perm_set_id', null
        , 'permission_id', (select permission_id from auth.permission where full_code = pg_temp.ctx_get('perm')::ext.ltree))
    , 'permission assigned to the group in A');

-- ============================================================================
-- auth.get_effective_group_permissions
-- ============================================================================
select pg_temp.expect_eq(
    (select string_agg(p.__full_code || ':' || p.__assignment_id, ',' order by p.__full_code)
     from auth.get_effective_group_permissions('grp_crud_test', pg_temp.ctx_bigint('admin'), 'gc-corr-8'
              , pg_temp.ctx_int('group_id'), pg_temp.ctx_int('a')) p)
    , pg_temp.ctx_get('perm') || ':' || pg_temp.ctx_get('group_assignment_id')
    , 'effective group permissions are exactly the assigned one');

select pg_temp.expect_raises('select auth.get_effective_group_permissions(''grp_crud_test'', {target}, ''gc-corr-8d'', {group_id}, {a})'
    , '32001', 'get_effective_group_permissions without groups.get_permissions');

-- backlog B-10: auth.get_effective_group_permissions should check that the group belongs to
-- _tenant_id (33011, like get_assigned_group_permissions); today the admin of B reads A's group
select pg_temp.expect_eq(
    (select string_agg(p.__full_code, ',')
     from auth.get_effective_group_permissions('grp_crud_test', pg_temp.ctx_bigint('admin_b'), 'gc-corr-8e'
              , pg_temp.ctx_int('group_id'), pg_temp.ctx_int('b')) p)
    , pg_temp.ctx_get('perm')
    , 'get_effective_group_permissions of A''s group by the admin of B (current: not scoped)');

-- ============================================================================
-- auth.get_assigned_group_permissions
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('codes', (select jsonb_agg(x ->> 'code') from jsonb_array_elements(p.__permissions) x)
                                       , 'perm_set_id', p.__perm_set_id, 'assignment_id', p.__assignment_id))
     from auth.get_assigned_group_permissions('grp_crud_test', pg_temp.ctx_bigint('admin'), 'gc-corr-9'
              , pg_temp.ctx_int('group_id'), pg_temp.ctx_int('a')) p)
    , jsonb_build_array(jsonb_build_object('codes', jsonb_build_array(pg_temp.ctx_get('perm')), 'perm_set_id', null
                                         , 'assignment_id', pg_temp.ctx_bigint('group_assignment_id')))
    , 'assigned group permissions are exactly the assigned one');

select pg_temp.expect_raises('select auth.get_assigned_group_permissions(''grp_crud_test'', {target}, ''gc-corr-9d'', {group_id}, {a})'
    , '32001', 'get_assigned_group_permissions without groups.get_permissions');

select pg_temp.expect_raises('select auth.get_assigned_group_permissions(''grp_crud_test'', {admin_b}, ''gc-corr-9e'', {group_id}, {b})'
    , '33011', 'get_assigned_group_permissions of A''s group by the admin of B');

-- ============================================================================
-- auth.unassign_permission
-- ============================================================================
select pg_temp.expect_raises('select auth.unassign_permission(''grp_crud_test'', {reader}, ''gc-corr-10d'', {group_assignment_id}, {a})'
    , '32001', 'unassign_permission without permissions.unassign_permission');

select pg_temp.expect_raises('select auth.unassign_permission(''grp_crud_test'', {admin_b}, ''gc-corr-10e'', {group_assignment_id}, {b})'
    , '32009', 'unassign_permission of A''s assignment by the admin of B');

select pg_temp.expect_count('select from auth.permission_assignment where assignment_id = {group_assignment_id}'
    , 1, 'denied unassignments left the assignment in place');

select auth.unassign_permission('grp_crud_test', pg_temp.ctx_bigint('admin'), 'gc-corr-10'
    , pg_temp.ctx_bigint('group_assignment_id'), pg_temp.ctx_int('a'));

select pg_temp.expect_eq(
    (select count(*)::int
     from auth.get_effective_group_permissions('grp_crud_test', pg_temp.ctx_bigint('admin'), 'gc-corr-10'
              , pg_temp.ctx_int('group_id'), pg_temp.ctx_int('a')))
    , 0, 'no effective permissions after unassignment');
