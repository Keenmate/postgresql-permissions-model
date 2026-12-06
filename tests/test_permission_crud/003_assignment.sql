-- ============================================================================
-- auth.assign_permission: tenant A's admin assigns a perm set and a permission
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('ps_assignment_id'
        , (select pa.__assignment_id
           from auth.assign_permission('perm_crud_test', pg_temp.ctx_bigint('admin'), 'pc-corr-8', null, pg_temp.ctx_bigint('target')
               , 'asg_set', null, pg_temp.ctx_int('a')) pa));
end $$;

select pg_temp.expect_eq(
    (select format('%s|%s|%s|%s', pa.tenant_id = pg_temp.ctx_int('a'), pa.user_id = pg_temp.ctx_bigint('target')
               , pa.perm_set_id = pg_temp.ctx_int('asg_set'), pa.permission_id is null)
     from auth.permission_assignment pa
     where pa.assignment_id = pg_temp.ctx_bigint('ps_assignment_id'))
    , 't|t|t|t', 'perm set assigned to the target in tenant A');

do $$
begin
    perform pg_temp.ctx_set('ind_assignment_id'
        , (select pa.__assignment_id
           from auth.assign_permission('perm_crud_test', pg_temp.ctx_bigint('admin'), 'pc-corr-9', null, pg_temp.ctx_bigint('target')
               , null, pg_temp.ctx_get('ind_perm'), pg_temp.ctx_int('a')) pa));
end $$;

select pg_temp.expect_eq(
    (select format('%s|%s|%s|%s', pa.tenant_id = pg_temp.ctx_int('a'), pa.user_id = pg_temp.ctx_bigint('target')
               , pa.perm_set_id is null, p.full_code)
     from auth.permission_assignment pa
              left join auth.permission p on p.permission_id = pa.permission_id
     where pa.assignment_id = pg_temp.ctx_bigint('ind_assignment_id'))
    , 't|t|t|fx_ind_perm', 'individual permission assigned to the target in tenant A');

-- ============================================================================
-- assign denials
-- ============================================================================
select pg_temp.expect_raises('select * from auth.assign_permission(''perm_crud_test'', {nobody}, ''pc-corr-9'', null, {target}, ''asg_set'', null, {a})'
    , '32001', 'user without permissions cannot assign');

select pg_temp.expect_raises('select * from auth.assign_permission(''perm_crud_test'', {admin_b}, ''pc-corr-9'', null, {target}, ''asg_set'', null, {a})'
    , '32001', 'tenant-B admin cannot assign in tenant A');

select pg_temp.expect_raises('select * from auth.assign_permission(''perm_crud_test'', {admin_b}, ''pc-corr-9'', null, {target}, ''asg_set'', null, {b})'
    , '32004', 'tenant-B admin cannot assign tenant A''s perm set through tenant B (not found)');

select pg_temp.expect_count('select from auth.permission_assignment where user_id = {target}'
    , 2, 'denied assigns added nothing (target has 2 assignments)');

-- ============================================================================
-- auth.get_user_permissions
-- ============================================================================
select pg_temp.expect_eq(
    (select string_agg(format('%s:%s:%s', up.__perm_set_code, up.__permission_full_code, up.__tenant_id = pg_temp.ctx_int('a'))
                , ',' order by up.__permission_full_code)
     from auth.get_user_permissions(pg_temp.ctx_bigint('admin'), 'pc-corr-10', pg_temp.ctx_bigint('target'), pg_temp.ctx_int('a')) up)
    , ':fx_ind_perm:t,asg_set:fx_ps_perm:t', 'tenant A admin reads both of the target''s permissions');

-- backlog B-19: the perm set row says 'assignment': get_user_permissions tests `ps is not null`, which is
-- false when any perm_set column is null (source is null here); `ugm is not null` likewise fails for
-- manual members (mapping_id null), so 'user_group' is never returned for them
select pg_temp.known_issue('B-19', $q$
select pg_temp.expect_eq(
    (select string_agg(format('%s:%s', up.__permission_inheritance_type, up.__permission_full_code), ',' order by up.__permission_full_code)
     from auth.get_user_permissions(pg_temp.ctx_bigint('admin'), 'pc-corr-10', pg_temp.ctx_bigint('target'), pg_temp.ctx_int('a')) up)
    , 'assignment:fx_ind_perm,perm_set:fx_ps_perm', 'inheritance type: assignment for the permission, perm_set for the set')
$q$, 'inheritance type: assignment for the permission, perm_set for the set');

select pg_temp.expect_count('select from auth.get_user_permissions({admin_b}, ''pc-corr-10'', {target}, {b})'
    , 0, 'tenant-B admin sees none of the target''s tenant-A permissions');

select pg_temp.expect_raises('select * from auth.get_user_permissions({nobody}, ''pc-corr-10'', {target}, {a})'
    , '32001', 'user without permissions cannot read another user''s permissions');

-- ============================================================================
-- unassign denials
-- ============================================================================
select pg_temp.expect_raises('select * from auth.unassign_permission(''perm_crud_test'', {nobody}, ''pc-corr-11'', {ps_assignment_id}, {a})'
    , '32001', 'user without permissions cannot unassign');

select pg_temp.expect_raises('select * from auth.unassign_permission(''perm_crud_test'', {admin_b}, ''pc-corr-11'', {ps_assignment_id}, {b})'
    , '32009', 'tenant-B admin cannot unassign tenant A''s assignment through tenant B');

select pg_temp.expect_count('select from auth.permission_assignment where assignment_id = {ps_assignment_id}'
    , 1, 'denied unassigns removed nothing');

-- ============================================================================
-- auth.unassign_permission by tenant A's admin
-- ============================================================================
select pg_temp.expect_eq(
    (select pa.__assignment_id
     from auth.unassign_permission('perm_crud_test', pg_temp.ctx_bigint('admin'), 'pc-corr-11', pg_temp.ctx_bigint('ps_assignment_id')
         , pg_temp.ctx_int('a')) pa)
    , pg_temp.ctx_bigint('ps_assignment_id'), 'perm set unassigned');

select pg_temp.expect_eq(
    (select pa.__assignment_id
     from auth.unassign_permission('perm_crud_test', pg_temp.ctx_bigint('admin'), 'pc-corr-12', pg_temp.ctx_bigint('ind_assignment_id')
         , pg_temp.ctx_int('a')) pa)
    , pg_temp.ctx_bigint('ind_assignment_id'), 'individual permission unassigned');

select pg_temp.expect_count('select from auth.get_user_permissions({admin}, ''pc-corr-13'', {target}, {a})'
    , 0, 'target user has 0 permissions after unassignment');
