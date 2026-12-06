-- ============================================================================
-- tenant_admin (the template in tenant 1 and every copy) holds no lifecycle or
-- cross-tenant tenants.* permissions, and the effective permissions of B's
-- admin match.
-- ============================================================================
select pg_temp.expect_true(auth.has_permission(pg_temp.ctx_bigint('admin_b'), 'audit05-t5', 'tenants.update_tenant', pg_temp.ctx_int('b_id'), false)
    , 'admin of B has tenants.update_tenant');
select pg_temp.expect_true(auth.has_permission(pg_temp.ctx_bigint('admin_b'), 'audit05-t5', 'tenants.delete_tenant', pg_temp.ctx_int('b_id'), false)
    , 'admin of B has tenants.delete_tenant');
select pg_temp.expect_true(auth.has_permission(pg_temp.ctx_bigint('admin_b'), 'audit05-t5', 'tenants.get_users', pg_temp.ctx_int('b_id'), false)
    , 'admin of B has tenants.get_users');
select pg_temp.expect_false(auth.has_permission(pg_temp.ctx_bigint('admin_b'), 'audit05-t5', 'tenants.purge_tenant', pg_temp.ctx_int('b_id'), false)
    , 'admin of B lacks tenants.purge_tenant');
select pg_temp.expect_false(auth.has_permission(pg_temp.ctx_bigint('admin_b'), 'audit05-t5', 'tenants.create_tenant', pg_temp.ctx_int('b_id'), false)
    , 'admin of B lacks tenants.create_tenant');
select pg_temp.expect_false(auth.has_permission(pg_temp.ctx_bigint('admin_b'), 'audit05-t5', 'tenants.get_all_tenants', pg_temp.ctx_int('b_id'), false)
    , 'admin of B lacks tenants.get_all_tenants');

-- perm_set_perm stores nodes; a stored node grants its whole subtree
-- (every tenant_admin copy on purpose: the template and all tenants' copies)
select pg_temp.expect_eq(
    (select string_agg(distinct ps.tenant_id || ':' || p.full_code::text, ', ')
     from auth.perm_set ps
              inner join auth.perm_set_perm psp on psp.perm_set_id = ps.perm_set_id
              inner join auth.permission p on p.permission_id = psp.permission_id
              inner join auth.permission forbidden
                         on forbidden.node_path <@ p.node_path
                             and forbidden.full_code::text in ('tenants.create_tenant', 'tenants.purge_tenant',
                                                               'tenants.get_all_tenants', 'tenants.read_all_tenants',
                                                               'tenants.get_all_users', 'tenants.get_all_groups')
     where ps.code = 'tenant_admin')
    , null::text, 'no lifecycle/cross-tenant permissions in any tenant_admin set');
