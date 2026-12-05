-- ============================================================================
-- tenant_admin (the template in tenant 1 and every copy) holds no lifecycle or
-- cross-tenant tenants.* permissions, and the effective permissions of B's
-- admin match.
-- ============================================================================
do $$
declare
    __code text;
begin
    foreach __code in array array['tenants.update_tenant', 'tenants.delete_tenant', 'tenants.get_users'] loop
        perform pg_temp.assert_true(auth.has_permission(pg_temp.ctx_bigint('admin_b'), 'audit05-t5', __code, pg_temp.ctx_int('b_id'), false)
            , 'admin of B has ' || __code);
    end loop;
    foreach __code in array array['tenants.purge_tenant', 'tenants.create_tenant', 'tenants.get_all_tenants'] loop
        perform pg_temp.assert_false(auth.has_permission(pg_temp.ctx_bigint('admin_b'), 'audit05-t5', __code, pg_temp.ctx_int('b_id'), false)
            , 'admin of B lacks ' || __code);
    end loop;

    -- perm_set_perm stores nodes; a stored node grants its whole subtree
    perform pg_temp.expect_eq(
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
end $$;
