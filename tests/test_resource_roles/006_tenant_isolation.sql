-- ============================================================================
-- Role assignment scoped to tenant: user_2's asset_reader on asset 100 (tenant 1) is invisible in tenant 2
-- ============================================================================
select pg_temp.expect_eq(
    auth.has_resource_access(pg_temp.ctx_bigint('user_2'), 'test-iso-1', 'asset', '{"id": 100}'::jsonb, 'read', pg_temp.ctx_int('tenant_2'), false)
    , false, 'Role assignment in tenant 1 not visible in tenant 2');

-- ============================================================================
-- Same resource in different tenants has independent roles
-- ============================================================================
-- role in tenant 2 by direct insert (the acting user lacks RBAC in tenant 2)
insert into auth.resource_role_assignment (created_by, updated_by, tenant_id, resource_type, root_type, resource_id,
                                           user_id, role_code, granted_by)
values ('test', 'test', pg_temp.ctx_int('tenant_2'), 'asset', 'asset', '{"id": 100}'::jsonb,
        pg_temp.ctx_bigint('user_3'), 'asset_editor', pg_temp.ctx_bigint('admin'));

select pg_temp.expect_eq(
    jsonb_build_object(
        't2', auth.has_resource_access(pg_temp.ctx_bigint('user_3'), 'test-iso-2', 'asset', '{"id": 100}'::jsonb, 'write', pg_temp.ctx_int('tenant_2'), false),
        't1', auth.has_resource_access(pg_temp.ctx_bigint('user_3'), 'test-iso-2', 'asset', '{"id": 100}'::jsonb, 'write', 1, false))
    , '{"t2": true, "t1": false}'::jsonb
    , 'Tenant isolation works — access in t2, denied in t1');
