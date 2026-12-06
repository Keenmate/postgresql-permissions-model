-- ============================================================================
-- Role assignment scoped to tenant: user_2's asset_reader on asset 100 (tenant 1) is invisible in tenant 2
-- ============================================================================
select pg_temp.expect_eq(
    auth.has_resource_access(pg_temp.ctx_bigint('user_2'), 'test-iso-1', 'asset', '{"id": 100}'::jsonb, 'read', pg_temp.ctx_int('tenant_2'), false)
    , false, 'Role assignment in tenant 1 not visible in tenant 2');

-- ============================================================================
-- Same resource in different tenants has independent roles
-- ============================================================================
-- role in tenant 2, assigned by tenant 2's admin
select pg_temp.expect_eq(
    (select jsonb_agg(r.__role_code)
     from auth.assign_resource_role('test', pg_temp.ctx_bigint('admin_b'), 'test-iso-2a', 'asset', '{"id": 100}'::jsonb
         , _target_user_id := pg_temp.ctx_bigint('user_3'), _role_codes := array ['asset_editor']
         , _tenant_id := pg_temp.ctx_int('tenant_2')) r)
    , '["asset_editor"]'::jsonb, 'tenant 2''s admin assigns asset_editor in tenant 2');

select pg_temp.expect_eq(
    jsonb_build_object(
        't2', auth.has_resource_access(pg_temp.ctx_bigint('user_3'), 'test-iso-2', 'asset', '{"id": 100}'::jsonb, 'write', pg_temp.ctx_int('tenant_2'), false),
        't1', auth.has_resource_access(pg_temp.ctx_bigint('user_3'), 'test-iso-2', 'asset', '{"id": 100}'::jsonb, 'write', 1, false))
    , '{"t2": true, "t1": false}'::jsonb
    , 'Tenant isolation works — access in t2, denied in t1');
