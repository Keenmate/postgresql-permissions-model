-- ============================================================================
-- Cross-tenant access is prevented (same resource_id, different tenant)
-- ============================================================================
do $$
begin
    perform auth.assign_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-corr-iso-1a', 'document', '{"id": 3001}'::jsonb
        , _target_user_id := pg_temp.ctx_bigint('user_2'), _access_flags := array ['read'], _tenant_id := 1);

    perform pg_temp.assert_true(
        auth.has_resource_access(pg_temp.ctx_bigint('user_2'), 'test-corr-iso-1b', 'document', '{"id": 3001}'::jsonb, 'read', 1, false)
        , 'Should have access in tenant 1');
end $$;

select pg_temp.expect_false(
    auth.has_resource_access(pg_temp.ctx_bigint('user_2'), 'test-corr-iso-1c', 'document', '{"id": 3001}'::jsonb, 'read'
        , pg_temp.ctx_int('tenant_2'), false)
    , 'Cross-tenant access correctly prevented');

-- ============================================================================
-- Filter respects tenant boundaries (document 3010 in tenant 1, 3011 in tenant 2)
-- ============================================================================
do $$
begin
    perform auth.assign_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-corr-iso-2a', 'document', '{"id": 3010}'::jsonb
        , _target_user_id := pg_temp.ctx_bigint('user_2'), _access_flags := array ['read'], _tenant_id := 1);

    -- system_admin perm set in tenant 2 (only exists in tenant 1 by default), given to user_1 there
    perform unsecure.create_perm_set_as_system('System admin', true, _is_assignable := true
        , _permissions := array ['resources'], _tenant_id := pg_temp.ctx_int('tenant_2'));
    perform unsecure.assign_permission_as_system(null::integer, pg_temp.ctx_bigint('user_1'), 'system_admin'
        , _tenant_id := pg_temp.ctx_int('tenant_2'));

    perform auth.assign_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-corr-iso-2b', 'document', '{"id": 3011}'::jsonb
        , _target_user_id := pg_temp.ctx_bigint('user_2'), _access_flags := array ['read'], _tenant_id := pg_temp.ctx_int('tenant_2'));
end $$;

select pg_temp.expect_eq(
    jsonb_build_object(
        't1', (select array_agg(__resource_id)
               from auth.filter_accessible_resources(pg_temp.ctx_bigint('user_2'), 'test-corr-iso-2c', 'document'
                   , array ['{"id": 3010}'::jsonb, '{"id": 3011}'::jsonb], 'read', 1)),
        't2', (select array_agg(__resource_id)
               from auth.filter_accessible_resources(pg_temp.ctx_bigint('user_2'), 'test-corr-iso-2d', 'document'
                   , array ['{"id": 3010}'::jsonb, '{"id": 3011}'::jsonb], 'read', pg_temp.ctx_int('tenant_2'))))
    , '{"t1": [{"id": 3010}], "t2": [{"id": 3011}]}'::jsonb, 'Tenant 1 sees 3010, tenant 2 sees 3011');

-- ============================================================================
-- Grants in separate tenants are independent
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_object_agg(case when ra.tenant_id = 1 then 't1' else 't2' end, ra.resource_id)
     from auth.resource_access ra
     where ra.user_id = pg_temp.ctx_bigint('user_2')
       and ra.resource_type = 'document'
       and ra.resource_id in ('{"id": 3010}'::jsonb, '{"id": 3011}'::jsonb))
    , '{"t1": {"id": 3010}, "t2": {"id": 3011}}'::jsonb
    , 'Tenant grants are independent (3010 stored in tenant 1, 3011 in tenant 2)');
