-- ============================================================================
-- auth.get_user_available_tenants returns the member's tenant with its columns
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('id', t.__tenant_id, 'uuid', t.__tenant_uuid, 'code', t.__tenant_code
                                       , 'title', t.__tenant_title, 'is_platform_access', t.__is_platform_access))
     from auth.get_user_available_tenants(pg_temp.ctx_bigint('admin'), 'agmt-4', pg_temp.ctx_bigint('target'), pg_temp.ctx_int('a')) t)
    , (select jsonb_build_array(jsonb_build_object('id', t.tenant_id, 'uuid', t.uuid::text, 'code', 'fx_a'
                                                 , 'title', 'Fx a', 'is_platform_access', false))
       from auth.tenant t where t.tenant_id = pg_temp.ctx_int('a'))
    , 'available tenants of target: exactly A, all columns filled');

-- ============================================================================
-- self query needs no permission
-- ============================================================================
select pg_temp.expect_eq(
    (select string_agg(t.__tenant_id::text, ',')
     from auth.get_user_available_tenants(pg_temp.ctx_bigint('target'), 'agmt-4s', pg_temp.ctx_bigint('target'), pg_temp.ctx_int('a')) t)
    , pg_temp.ctx_get('a'), 'target reads its own available tenants');

-- ============================================================================
-- denials
-- ============================================================================
select pg_temp.expect_raises('select auth.get_user_available_tenants({reader}, ''agmt-4d'', {target}, {a})'
    , '32001', 'get_user_available_tenants of another user without users.get_available_tenants');

-- backlog B-09: get_user_available_tenants checks the permission in the caller's _tenant_id only, so
-- the admin of B lists the tenants of a user who is no member of B (here: A); it should need the
-- permission in tenant 1 or limit the list to the caller's tenant
select pg_temp.expect_eq(
    (select string_agg(t.__tenant_id::text, ',')
     from auth.get_user_available_tenants(pg_temp.ctx_bigint('admin_b'), 'agmt-4e', pg_temp.ctx_bigint('target'), pg_temp.ctx_int('b')) t)
    , pg_temp.ctx_get('a'), 'get_user_available_tenants by the admin of B (current: sees A)');
