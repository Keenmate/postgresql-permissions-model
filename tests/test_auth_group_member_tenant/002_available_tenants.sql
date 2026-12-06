-- ============================================================================
-- auth.get_user_available_tenants returns the member's tenant with its columns
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('id', t.__tenant_id, 'uuid', t.__tenant_uuid, 'code', t.__tenant_code
                                       , 'title', t.__tenant_title, 'is_platform_access', t.__is_platform_access))
     from auth.get_user_available_tenants(pg_temp.ctx_bigint('sys'), 'agmt-4', pg_temp.ctx_bigint('target'), pg_temp.ctx_int('a')) t)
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

-- D-20: the tenants of a user are global user data - the permission in tenant 1, not in the caller's
-- tenant (B-09, v2.27)
select pg_temp.expect_raises('select auth.get_user_available_tenants({admin_b}, ''agmt-4e'', {target}, {b})'
    , '32001', 'the admin of B cannot list the tenants of a user');

select pg_temp.expect_raises('select auth.get_user_available_tenants({admin}, ''agmt-4f'', {target}, {a})'
    , '32001', 'the admin of A cannot list the tenants of its member either');
