-- ==========================================
-- unsecure.delete_tenant returns exactly 3 columns
-- (was failing with structure mismatch from select *)
-- ==========================================
select pg_temp.expect_eq(
    (select format('%s, %s, %s', d.__tenant_id, d.__uuid, d.__code)
     from unsecure.delete_tenant('test_gm_dt', pg_temp.ctx_bigint('deleter'), 'test-correlation', pg_temp.ctx_int('a')) d)
    , format('%s, %s, fx_a', pg_temp.ctx_int('a'), pg_temp.ctx_get('a_uuid'))
    , 'unsecure.delete_tenant returned tenant_id, uuid, code');

-- ==========================================
-- auth.delete_tenant: a caller without tenants.delete_tenant is refused
-- ==========================================
select pg_temp.expect_raises(
    'select * from auth.delete_tenant(''test_gm_dt'', {nobody}, ''test-correlation'', ''{b_uuid}''::uuid, 1)'
    , '32001', 'auth.delete_tenant without tenants.delete_tenant');

-- ==========================================
-- auth.delete_tenant: tenant B's admin cannot delete tenant C (needs the permission in tenant 1)
-- ==========================================
select pg_temp.expect_raises(
    'select * from auth.delete_tenant(''test_gm_dt'', {b_admin}, ''test-correlation'', ''{c_uuid}''::uuid, {b})'
    , '32001', 'auth.delete_tenant by tenant B''s admin on tenant C');

select pg_temp.expect_eq(
    (select deleted_at from auth.tenant where tenant_id = pg_temp.ctx_int('c'))
    , null::timestamptz, 'tenant C is not deleted');

-- ==========================================
-- auth.delete_tenant returns the 3-column structure and soft-deletes the tenant
-- (was failing because select * included all tenant table columns)
-- ==========================================
select pg_temp.expect_eq(
    (select format('%s, %s, %s', d.__tenant_id, d.__uuid, d.__code)
     from auth.delete_tenant('test_gm_dt', pg_temp.ctx_bigint('deleter'), 'test-correlation', pg_temp.ctx_get('b_uuid')::uuid, 1) d)
    , format('%s, %s, fx_b', pg_temp.ctx_int('b'), pg_temp.ctx_get('b_uuid'))
    , 'auth.delete_tenant returned tenant_id, uuid, code');

select pg_temp.expect_true(
    (select deleted_at is not null from auth.tenant where tenant_id = pg_temp.ctx_int('b'))
    , 'auth.delete_tenant soft-deleted tenant B');
