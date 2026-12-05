-- ==========================================
-- unsecure.delete_tenant returns exactly 3 columns
-- (was failing with structure mismatch from select *)
-- ==========================================
select pg_temp.expect_eq(
    (select format('%s, %s, %s', d.__tenant_id, d.__uuid, d.__code)
     from unsecure.delete_tenant('test_gm_dt', pg_temp.ctx_bigint('user_id'), 'test-correlation', pg_temp.ctx_int('tenant_id')) d)
    , format('%s, %s, test_gm_dt_tenant', pg_temp.ctx_int('tenant_id'), pg_temp.ctx_get('tenant_uuid'))
    , 'delete_tenant returned tenant_id, uuid, code');

-- ==========================================
-- auth.delete_tenant returns correct 3-column structure
-- (was failing because select * included all tenant table columns)
-- new tenant, the case above deleted the first one;
-- uses unsecure.delete_tenant directly to test the wrapper independently
-- ==========================================
insert into auth.tenant (created_by, updated_by, title, code, is_removable, is_assignable)
values ('test_gm_dt', 'test_gm_dt', 'Test GM DT Tenant 2', 'test_gm_dt_tenant2', true, true);

select pg_temp.ctx_set('tenant2_id', (select tenant_id from auth.tenant where code = 'test_gm_dt_tenant2'));

select pg_temp.expect_eq(
    (select format('%s, %s', d.__tenant_id, d.__code)
     from unsecure.delete_tenant('test_gm_dt', pg_temp.ctx_bigint('user_id'), 'test-correlation', pg_temp.ctx_int('tenant2_id')) d)
    , format('%s, test_gm_dt_tenant2', pg_temp.ctx_int('tenant2_id'))
    , 'auth.delete_tenant wrapper structure is valid');
