-- ============================================================================
-- auth.get_user_available_tenants returns tenants for member
-- ============================================================================
select pg_temp.expect_true(
    (select count(*) from auth.get_user_available_tenants(pg_temp.ctx_bigint('caller'), 'test-agmt-corr', pg_temp.ctx_bigint('target'))) >= 1
    , 'Found available tenant(s) for target user');

-- ============================================================================
-- auth.get_user_available_tenants returns correct columns
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('id', t.__tenant_id is not null, 'uuid', t.__tenant_uuid is not null
                             , 'code', t.__tenant_code is not null, 'title', t.__tenant_title is not null)
     from auth.get_user_available_tenants(pg_temp.ctx_bigint('caller'), 'test-agmt-corr', pg_temp.ctx_bigint('target')) t
     limit 1)
    , jsonb_build_object('id', true, 'uuid', true, 'code', true, 'title', true)
    , 'tenant_id, uuid, code and title are filled');
