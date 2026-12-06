-- ============================================================================
-- Admin user (tenant 1) queries with _target_tenant_id
-- Verifies that admin can see specific tenant's data using cross-tenant access
-- ============================================================================

-- search_users with _target_tenant_id sees only that tenant's users
select pg_temp.expect_true(pg_temp.ctx_bigint('user2') in (
    select __user_id
    from auth.search_users(pg_temp.ctx_bigint('admin'), 'test_ct', '{"search_text": "ct_regular_user2"}'::jsonb,
                           _tenant_id := 1, _target_tenant_id := pg_temp.ctx_int('tenant2')))
    , 'search_users returned result(s) for tenant 2, found user2');

-- search_users with _target_tenant_id does NOT show other tenants
select pg_temp.expect_eq((
    select count(*)
    from auth.search_users(pg_temp.ctx_bigint('admin'), 'test_ct', '{"search_text": "ct_regular_user3"}'::jsonb,
                           _tenant_id := 1, _target_tenant_id := pg_temp.ctx_int('tenant2')))
    , 0::bigint, 'user3 from tenant 3 not visible when targeting tenant 2');

-- search_user_groups with _target_tenant_id
select pg_temp.expect_true(pg_temp.ctx_int('group_t2') in (
    select __user_group_id
    from auth.search_user_groups(pg_temp.ctx_bigint('admin'), 'test_ct', '{"search_text": "CT Tenant2"}'::jsonb,
                                 _tenant_id := 1, _target_tenant_id := pg_temp.ctx_int('tenant2')))
    , 'search_user_groups returned group(s) for tenant 2, found tenant2 group');

-- search_user_groups with _target_tenant_id excludes other tenants
select pg_temp.expect_eq((
    select count(*)
    from auth.search_user_groups(pg_temp.ctx_bigint('admin'), 'test_ct', '{"search_text": "CT Tenant3"}'::jsonb,
                                 _tenant_id := 1, _target_tenant_id := pg_temp.ctx_int('tenant2')))
    , 0::bigint, 'tenant 3 group not visible when targeting tenant 2');

-- search_tenants with _target_tenant_id
select pg_temp.expect_eq((
    select count(*)
    from auth.search_tenants(pg_temp.ctx_bigint('admin'), 'test_ct', '{"search_text": "Cross-Tenant Test Tenant 3"}'::jsonb,
                             _tenant_id := 1, _target_tenant_id := pg_temp.ctx_int('tenant3')))
    , 1::bigint, 'search_tenants returned exactly 1 result for tenant 3');

-- get_perm_sets with _target_tenant_id
select pg_temp.expect_eq((
    select string_agg(__code, ',' order by __code)
    from auth.get_perm_sets('test_ct', pg_temp.ctx_bigint('admin'), 'test_ct',
                            _tenant_id := 1, _target_tenant_id := pg_temp.ctx_int('tenant2')))
    , 'ct_perm_set_t2', 'get_perm_sets for tenant 2 returns exactly ct_perm_set_t2');
