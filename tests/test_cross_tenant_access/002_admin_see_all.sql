-- ============================================================================
-- Admin user (tenant 1) queries WITHOUT _target_tenant_id
-- When _tenant_id = 1 and _target_tenant_id is null, admin sees ALL data
-- ============================================================================

-- search_users - admin sees users from all tenants
select pg_temp.expect_eq((
    select jsonb_build_object('at_least_3', count(*) >= 3,
                              'user2', coalesce(bool_or(__user_id = pg_temp.ctx_bigint('user2')), false),
                              'user3', coalesce(bool_or(__user_id = pg_temp.ctx_bigint('user3')), false))
    from auth.search_users(pg_temp.ctx_bigint('admin'), 'test_ct', '{"search_text": "ct_"}'::jsonb, _tenant_id := 1))
    , '{"at_least_3": true, "user2": true, "user3": true}'::jsonb
    , 'search_users returned result(s), includes users from tenants 2 and 3');

-- search_user_groups - admin sees groups from all tenants
select pg_temp.expect_eq((
    select jsonb_build_object('t1', coalesce(bool_or(__user_group_id = pg_temp.ctx_int('group_t1')), false),
                              't2', coalesce(bool_or(__user_group_id = pg_temp.ctx_int('group_t2')), false),
                              't3', coalesce(bool_or(__user_group_id = pg_temp.ctx_int('group_t3')), false))
    from auth.search_user_groups(pg_temp.ctx_bigint('admin'), 'test_ct', '{"search_text": "CT "}'::jsonb, _tenant_id := 1))
    , '{"t1": true, "t2": true, "t3": true}'::jsonb
    , 'search_user_groups returned group(s) across all tenants');

-- search_tenants - admin sees all tenants
select pg_temp.expect_eq((
    select jsonb_build_object('tenant2', coalesce(bool_or(__tenant_id = pg_temp.ctx_int('tenant2')), false),
                              'tenant3', coalesce(bool_or(__tenant_id = pg_temp.ctx_int('tenant3')), false))
    from auth.search_tenants(pg_temp.ctx_bigint('admin'), 'test_ct', '{"search_text": "Cross-Tenant Test"}'::jsonb, _tenant_id := 1))
    , '{"tenant2": true, "tenant3": true}'::jsonb
    , 'search_tenants returned result(s), includes tenants 2 and 3');

-- get_perm_sets - admin sees perm sets from all tenants
select pg_temp.expect_eq((
    select array_agg(distinct __code order by __code)
    from auth.get_perm_sets('test_ct', pg_temp.ctx_bigint('admin'), 'test_ct', _tenant_id := 1)
    where __code in ('ct_perm_set_t1', 'ct_perm_set_t2', 'ct_perm_set_t3'))
    , array['ct_perm_set_t1', 'ct_perm_set_t2', 'ct_perm_set_t3']::text[]
    , 'get_perm_sets returned set(s) across all tenants');
