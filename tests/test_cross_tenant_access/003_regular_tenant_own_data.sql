-- ============================================================================
-- Regular user (tenant 2) can only see own tenant's data
-- ============================================================================

-- search_users - finds user2 (own tenant) but NOT user3 (tenant 3)
select pg_temp.expect_eq((
    select jsonb_build_object('user2', coalesce(bool_or(__user_id = pg_temp.ctx_bigint('user2')), false),
                              'user3', coalesce(bool_or(__user_id = pg_temp.ctx_bigint('user3')), false))
    from auth.search_users(pg_temp.ctx_bigint('user2'), 'test_ct', '{"search_text": "ct_"}'::jsonb,
                           _tenant_id := pg_temp.ctx_int('tenant2')))
    , '{"user2": true, "user3": false}'::jsonb
    , 'search_users returned result(s), only own tenant data');

-- search_user_groups - finds the tenant 2 group but NOT the tenant 1 or 3 groups
select pg_temp.expect_eq((
    select jsonb_build_object('t1', coalesce(bool_or(__user_group_id = pg_temp.ctx_int('group_t1')), false),
                              't2', coalesce(bool_or(__user_group_id = pg_temp.ctx_int('group_t2')), false),
                              't3', coalesce(bool_or(__user_group_id = pg_temp.ctx_int('group_t3')), false))
    from auth.search_user_groups(pg_temp.ctx_bigint('user2'), 'test_ct', '{"search_text": "CT "}'::jsonb,
                                 _tenant_id := pg_temp.ctx_int('tenant2')))
    , '{"t1": false, "t2": true, "t3": false}'::jsonb
    , 'search_user_groups returned group(s), only own tenant data');

-- search_tenants - regular user sees only own tenant
select pg_temp.expect_eq((
    select array_agg(__tenant_id)
    from auth.search_tenants(pg_temp.ctx_bigint('user2'), 'test_ct', '{"search_text": "Cross-Tenant Test"}'::jsonb,
                             _tenant_id := pg_temp.ctx_int('tenant2')))
    , array[pg_temp.ctx_int('tenant2')]
    , 'search_tenants returned only own tenant');

-- get_perm_sets - finds ct_perm_set_t2 but NOT the tenant 1 or 3 sets
select pg_temp.expect_eq((
    select array_agg(distinct __code order by __code)
    from auth.get_perm_sets('test_ct', pg_temp.ctx_bigint('user2'), 'test_ct', _tenant_id := pg_temp.ctx_int('tenant2'))
    where __code in ('ct_perm_set_t1', 'ct_perm_set_t2', 'ct_perm_set_t3'))
    , array['ct_perm_set_t2']::text[]
    , 'get_perm_sets returned set(s), only own tenant');
