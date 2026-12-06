-- ============================================================================
-- auth.search_users: users.read_all_users from tenant 1, users.read_users in a tenant (members only)
-- ============================================================================
select pg_temp.expect_eq(
    (select string_agg(s.__username || ':' || s.__total_items, ',' order by s.__username)
     from auth.search_users(pg_temp.ctx_bigint('t1_reader'), _search_criteria := '{"search_text": "fx_srch_u"}'::jsonb) s)
    , 'fx_srch_ua:2,fx_srch_ub:2'
    , 'tenant-1 reader finds the users of both tenants');

select pg_temp.expect_eq(
    (select string_agg(s.__username, ',' order by s.__username)
     from auth.search_users(pg_temp.ctx_bigint('t1_target'), _search_criteria := '{"search_text": "fx_srch_u"}'::jsonb
         , _target_tenant_id := pg_temp.ctx_int('a')) s)
    , 'fx_srch_ua'
    , 'tenant-1 reader with target tenant a sees only a''s member');

select pg_temp.expect_eq(
    (select string_agg(s.__username, ',' order by s.__username)
     from auth.search_users(pg_temp.ctx_bigint('b_reader'), _search_criteria := '{"search_text": "fx_srch_u"}'::jsonb
         , _tenant_id := pg_temp.ctx_int('b')) s)
    , 'fx_srch_ub'
    , 'tenant-b reader sees only b''s member');

select pg_temp.expect_eq(
    (select jsonb_build_object('id', s.__user_id, 'email', s.__email, 'display_name', s.__display_name
                , 'type', s.__user_type_code, 'active', s.__is_active, 'locked', s.__is_locked)
     from auth.search_users(pg_temp.ctx_bigint('t1_reader'), _search_criteria := '{"search_text": "fx_srch_ua"}'::jsonb) s)
    , jsonb_build_object('id', pg_temp.ctx_bigint('srch_ua'), 'email', 'fx_srch_ua@test.com', 'display_name', 'Fx srch_ua'
        , 'type', 'normal', 'active', true, 'locked', false)
    , 'search_users returns id, email, display name, type and state');

select pg_temp.expect_raises('select * from auth.search_users({nobody})'
    , '32001', 'a user without permissions cannot search users');

select pg_temp.expect_raises('select * from auth.search_users({b_reader}, _tenant_id := {a})'
    , '32001', 'tenant-b reader cannot search tenant a''s users');

-- ============================================================================
-- auth.search_user_groups: groups.get_all_groups from tenant 1, groups.get_group in a tenant
-- ============================================================================
select pg_temp.expect_eq(
    (select string_agg(s.__title || ':' || (s.__tenant_id = case s.__title when 'fx_srch_ga' then pg_temp.ctx_int('a')
                                                                          else pg_temp.ctx_int('b') end)
                           || ':' || s.__member_count, ',' order by s.__title)
     from auth.search_user_groups(pg_temp.ctx_bigint('t1_reader'), _search_criteria := '{"search_text": "fx_srch_g"}'::jsonb) s)
    , 'fx_srch_ga:true:1,fx_srch_gb:true:0'
    , 'tenant-1 reader finds the groups of both tenants with tenant and member count');

select pg_temp.expect_eq(
    (select string_agg(s.__title || ':' || s.__tenant_code, ',' order by s.__title)
     from auth.search_user_groups(pg_temp.ctx_bigint('b_reader'), _search_criteria := '{"search_text": "fx_srch_g"}'::jsonb
         , _tenant_id := pg_temp.ctx_int('b')) s)
    , 'fx_srch_gb:fx_b'
    , 'tenant-b reader sees only b''s group');

select pg_temp.expect_raises('select * from auth.search_user_groups({nobody})'
    , '32001', 'a user without permissions cannot search groups');

select pg_temp.expect_raises('select * from auth.search_user_groups({b_reader}, _tenant_id := {b}, _target_tenant_id := {a})'
    , '34002', 'tenant-b reader cannot target tenant a''s groups');

-- ============================================================================
-- auth.search_permissions: global tree, permissions.read_permissions in the caller's tenant
-- ============================================================================
select pg_temp.expect_eq(
    (select string_agg(s.__full_code || ':' || s.__is_assignable || ':' || s.__total_items, ',')
     from auth.search_permissions(pg_temp.ctx_bigint('t1_reader'), _search_criteria := '{"search_text": "fx_srch_perm"}'::jsonb) s)
    , pg_temp.ctx_get('srch_perm') || ':true:1'
    , 'search_permissions finds the permission by text');

select pg_temp.expect_eq(
    (select string_agg(s.__full_code, ',')
     from auth.search_permissions(pg_temp.ctx_bigint('b_reader'), _search_criteria := '{"search_text": "fx_srch_perm"}'::jsonb
         , _tenant_id := pg_temp.ctx_int('b')) s)
    , pg_temp.ctx_get('srch_perm')
    , 'tenant-b reader sees the same global permission');

select pg_temp.expect_raises('select * from auth.search_permissions({nobody})'
    , '32001', 'a user without permissions cannot search permissions');

select pg_temp.expect_raises('select * from auth.search_permissions({b_reader}, _tenant_id := {a})'
    , '32001', 'tenant-b reader cannot search permissions in tenant a');

-- ============================================================================
-- auth.search_perm_sets: permissions.read_all_perm_sets from tenant 1, read_perm_sets in a tenant
-- ============================================================================
select pg_temp.expect_eq(
    (select string_agg(s.__code || ':' || s.__permission_count || ':' || s.__total_items, ',' order by s.__code)
     from auth.search_perm_sets(pg_temp.ctx_bigint('t1_reader'), _search_criteria := '{"search_text": "srch_ps"}'::jsonb) s)
    , 'srch_psa:2:2,srch_psb:1:2'
    , 'tenant-1 reader finds the perm sets of both tenants with permission counts');

select pg_temp.expect_eq(
    (select string_agg(s.__code, ',' order by s.__code)
     from auth.search_perm_sets(pg_temp.ctx_bigint('b_reader'), _search_criteria := '{"search_text": "srch_ps"}'::jsonb
         , _tenant_id := pg_temp.ctx_int('b')) s)
    , 'srch_psb'
    , 'tenant-b reader sees only b''s perm set');

select pg_temp.expect_raises('select * from auth.search_perm_sets({nobody})'
    , '32001', 'a user without permissions cannot search perm sets');

select pg_temp.expect_raises('select * from auth.search_perm_sets({b_reader}, _tenant_id := {a})'
    , '32001', 'tenant-b reader cannot search tenant a''s perm sets');

-- ============================================================================
-- auth.search_tenants: tenants.read_all_tenants from tenant 1, read_tenants in a tenant (own only)
-- ============================================================================
select pg_temp.expect_eq(
    (select string_agg(s.__code || ':' || s.__title || ':' || s.__total_items, ',' order by s.__code)
     from auth.search_tenants(pg_temp.ctx_bigint('t1_reader'), _search_criteria := '{"search_text": "fxsrch tenant"}'::jsonb) s)
    , 'fx_a:Fxsrch Tenant A:2,fx_b:Fxsrch Tenant B:2'
    , 'tenant-1 reader finds both tenants');

select pg_temp.expect_eq(
    (select string_agg(s.__tenant_id::text, ',')
     from auth.search_tenants(pg_temp.ctx_bigint('b_reader'), _search_criteria := '{"search_text": "fxsrch tenant"}'::jsonb
         , _tenant_id := pg_temp.ctx_int('b')) s)
    , pg_temp.ctx_get('b')
    , 'tenant-b reader sees only tenant b');

select pg_temp.expect_raises('select * from auth.search_tenants({nobody})'
    , '32001', 'a user without permissions cannot search tenants');

select pg_temp.expect_raises('select * from auth.search_tenants({b_reader}, _tenant_id := {b}, _target_tenant_id := {a})'
    , '34002', 'tenant-b reader cannot target tenant a');
