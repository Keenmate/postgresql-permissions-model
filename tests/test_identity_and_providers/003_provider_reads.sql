-- ============================================================================
-- get_providers: needs providers in _tenant_id
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('code', r.__code, 'is_active', r.__is_active, 'allows_group_mapping', r.__allows_group_mapping)
     from auth.get_providers(pg_temp.ctx_bigint('idadmin'), 'idp-providers') r where r.__code = 'fx_idp')
    , jsonb_build_object('code', 'fx_idp', 'is_active', true, 'allows_group_mapping', true)
    , 'fx_idp returned by get_providers');

select pg_temp.expect_true(exists(select from auth.get_providers(pg_temp.ctx_bigint('idadmin'), 'idp-providers2') r where r.__code = 'email')
    , 'email provider returned by get_providers');

select pg_temp.expect_eq(
    (select string_agg(r.__code, ',' order by r.__code)
     from auth.get_providers(pg_temp.ctx_bigint('idadmin'), 'idp-providers3', _search := 'fx_idp') r)
    , 'fx_idp,fx_idp_off', 'search returns both fixture providers');

select pg_temp.expect_eq(
    (select string_agg(r.__code, ',' order by r.__code)
     from auth.get_providers(pg_temp.ctx_bigint('idadmin'), 'idp-providers4', _is_active := true, _search := 'fx_idp') r)
    , 'fx_idp', 'is_active=true leaves out the inactive provider');

select pg_temp.expect_eq(
    (select string_agg(r.__code, ',' order by r.__code)
     from auth.get_providers(pg_temp.ctx_bigint('idadmin'), 'idp-providers5', _is_active := false, _search := 'fx_idp') r)
    , 'fx_idp_off', 'is_active=false returns only the inactive provider');

select pg_temp.expect_raises('select * from auth.get_providers({nobody}, ''idp-providers-n'')'
    , '32001', 'a user without permission cannot list providers');

select pg_temp.expect_raises('select * from auth.get_providers({admin_b}, ''idp-providers-b'')'
    , '32001', 'tenant-B admin cannot list providers in tenant 1');
