-- ============================================================================
-- create_provider returns valid provider_id and inserts row
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('prov1', (select p.__provider_id
                                      from auth.create_provider('prov_test', pg_temp.ctx_bigint('prov_admin'), 'prov-test-1'
                                          , 'prov_test_1', 'Provider Test 1', true) p));
end $$;

select pg_temp.expect_eq(
    (select jsonb_build_object('code', p.code, 'active', p.is_active, 'mapping', p.allows_group_mapping, 'sync', p.allows_group_sync)
     from auth.provider p
     where p.provider_id = pg_temp.ctx_int('prov1'))
    , jsonb_build_object('code', 'prov_test_1', 'active', true, 'mapping', false, 'sync', false)
    , 'provider created');

select pg_temp.expect_eq(
    (select t.value
     from public.translation t
     where t.data_group = 'provider' and t.data_object_code = 'prov_test_1' and t.context = 'title' and t.language_code = 'en')
    , 'Provider Test 1', 'provider name stored as translation');

-- ============================================================================
-- create_provider journals event 16001 with correct entity_id
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('provider', (j.keys ->> 'provider')::int
                             , 'provider_code', j.data_payload ->> 'provider_code'
                             , 'provider_name', j.data_payload ->> 'provider_name')
     from public.journal j
     where j.event_id = 16001
       and j.created_by = 'prov_test'
       and j.correlation_id = 'prov-test-1'
     order by j.created_at desc
     limit 1)
    , jsonb_build_object('provider', pg_temp.ctx_int('prov1'), 'provider_code', 'prov_test_1', 'provider_name', 'Provider Test 1')
    , 'journal 16001 has provider id, code and name');

-- ============================================================================
-- denial: no provider permission, or the permission only in tenant b
-- ============================================================================
select pg_temp.expect_raises('select auth.create_provider(''prov_test'', {prov_none}, ''prov-test-deny1'', ''prov_test_denied'', ''Denied'')'
    , '32001', 'caller without providers.create_provider cannot create a provider');

select pg_temp.expect_raises('select auth.create_provider(''prov_test'', {admin_b}, ''prov-test-deny2'', ''prov_test_denied'', ''Denied''
        , _tenant_id := {b})'
    , '32001', 'tenant-b admin cannot create a global provider');

select pg_temp.expect_false(exists(select from auth.provider p where p.code = 'prov_test_denied')
    , 'no provider created by the denied calls');
