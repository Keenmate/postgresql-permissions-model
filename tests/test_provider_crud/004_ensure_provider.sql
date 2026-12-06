-- ============================================================================
-- ensure_provider returns existing provider without creating new
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('id', p.__provider_id, 'is_new', p.__is_new)
     from auth.ensure_provider('prov_test', pg_temp.ctx_bigint('prov_admin'), 'prov-test-ens', 'prov_test_1', 'Should Not Update Name') p)
    , jsonb_build_object('id', pg_temp.ctx_int('prov1'), 'is_new', false)
    , 'returned existing');

select pg_temp.expect_eq(
    (select t.value
     from public.translation t
     where t.data_group = 'provider' and t.data_object_code = 'prov_test_1' and t.context = 'title' and t.language_code = 'en')
    , 'Provider Test 1 Updated', 'ensure of an existing provider kept its name');

-- ============================================================================
-- ensure_provider creates new provider when not found
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('r', (select to_jsonb(p)
                                  from auth.ensure_provider('prov_test', pg_temp.ctx_bigint('prov_admin'), 'prov-test-ens2'
                                      , 'prov_test_ensure', 'Ensure Test Provider') p));
end $$;

select pg_temp.expect_eq(
    jsonb_build_object('is_new', (pg_temp.ctx_jsonb('r') ->> '__is_new')::boolean
                     , 'code', (select p.code from auth.provider p where p.provider_id = (pg_temp.ctx_jsonb('r') ->> '__provider_id')::int)
                     , 'name', (select t.value
                                from public.translation t
                                where t.data_group = 'provider' and t.data_object_code = 'prov_test_ensure'
                                  and t.context = 'title' and t.language_code = 'en'))
    , jsonb_build_object('is_new', true, 'code', 'prov_test_ensure', 'name', 'Ensure Test Provider')
    , 'created new with its name');

-- ============================================================================
-- denial: ensure_provider needs providers.create_provider in tenant 1
-- ============================================================================
select pg_temp.expect_raises('select auth.ensure_provider(''prov_test'', {prov_none}, ''prov-test-ens-deny'', ''prov_test_ens_denied'', ''Denied'')'
    , '32001', 'caller without providers.create_provider cannot ensure a provider');

select pg_temp.expect_raises('select auth.ensure_provider(''prov_test'', {admin_b}, ''prov-test-ens-deny-b'', ''prov_test_ens_denied'', ''Denied''
        , _tenant_id := {b})'
    , '32001', 'tenant-b admin cannot ensure a provider');

select pg_temp.expect_false(exists(select from auth.provider p where p.code = 'prov_test_ens_denied')
    , 'no provider created by the denied ensures');
