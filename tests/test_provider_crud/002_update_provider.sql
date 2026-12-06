-- ============================================================================
-- denial first: a tenant-b admin cannot update the global provider
-- ============================================================================
select pg_temp.expect_raises('select auth.update_provider(''prov_test'', {admin_b}, ''prov-test-upd-deny'', {prov1}, ''prov_test_1''
        , ''Hijacked'', false, _tenant_id := {b})'
    , '32001', 'tenant-b admin cannot update a provider');

select pg_temp.expect_eq(
    (select jsonb_build_object('active', p.is_active
                             , 'name', (select t.value
                                        from public.translation t
                                        where t.data_group = 'provider' and t.data_object_code = p.code
                                          and t.context = 'title' and t.language_code = 'en'))
     from auth.provider p
     where p.provider_id = pg_temp.ctx_int('prov1'))
    , jsonb_build_object('active', true, 'name', 'Provider Test 1')
    , 'denied update changed nothing');

-- ============================================================================
-- update_provider modifies fields and journals event 16002
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('upd_ret', (select p.__provider_id
                                        from auth.update_provider('prov_test', pg_temp.ctx_bigint('prov_admin'), 'prov-test-upd'
                                            , pg_temp.ctx_int('prov1'), 'prov_test_1', 'Provider Test 1 Updated', true) p));
end $$;

select pg_temp.expect_eq(
    jsonb_build_object('returned', pg_temp.ctx_int('upd_ret')
                     , 'journal', (select (j.keys ->> 'provider')::int
                                   from public.journal j
                                   where j.event_id = 16002
                                     and j.correlation_id = 'prov-test-upd'
                                   order by j.created_at desc
                                   limit 1))
    , jsonb_build_object('returned', pg_temp.ctx_int('prov1'), 'journal', pg_temp.ctx_int('prov1'))
    , 'updated and journaled');

select pg_temp.expect_eq(
    (select t.value
     from public.translation t
     where t.data_group = 'provider' and t.data_object_code = 'prov_test_1' and t.context = 'title' and t.language_code = 'en')
    , 'Provider Test 1 Updated', 'stored provider name changed');

-- ============================================================================
-- update_provider on a missing id
-- ============================================================================
select pg_temp.expect_count('select * from auth.update_provider(''prov_test'', {prov_admin}, ''prov-test-upd-missing'', -1
        , ''prov_test_missing'', null)'
    , 0, 'update of a missing provider returns no row');

-- backlog B-20: the update of a missing provider is still journaled as 16002 (like B-06)
select pg_temp.known_issue('B-20', $q$
select pg_temp.expect_eq(
    (select count(*)::int
     from public.journal j
     where j.event_id = 16002
       and j.correlation_id = 'prov-test-upd-missing'
       and (j.keys ->> 'provider')::int = -1)
    , 0, 'update of a missing provider is not journaled')
$q$, 'update of a missing provider is not journaled');
