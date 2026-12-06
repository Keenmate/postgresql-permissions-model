-- ============================================================================
-- update_provider modifies fields and journals event 16002
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('upd_ret', (select p.__provider_id
                                        from auth.update_provider('prov_test', 1, 'prov-test-upd', pg_temp.ctx_int('prov1'), 'prov_test_1'
                                            , 'Provider Test 1 Updated', true) p));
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
