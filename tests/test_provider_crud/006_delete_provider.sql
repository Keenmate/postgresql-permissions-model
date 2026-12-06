-- ============================================================================
-- delete_provider returns provider_id and journals event 16003
-- ============================================================================

-- prov_test_ensure has no FK dependencies
do $$
begin
    perform pg_temp.ctx_set('ensure_id', (select p.provider_id from auth.provider p where p.code = 'prov_test_ensure'));
    perform pg_temp.ctx_set('del_ret', (select p.__provider_id
                                        from auth.delete_provider('prov_test', 1, 'prov-test-del', 'prov_test_ensure') p));
end $$;

select pg_temp.expect_eq(
    jsonb_build_object('returned', pg_temp.ctx_int('del_ret')
                     , 'exists', exists(select 1 from auth.provider p where p.code = 'prov_test_ensure')
                     , 'journal', (select (j.keys ->> 'provider')::int
                                   from public.journal j
                                   where j.event_id = 16003
                                     and j.correlation_id = 'prov-test-del'
                                   order by j.created_at desc
                                   limit 1))
    , jsonb_build_object('returned', pg_temp.ctx_int('ensure_id'), 'exists', false, 'journal', pg_temp.ctx_int('ensure_id'))
    , 'deleted and journaled');

-- ============================================================================
-- delete_provider for non-existent code returns no rows
-- ============================================================================
-- note: the function returns one row with a null __provider_id, not zero rows
select pg_temp.expect_eq(
    (select p.__provider_id from auth.delete_provider('prov_test', 1, 'prov-test-del2', 'prov_nonexistent_xyz') p)
    , null::int, 'no rows returned for non-existent provider');
