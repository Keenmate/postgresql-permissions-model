-- ============================================================================
-- denial: delete_provider needs providers.delete_provider in tenant 1
-- ============================================================================
-- prov_test_ensure has no FK dependencies
do $$
begin
    perform pg_temp.ctx_set('ensure_id', (select p.provider_id from auth.provider p where p.code = 'prov_test_ensure'));
end $$;

select pg_temp.expect_raises('select auth.delete_provider(''prov_test'', {prov_none}, ''prov-test-del-deny'', ''prov_test_ensure'')'
    , '32001', 'caller without providers.delete_provider cannot delete a provider');

select pg_temp.expect_raises('select auth.delete_provider(''prov_test'', {admin_b}, ''prov-test-del-deny-b'', ''prov_test_ensure'', {b})'
    , '32001', 'tenant-b admin cannot delete a provider');

select pg_temp.expect_true(exists(select from auth.provider p where p.provider_id = pg_temp.ctx_int('ensure_id'))
    , 'provider still exists after the denied deletes');

-- ============================================================================
-- delete_provider returns provider_id and journals event 16003
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('del_ret', (select p.__provider_id
                                        from auth.delete_provider('prov_test', pg_temp.ctx_bigint('prov_admin'), 'prov-test-del', 'prov_test_ensure') p));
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
-- delete_provider for a non-existent code
-- ============================================================================
-- backlog B-07 (decision pending: no rows or raise): it returns one row with a null __provider_id
select pg_temp.expect_eq(
    (select jsonb_agg(p.__provider_id)
     from auth.delete_provider('prov_test', pg_temp.ctx_bigint('prov_admin'), 'prov-test-del2', 'prov_nonexistent_xyz') p)
    , jsonb_build_array(null)
    , 'delete of a non-existent provider returns one row with a null id (current behaviour)');
