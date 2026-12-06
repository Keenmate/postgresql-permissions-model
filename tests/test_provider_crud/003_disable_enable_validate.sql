-- ============================================================================
-- disable_provider sets is_active=false, returns provider_id, journals 16005
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('dis_ret', (select p.__provider_id
                                        from auth.disable_provider('prov_test', 1, 'prov-test-dis', 'prov_test_1') p));
end $$;

select pg_temp.expect_eq(
    jsonb_build_object('returned', pg_temp.ctx_int('dis_ret')
                     , 'active', (select p.is_active from auth.provider p where p.provider_id = pg_temp.ctx_int('prov1'))
                     , 'journal', (select (j.keys ->> 'provider')::int
                                   from public.journal j
                                   where j.event_id = 16005
                                     and j.correlation_id = 'prov-test-dis'
                                   order by j.created_at desc
                                   limit 1))
    , jsonb_build_object('returned', pg_temp.ctx_int('prov1'), 'active', false, 'journal', pg_temp.ctx_int('prov1'))
    , 'disabled and journaled');

-- ============================================================================
-- validate_provider_is_active raises error for inactive provider
-- ============================================================================
select pg_temp.expect_raises('select auth.validate_provider_is_active(''prov_test_1'')'
    , '33010', 'Correctly raised error for inactive provider');

-- ============================================================================
-- enable_provider sets is_active=true, returns provider_id, journals 16004
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('ena_ret', (select p.__provider_id
                                        from auth.enable_provider('prov_test', 1, 'prov-test-ena', 'prov_test_1') p));
end $$;

select pg_temp.expect_eq(
    jsonb_build_object('returned', pg_temp.ctx_int('ena_ret')
                     , 'active', (select p.is_active from auth.provider p where p.provider_id = pg_temp.ctx_int('prov1'))
                     , 'journal', (select (j.keys ->> 'provider')::int
                                   from public.journal j
                                   where j.event_id = 16004
                                     and j.correlation_id = 'prov-test-ena'
                                   order by j.created_at desc
                                   limit 1))
    , jsonb_build_object('returned', pg_temp.ctx_int('prov1'), 'active', true, 'journal', pg_temp.ctx_int('prov1'))
    , 'enabled and journaled');

-- ============================================================================
-- validate_provider_is_active passes for active provider
-- ============================================================================
select pg_temp.expect_ok('select auth.validate_provider_is_active(''prov_test_1'')'
    , 'No error raised for active provider');
