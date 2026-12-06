-- ============================================================================
-- create_provider returns valid provider_id and inserts row
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('prov1', (select p.__provider_id
                                      from auth.create_provider('prov_test', 1, 'prov-test-1', 'prov_test_1', 'Provider Test 1', true) p));
end $$;

select pg_temp.expect_eq(
    (select jsonb_build_object('code', p.code, 'active', p.is_active)
     from auth.provider p
     where p.provider_id = pg_temp.ctx_int('prov1'))
    , jsonb_build_object('code', 'prov_test_1', 'active', true)
    , 'provider created');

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
