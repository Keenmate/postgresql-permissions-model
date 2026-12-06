-- ============================================================================
-- create_provider with explicit capability flags stores them correctly
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('cap', (select p.__provider_id
                                    from auth.create_provider('prov_test', pg_temp.ctx_bigint('prov_admin'), 'prov-test-cap'
                                        , 'prov_test_cap', 'Provider Cap Test', true, true, true) p));
end $$;

select pg_temp.expect_eq(
    (select jsonb_build_object('mapping', p.allows_group_mapping, 'sync', p.allows_group_sync)
     from auth.provider p
     where p.provider_id = pg_temp.ctx_int('cap'))
    , jsonb_build_object('mapping', true, 'sync', true)
    , 'capability flags stored');

-- ============================================================================
-- update_provider modifies capability flags and journals them
-- ============================================================================
select auth.update_provider('prov_test', pg_temp.ctx_bigint('prov_admin'), 'prov-test-cap-upd', pg_temp.ctx_int('cap')
    , 'prov_test_cap', 'Provider Cap Test', true, true, false);

select pg_temp.expect_eq(
    jsonb_build_object('mapping', (select p.allows_group_mapping from auth.provider p where p.provider_id = pg_temp.ctx_int('cap'))
                     , 'sync', (select p.allows_group_sync from auth.provider p where p.provider_id = pg_temp.ctx_int('cap'))
                     , 'journal', (select jsonb_build_object('mapping', (j.data_payload ->> 'allows_group_mapping')::boolean
                                                           , 'sync', (j.data_payload ->> 'allows_group_sync')::boolean)
                                   from public.journal j
                                   where j.event_id = 16002
                                     and j.correlation_id = 'prov-test-cap-upd'
                                   order by j.created_at desc
                                   limit 1))
    , jsonb_build_object('mapping', true, 'sync', false, 'journal', jsonb_build_object('mapping', true, 'sync', false))
    , 'flags updated and journaled');
