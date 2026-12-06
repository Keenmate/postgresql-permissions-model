-- ============================================================================
-- ensure_provider returns existing provider without creating new
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('id', p.__provider_id, 'is_new', p.__is_new)
     from auth.ensure_provider('prov_test', 1, 'prov-test-ens', 'prov_test_1', 'Should Not Update Name') p)
    , jsonb_build_object('id', pg_temp.ctx_int('prov1'), 'is_new', false)
    , 'returned existing');

-- ============================================================================
-- ensure_provider creates new provider when not found
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('r', (select to_jsonb(p)
                                  from auth.ensure_provider('prov_test', 1, 'prov-test-ens2', 'prov_test_ensure', 'Ensure Test Provider') p));
end $$;

select pg_temp.expect_eq(
    jsonb_build_object('is_new', (pg_temp.ctx_jsonb('r') ->> '__is_new')::boolean
                     , 'code', (select p.code from auth.provider p where p.provider_id = (pg_temp.ctx_jsonb('r') ->> '__provider_id')::int))
    , jsonb_build_object('is_new', true, 'code', 'prov_test_ensure')
    , 'created new');
