-- ============================================================================
-- auth.search_outbound_api_keys: outbound keys only, same permissions as search_api_keys
-- ============================================================================

select pg_temp.expect_eq(
    (select string_agg(s.__api_key || ':' || s.__service_url || ':' || s.__total_items, ',' order by s.__api_key)
     from auth.search_outbound_api_keys(pg_temp.ctx_bigint('t1_reader'), _search_criteria := '{"service_code": "fxsrch_svc"}'::jsonb) s)
    , 'fxsrch_a_out:https://a.example.com:2,fxsrch_b_out:https://b.example.com:2'
    , 'tenant-1 reader finds the fxsrch_svc keys of both tenants');

select pg_temp.expect_eq(
    (select string_agg(s.__api_key, ',' order by s.__api_key)
     from auth.search_outbound_api_keys(pg_temp.ctx_bigint('t1_reader'), _search_criteria := '{"search_text": "fxsrch"}'::jsonb) s)
    , 'fxsrch_a_out,fxsrch_b_out'
    , 'search text matches outbound keys only (inbound keys excluded)');

select pg_temp.expect_eq(
    (select string_agg(s.__api_key || ':' || s.__service_code || ':' || s.__title, ',' order by s.__api_key)
     from auth.search_outbound_api_keys(pg_temp.ctx_bigint('b_reader'), _search_criteria := '{"service_code": "fxsrch_svc"}'::jsonb
         , _tenant_id := pg_temp.ctx_int('b')) s)
    , 'fxsrch_b_out:fxsrch_svc:Fxsrch B Outbound'
    , 'tenant-b reader sees only b''s outbound key');

select pg_temp.expect_raises('select * from auth.search_outbound_api_keys({nobody})'
    , '32001', 'a user without permissions cannot search outbound keys');

select pg_temp.expect_raises('select * from auth.search_outbound_api_keys({b_reader}, _tenant_id := {b}, _target_tenant_id := {a})'
    , '34002', 'tenant-b reader cannot target tenant a''s outbound keys');
