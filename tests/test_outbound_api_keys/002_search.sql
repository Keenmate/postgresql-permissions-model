-- search runs as oak_admin (tenant a, api_keys.search), admin_b (tenant b), root (tenant 1, search_all)
-- and root_regular (tenant 1, api_keys.search only)

-- additional outbound keys: three in tenant a, one in tenant b
do $$
begin
    perform pg_temp.ctx_set('key3', (select r.__api_key_id
                                     from auth.create_outbound_api_key('oak_test', pg_temp.ctx_bigint('oak_admin'), 'oak-corr-s1', 'Search Key Gamma'
                                         , 'Gamma service key', 'oaksvc_gamma', '\x1111'::bytea, 'https://gamma.example.com'
                                         , _tenant_id := pg_temp.ctx_int('a')) r));
    perform pg_temp.ctx_set('key4', (select r.__api_key_id
                                     from auth.create_outbound_api_key('oak_test', pg_temp.ctx_bigint('oak_admin'), 'oak-corr-s2', 'Search Key Delta'
                                         , 'Delta service key', 'oaksvc_delta', '\x2222'::bytea, 'https://delta.example.com'
                                         , _tenant_id := pg_temp.ctx_int('a')) r));
    perform pg_temp.ctx_set('key5', (select r.__api_key_id
                                     from auth.create_outbound_api_key('oak_test', pg_temp.ctx_bigint('oak_admin'), 'oak-corr-s3', 'Search Key Epsilon'
                                         , 'Epsilon service key', 'oaksvc_epsilon', '\x3333'::bytea
                                         , _tenant_id := pg_temp.ctx_int('a')) r));
    perform pg_temp.ctx_set('key_b', (select r.__api_key_id
                                      from auth.create_outbound_api_key('oak_test', pg_temp.ctx_bigint('admin_b'), 'oak-corr-sb', 'Search Key Bravo'
                                          , 'Tenant b key', 'oaksvc_bravo', '\x4444'::bytea
                                          , _tenant_id := pg_temp.ctx_int('b')) r));
end $$;

-- ============================================================================
-- search_outbound_api_keys in a tenant: api_keys.search, own tenant only
-- ============================================================================
-- tenant a: key1 (alpha), key3 (gamma), key4 (delta), key5 (epsilon); key2 (beta) was deleted,
-- the inbound key is not outbound
select pg_temp.expect_eq(
    (select jsonb_build_object('services', jsonb_agg(r.__service_code order by r.__service_code), 'total', max(r.__total_items))
     from auth.search_outbound_api_keys(pg_temp.ctx_bigint('oak_admin'), 'oak-corr-search1', null, 1, 100, pg_temp.ctx_int('a')) r)
    , jsonb_build_object('services', jsonb_build_array('oaksvc_alpha', 'oaksvc_delta', 'oaksvc_epsilon', 'oaksvc_gamma'), 'total', 4)
    , 'tenant a search returns exactly tenant a''s outbound keys');

select pg_temp.expect_eq(
    (select jsonb_build_object('ids', jsonb_agg(r.__api_key_id), 'total', max(r.__total_items))
     from auth.search_outbound_api_keys(pg_temp.ctx_bigint('admin_b'), 'oak-corr-search-b', null, 1, 100, pg_temp.ctx_int('b')) r)
    , jsonb_build_object('ids', jsonb_build_array(pg_temp.ctx_int('key_b')), 'total', 1)
    , 'tenant b search returns only tenant b''s key');

select pg_temp.expect_raises('select * from auth.search_outbound_api_keys({oak_reader}, ''oak-corr-search-deny'', null, 1, 10, {b})'
    , '32001', 'tenant a reader cannot search tenant b''s keys');

select pg_temp.expect_raises('select * from auth.search_outbound_api_keys({admin_b}, ''oak-corr-search-target'', null, 1, 10, {b}, {a})'
    , '34002', 'tenant-b admin cannot target tenant a');

-- ============================================================================
-- search_outbound_api_keys from tenant 1: api_keys.search_all, every tenant
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('services', jsonb_agg(r.__service_code order by r.__service_code), 'total', max(r.__total_items))
     from auth.search_outbound_api_keys(pg_temp.ctx_bigint('root'), 'oak-corr-search-root', '{"search_text": "oaksvc"}'::jsonb, 1, 100, 1) r)
    , jsonb_build_object('services', jsonb_build_array('oaksvc_alpha', 'oaksvc_bravo', 'oaksvc_delta', 'oaksvc_epsilon', 'oaksvc_gamma')
                       , 'total', 5)
    , 'tenant 1 search_all sees the keys of tenants a and b');

select pg_temp.expect_raises('select * from auth.search_outbound_api_keys({root_regular}, ''oak-corr-search-reg'', null, 1, 10, 1)'
    , '32001', 'tenant 1 caller without api_keys.search_all is refused');

-- a targeted read checks api_keys.search_all in tenant 1, where the caller is (B-15, v2.27)
select pg_temp.expect_eq(
    (select jsonb_agg(r.__service_code order by r.__service_code)
     from auth.search_outbound_api_keys(pg_temp.ctx_bigint('root'), 'oak-corr-search-root-t', '{"search_text": "oaksvc"}'::jsonb, 1, 10, 1, pg_temp.ctx_int('b')) r)
    , (select jsonb_agg(ak.service_code order by ak.service_code)
       from auth.api_key ak
       where ak.tenant_id = pg_temp.ctx_int('b') and ak.key_type = 'outbound' and ak.service_code like 'oaksvc%')
    , 'tenant 1 search_all narrows to tenant b');

-- reading a secret from tenant 1 needs api_keys.read_outbound_secret there too, not only search_all
-- (B-17, v2.27)
select pg_temp.expect_raises('select * from auth.get_outbound_api_key_secret(''oak_test'', {root}, ''oak-corr-secret-root'', ''oaksvc_bravo'', 1)'
    , '32001', 'tenant 1 search_all alone cannot read tenant b''s secret');

select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('id', r.__api_key_id, 'secret_ok', r.__encrypted_secret = '\x4444'::bytea))
     from auth.get_outbound_api_key_secret('oak_test', pg_temp.ctx_bigint('root_secret'), 'oak-corr-secret-root2', 'oaksvc_bravo', 1) r)
    , jsonb_build_array(jsonb_build_object('id', pg_temp.ctx_int('key_b'), 'secret_ok', true))
    , 'tenant 1 search_all + read_outbound_secret reads tenant b''s secret');

-- ============================================================================
-- search_outbound_api_keys filters by service_code / search_text
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('id', r.__api_key_id, 'total', r.__total_items, 'service', r.__service_code))
     from auth.search_outbound_api_keys(pg_temp.ctx_bigint('oak_admin'), 'oak-corr-search2', '{"service_code": "oaksvc_gamma"}'::jsonb
         , 1, 10, pg_temp.ctx_int('a')) r)
    , jsonb_build_array(jsonb_build_object('id', pg_temp.ctx_int('key3'), 'total', 1, 'service', 'oaksvc_gamma'))
    , 'filtered by service_code');

select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('id', r.__api_key_id, 'total', r.__total_items, 'title', r.__title
                                       , 'url', r.__service_url))
     from auth.search_outbound_api_keys(pg_temp.ctx_bigint('oak_admin'), 'oak-corr-search3', '{"search_text": "delta"}'::jsonb
         , 1, 10, pg_temp.ctx_int('a')) r)
    , jsonb_build_array(jsonb_build_object('id', pg_temp.ctx_int('key4'), 'total', 1, 'title', 'Search Key Delta'
                                         , 'url', 'https://delta.example.com'))
    , 'filtered by search_text');

-- ============================================================================
-- search_outbound_api_keys pagination works (ordered by service_code)
-- ============================================================================
select pg_temp.expect_eq(
    jsonb_build_object('page1', (select jsonb_agg(r.__service_code order by r.__service_code)
                                 from auth.search_outbound_api_keys(pg_temp.ctx_bigint('oak_admin'), 'oak-corr-page1', null, 1, 2
                                     , pg_temp.ctx_int('a')) r)
                     , 'page2', (select jsonb_agg(r.__service_code order by r.__service_code)
                                 from auth.search_outbound_api_keys(pg_temp.ctx_bigint('oak_admin'), 'oak-corr-page2', null, 2, 2
                                     , pg_temp.ctx_int('a')) r)
                     , 'total2', (select max(r.__total_items)
                                  from auth.search_outbound_api_keys(pg_temp.ctx_bigint('oak_admin'), 'oak-corr-page2', null, 2, 2
                                      , pg_temp.ctx_int('a')) r))
    , jsonb_build_object('page1', jsonb_build_array('oaksvc_alpha', 'oaksvc_delta')
                       , 'page2', jsonb_build_array('oaksvc_epsilon', 'oaksvc_gamma')
                       , 'total2', 4)
    , 'pagination');

-- ============================================================================
-- search_outbound_api_keys returns empty for no match
-- ============================================================================
select pg_temp.expect_count('select * from auth.search_outbound_api_keys({oak_admin}, ''oak-corr-empty'', ''{"service_code": "nonexistent_service"}''::jsonb, 1, 10, {a})'
    , 0, 'no results for nonexistent service_code');

-- ============================================================================
-- service_code is stored in lowercase
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('key_upper', (select r.__api_key_id
                                          from auth.create_outbound_api_key('oak_test', pg_temp.ctx_bigint('oak_admin'), 'oak-corr-case', 'Case Test Key'
                                              , 'Uppercase service code', 'OAKSVC_UPPER', '\xFFFF'::bytea
                                              , _tenant_id := pg_temp.ctx_int('a')) r));
end $$;

select pg_temp.expect_eq(
    (select ak.service_code from auth.api_key ak where ak.api_key_id = pg_temp.ctx_int('key_upper'))
    , 'oaksvc_upper'
    , 'service_code stored as lowercase');

-- backlog B-06: the create journal carries the raw service code, not the stored (lowercased) one
select pg_temp.known_issue('B-06', $q$
select pg_temp.expect_eq(
    (select j.data_payload ->> 'service_code'
     from public.journal j
     where j.event_id = 14001
       and j.correlation_id = 'oak-corr-case'
       and (j.keys ->> 'api_key')::int = pg_temp.ctx_int('key_upper'))
    , 'oaksvc_upper'
    , 'create journal carries the stored (lowercased) service code')
$q$, 'create journal carries the stored (lowercased) service code');
