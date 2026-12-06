-- every call runs as user 1 in tenant 1 (as in the original suite)

-- ============================================================================
-- create additional outbound keys for search tests
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('key3', (select r.__api_key_id
                                     from auth.create_outbound_api_key('oak_test', 1, 'oak-corr-s1', 'Search Key Gamma'
                                         , 'Gamma service key', 'oaksvc_gamma', '\x1111'::bytea, 'https://gamma.example.com') r));
    perform pg_temp.ctx_set('key4', (select r.__api_key_id
                                     from auth.create_outbound_api_key('oak_test', 1, 'oak-corr-s2', 'Search Key Delta'
                                         , 'Delta service key', 'oaksvc_delta', '\x2222'::bytea, 'https://delta.example.com') r));
    perform pg_temp.ctx_set('key5', (select r.__api_key_id
                                     from auth.create_outbound_api_key('oak_test', 1, 'oak-corr-s3', 'Search Key Epsilon'
                                         , 'Epsilon service key', 'oaksvc_epsilon', '\x3333'::bytea) r));
end $$;

select pg_temp.expect_count('select 1 from auth.api_key where api_key_id in ({key3}, {key4}, {key5}) and key_type = ''outbound'''
    , 3, 'created 3 additional outbound keys for search tests');

-- ============================================================================
-- search_outbound_api_keys returns all outbound keys
-- ============================================================================
-- key1 (alpha) + key3 (gamma) + key4 (delta) + key5 (epsilon) = 4, key2 (beta) was deleted
select pg_temp.expect_true(
    (select r.__total_items
     from auth.search_outbound_api_keys(1, 'oak-corr-search1', null, 1, 100) r
     limit 1) >= 4
    , 'search returned total_items >= 4');

-- ============================================================================
-- search_outbound_api_keys filters by service_code / search_text
-- ============================================================================
select pg_temp.expect_eq(
    (select format('total=%s, service=%s', r.__total_items, r.__service_code)
     from auth.search_outbound_api_keys(1, 'oak-corr-search2', '{"service_code": "oaksvc_gamma"}'::jsonb, 1, 10) r
     limit 1)
    , 'total=1, service=oaksvc_gamma'
    , 'filtered by service_code');

select pg_temp.expect_eq(
    (select r.__total_items >= 1 and lower(r.__title) like '%delta%'
     from auth.search_outbound_api_keys(1, 'oak-corr-search3', '{"search_text": "delta"}'::jsonb, 1, 10) r
     limit 1)
    , true
    , 'filtered by search_text');

-- ============================================================================
-- search_outbound_api_keys pagination works
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('page1_rows', p1.cnt = 2, 'page2_rows', p2.cnt >= 1, 'total', p1.total >= 4)
     from (select count(*) as cnt, max(r.__total_items) as total
           from auth.search_outbound_api_keys(1, 'oak-corr-page1', null, 1, 2) r) p1
        , (select count(*) as cnt
           from auth.search_outbound_api_keys(1, 'oak-corr-page2', null, 2, 2) r) p2)
    , jsonb_build_object('page1_rows', true, 'page2_rows', true, 'total', true)
    , 'pagination');

-- ============================================================================
-- search_outbound_api_keys returns empty for no match
-- ============================================================================
select pg_temp.expect_count('select * from auth.search_outbound_api_keys(1, ''oak-corr-empty'', ''{"service_code": "nonexistent_service"}''::jsonb, 1, 10)'
    , 0, 'no results for nonexistent service_code');

-- ============================================================================
-- service_code is stored in lowercase
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('key_upper', (select r.__api_key_id
                                          from auth.create_outbound_api_key('oak_test', 1, 'oak-corr-case', 'Case Test Key'
                                              , 'Uppercase service code', 'OAKSVC_UPPER', '\xFFFF'::bytea) r));
end $$;

select pg_temp.expect_eq(
    (select ak.service_code from auth.api_key ak where ak.api_key_id = pg_temp.ctx_int('key_upper'))
    , 'oaksvc_upper'
    , 'service_code stored as lowercase');
