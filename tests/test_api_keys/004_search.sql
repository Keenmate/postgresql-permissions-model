-- three keys with distinct titles for search
do $$
begin
    perform auth.create_api_key('ak_test', pg_temp.ctx_bigint('admin'), 'ak-test-search', 'AK Search Alpha', 'Alpha key', null, null, _tenant_id := 1);
    perform auth.create_api_key('ak_test', pg_temp.ctx_bigint('admin'), 'ak-test-search', 'AK Search Beta', 'Beta key', null, null, _tenant_id := 1);
    perform auth.create_api_key('ak_test', pg_temp.ctx_bigint('admin'), 'ak-test-search', 'AK Search Gamma', 'Gamma key', null, null, _tenant_id := 1);
end $$;

-- ============================================================================
-- search_api_keys returns created keys
-- ============================================================================
select pg_temp.expect_true(
    (select r.__total_items from auth.search_api_keys(pg_temp.ctx_bigint('admin'), 'ak-test-search-all', null, 1, 100, 1) r limit 1) >= 3
    , 'search_api_keys returned total_items >= 3');

-- ============================================================================
-- search_api_keys filters by search_text
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('total', r.__total_items, 'title', r.__title)
     from auth.search_api_keys(pg_temp.ctx_bigint('admin'), 'ak-test-search-filter', '{"search_text": "Search Alpha"}'::jsonb, 1, 100, 1) r
     limit 1)
    , jsonb_build_object('total', 1, 'title', 'AK Search Alpha')
    , 'search filtered to 1 result');

-- ============================================================================
-- search_api_keys pagination works
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('total', max(r.__total_items), 'page1', count(*)
                             , 'page2', (select count(*)
                                         from auth.search_api_keys(pg_temp.ctx_bigint('admin'), 'ak-test-page2'
                                             , '{"search_text": "AK Search"}'::jsonb, 2, 2, 1)))
     from auth.search_api_keys(pg_temp.ctx_bigint('admin'), 'ak-test-page1', '{"search_text": "AK Search"}'::jsonb, 1, 2, 1) r)
    , jsonb_build_object('total', 3, 'page1', 2, 'page2', 1)
    , 'pagination works');

-- ============================================================================
-- search_api_keys returns 12 columns
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('has_id', r.__api_key_id is not null, 'has_total', r.__total_items is not null)
     from (select r.__created_by, r.__created_at, r.__updated_by, r.__updated_at
                , r.__api_key_id, r.__tenant_id, r.__title, r.__description
                , r.__api_key, r.__expire_at, r.__notification_email, r.__total_items
           from auth.search_api_keys(pg_temp.ctx_bigint('admin'), 'ak-test-cols', null, 1, 1, 1) r
           limit 1) r)
    , jsonb_build_object('has_id', true, 'has_total', true)
    , 'all 12 columns accessible');

-- ============================================================================
-- search_api_keys with no matches returns empty
-- ============================================================================
select pg_temp.expect_count('select * from auth.search_api_keys({admin}, ''ak-test-empty'', ''{"search_text": "zzz_nonexistent_key_zzz"}''::jsonb, 1, 10, 1)'
    , 0, 'empty search returned 0 rows');
