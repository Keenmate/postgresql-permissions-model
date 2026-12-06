-- three keys with distinct titles for search
do $$
begin
    perform auth.create_api_key('ak_test', pg_temp.ctx_bigint('admin'), 'ak-test-search', 'AK Search Alpha', 'Alpha key', null, null, _tenant_id := pg_temp.ctx_int('a'));
    perform auth.create_api_key('ak_test', pg_temp.ctx_bigint('admin'), 'ak-test-search', 'AK Search Beta', 'Beta key', null, null, _tenant_id := pg_temp.ctx_int('a'));
    perform auth.create_api_key('ak_test', pg_temp.ctx_bigint('admin'), 'ak-test-search', 'AK Search Gamma', 'Gamma key', null, null, _tenant_id := pg_temp.ctx_int('a'));
end $$;

-- ============================================================================
-- search_api_keys returns exactly tenant a's keys
-- ============================================================================
-- key1 (renamed in 002), key2 and the three search keys; the delete key is gone
select pg_temp.expect_eq(
    (select jsonb_build_object('titles', jsonb_agg(r.__title order by r.__title), 'total', max(r.__total_items))
     from auth.search_api_keys(pg_temp.ctx_bigint('admin'), 'ak-test-search-all', null, 1, 100, pg_temp.ctx_int('a')) r)
    , jsonb_build_object('titles', jsonb_build_array('AK Search Alpha', 'AK Search Beta', 'AK Search Gamma'
                                                   , 'Key With Individual Perms', 'Updated Title')
                       , 'total', 5)
    , 'search_api_keys returned the 5 keys of tenant a');

-- ============================================================================
-- denial / isolation: tenant b
-- ============================================================================
select pg_temp.expect_count('select * from auth.search_api_keys({admin_b}, ''ak-test-search-b'', null, 1, 100, {b})'
    , 0, 'tenant-b admin sees none of tenant a''s keys');

select pg_temp.expect_raises('select * from auth.search_api_keys({admin_b}, ''ak-test-search-b-a'', null, 1, 100, {a})'
    , '32001', 'tenant-b admin cannot search in tenant a');

-- ============================================================================
-- search_api_keys filters by search_text
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('total', r.__total_items, 'title', r.__title))
     from auth.search_api_keys(pg_temp.ctx_bigint('admin'), 'ak-test-search-filter', '{"search_text": "Search Alpha"}'::jsonb, 1, 100
         , pg_temp.ctx_int('a')) r)
    , jsonb_build_array(jsonb_build_object('total', 1, 'title', 'AK Search Alpha'))
    , 'search filtered to 1 result');

-- ============================================================================
-- search_api_keys pagination works
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('total', max(r.__total_items), 'page1', count(*)
                             , 'page2', (select count(*)
                                         from auth.search_api_keys(pg_temp.ctx_bigint('admin'), 'ak-test-page2'
                                             , '{"search_text": "AK Search"}'::jsonb, 2, 2, pg_temp.ctx_int('a'))))
     from auth.search_api_keys(pg_temp.ctx_bigint('admin'), 'ak-test-page1', '{"search_text": "AK Search"}'::jsonb, 1, 2
         , pg_temp.ctx_int('a')) r)
    , jsonb_build_object('total', 3, 'page1', 2, 'page2', 1)
    , 'pagination works');

-- ============================================================================
-- search_api_keys returns 12 columns with the key's values
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('created_by', r.__created_by, 'updated_by', r.__updated_by
                             , 'has_dates', r.__created_at is not null and r.__updated_at is not null
                             , 'id', r.__api_key_id, 'tenant', r.__tenant_id, 'title', r.__title, 'description', r.__description
                             , 'api_key', r.__api_key, 'expire_at', r.__expire_at, 'email', r.__notification_email
                             , 'total', r.__total_items)
     from auth.search_api_keys(pg_temp.ctx_bigint('admin'), 'ak-test-cols', '{"search_text": "Search Gamma"}'::jsonb, 1, 10
         , pg_temp.ctx_int('a')) r)
    , (select jsonb_build_object('created_by', 'ak_test', 'updated_by', 'ak_test', 'has_dates', true
                               , 'id', ak.api_key_id, 'tenant', pg_temp.ctx_int('a'), 'title', 'AK Search Gamma', 'description', 'Gamma key'
                               , 'api_key', ak.api_key, 'expire_at', null, 'email', null, 'total', 1)
       from auth.api_key ak
       where ak.title = 'AK Search Gamma' and ak.tenant_id = pg_temp.ctx_int('a'))
    , 'all 12 columns carry the key''s values');

-- ============================================================================
-- search_api_keys with no matches returns empty
-- ============================================================================
select pg_temp.expect_count('select * from auth.search_api_keys({admin}, ''ak-test-empty'', ''{"search_text": "zzz_nonexistent_key_zzz"}''::jsonb, 1, 10, {a})'
    , 0, 'empty search returned 0 rows');
