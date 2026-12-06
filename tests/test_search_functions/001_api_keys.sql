-- ============================================================================
-- auth.search_api_keys executes without error
-- ============================================================================
select pg_temp.expect_ok('select count(*) from auth.search_api_keys(1)'
    , 'search_api_keys executes');

-- ============================================================================
-- auth.search_api_keys filters by search text
-- ============================================================================
select pg_temp.expect_true(
    (select count(*) from auth.search_api_keys(1, _search_criteria := '{"search_text": "search test api"}'::jsonb)) >= 1
    , 'search found result(s) matching "search test api"');

-- ============================================================================
-- auth.search_api_keys returns empty for non-matching text
-- ============================================================================
select pg_temp.expect_count('select * from auth.search_api_keys(1, _search_criteria := ''{"search_text": "zzz_nonexistent_xyz_12345"}''::jsonb)'
    , 0, 'no results for non-matching text');
