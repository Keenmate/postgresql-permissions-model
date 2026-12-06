-- ============================================================================
-- auth.search_outbound_api_keys executes without error
-- ============================================================================
select pg_temp.expect_ok('select count(*) from auth.search_outbound_api_keys(1, null)'
    , 'search_outbound_api_keys executes');

-- ============================================================================
-- auth.search_outbound_api_keys filters by service_code
-- ============================================================================
select pg_temp.expect_true(
    (select count(*) from auth.search_outbound_api_keys(1, _search_criteria := '{"service_code": "test_service"}'::jsonb)) >= 1
    , 'found outbound key(s) for service_code "test_service"');
