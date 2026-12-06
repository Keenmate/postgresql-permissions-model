-- ============================================================================
-- public.search_journal executes without error
-- ============================================================================
select pg_temp.expect_ok('select count(*) from public.search_journal(1, null)'
    , 'search_journal executes');

-- ============================================================================
-- auth.search_user_events executes without error
-- ============================================================================
select pg_temp.expect_ok('select count(*) from auth.search_user_events(1)'
    , 'search_user_events executes');

-- ============================================================================
-- Pagination limits results (page_size := 2)
-- ============================================================================
select pg_temp.expect_true((select count(*) from auth.search_permissions(1, _page_size := 2)) <= 2
    , 'page_size=2 returns at most 2 rows');
