-- ============================================================================
-- auth.search_users executes without error
-- ============================================================================
select pg_temp.expect_true((select count(*) from auth.search_users(1)) >= 1
    , 'search_users returns at least 1 user');

-- ============================================================================
-- auth.search_users filters by search text
-- ============================================================================
select pg_temp.expect_true(
    (select count(*) from auth.search_users(1, _search_criteria := '{"search_text": "search test user"}'::jsonb)) >= 1
    , 'found user(s) matching "search test user"');

-- ============================================================================
-- auth.search_user_groups executes without error
-- ============================================================================
select pg_temp.expect_true((select count(*) from auth.search_user_groups(1)) >= 1
    , 'search_user_groups returns at least 1 group');

-- ============================================================================
-- auth.search_permissions executes without error
-- ============================================================================
select pg_temp.expect_true((select count(*) from auth.search_permissions(1)) >= 1
    , 'search_permissions returns at least 1 permission');

-- ============================================================================
-- auth.search_perm_sets executes without error
-- ============================================================================
select pg_temp.expect_true((select count(*) from auth.search_perm_sets(1)) >= 1
    , 'search_perm_sets returns at least 1 perm set');

-- ============================================================================
-- auth.search_tenants executes without error
-- ============================================================================
select pg_temp.expect_true((select count(*) from auth.search_tenants(1)) >= 1
    , 'search_tenants returns at least 1 tenant');
