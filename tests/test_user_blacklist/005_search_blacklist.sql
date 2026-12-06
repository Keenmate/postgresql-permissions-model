-- ============================================================================
-- auth.search_blacklist returns paginated results
-- ============================================================================
-- provider uid, provider oid and the auto-blacklist entries are still there
select pg_temp.expect_true((select count(*) from auth.search_blacklist(pg_temp.ctx_bigint('admin'), 'test_blacklist')) > 0
    , 'search_blacklist returned entries');

-- ============================================================================
-- auth.search_blacklist with search text filter
-- ============================================================================
select pg_temp.expect_true(
    (select count(*) from auth.search_blacklist(pg_temp.ctx_bigint('admin'), 'test_blacklist', '{"search_text": "blacklisted-aad-uid"}'::jsonb)) >= 1
    , 'Search by provider_uid text found entries');

-- ============================================================================
-- auth.search_blacklist with reason filter
-- ============================================================================
select pg_temp.expect_true(
    (select count(*) from auth.search_blacklist(pg_temp.ctx_bigint('admin'), 'test_blacklist', '{"reason": "policy_violation"}'::jsonb)) >= 1
    , 'Search by reason found entries');

select pg_temp.expect_eq(
    (select count(*) from auth.search_blacklist(pg_temp.ctx_bigint('admin'), 'test_blacklist', '{"reason": "nonexistent_reason"}'::jsonb))
    , 0::bigint, 'Search by nonexistent reason returns empty');

-- ============================================================================
-- auth.search_blacklist with no matches
-- ============================================================================
select pg_temp.expect_eq(
    (select count(*) from auth.search_blacklist(pg_temp.ctx_bigint('admin'), 'test_blacklist', '{"search_text": "zzz_nonexistent_zzz"}'::jsonb))
    , 0::bigint, 'No matches returns empty set');
