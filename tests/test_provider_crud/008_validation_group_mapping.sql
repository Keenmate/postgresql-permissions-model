-- ============================================================================
-- validate_provider_allows_group_mapping raises 33016 when false
-- ============================================================================

-- prov_test_1 was created with defaults (allows_group_mapping=false)
select pg_temp.expect_raises('select auth.validate_provider_allows_group_mapping(''prov_test_1'')'
    , '33016', 'Correctly raised 33016 for provider without group mapping');

-- ============================================================================
-- validate_provider_allows_group_mapping passes when true
-- ============================================================================

-- prov_test_cap has allows_group_mapping=true (updated in 007)
select pg_temp.expect_ok('select auth.validate_provider_allows_group_mapping(''prov_test_cap'')'
    , 'No error raised for provider with group mapping enabled');

-- ============================================================================
-- validate_provider_allows_group_sync raises 33017 when false
-- ============================================================================

-- prov_test_cap has allows_group_sync=false (updated in 007)
select pg_temp.expect_raises('select auth.validate_provider_allows_group_sync(''prov_test_cap'')'
    , '33017', 'Correctly raised 33017 for provider without group sync');

-- ============================================================================
-- validate_provider_allows_group_sync passes when true
-- ============================================================================

-- re-enable sync on prov_test_cap
select auth.update_provider('prov_test', pg_temp.ctx_bigint('prov_admin'), 'prov-test-cap-sync', pg_temp.ctx_int('cap'), 'prov_test_cap'
    , 'Provider Cap Test', true, true, true);

select pg_temp.expect_ok('select auth.validate_provider_allows_group_sync(''prov_test_cap'')'
    , 'No error raised for provider with group sync enabled');

-- ============================================================================
-- create_user_group_mapping rejects provider with allows_group_mapping=false
-- ============================================================================

-- mapper holds groups.create_mapping in tenant a, where the group lives;
-- prov_test_1 has allows_group_mapping=false (default)
select pg_temp.expect_raises('select auth.create_user_group_mapping(''prov_test'', {mapper}, ''prov-test-map-reject'', {group}, ''prov_test_1''
        , ''some_group_id'', ''Some Group'', _tenant_id := {a})'
    , '33016', 'Correctly rejected mapping for non-mapping provider');

select pg_temp.expect_false(exists(select from auth.user_group_mapping m where m.user_group_id = pg_temp.ctx_int('group'))
    , 'no mapping created for the non-mapping provider');
