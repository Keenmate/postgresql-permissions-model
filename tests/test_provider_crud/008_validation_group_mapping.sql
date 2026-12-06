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
select auth.update_provider('prov_test', 1, 'prov-test-cap-sync', pg_temp.ctx_int('cap'), 'prov_test_cap', 'Provider Cap Test', true, true, true);

select pg_temp.expect_ok('select auth.validate_provider_allows_group_sync(''prov_test_cap'')'
    , 'No error raised for provider with group sync enabled');

-- ============================================================================
-- create_user_group_mapping rejects provider with allows_group_mapping=false
-- ============================================================================

-- a test group for the mapping attempt
do $$
declare
    __group_id int;
begin
    insert into auth.user_group (created_by, updated_by, title, code, tenant_id)
    values ('prov_test', 'prov_test', 'Cap Test Group', 'prov_test_cap_group', 1)
    returning user_group_id into __group_id;

    perform pg_temp.ctx_set('group', __group_id);
end $$;

-- prov_test_1 has allows_group_mapping=false (default)
select pg_temp.expect_raises('select auth.create_user_group_mapping(''prov_test'', 1, ''prov-test-map-reject'', {group}, ''prov_test_1'', ''some_group_id'', ''Some Group'')'
    , '33016', 'Correctly rejected mapping for non-mapping provider');
