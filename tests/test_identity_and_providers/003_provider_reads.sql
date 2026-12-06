-- ============================================================================
-- get_providers returns at least the email provider
-- ============================================================================
select pg_temp.expect_true(exists(select from auth.get_providers(1, 'idp-providers') r where r.__code = 'email')
    , 'email provider found in get_providers result');

-- ============================================================================
-- get_providers returns the test_idp provider
-- ============================================================================
select pg_temp.expect_true(exists(select from auth.get_providers(1, 'idp-providers2') r where r.__code = 'test_idp')
    , 'test_idp provider found in get_providers result');

-- ============================================================================
-- get_providers filters by is_active
-- ============================================================================
select pg_temp.expect_true((select count(*) from auth.get_providers(1, 'idp-providers3', _is_active := true)) > 0
    , 'get_providers with is_active=true returned providers');
