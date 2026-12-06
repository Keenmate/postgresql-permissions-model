-- ============================================================================
-- unsecure.create_user_info raises 33018 for blacklisted username
-- ============================================================================
select pg_temp.expect_raises('select * from unsecure.create_user_info(''test_bl'', 1, ''test_blacklist'', ''blacklisted_user@test.com'', ''blacklisted_user@test.com'', ''Blacklisted User'', null)'
    , '33018', 'create_user_info raised 33018 for blacklisted username');

-- ============================================================================
-- auth.register_user blocked for blacklisted username
-- ============================================================================
select pg_temp.expect_raises('select * from auth.register_user(''test_bl'', 1, ''test_blacklist'', ''blacklisted_user@test.com'', ''$hash$test'', ''Blacklisted User'')'
    , '33018', 'register_user raised 33018 for blacklisted username');

-- ============================================================================
-- auth.ensure_user_info blocked for new blacklisted user
-- ============================================================================
select pg_temp.expect_raises('select * from auth.ensure_user_info(''test_bl'', 1, ''test_blacklist'', ''blacklisted_user@test.com'', ''Blacklisted User'')'
    , '33018', 'ensure_user_info raised 33018 for blacklisted username');

-- ============================================================================
-- auth.ensure_user_from_provider blocked by provider_uid (even with different username)
-- ============================================================================
select pg_temp.expect_raises('select * from auth.ensure_user_from_provider(''test_bl'', 1, ''test_blacklist'', ''test_bl_aad'', ''blacklisted-aad-uid-001'', ''some-oid'', ''completely_different_username@test.com'', ''Different User'')'
    , '33019', 'ensure_user_from_provider raised 33019 for blacklisted provider_uid');

-- ============================================================================
-- unsecure.create_user_identity raises 33019 for blacklisted provider_oid (defense-in-depth)
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('identity_user',
        (select u.user_id
         from unsecure.create_user_info('test_bl', 1, 'test_blacklist', 'bl_identity_test_user@test.com', 'bl_identity_test@test.com', 'Identity Test User', null) u));
end $$;

select pg_temp.expect_raises('select * from unsecure.create_user_identity(''test_bl'', 1, ''test_blacklist'', {identity_user}, ''test_bl_aad'', ''some-new-uid'', ''blacklisted-oid-001'')'
    , '33019', 'create_user_identity raised 33019 for blacklisted provider_oid');
