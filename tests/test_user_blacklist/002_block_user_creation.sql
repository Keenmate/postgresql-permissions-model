-- ============================================================================
-- unsecure.create_user_info raises 33018 for a blacklisted username
-- ============================================================================
select pg_temp.expect_raises('select * from unsecure.create_user_info(''test_bl'', 1, ''bl-block'', ''blacklisted_user@test.com'', ''blacklisted_user@test.com'', ''Blacklisted User'', null)'
    , '33018', 'create_user_info raises 33018 for a blacklisted username');

-- ============================================================================
-- auth.register_user: the permission comes first, then the blacklist
-- ============================================================================
select pg_temp.expect_raises('select * from auth.register_user(''test_bl'', {nobody}, ''bl-block-n'', ''blacklisted_user@test.com'', ''$hash$test'', ''Blacklisted User'')'
    , '32001', 'register_user without users.register_user raises 32001 before the blacklist check');

select pg_temp.expect_raises('select * from auth.register_user(''test_bl'', {registrar}, ''bl-block'', ''blacklisted_user@test.com'', ''$hash$test'', ''Blacklisted User'')'
    , '33018', 'register_user raises 33018 for a blacklisted username');

-- ============================================================================
-- auth.ensure_user_info blocked for a new blacklisted user
-- ============================================================================
select pg_temp.expect_raises('select * from auth.ensure_user_info(''test_bl'', {registrar}, ''bl-block'', ''blacklisted_user@test.com'', ''Blacklisted User'')'
    , '33018', 'ensure_user_info raises 33018 for a blacklisted username');

select pg_temp.expect_count('select from auth.user_info where username = ''blacklisted_user@test.com'''
    , 0, 'no user created for the blacklisted username');

-- ============================================================================
-- auth.ensure_user_from_provider (login, no permission) blocked by provider_uid, even with another username
-- ============================================================================
select pg_temp.expect_raises('select * from auth.ensure_user_from_provider(''test_bl'', {nobody}, ''bl-block'', ''fx_aad'', ''blacklisted-aad-uid-001'', ''some-oid'', ''completely_different_username@test.com'', ''Different User'')'
    , '33019', 'ensure_user_from_provider raises 33019 for a blacklisted provider uid');

select pg_temp.expect_count('select from auth.user_info where username = ''completely_different_username@test.com'''
    , 0, 'no user created for the blacklisted provider uid');

-- ============================================================================
-- unsecure.create_user_identity raises 33019 for a blacklisted provider_oid (defense-in-depth)
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('identity_user', pg_temp.new_user('identity_user'));
end $$;

select pg_temp.expect_raises('select * from unsecure.create_user_identity(''test_bl'', 1, ''bl-block'', {identity_user}, ''fx_aad'', ''some-new-uid'', ''blacklisted-oid-001'')'
    , '33019', 'create_user_identity raises 33019 for a blacklisted provider oid');
