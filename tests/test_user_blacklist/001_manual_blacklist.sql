-- ============================================================================
-- auth.create_blacklist_user for username
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('bl_username',
        (select b.__blacklist_id
         from auth.create_blacklist_user('test_bl', pg_temp.ctx_bigint('admin'), 'test_blacklist'
             , _username := 'blacklisted_user@test.com', _reason := 'manual', _notes := 'Test blacklist entry') b));
end $$;

select pg_temp.expect_true(pg_temp.ctx_bigint('bl_username') is not null, 'Blacklist entry created');

-- ============================================================================
-- auth.create_blacklist_user for provider identity (uid)
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('bl_provider_uid',
        (select b.__blacklist_id
         from auth.create_blacklist_user('test_bl', pg_temp.ctx_bigint('admin'), 'test_blacklist'
             , _provider_code := 'test_bl_aad', _provider_uid := 'blacklisted-aad-uid-001'
             , _reason := 'policy_violation', _notes := 'Violated access policy') b));
end $$;

select pg_temp.expect_true(pg_temp.ctx_bigint('bl_provider_uid') is not null, 'Provider uid blacklist entry created');

-- ============================================================================
-- auth.create_blacklist_user for provider oid
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('bl_provider_oid',
        (select b.__blacklist_id
         from auth.create_blacklist_user('test_bl', pg_temp.ctx_bigint('admin'), 'test_blacklist'
             , _provider_code := 'test_bl_aad', _provider_oid := 'blacklisted-oid-001', _reason := 'security_incident') b));
end $$;

select pg_temp.expect_true(pg_temp.ctx_bigint('bl_provider_oid') is not null, 'Provider oid blacklist entry created');

-- ============================================================================
-- Verify entries exist via auth.is_blacklisted
-- ============================================================================
select pg_temp.expect_true(auth.is_blacklisted(_username := 'blacklisted_user@test.com'), 'Username is blacklisted');

select pg_temp.expect_true(auth.is_blacklisted(_provider_code := 'test_bl_aad', _provider_uid := 'blacklisted-aad-uid-001')
    , 'Provider uid is blacklisted');

select pg_temp.expect_true(auth.is_blacklisted(_provider_oid := 'blacklisted-oid-001'), 'Provider oid is blacklisted');

select pg_temp.expect_false(auth.is_blacklisted(_username := 'not_blacklisted@test.com'), 'Non-blacklisted username returns false');
