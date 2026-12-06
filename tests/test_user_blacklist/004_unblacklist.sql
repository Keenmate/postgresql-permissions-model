-- ============================================================================
-- auth.delete_blacklist_user removes entry
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('removed',
        (select d.__removed_blacklist_id
         from auth.delete_blacklist_user('test_bl', pg_temp.ctx_bigint('admin'), 'test_blacklist', pg_temp.ctx_bigint('bl_username')) d));
end $$;

select pg_temp.expect_eq(pg_temp.ctx_bigint('removed'), pg_temp.ctx_bigint('bl_username'), 'Blacklist entry removed');

-- ============================================================================
-- Verify unblacklisted username can be used again
-- ============================================================================
select pg_temp.expect_false(auth.is_blacklisted(_username := 'blacklisted_user@test.com'), 'Username is no longer blacklisted');

select pg_temp.expect_true(
    (select u.user_id is not null
     from unsecure.create_user_info('test_bl', 1, 'test_blacklist', 'blacklisted_user@test.com', 'blacklisted_user@test.com', 'Unblacklisted User', null) u)
    , 'User created successfully after unblacklist');
