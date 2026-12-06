-- ============================================================================
-- auth.delete_blacklist_user needs users.manage_blacklist in tenant 1
-- ============================================================================
select pg_temp.expect_raises('select * from auth.delete_blacklist_user(''t'', {nobody}, ''bl-del-n'', {bl_username})'
    , '32001', 'a user without permission cannot remove a blacklist entry');

select pg_temp.expect_raises('select * from auth.delete_blacklist_user(''t'', {admin_b}, ''bl-del-b'', {bl_username}, {b})'
    , '32001', 'tenant-B admin cannot remove a blacklist entry');

select pg_temp.expect_true(auth.is_blacklisted(_username := 'blacklisted_user@test.com')
    , 'username still blacklisted after the denied calls');

-- backlog B-21 (to check): a missing blacklist id raises 33018, the code of "username is blacklisted",
-- with a raw message; no dedicated not-found code is specified yet, so this pins the current code
select pg_temp.expect_raises('select * from auth.delete_blacklist_user(''t'', {admin}, ''bl-del-x'', -1)'
    , '33018', 'removing a blacklist entry that does not exist (current code)');

-- ============================================================================
-- the admin removes the username entry
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('removed',
        (select jsonb_build_object('id', d.__removed_blacklist_id, 'username', d.__username, 'provider', d.__provider_code)
         from auth.delete_blacklist_user('test_bl', pg_temp.ctx_bigint('admin'), 'bl-del', pg_temp.ctx_bigint('bl_username')) d));
end $$;

select pg_temp.expect_eq(pg_temp.ctx_jsonb('removed')
    , jsonb_build_object('id', pg_temp.ctx_bigint('bl_username'), 'username', 'blacklisted_user@test.com', 'provider', null)
    , 'blacklist entry removed');

select pg_temp.expect_false(auth.is_blacklisted(_username := 'blacklisted_user@test.com'), 'username is no longer blacklisted');

select pg_temp.expect_eq(
    (select u.username
     from unsecure.create_user_info('test_bl', 1, 'bl-del', 'blacklisted_user@test.com', 'blacklisted_user@test.com', 'Unblacklisted User', null) u)
    , 'blacklisted_user@test.com', 'user created after unblacklist');
