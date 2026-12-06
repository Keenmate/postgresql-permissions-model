-- ============================================================================
-- Auto-blacklist on delete (unsecure.delete_user_by_id with _blacklist := true)
-- ============================================================================
do $$
declare
    __user_id bigint;
begin
    select user_id into __user_id
    from unsecure.create_user_info('test_bl', 1, 'test_blacklist', 'autoblacklist_user@test.com', 'autoblacklist@test.com', 'Auto Blacklist User', 'test_bl_aad');

    perform unsecure.create_user_identity('test_bl', 1, 'test_blacklist', __user_id, 'test_bl_aad', 'auto-bl-aad-uid', 'auto-bl-aad-oid', _is_active := true);

    perform pg_temp.ctx_set('auto_bl_user', __user_id);
    perform pg_temp.ctx_set('auto_bl_deleted',
        (select d.__user_id from unsecure.delete_user_by_id('test_bl', 1, 'test_blacklist', __user_id, true) d));
end $$;

select pg_temp.expect_true(pg_temp.ctx_bigint('auto_bl_deleted') is not null, 'User deleted');

-- 1 username + 1 identity
select pg_temp.expect_eq((select count(*) from auth.user_blacklist where original_user_id = pg_temp.ctx_bigint('auto_bl_user'))
    , 2::bigint, '2 blacklist entries created (username + provider identity)');

-- ============================================================================
-- Re-creation of auto-blacklisted user fails
-- ============================================================================
select pg_temp.expect_raises('select * from unsecure.create_user_info(''test_bl'', 1, ''test_blacklist'', ''autoblacklist_user@test.com'', ''autoblacklist@test.com'', ''Recreated User'', null)'
    , '33018', 'Re-creation of username blocked');

select pg_temp.expect_raises('select * from auth.ensure_user_from_provider(''test_bl'', 1, ''test_blacklist'', ''test_bl_aad'', ''auto-bl-aad-uid'', ''auto-bl-aad-oid'', ''completely_new_email@test.com'', ''New Display Name'')'
    , '33019', 'Re-authentication via provider blocked');
