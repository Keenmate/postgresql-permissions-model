-- ============================================================================
-- Blacklist same identity twice (creates separate entries)
-- ============================================================================
do $$
begin
    perform pg_temp.assert_true(
        (select b.__blacklist_id is not null
         from auth.create_blacklist_user('test_bl', pg_temp.ctx_bigint('admin'), 'test_blacklist'
             , _provider_code := 'test_bl_aad', _provider_uid := 'blacklisted-aad-uid-001', _reason := 'duplicate_test') b)
        , 'Second blacklist entry was created');

    perform pg_temp.expect_true((select count(*) from auth.user_blacklist where provider_uid = 'blacklisted-aad-uid-001') >= 2
        , 'Multiple blacklist entries allowed for same identity');
end $$;

-- ============================================================================
-- Service user creation blocked by blacklist
-- ============================================================================
do $$
begin
    perform auth.create_blacklist_user('test_bl', pg_temp.ctx_bigint('admin'), 'test_blacklist'
        , _username := 'svc_blacklisted_service', _reason := 'manual');

    perform pg_temp.expect_raises('select * from unsecure.create_service_user_info(''test_bl'', 1, ''test_blacklist'', ''svc_blacklisted_service'', ''Blacklisted Service'')'
        , '33018', 'Service user creation blocked for blacklisted username');
end $$;

-- ============================================================================
-- Default _blacklist=false does NOT blacklist on delete
-- ============================================================================
do $$
declare
    __user_id bigint;
begin
    select user_id into __user_id
    from unsecure.create_user_info('test_bl', 1, 'test_blacklist', 'no_blacklist_on_delete@test.com', 'no_bl@test.com', 'No Blacklist User', null);

    perform pg_temp.assert_true(
        (select d.__user_id is not null from unsecure.delete_user_by_id('test_bl', 1, 'test_blacklist', __user_id) d)
        , 'User was deleted');

    perform pg_temp.ctx_set('no_bl_user', __user_id);
end $$;

select pg_temp.expect_eq((select count(*) from auth.user_blacklist where original_user_id = pg_temp.ctx_bigint('no_bl_user'))
    , 0::bigint, 'No blacklist entries created with default _blacklist=false');

select pg_temp.expect_true(
    (select u.user_id is not null
     from unsecure.create_user_info('test_bl', 1, 'test_blacklist', 'no_blacklist_on_delete@test.com', 'no_bl@test.com', 'Recreated User', null) u)
    , 'User re-created successfully (no blacklist)');

-- ============================================================================
-- Case-insensitive username blacklist matching
-- ============================================================================
do $$
begin
    perform auth.create_blacklist_user('test_bl', pg_temp.ctx_bigint('admin'), 'test_blacklist'
        , _username := 'CaseTest@Test.COM', _reason := 'case_test');
end $$;

select pg_temp.expect_true(auth.is_blacklisted(_username := 'casetest@test.com'), 'Lowercase match works');

select pg_temp.expect_true(auth.is_blacklisted(_username := 'CASETEST@TEST.COM'), 'Uppercase match works');
