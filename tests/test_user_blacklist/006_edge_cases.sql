-- ============================================================================
-- Blacklist the same identity twice (creates separate entries)
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('bl_dup',
        (select b.__blacklist_id
         from auth.create_blacklist_user('test_bl', pg_temp.ctx_bigint('admin'), 'bl-edge'
             , _provider_code := 'fx_aad', _provider_uid := 'blacklisted-aad-uid-001', _reason := 'duplicate_test') b));
end $$;

select pg_temp.expect_eq(
    (select string_agg(bl.blacklist_id::text, ',' order by bl.blacklist_id)
     from auth.user_blacklist bl where bl.provider_uid = 'blacklisted-aad-uid-001')
    , pg_temp.ctx_get('bl_provider_uid') || ',' || pg_temp.ctx_get('bl_dup'), 'two entries for the same identity');

-- ============================================================================
-- Service user creation blocked by the blacklist
-- ============================================================================
select auth.create_blacklist_user('test_bl', pg_temp.ctx_bigint('admin'), 'bl-edge'
    , _username := 'svc_blacklisted_service', _reason := 'manual');

select pg_temp.expect_raises('select * from unsecure.create_service_user_info(''test_bl'', 1, ''bl-edge'', ''svc_blacklisted_service'', ''Blacklisted Service'')'
    , '33018', 'service user creation blocked for a blacklisted username');

-- ============================================================================
-- Default _blacklist=false does NOT blacklist on delete
-- ============================================================================
do $$
declare
    __user_id bigint;
begin
    select user_id into __user_id
    from unsecure.create_user_info('test_bl', 1, 'bl-edge', 'no_blacklist_on_delete@test.com', 'no_bl@test.com', 'No Blacklist User', null);

    perform pg_temp.ctx_set('no_bl_user', __user_id);
    perform pg_temp.ctx_set('no_bl_deleted', (select d.__user_id from unsecure.delete_user_by_id('test_bl', 1, 'bl-edge', __user_id) d));
end $$;

select pg_temp.expect_eq(pg_temp.ctx_bigint('no_bl_deleted'), pg_temp.ctx_bigint('no_bl_user'), 'user deleted without blacklisting');

select pg_temp.expect_eq((select count(*) from auth.user_blacklist where original_user_id = pg_temp.ctx_bigint('no_bl_user'))
    , 0::bigint, 'no blacklist entries created with default _blacklist=false');

select pg_temp.expect_eq(
    (select u.username
     from unsecure.create_user_info('test_bl', 1, 'bl-edge', 'no_blacklist_on_delete@test.com', 'no_bl@test.com', 'Recreated User', null) u)
    , 'no_blacklist_on_delete@test.com', 'user re-created (no blacklist)');

-- ============================================================================
-- Case-insensitive username matching
-- ============================================================================
select auth.create_blacklist_user('test_bl', pg_temp.ctx_bigint('admin'), 'bl-edge'
    , _username := 'CaseTest@Test.COM', _reason := 'case_test');

select pg_temp.expect_true(auth.is_blacklisted(_username := 'casetest@test.com'), 'lowercase match works');

select pg_temp.expect_true(auth.is_blacklisted(_username := 'CASETEST@TEST.COM'), 'uppercase match works');
