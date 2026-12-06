-- ============================================================================
-- get_provider_users returns users linked to a provider
-- ============================================================================

-- a user with an identity linked to prov_test_1 (member of no tenant)
do $$
declare
    __user_id bigint := pg_temp.new_user('user');
begin
    insert into auth.user_identity (created_by, updated_by, provider_code, user_id, provider_oid, uid)
    values ('prov_test', 'prov_test', 'prov_test_1', __user_id, 'prov_test_oid_1', 'prov_test_uid_1');

    perform pg_temp.ctx_set('identity', (select ui.user_identity_id from auth.user_identity ui where ui.user_id = __user_id));
end $$;

select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('user', gpu.__user_id, 'identity', gpu.__user_identity_id
                                       , 'username', gpu.__username, 'display_name', gpu.__display_name))
     from auth.get_provider_users('prov_test', pg_temp.ctx_bigint('prov_admin'), 'prov-test-gpu', 'prov_test_1') gpu)
    , jsonb_build_array(jsonb_build_object('user', pg_temp.ctx_bigint('user'), 'identity', pg_temp.ctx_bigint('identity')
                                         , 'username', 'fx_user', 'display_name', 'Fx user'))
    , 'get_provider_users returned exactly the linked user');

-- ============================================================================
-- denial: providers.get_users
-- ============================================================================
select pg_temp.expect_raises('select * from auth.get_provider_users(''prov_test'', {prov_none}, ''prov-test-gpu-deny'', ''prov_test_1'')'
    , '32001', 'caller without providers.get_users cannot list provider users');

-- backlog B-13: get_provider_users checks providers.get_users in _tenant_id, not tenant 1, so tenant b's
-- admin lists every user of the global provider (the user here belongs to no tenant)
select pg_temp.known_issue('B-13', $q$
select pg_temp.expect_raises('select * from auth.get_provider_users(''prov_test'', {admin_b}, ''prov-test-gpu-b'', ''prov_test_1'', {b})'
    , '32001', 'tenant-b admin cannot list the users of a global provider (permission in tenant 1)')
$q$, 'tenant-b admin cannot list the users of a global provider (permission in tenant 1)');
