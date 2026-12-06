-- ============================================================================
-- get_provider_users returns users linked to a provider
-- ============================================================================

-- a test user with an identity linked to prov_test_1
do $$
declare
    __user_id bigint;
begin
    insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name, email)
    values ('prov_test', 'prov_test', 'normal', 'prov_test_user_1', 'prov_test_user_1', 'Prov Test User', 'prov_test@test.com')
    returning user_id into __user_id;

    insert into auth.user_identity (created_by, updated_by, provider_code, user_id, provider_oid, uid)
    values ('prov_test', 'prov_test', 'prov_test_1', __user_id, 'prov_test_oid_1', 'prov_test_uid_1');

    perform pg_temp.ctx_set('user', __user_id);
end $$;

select pg_temp.expect_eq(
    (select min(gpu.__user_id)
     from auth.get_provider_users('prov_test', 1, 'prov-test-gpu', 'prov_test_1') gpu)
    , pg_temp.ctx_bigint('user')
    , 'get_provider_users returned the linked user');
