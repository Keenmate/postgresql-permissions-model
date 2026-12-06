-- ============================================================================
-- get_user_identity_by_email returns identity by email
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('has_id', r.__user_identity_id is not null, 'provider', r.__provider_code, 'uid', r.__uid)
     from auth.get_user_identity_by_email(1, 'idp-email', 'idp_test_user1@test.com', 'test_idp') r)
    , jsonb_build_object('has_id', true, 'provider', 'test_idp', 'uid', 'idp_test_uid_1')
    , 'identity found by email');

-- ============================================================================
-- get_user_by_id returns user data
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('user', r.__user_id, 'username', r.__username, 'email', r.__email
                             , 'display_name', r.__display_name)
     from auth.get_user_by_id(pg_temp.ctx_bigint('user'), 'idp-byid') r)
    , jsonb_build_object('user', pg_temp.ctx_bigint('user'), 'username', 'idp_test_user1'
                       , 'email', 'idp_test_user1@test.com', 'display_name', 'IDP Test User 1')
    , 'user returned');

-- ============================================================================
-- get_user_by_provider_oid returns user by OID
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('user', r.__user_id, 'username', r.__username)
     from auth.get_user_by_provider_oid(1, 'idp-byoid', 'idp_test_oid_1') r)
    , jsonb_build_object('user', pg_temp.ctx_bigint('user'), 'username', 'idp_test_user1')
    , 'user found by OID');

-- ============================================================================
-- get_user_last_selected_tenant returns tenant after setting it
-- ============================================================================
-- set last_selected_tenant_id directly (avoid permission issues with update function)
update auth.user_info set last_selected_tenant_id = 1 where user_id = pg_temp.ctx_bigint('user');

select pg_temp.expect_eq(
    (select r.__tenant_id from auth.get_user_last_selected_tenant(1, 'idp-tenant', pg_temp.ctx_bigint('user')) r)
    , 1, 'last selected tenant returned');

-- ============================================================================
-- get_user_last_selected_tenant returns empty when not set
-- ============================================================================
update auth.user_info set last_selected_tenant_id = null where user_id = pg_temp.ctx_bigint('user');

select pg_temp.expect_eq(
    (select r.__tenant_id from auth.get_user_last_selected_tenant(1, 'idp-notenant', pg_temp.ctx_bigint('user')) r)
    , null::int, 'no tenant returned when last_selected_tenant_id is null');
