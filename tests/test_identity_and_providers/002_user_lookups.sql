-- ============================================================================
-- get_user_identity_by_email: needs users.get_user_identity in tenant 1 (D-20)
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('id', r.__user_identity_id, 'provider', r.__provider_code, 'uid', r.__uid, 'user', r.__user_id)
     from auth.get_user_identity_by_email(pg_temp.ctx_bigint('idadmin'), 'idp-email', 'idp_test_user1@test.com', 'fx_idp') r)
    , jsonb_build_object('id', pg_temp.ctx_bigint('identity'), 'provider', 'fx_idp', 'uid', 'idp_test_uid_1'
                       , 'user', pg_temp.ctx_bigint('user'))
    , 'tenant-1 admin finds the identity by email');

select pg_temp.expect_raises('select * from auth.get_user_identity_by_email({nobody}, ''idp-email-n'', ''idp_test_user1@test.com'', ''fx_idp'')'
    , '32001', 'a user without permission cannot look up an identity by email');

-- identities are global user data: users.get_user_identity in tenant 1 (B-09, v2.27)
select pg_temp.expect_raises('select * from auth.get_user_identity_by_email({admin_b}, ''idp-email-b'', ''idp_test_user1@test.com'', ''fx_idp'', _tenant_id := {b})'
    , '32001', 'tenant-B admin cannot look up an identity by email');

-- ============================================================================
-- get_user_by_id: returns the caller itself (no target parameter)
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('user', r.__user_id, 'username', r.__username, 'email', r.__email
                             , 'display_name', r.__display_name)
     from auth.get_user_by_id(pg_temp.ctx_bigint('user'), 'idp-byid') r)
    , jsonb_build_object('user', pg_temp.ctx_bigint('user'), 'username', 'idp_test_user1'
                       , 'email', 'idp_test_user1@test.com', 'display_name', 'IDP Test User 1')
    , 'user returned');

select pg_temp.expect_raises('select * from auth.get_user_by_id(-1, ''idp-byid-x'')'
    , '33001', 'get_user_by_id for a user that does not exist');

-- ============================================================================
-- get_user_by_provider_oid
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('user', r.__user_id, 'username', r.__username)
     from auth.get_user_by_provider_oid(pg_temp.ctx_bigint('idadmin'), 'idp-byoid', 'idp_test_oid_1') r)
    , jsonb_build_object('user', pg_temp.ctx_bigint('user'), 'username', 'idp_test_user1')
    , 'user found by OID');

-- get_user_by_provider_oid needs users.get_user_identity in tenant 1 (B-12, v2.27)
select pg_temp.expect_raises('select * from auth.get_user_by_provider_oid({nobody}, ''idp-byoid-n'', ''idp_test_oid_1'')'
    , '32001', 'a user without permission cannot find a user by OID');

select pg_temp.expect_raises('select * from auth.get_user_by_provider_oid({admin_b}, ''idp-byoid-b'', ''idp_test_oid_1'')'
    , '32001', 'tenant-B admin cannot find a user by OID');

-- ============================================================================
-- get_user_last_selected_tenant: self is free, others need users.get_data in tenant 1 (D-20)
-- ============================================================================
-- the user selects tenant A itself (self-service, member of A through its direct grant);
-- the setter is tested in test_audit_and_user_ops
select auth.update_user_last_selected_tenant('idp_test', pg_temp.ctx_bigint('user'), 'idp-select', pg_temp.ctx_bigint('user')
    , (select t.uuid::text from auth.tenant t where t.tenant_id = pg_temp.ctx_int('a')));

select pg_temp.expect_eq(
    (select jsonb_build_object('tenant', r.__tenant_id, 'code', r.__tenant_code)
     from auth.get_user_last_selected_tenant(pg_temp.ctx_bigint('idadmin'), 'idp-tenant', pg_temp.ctx_bigint('user')) r)
    , jsonb_build_object('tenant', pg_temp.ctx_int('a'), 'code', 'fx_a'), 'tenant-1 admin reads the last selected tenant');

select pg_temp.expect_eq(
    (select r.__tenant_id from auth.get_user_last_selected_tenant(pg_temp.ctx_bigint('user'), 'idp-tenant-self', pg_temp.ctx_bigint('user')) r)
    , pg_temp.ctx_int('a'), 'a user reads its own last selected tenant without permission');

select pg_temp.expect_raises('select * from auth.get_user_last_selected_tenant({nobody}, ''idp-tenant-n'', {user})'
    , '32001', 'a user without permission cannot read another user''s last selected tenant');

-- the last selected tenant is global user data: users.get_data in tenant 1 (B-09, v2.27)
select pg_temp.expect_raises('select * from auth.get_user_last_selected_tenant({admin_b}, ''idp-tenant-b'', {user}, {b})'
    , '32001', 'tenant-B admin cannot read a user''s last selected tenant');

-- nobody has never selected a tenant (there is no API to clear the selection)
select pg_temp.expect_count('select * from auth.get_user_last_selected_tenant({idadmin}, ''idp-notenant'', {nobody})'
    , 0, 'no row when last_selected_tenant_id is null');
