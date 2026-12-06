-- ============================================================================
-- get_user_identity_by_email: needs users.get_user_identity in _tenant_id
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('id', r.__user_identity_id, 'provider', r.__provider_code, 'uid', r.__uid, 'user', r.__user_id)
     from auth.get_user_identity_by_email(pg_temp.ctx_bigint('idadmin'), 'idp-email', 'idp_test_user1@test.com', 'fx_idp') r)
    , jsonb_build_object('id', pg_temp.ctx_bigint('identity'), 'provider', 'fx_idp', 'uid', 'idp_test_uid_1'
                       , 'user', pg_temp.ctx_bigint('user'))
    , 'tenant-1 admin finds the identity by email');

select pg_temp.expect_raises('select * from auth.get_user_identity_by_email({nobody}, ''idp-email-n'', ''idp_test_user1@test.com'', ''fx_idp'')'
    , '32001', 'a user without permission cannot look up an identity by email');

-- backlog B-09: a tenant-B admin should not find a non-member's identity by email (expected: no row or 32001)
select pg_temp.expect_eq(
    (select r.__user_identity_id
     from auth.get_user_identity_by_email(pg_temp.ctx_bigint('admin_b'), 'idp-email-b', 'idp_test_user1@test.com', 'fx_idp'
                                        , _tenant_id := pg_temp.ctx_int('b')) r)
    , pg_temp.ctx_bigint('identity'), 'tenant-B admin finds a tenant-A user''s identity by email (current behaviour)');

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

-- backlog B-12: get_user_by_provider_oid checks no permission at all; a caller without permission
-- should get 32001 (expected), but gets the user
select pg_temp.expect_eq(
    (select r.__user_id from auth.get_user_by_provider_oid(pg_temp.ctx_bigint('nobody'), 'idp-byoid-n', 'idp_test_oid_1') r)
    , pg_temp.ctx_bigint('user'), 'a user without permission finds a user by OID (current behaviour)');

-- ============================================================================
-- get_user_last_selected_tenant: self is free, others need users.get_data in _tenant_id
-- ============================================================================
-- no setter is tested here: set the column directly
update auth.user_info set last_selected_tenant_id = pg_temp.ctx_int('a') where user_id = pg_temp.ctx_bigint('user');

select pg_temp.expect_eq(
    (select jsonb_build_object('tenant', r.__tenant_id, 'code', r.__tenant_code)
     from auth.get_user_last_selected_tenant(pg_temp.ctx_bigint('idadmin'), 'idp-tenant', pg_temp.ctx_bigint('user')) r)
    , jsonb_build_object('tenant', pg_temp.ctx_int('a'), 'code', 'fx_a'), 'tenant-1 admin reads the last selected tenant');

select pg_temp.expect_eq(
    (select r.__tenant_id from auth.get_user_last_selected_tenant(pg_temp.ctx_bigint('user'), 'idp-tenant-self', pg_temp.ctx_bigint('user')) r)
    , pg_temp.ctx_int('a'), 'a user reads its own last selected tenant without permission');

select pg_temp.expect_raises('select * from auth.get_user_last_selected_tenant({nobody}, ''idp-tenant-n'', {user})'
    , '32001', 'a user without permission cannot read another user''s last selected tenant');

-- backlog B-09: a tenant-B admin should not read the last selected tenant (tenant A's code/title) of a
-- user who is not a member of tenant B (expected: no row or 32001)
select pg_temp.expect_eq(
    (select r.__tenant_id from auth.get_user_last_selected_tenant(pg_temp.ctx_bigint('admin_b'), 'idp-tenant-b'
                                                                , pg_temp.ctx_bigint('user'), pg_temp.ctx_int('b')) r)
    , pg_temp.ctx_int('a'), 'tenant-B admin reads a tenant-A user''s last selected tenant (current behaviour)');

update auth.user_info set last_selected_tenant_id = null where user_id = pg_temp.ctx_bigint('user');

select pg_temp.expect_count('select * from auth.get_user_last_selected_tenant({idadmin}, ''idp-notenant'', {user})'
    , 0, 'no row when last_selected_tenant_id is null');
