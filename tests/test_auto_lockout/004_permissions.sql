-- login attempts change global lockout state and step 1 returns the password hash of any user, so both
-- need their permission in tenant 1 (D-20). The user is unlocked again after 003.

-- ============================================================================
-- create_user_login_attempt
-- ============================================================================
select pg_temp.expect_raises('select * from auth.create_user_login_attempt(''test'', {nobody}, ''test-perm-01'', ''email'', ''autolock@test.com''
        , {user}, false)'
    , '32001', 'login attempt without authentication.create_user_login_attempt');

select pg_temp.expect_raises('select * from auth.create_user_login_attempt(''test'', {auth_b}, ''test-perm-02'', ''email'', ''autolock@test.com''
        , {user}, false)'
    , '32001', 'login attempt with the permission only in tenant B (default tenant)');

select pg_temp.expect_raises('select * from auth.create_user_login_attempt(''test'', {auth_b}, ''test-perm-03'', ''email'', ''autolock@test.com''
        , {user}, false, _tenant_id := {b})'
    , '32001', 'login attempt with the permission only in tenant B (_tenant_id := B)');

-- ============================================================================
-- get_user_by_email_for_authentication (step 1)
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('user_id', s.__user_id, 'username', s.__username, 'email', s.__email, 'provider', s.__provider
                             , 'can_login', s.__can_login, 'is_active', s.__is_active, 'is_locked', s.__is_locked
                             , 'locked_until', s.__locked_until, 'identity_active', s.__is_identity_active
                             , 'hash', s.__password_hash, 'salt', s.__password_salt)
     from auth.get_user_by_email_for_authentication(pg_temp.ctx_bigint('auth_svc'), 'test-perm-04', ' AutoLock@Test.com ') s)
    , jsonb_build_object('user_id', pg_temp.ctx_bigint('user'), 'username', 'fx_user', 'email', 'autolock@test.com', 'provider', 'email'
                       , 'can_login', true, 'is_active', true, 'is_locked', false, 'locked_until', null, 'identity_active', true
                       , 'hash', 'fakehash', 'salt', 'fakesalt')
    , 'authentication.get_data in tenant 1 reads the user and hash (email trimmed and lowercased)');

select pg_temp.expect_raises('select * from auth.get_user_by_email_for_authentication({nobody}, ''test-perm-05'', ''autolock@test.com'')'
    , '32001', 'step 1 without authentication.get_data');

select pg_temp.expect_raises('select * from auth.get_user_by_email_for_authentication({auth_b}, ''test-perm-06'', ''autolock@test.com'')'
    , '32001', 'step 1 with the permission only in tenant B (default tenant)');

-- backlog B-36: get_user_by_email_for_authentication checks authentication.get_data in the caller's _tenant_id
-- (053_update_permissions_v2-6.sql:432), so a tenant-B caller gets any user's password hash and salt;
-- v2.27 moved the login attempt to tenant 1 but not step 1 (D-20: identity by email is global data)
select pg_temp.known_issue('B-36', $q$
    select pg_temp.expect_raises('select * from auth.get_user_by_email_for_authentication({auth_b}, ''test-perm-07'', ''autolock@test.com''
            , _tenant_id := {b})'
        , '32001', 'step 1 with the permission only in tenant B is denied (_tenant_id := B)')
$q$, 'tenant-B caller reads a password hash');
