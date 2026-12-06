-- ============================================================================
-- SETUP
--   alice    : email user (password hash 'HASH_ALICE'), registered by svc_registrator
--   bob      : SSO user on audit02_idp
--   admin    : full_admin (tenant 1), NOT user 1 - caller for MFA and API keys
--   auth_svc : seeded svc_authenticator - caller for the login functions
--   mfa_admin   : mfa.enroll_mfa + mfa.confirm_mfa_enrollment in tenant 1
--   param_admin : system.update_sys_params in tenant 1
--   param_admin_b : system.update_sys_params in tenant B only (global op: refused)
--   nobody   : users.read_users in tenant 1 only
-- Every call in a transaction-mode suite sees the same now(), so the tests move
-- locked_until / last_failed_login_at back instead of waiting.
--
-- context keys: auth_svc, alice, bob, admin, mfa_admin, param_admin, b, param_admin_b, nobody
-- ============================================================================
do $$
declare
    __registrator_id bigint := (select user_id from auth.user_info where username = 'svc_registrator');
    __auth_svc_id    bigint := (select user_id from auth.user_info where username = 'svc_authenticator');
    __alice_id       bigint;
    __bob_id         bigint;
    __admin_id       bigint;
begin
    select r.__user_id
    from auth.register_user('audit02', __registrator_id, 'audit02-setup', 'alice.audit02@test.com', 'HASH_ALICE', 'Alice') r
    into __alice_id;

    insert into auth.provider (created_by, updated_by, code, is_active)
    values ('audit02', 'audit02', 'audit02_idp', true);

    select p.__user_id
    from auth.ensure_user_from_provider('audit02', __auth_svc_id, 'audit02-setup', 'audit02_idp'
        , 'uid-bob', 'oid-bob', 'bob.audit02@corp.com', 'Bob', 'bob.audit02@corp.com') p
    into __bob_id;

    insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name, can_login)
    values ('audit02', 'audit02', 'normal', 'audit02_admin', 'audit02_admin', 'Audit02 Admin', true)
    returning user_id into __admin_id;
    perform unsecure.assign_permission_as_system(null::integer, __admin_id, 'full_admin');

    perform pg_temp.assert_not_null(__alice_id, 'setup: alice registered');
    perform pg_temp.assert_not_null(__bob_id, 'setup: bob logged in through audit02_idp');

    perform pg_temp.ctx_set('auth_svc', __auth_svc_id);
    perform pg_temp.ctx_set('alice', __alice_id);
    perform pg_temp.ctx_set('bob', __bob_id);
    perform pg_temp.ctx_set('admin', __admin_id);

    perform pg_temp.new_admin('mfa_admin', 1, array['mfa.enroll_mfa', 'mfa.confirm_mfa_enrollment']);
    perform pg_temp.new_admin('param_admin', 1, array['system.update_sys_params']);
    perform pg_temp.new_admin('param_admin_b', pg_temp.new_tenant('b'), array['system.update_sys_params']);
    perform pg_temp.new_admin('nobody', 1, array['users.read_users']);
end $$;
