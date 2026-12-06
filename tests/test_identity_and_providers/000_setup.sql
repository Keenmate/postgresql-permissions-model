-- ============================================================================
-- SETUP: two tenants, a provider, a user created through it (member of tenant A)
--        and the callers
--
-- context keys:
--   a, b        tenants A and B
--   idp         active provider code (fx_idp); idp_off: inactive provider code (fx_idp_off)
--   user        user created through fx_idp, member of tenant A (direct grant)
--   identity    that user's fx_idp identity id
--   idadmin     tenant-1 admin: identity enable/disable/verify, get_user_identity, get_data, providers
--   admin_b     tenant-B admin with the same permissions in tenant B only
--   nobody      user without any permission
-- ============================================================================
do $$
declare
    __a int := pg_temp.new_tenant('a');
    __b int := pg_temp.new_tenant('b');
    __user_id bigint;
begin
    perform pg_temp.new_provider('idp');
    perform pg_temp.new_provider('idp_off');
    update auth.provider set is_active = false where code = 'fx_idp_off';

    select r.__user_id
    from auth.ensure_user_from_provider('idp_test', 1, 'idp-setup', 'fx_idp'
        , 'idp_test_uid_1', 'idp_test_oid_1', 'idp_test_user1', 'IDP Test User 1', 'idp_test_user1@test.com') r
    into __user_id;
    perform pg_temp.ctx_set('user', __user_id);
    perform pg_temp.ctx_set('identity', (select user_identity_id from auth.user_identity
                                         where user_id = __user_id and provider_code = 'fx_idp'));
    perform pg_temp.grant_user(__user_id, __a, null, 'users.read_users');

    perform pg_temp.new_admin('idadmin', 1, array['users.disable_user_identity', 'users.enable_user_identity'
        , 'users.verify_user_identity', 'users.get_user_identity', 'users.get_data', 'providers']);
    perform pg_temp.new_admin('admin_b', __b, array['users.disable_user_identity', 'users.enable_user_identity'
        , 'users.verify_user_identity', 'users.get_user_identity', 'users.get_data', 'providers']);
    perform pg_temp.new_user('nobody');end $$;
