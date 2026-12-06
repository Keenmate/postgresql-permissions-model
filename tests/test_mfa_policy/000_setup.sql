-- ============================================================================
-- SETUP: tenants A and B, a policy admin in tenant 1 (global policies), in A
-- and in B, an MFA reset admin in tenant 1, a caller without permissions, two
-- users and a group in A with user1. MFA is enrolled + confirmed for user1.
-- No call in this suite runs as user 1.
--
-- context keys:
--   pol_a, pol_b      tenant ids
--   pol_admin         create / delete / get MFA policies + mfa.get_mfa_status in tenant 1
--   pol_admin_a       the same in tenant A
--   pol_admin_b       the same plus mfa.reset_mfa in tenant B only
--   pol_reset_admin   mfa.reset_mfa in tenant 1
--   pol_nobody        user without any permission
--   pol_enroller      enroll + confirm in tenant 1 (setup only)
--   pol_user1, pol_user2  targets; pol_user1 is a member of pol_grp
--   pol_unconfirmed   user with an unconfirmed enrollment (002)
--   pol_grp           group in A
--   global_policy, tenant_policy, group_policy, user_policy   policy ids (003-008)
--   old_hashes, new_hashes, r   recovery code hashes / reset_mfa result (001)
-- ============================================================================
do $$
declare
    __a       int    := pg_temp.new_tenant('pol_a');
    __b       int    := pg_temp.new_tenant('pol_b');
    __g       int    := pg_temp.new_group('pol_grp', __a);
    __u1      bigint := pg_temp.new_user('pol_user1');
    __pol     text[] := array['mfa.mfa_policy.create_mfa_policy', 'mfa.mfa_policy.delete_mfa_policy'
        , 'mfa.mfa_policy.get_mfa_policies', 'mfa.get_mfa_status'];
begin
    perform pg_temp.new_user('pol_user2');
    perform pg_temp.new_user('pol_unconfirmed');
    perform pg_temp.new_user('pol_nobody');
    perform pg_temp.new_admin('pol_admin', 1, __pol);
    perform pg_temp.new_admin('pol_admin_a', __a, __pol);
    perform pg_temp.new_admin('pol_admin_b', __b, __pol || array['mfa.reset_mfa']);
    perform pg_temp.new_admin('pol_reset_admin', 1, array['mfa.reset_mfa']);
    perform pg_temp.new_admin('pol_enroller', 1, array['mfa.enroll_mfa', 'mfa.confirm_mfa_enrollment']);
    perform pg_temp.add_member(__g, __u1, __a);
end $$;

do $$
begin
    perform auth.enroll_mfa('test', pg_temp.ctx_bigint('pol_enroller'), 'test-corr-mfapol-setup', pg_temp.ctx_bigint('pol_user1'), 'totp', 'encrypted_secret_for_test');
    perform auth.confirm_mfa_enrollment('test', pg_temp.ctx_bigint('pol_enroller'), 'test-corr-mfapol-setup', pg_temp.ctx_bigint('pol_user1'), 'totp', true);
end $$;

-- ============================================================================
-- Verify all MFA Policy permissions exist (created by 036 + 039)
-- ============================================================================
select pg_temp.expect_eq(
    (select string_agg(p, ', ')
     from unnest(array ['mfa', 'mfa.enroll_mfa', 'mfa.confirm_mfa_enrollment', 'mfa.get_mfa_status'
                      , 'mfa.reset_mfa', 'mfa.mfa_policy'
                      , 'mfa.mfa_policy.create_mfa_policy', 'mfa.mfa_policy.delete_mfa_policy'
                      , 'mfa.mfa_policy.get_mfa_policies']) as p
     where not exists (select from auth.permission perm where perm.full_code::text = p))
    , null::text, 'All required MFA Policy permissions exist');
