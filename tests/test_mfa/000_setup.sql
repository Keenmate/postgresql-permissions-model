-- ============================================================================
-- SETUP: an MFA admin in tenant 1, the same perm set in tenant B, a caller
-- without permissions and the target users. No call in this suite runs as user 1.
--
-- MFA is global user state: enroll / confirm / disable need the permission in
-- tenant 1 (v2.9). create_mfa_challenge also creates its token through
-- auth.create_token, which checks tokens.create_token in tenant 1.
--
-- context keys:
--   mfa_a, mfa_b      tenant ids (mfa_user belongs to A through a direct grant)
--   mfa_admin         every user-level mfa.* permission + tokens.create_token in tenant 1
--   mfa_admin_b       the same permissions in tenant B only
--   mfa_nobody        user without any permission
--   mfa_user          target user, enrolled / challenged / disabled through the suite
--   mfa_other         second target: confirm with an invalid code (003), wrong-user token (008)
--   mfa_no_enroll     never enrolled (008)
--   enroll            enroll_mfa result row as jsonb (001)
--   recovery_code     first plaintext recovery code of the current enrollment (002)
--   user_mfa_id       user_mfa_id of the current enrollment (002)
--   token_uid, r      last challenge token uid / last returned row as jsonb
-- ============================================================================
do $$
declare
    __a     int    := pg_temp.new_tenant('mfa_a');
    __b     int    := pg_temp.new_tenant('mfa_b');
    __perms text[] := array['mfa.enroll_mfa', 'mfa.confirm_mfa_enrollment', 'mfa.disable_mfa', 'mfa.get_mfa_status'
        , 'mfa.create_mfa_challenge', 'mfa.verify_mfa_challenge', 'tokens.create_token'];
begin
    perform pg_temp.new_admin('mfa_admin', 1, __perms);
    perform pg_temp.new_admin('mfa_admin_b', __b, __perms);
    perform pg_temp.new_user('mfa_nobody');
    perform pg_temp.grant_user(pg_temp.new_user('mfa_user'), __a, null, 'users.read_users');
    perform pg_temp.new_user('mfa_other');
    perform pg_temp.new_user('mfa_no_enroll');
end $$;

-- ============================================================================
-- All MFA permissions exist (created by 036_tables_mfa.sql)
-- ============================================================================
select pg_temp.expect_eq(
    (select string_agg(p, ', ')
     from unnest(array ['mfa', 'mfa.enroll_mfa', 'mfa.confirm_mfa_enrollment', 'mfa.disable_mfa'
                      , 'mfa.get_mfa_status', 'mfa.create_mfa_challenge', 'mfa.verify_mfa_challenge']) p
     where not exists (select from auth.permission perm where perm.full_code::text = p))
    , null, 'All required MFA permissions exist');
