-- ============================================================================
-- expected permission trees, MFA permissions, event codes and lockout
-- sys_params exist (got = the missing ones)
-- ============================================================================
select pg_temp.expect_eq(
    (select string_agg(p, ', ')
     from unnest(array [
         'users', 'groups', 'permissions', 'tenants', 'providers',
         'api_keys', 'tokens', 'authentication', 'journal',
         'languages', 'translations', 'resources',
         'mfa'
         ]) as p
     where not exists(select from auth.permission perm where perm.code = p and perm.full_code::text = p))
    , null::text, 'All top-level permission trees exist');

-- created by 036_tables_mfa.sql
select pg_temp.expect_eq(
    (select string_agg(p, ', ')
     from unnest(array [
         'mfa.enroll_mfa', 'mfa.confirm_mfa_enrollment', 'mfa.disable_mfa',
         'mfa.get_mfa_status', 'mfa.create_mfa_challenge', 'mfa.verify_mfa_challenge'
         ]) as p
     where not exists(select from auth.permission perm where perm.full_code::text = p))
    , null::text, 'All MFA core permissions exist');

-- created by 039_mfa_policy.sql
select pg_temp.expect_eq(
    (select string_agg(p, ', ')
     from unnest(array [
         'mfa.reset_mfa', 'mfa.mfa_policy',
         'mfa.mfa_policy.create_mfa_policy', 'mfa.mfa_policy.delete_mfa_policy',
         'mfa.mfa_policy.get_mfa_policies'
         ]) as p
     where not exists(select from auth.permission perm where perm.full_code::text = p))
    , null::text, 'All MFA Policy permissions exist');

-- MFA and auto-lockout event codes (from 036_tables_mfa.sql)
select pg_temp.expect_eq(
    (select string_agg(c, ', ')
     from unnest(array [
         'user_auto_locked',
         'mfa_enrolled', 'mfa_enrollment_confirmed', 'mfa_disabled',
         'mfa_challenge_created', 'mfa_challenge_passed', 'mfa_challenge_failed', 'mfa_recovery_used',
         'mfa_policy_created', 'mfa_policy_deleted', 'mfa_recovery_reset'
         ]) as c
     where not exists(select from const.event_code ec where ec.code = c))
    , null::text, 'All MFA and auto-lockout event codes exist');

select pg_temp.expect_eq(
    (select string_agg(c, ', ')
     from unnest(array ['max_failed_attempts', 'window_minutes']) as c
     where not exists(select from const.sys_param sp where sp.group_code = 'login_lockout' and sp.code = c))
    , null::text, 'Auto-lockout sys_param entries exist');
