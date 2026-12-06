-- ============================================================================
-- SETUP: test user for MFA tests (user 1 is the caller throughout)
-- ============================================================================
do $$
declare
    __user_id bigint;
begin
    insert into auth.user_info (created_by, updated_by, username, original_username, email, display_name, user_type_code, is_active, is_locked, can_login)
    values ('test', 'test', 'test_mfa_user', 'test_mfa_user', 'mfa@test.com', 'Test MFA User', 'normal', true, false, true)
    returning user_id into __user_id;
    perform pg_temp.ctx_set('mfa_user', __user_id);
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
