-- ============================================================================
-- SETUP: two users, a group with user1, MFA enrolled + confirmed for user1
-- ============================================================================
do $$
declare
    __user1_id bigint;
    __user2_id bigint;
    __group_id integer;
begin
    insert into auth.user_info (created_by, updated_by, username, original_username, email, display_name, user_type_code, is_active, is_locked, can_login)
    values ('test', 'test', 'test_mfapol_user1', 'test_mfapol_user1', 'mfapol1@test.com', 'MFA Policy User 1', 'normal', true, false, true)
    returning user_id into __user1_id;

    insert into auth.user_info (created_by, updated_by, username, original_username, email, display_name, user_type_code, is_active, is_locked, can_login)
    values ('test', 'test', 'test_mfapol_user2', 'test_mfapol_user2', 'mfapol2@test.com', 'MFA Policy User 2', 'normal', true, false, true)
    returning user_id into __user2_id;

    insert into auth.user_group (created_by, updated_by, tenant_id, title, code, is_active, is_external)
    values ('test', 'test', 1, 'MFA Policy Test Group', 'mfapol_test_group', true, false)
    returning user_group_id into __group_id;

    insert into auth.user_group_member (created_by, user_group_id, user_id)
    values ('test', __group_id, __user1_id);

    perform auth.enroll_mfa('test', 1, 'test-corr-mfapol-setup', __user1_id, 'totp', 'encrypted_secret_for_test');
    perform auth.confirm_mfa_enrollment('test', 1, 'test-corr-mfapol-setup', __user1_id, 'totp', true);

    perform pg_temp.ctx_set('user1', __user1_id);
    perform pg_temp.ctx_set('user2', __user2_id);
    perform pg_temp.ctx_set('group', __group_id);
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
