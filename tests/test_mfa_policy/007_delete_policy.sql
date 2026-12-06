-- ============================================================================
-- Delete policies - resolution falls back level by level
-- ============================================================================
-- current state: global = true, tenant A = false, group = true, user = false

-- delete the user policy, the group rule applies
do $$
begin
    perform auth.delete_mfa_policy('test', pg_temp.ctx_bigint('pol_admin_a'), 'test-corr-mfapol-07a', pg_temp.ctx_bigint('user_policy')
        , _tenant_id := pg_temp.ctx_int('pol_a'));
end $$;

select pg_temp.expect_eq(unsecure.is_mfa_required(pg_temp.ctx_bigint('pol_user1'), pg_temp.ctx_int('pol_a')), true
    , 'After deleting user policy, group policy applies (mfa_required=true)');

select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('requester', ue.requester_user_id, 'target', ue.target_user_id, 'data', ue.event_data))
     from auth.user_event ue
     where ue.correlation_id = 'test-corr-mfapol-07a' and ue.event_type_code = 'mfa_policy_deleted')
    , jsonb_build_array(jsonb_build_object('requester', pg_temp.ctx_bigint('pol_admin_a'), 'target', pg_temp.ctx_bigint('pol_user1')
        , 'data', jsonb_build_object('mfa_policy_id', pg_temp.ctx_bigint('user_policy'), 'tenant_id', pg_temp.ctx_int('pol_a')
            , 'user_group_id', null, 'user_id', pg_temp.ctx_bigint('pol_user1'), 'mfa_required', false)))
    , 'one mfa_policy_deleted event with the deleted policy''s scope');

-- delete the group policy, the tenant rule applies
do $$
begin
    perform auth.delete_mfa_policy('test', pg_temp.ctx_bigint('pol_admin_a'), 'test-corr-mfapol-07b', pg_temp.ctx_bigint('group_policy')
        , _tenant_id := pg_temp.ctx_int('pol_a'));
end $$;

select pg_temp.expect_eq(unsecure.is_mfa_required(pg_temp.ctx_bigint('pol_user1'), pg_temp.ctx_int('pol_a')), false
    , 'After deleting group policy, tenant policy applies (mfa_required=false)');

-- delete the tenant policy, the global rule applies
do $$
begin
    perform auth.delete_mfa_policy('test', pg_temp.ctx_bigint('pol_admin_a'), 'test-corr-mfapol-07c', pg_temp.ctx_bigint('tenant_policy')
        , _tenant_id := pg_temp.ctx_int('pol_a'));
end $$;

select pg_temp.expect_eq(unsecure.is_mfa_required(pg_temp.ctx_bigint('pol_user1'), pg_temp.ctx_int('pol_a')), true
    , 'After deleting tenant policy, global policy applies (mfa_required=true)');

-- a global policy belongs to tenant 1
select pg_temp.expect_raises('select auth.delete_mfa_policy(''t'', {pol_admin_a}, ''test-corr-mfapol-07x'', {global_policy}, null, {pol_a})'
    , '38007', 'tenant-A admin cannot delete the global policy (not found)');

select pg_temp.expect_count('select from auth.mfa_policy where mfa_policy_id = {global_policy}'
    , 1, 'the global policy still exists');

-- delete the global policy, no match -> default false
do $$
begin
    perform auth.delete_mfa_policy('test', pg_temp.ctx_bigint('pol_admin'), 'test-corr-mfapol-07d', pg_temp.ctx_bigint('global_policy'));
end $$;

select pg_temp.expect_eq(unsecure.is_mfa_required(pg_temp.ctx_bigint('pol_user1'), pg_temp.ctx_int('pol_a')), false
    , 'After deleting all policies, default is false');

select pg_temp.expect_eq(unsecure.is_mfa_required(pg_temp.ctx_bigint('pol_user2'), pg_temp.ctx_int('pol_a')), false
    , 'user2 also gets false with no policies');
