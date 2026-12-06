-- ============================================================================
-- Delete policies - resolution falls back level by level
-- ============================================================================
-- current state: global = true, tenant = false, group = true, user = false

-- delete the user policy, the group rule applies
do $$
begin
    perform auth.delete_mfa_policy('test', 1, 'test-corr-mfapol-07a', pg_temp.ctx_bigint('user_policy'));
end $$;

select pg_temp.expect_eq(unsecure.is_mfa_required(pg_temp.ctx_bigint('user1'), 1), true
    , 'After deleting user policy, group policy applies (mfa_required=true)');

select pg_temp.expect_true(exists(select from auth.user_event ue
                                  where ue.event_type_code = 'mfa_policy_deleted'
                                    and (ue.event_data ->> 'mfa_policy_id')::bigint = pg_temp.ctx_bigint('user_policy'))
    , 'mfa_policy_deleted event logged');

-- delete the group policy, the tenant rule applies
do $$
begin
    perform auth.delete_mfa_policy('test', 1, 'test-corr-mfapol-07b', pg_temp.ctx_bigint('group_policy'));
end $$;

select pg_temp.expect_eq(unsecure.is_mfa_required(pg_temp.ctx_bigint('user1'), 1), false
    , 'After deleting group policy, tenant policy applies (mfa_required=false)');

-- delete the tenant policy, the global rule applies
do $$
begin
    perform auth.delete_mfa_policy('test', 1, 'test-corr-mfapol-07c', pg_temp.ctx_bigint('tenant_policy'));
end $$;

select pg_temp.expect_eq(unsecure.is_mfa_required(pg_temp.ctx_bigint('user1'), 1), true
    , 'After deleting tenant policy, global policy applies (mfa_required=true)');

-- delete the global policy, no match -> default false
do $$
begin
    perform auth.delete_mfa_policy('test', 1, 'test-corr-mfapol-07d', pg_temp.ctx_bigint('global_policy'));
end $$;

select pg_temp.expect_eq(unsecure.is_mfa_required(pg_temp.ctx_bigint('user1'), 1), false
    , 'After deleting all policies, default is false');

select pg_temp.expect_eq(unsecure.is_mfa_required(pg_temp.ctx_bigint('user2'), 1), false
    , 'user2 also gets false with no policies');
