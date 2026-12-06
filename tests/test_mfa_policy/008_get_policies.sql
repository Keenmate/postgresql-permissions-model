-- ============================================================================
-- get_mfa_policies - filter by tenant/group/user, unfiltered
-- ============================================================================
-- re-create one policy per scope (the previous file deleted all)
do $$
begin
    perform pg_temp.ctx_set('global_policy', (select __mfa_policy_id from auth.create_mfa_policy('test', 1, 'test-corr-mfapol-08a')));
    perform pg_temp.ctx_set('tenant_policy', (select __mfa_policy_id from auth.create_mfa_policy('test', 1, 'test-corr-mfapol-08b', _tenant_id := 1)));
    perform pg_temp.ctx_set('group_policy', (select __mfa_policy_id
                                             from auth.create_mfa_policy('test', 1, 'test-corr-mfapol-08c', _user_group_id := pg_temp.ctx_int('group'))));
    perform pg_temp.ctx_set('user_policy', (select __mfa_policy_id
                                            from auth.create_mfa_policy('test', 1, 'test-corr-mfapol-08d', _target_user_id := pg_temp.ctx_bigint('user1'))));
end $$;

select pg_temp.expect_true((select count(*) from auth.get_mfa_policies(1, 'test-corr-mfapol-08e')) >= 4
    , 'Unfiltered get_mfa_policies returns >= 4 policies');

select pg_temp.expect_true((select count(*) from auth.get_mfa_policies(1, 'test-corr-mfapol-08f', _tenant_id := 1)) >= 1
    , 'Filter by tenant_id=1 returns >= 1 policy');

select pg_temp.expect_true((select count(*) from auth.get_mfa_policies(1, 'test-corr-mfapol-08g', _user_group_id := pg_temp.ctx_int('group'))) >= 1
    , 'Filter by user_group_id returns >= 1 policy');

select pg_temp.expect_true((select count(*) from auth.get_mfa_policies(1, 'test-corr-mfapol-08h', _target_user_id := pg_temp.ctx_bigint('user1'))) >= 1
    , 'Filter by target_user_id returns >= 1 policy');
