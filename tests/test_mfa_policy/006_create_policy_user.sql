-- ============================================================================
-- User MFA policy - user exemption overrides group rule
-- ============================================================================
-- current state: global = true, tenant = false, group = true; user1 exemption mfa_required = false
do $$
begin
    perform pg_temp.ctx_set('user_policy', (select __mfa_policy_id
                                            from auth.create_mfa_policy('test', 1, 'test-corr-mfapol-06', _target_user_id := pg_temp.ctx_bigint('user1'), _mfa_required := false)));
end $$;

select pg_temp.expect_eq(unsecure.is_mfa_required(pg_temp.ctx_bigint('user1'), 1), false
    , 'User policy (mfa_required=false) overrides group policy (mfa_required=true)');

select pg_temp.expect_eq(auth.is_mfa_required(1, 'test-corr-mfapol-06b', pg_temp.ctx_bigint('user1'), 1), false
    , 'auth.is_mfa_required also returns false (permission-checked wrapper works)');
