-- ============================================================================
-- User MFA policy - user exemption overrides group rule
-- ============================================================================
-- current state: global = true, tenant A = false, group = true; user1 exemption in A mfa_required = false
do $$
begin
    perform pg_temp.ctx_set('user_policy', (select p.__mfa_policy_id
                                            from auth.create_mfa_policy('test', pg_temp.ctx_bigint('pol_admin_a'), 'test-corr-mfapol-06'
                                                , _tenant_id := pg_temp.ctx_int('pol_a'), _target_user_id := pg_temp.ctx_bigint('pol_user1')
                                                , _mfa_required := false) p));
end $$;

select pg_temp.expect_eq(unsecure.is_mfa_required(pg_temp.ctx_bigint('pol_user1'), pg_temp.ctx_int('pol_a')), false
    , 'User policy (mfa_required=false) overrides group policy (mfa_required=true)');

select pg_temp.expect_eq(auth.is_mfa_required(pg_temp.ctx_bigint('pol_admin_a'), 'test-corr-mfapol-06b', pg_temp.ctx_bigint('pol_user1'), pg_temp.ctx_int('pol_a')), false
    , 'auth.is_mfa_required (tenant-A admin) also returns false');

-- ============================================================================
-- auth.is_mfa_required: denied without mfa.get_mfa_status in that tenant
-- ============================================================================
select pg_temp.expect_raises('select auth.is_mfa_required({pol_nobody}, ''test-corr-mfapol-06x'', {pol_user1}, {pol_a})'
    , '32001', 'caller without mfa.get_mfa_status cannot ask is_mfa_required');

select pg_temp.expect_raises('select auth.is_mfa_required({pol_admin_b}, ''test-corr-mfapol-06y'', {pol_user1}, {pol_a})'
    , '32001', 'tenant-B admin cannot ask is_mfa_required for tenant A');
