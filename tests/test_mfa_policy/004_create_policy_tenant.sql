-- ============================================================================
-- Tenant MFA policy - overrides global
-- ============================================================================
-- tenant 1 policy with mfa_required = false over the global one (true)
do $$
begin
    perform pg_temp.ctx_set('tenant_policy', (select __mfa_policy_id
                                              from auth.create_mfa_policy('test', 1, 'test-corr-mfapol-04', _tenant_id := 1, _mfa_required := false)));
end $$;

select pg_temp.expect_eq(unsecure.is_mfa_required(pg_temp.ctx_bigint('user1'), 1), false
    , 'is_mfa_required returns false (tenant overrides global)');

-- delete the tenant policy, the global one takes effect again
do $$
begin
    perform auth.delete_mfa_policy('test', 1, 'test-corr-mfapol-04b', pg_temp.ctx_bigint('tenant_policy'));
end $$;

select pg_temp.expect_eq(unsecure.is_mfa_required(pg_temp.ctx_bigint('user1'), 1), true
    , 'After deleting tenant policy, global policy takes effect (mfa_required=true)');

-- re-create the tenant policy for the next files
do $$
begin
    perform pg_temp.ctx_set('tenant_policy', (select __mfa_policy_id
                                              from auth.create_mfa_policy('test', 1, 'test-corr-mfapol-04c', _tenant_id := 1, _mfa_required := false)));
end $$;
