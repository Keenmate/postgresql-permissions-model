-- ============================================================================
-- Tenant MFA policy: only an admin of that tenant creates it
-- ============================================================================
select pg_temp.expect_raises('select * from auth.create_mfa_policy(''t'', {pol_admin_b}, ''test-corr-mfapol-04x'', {pol_a}, null, null, false)'
    , '32001', 'tenant-B admin cannot create a policy for tenant A');

select pg_temp.expect_count('select from auth.mfa_policy where tenant_id = {pol_a}'
    , 0, 'denied call created no policy for tenant A');

-- ============================================================================
-- Tenant MFA policy - overrides global
-- ============================================================================
-- tenant A policy with mfa_required = false over the global one (true)
do $$
begin
    perform pg_temp.ctx_set('tenant_policy', (select p.__mfa_policy_id
                                              from auth.create_mfa_policy('test', pg_temp.ctx_bigint('pol_admin_a'), 'test-corr-mfapol-04'
                                                  , _tenant_id := pg_temp.ctx_int('pol_a'), _mfa_required := false) p));
end $$;

select pg_temp.expect_eq(unsecure.is_mfa_required(pg_temp.ctx_bigint('pol_user1'), pg_temp.ctx_int('pol_a')), false
    , 'is_mfa_required returns false in A (tenant overrides global)');

select pg_temp.expect_eq(unsecure.is_mfa_required(pg_temp.ctx_bigint('pol_user1'), pg_temp.ctx_int('pol_b')), true
    , 'is_mfa_required still returns true in B (A''s policy does not apply there)');

-- ============================================================================
-- Delete: denied without the permission or from another tenant
-- ============================================================================
select pg_temp.expect_raises('select auth.delete_mfa_policy(''t'', {pol_nobody}, ''test-corr-mfapol-04y'', {tenant_policy}, null, {pol_a})'
    , '32001', 'caller without delete_mfa_policy cannot delete');

select pg_temp.expect_raises('select auth.delete_mfa_policy(''t'', {pol_admin_b}, ''test-corr-mfapol-04z'', {tenant_policy}, null, {pol_b})'
    , '38007', 'tenant-B admin cannot delete tenant A''s policy (not found)');

select pg_temp.expect_count('select from auth.mfa_policy where mfa_policy_id = {tenant_policy}'
    , 1, 'tenant A''s policy still exists');

-- delete the tenant policy, the global one takes effect again
do $$
begin
    perform auth.delete_mfa_policy('test', pg_temp.ctx_bigint('pol_admin_a'), 'test-corr-mfapol-04b', pg_temp.ctx_bigint('tenant_policy')
        , _tenant_id := pg_temp.ctx_int('pol_a'));
end $$;

select pg_temp.expect_eq(unsecure.is_mfa_required(pg_temp.ctx_bigint('pol_user1'), pg_temp.ctx_int('pol_a')), true
    , 'After deleting tenant policy, global policy takes effect (mfa_required=true)');

-- re-create the tenant policy for the next files
do $$
begin
    perform pg_temp.ctx_set('tenant_policy', (select p.__mfa_policy_id
                                              from auth.create_mfa_policy('test', pg_temp.ctx_bigint('pol_admin_a'), 'test-corr-mfapol-04c'
                                                  , _tenant_id := pg_temp.ctx_int('pol_a'), _mfa_required := false) p));
end $$;
