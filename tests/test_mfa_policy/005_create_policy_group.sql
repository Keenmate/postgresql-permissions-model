-- ============================================================================
-- Group MFA policy: the group must belong to the caller's tenant
-- ============================================================================
select pg_temp.expect_raises('select * from auth.create_mfa_policy(''t'', {pol_admin_b}, ''test-corr-mfapol-05x'', {pol_b}, {pol_grp}, null, true)'
    , '33011', 'tenant-B admin cannot create a policy for tenant A''s group');

select pg_temp.expect_count('select from auth.mfa_policy where user_group_id = {pol_grp}'
    , 0, 'denied call created no policy for the group');

-- ============================================================================
-- Group MFA policy - member gets group result, non-member gets tenant/global
-- ============================================================================
-- current state: global = true, tenant A = false; group policy mfa_required = true
do $$
begin
    perform pg_temp.ctx_set('group_policy', (select p.__mfa_policy_id
                                             from auth.create_mfa_policy('test', pg_temp.ctx_bigint('pol_admin_a'), 'test-corr-mfapol-05'
                                                 , _tenant_id := pg_temp.ctx_int('pol_a'), _user_group_id := pg_temp.ctx_int('pol_grp')
                                                 , _mfa_required := true) p));
end $$;

select pg_temp.expect_eq(unsecure.is_mfa_required(pg_temp.ctx_bigint('pol_user1'), pg_temp.ctx_int('pol_a')), true
    , 'user1 (group member) gets mfa_required=true from group policy');

select pg_temp.expect_eq(unsecure.is_mfa_required(pg_temp.ctx_bigint('pol_user2'), pg_temp.ctx_int('pol_a')), false
    , 'user2 (non-member) gets mfa_required=false from tenant policy');
