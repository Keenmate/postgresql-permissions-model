-- ============================================================================
-- Group MFA policy - member gets group result, non-member gets tenant/global
-- ============================================================================
-- current state: global = true, tenant = false; group policy mfa_required = true
do $$
begin
    perform pg_temp.ctx_set('group_policy', (select __mfa_policy_id
                                             from auth.create_mfa_policy('test', 1, 'test-corr-mfapol-05', _user_group_id := pg_temp.ctx_int('group'), _mfa_required := true)));
end $$;

select pg_temp.expect_eq(unsecure.is_mfa_required(pg_temp.ctx_bigint('user1'), 1), true
    , 'user1 (group member) gets mfa_required=true from group policy');

select pg_temp.expect_eq(unsecure.is_mfa_required(pg_temp.ctx_bigint('user2'), 1), false
    , 'user2 (non-member) gets mfa_required=false from tenant policy');
