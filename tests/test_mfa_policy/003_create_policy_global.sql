-- ============================================================================
-- Global MFA policy: managed from tenant 1 only
-- ============================================================================
select pg_temp.expect_raises('select * from auth.create_mfa_policy(''t'', {pol_nobody}, ''test-corr-mfapol-03x'')'
    , '32001', 'caller without create_mfa_policy cannot create a global policy');

select pg_temp.expect_raises('select * from auth.create_mfa_policy(''t'', {pol_admin_a}, ''test-corr-mfapol-03y'')'
    , '32001', 'tenant-A admin cannot create a global policy');

select pg_temp.expect_count('select from auth.mfa_policy where tenant_id is null and user_group_id is null and user_id is null'
    , 0, 'denied calls created no global policy');

-- ============================================================================
-- Global MFA policy - is_mfa_required returns true for any user
-- ============================================================================
-- all scope params null, mfa_required = true
do $$
begin
    perform pg_temp.ctx_set('global_policy', (select p.__mfa_policy_id
                                              from auth.create_mfa_policy('test', pg_temp.ctx_bigint('pol_admin'), 'test-corr-mfapol-03') p));
end $$;

select pg_temp.expect_eq(
    (select jsonb_build_object('tenant', mp.tenant_id, 'group', mp.user_group_id, 'user', mp.user_id, 'required', mp.mfa_required)
     from auth.mfa_policy mp where mp.mfa_policy_id = pg_temp.ctx_bigint('global_policy'))
    , jsonb_build_object('tenant', null, 'group', null, 'user', null, 'required', true)
    , 'Global MFA policy created (no scope, mfa_required)');

select pg_temp.expect_eq(unsecure.is_mfa_required(pg_temp.ctx_bigint('pol_user1'), pg_temp.ctx_int('pol_a')), true
    , 'is_mfa_required returns true for user1 in A (global policy)');

select pg_temp.expect_eq(unsecure.is_mfa_required(pg_temp.ctx_bigint('pol_user2'), pg_temp.ctx_int('pol_b')), true
    , 'is_mfa_required returns true for user2 in B (global policy)');

select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('requester', ue.requester_user_id, 'data', ue.event_data))
     from auth.user_event ue
     where ue.correlation_id = 'test-corr-mfapol-03' and ue.event_type_code = 'mfa_policy_created')
    , jsonb_build_array(jsonb_build_object('requester', pg_temp.ctx_bigint('pol_admin')
        , 'data', jsonb_build_object('mfa_policy_id', pg_temp.ctx_bigint('global_policy'), 'tenant_id', null, 'user_group_id', null
            , 'target_user_id', null, 'mfa_required', true)))
    , 'one mfa_policy_created event with the policy id and scope');
