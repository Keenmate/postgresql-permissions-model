-- ============================================================================
-- Global MFA policy - is_mfa_required returns true for any user
-- ============================================================================
-- all scope params null, mfa_required = true
do $$
begin
    perform pg_temp.ctx_set('global_policy', (select __mfa_policy_id from auth.create_mfa_policy('test', 1, 'test-corr-mfapol-03')));
end $$;

select pg_temp.expect_true(pg_temp.ctx_get('global_policy') is not null, 'Global MFA policy created');

select pg_temp.expect_eq(unsecure.is_mfa_required(pg_temp.ctx_bigint('user1'), 1), true
    , 'is_mfa_required returns true for user1 (global policy)');

select pg_temp.expect_eq(unsecure.is_mfa_required(pg_temp.ctx_bigint('user2'), 1), true
    , 'is_mfa_required returns true for user2 (global policy)');

select pg_temp.expect_true(exists(select from auth.user_event ue
                                  where ue.event_type_code = 'mfa_policy_created'
                                    and (ue.event_data ->> 'mfa_policy_id')::bigint = pg_temp.ctx_bigint('global_policy'))
    , 'mfa_policy_created event logged');
