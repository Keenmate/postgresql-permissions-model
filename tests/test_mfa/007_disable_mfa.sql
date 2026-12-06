-- ============================================================================
-- Disable MFA: denied without mfa.disable_mfa in tenant 1
-- ============================================================================
select pg_temp.expect_raises('select auth.disable_mfa(''t'', {mfa_nobody}, ''test-corr-mfa-07x'', {mfa_user}, ''totp'')'
    , '32001', 'caller without mfa.disable_mfa cannot disable MFA');

select pg_temp.expect_raises('select auth.disable_mfa(''t'', {mfa_admin_b}, ''test-corr-mfa-07y'', {mfa_user}, ''totp'', null, {mfa_b})'
    , '32001', 'tenant-B admin cannot disable MFA (global user state, tenant 1 only)');

select pg_temp.expect_count('select from auth.user_mfa where user_mfa_id = {user_mfa_id}'
    , 1, 'denied disables left the enrollment in place');

-- ============================================================================
-- Disable MFA deletes the record
-- ============================================================================
do $$
begin
    perform auth.disable_mfa('test', pg_temp.ctx_bigint('mfa_admin'), 'test-corr-mfa-07', pg_temp.ctx_bigint('mfa_user'), 'totp');
end $$;

select pg_temp.expect_false(exists(select from auth.user_mfa um
                                   where um.user_id = pg_temp.ctx_bigint('mfa_user') and um.mfa_type_code = 'totp')
    , 'MFA record deleted after disable');

select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('requester', ue.requester_user_id, 'target', ue.target_user_id, 'data', ue.event_data))
     from auth.user_event ue
     where ue.correlation_id = 'test-corr-mfa-07' and ue.event_type_code = 'mfa_disabled')
    , jsonb_build_array(jsonb_build_object('requester', pg_temp.ctx_bigint('mfa_admin'), 'target', pg_temp.ctx_bigint('mfa_user')
        , 'data', jsonb_build_object('mfa_type', 'totp', 'user_mfa_id', pg_temp.ctx_bigint('user_mfa_id'))))
    , 'one mfa_disabled event: admin -> user, with type and user_mfa_id');

select pg_temp.expect_count('select from auth.get_mfa_status({mfa_admin}, ''test-corr-mfa-07s'', {mfa_user})'
    , 0, 'get_mfa_status returns empty after disable');

select pg_temp.expect_raises('select auth.disable_mfa(''t'', {mfa_admin}, ''test-corr-mfa-07z'', {mfa_user}, ''totp'')'
    , '38002', 'disabling MFA that is not enrolled');
