-- ============================================================================
-- Reset MFA: denied without mfa.reset_mfa in tenant 1
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('old_hashes', (select to_jsonb(um.recovery_codes) from auth.user_mfa um
                                           where um.user_id = pg_temp.ctx_bigint('pol_user1') and um.mfa_type_code = 'totp'));
end $$;

select pg_temp.expect_raises('select * from auth.reset_mfa(''t'', {pol_nobody}, ''test-corr-mfapol-01x'', {pol_user1}, ''totp'')'
    , '32001', 'caller without mfa.reset_mfa cannot reset recovery codes');

select pg_temp.expect_raises('select * from auth.reset_mfa(''t'', {pol_admin_b}, ''test-corr-mfapol-01y'', {pol_user1}, ''totp'', null, {pol_b})'
    , '32001', 'tenant-B admin with mfa.reset_mfa in B cannot reset (global user state, tenant 1 only)');

select pg_temp.expect_eq(
    (select to_jsonb(um.recovery_codes) from auth.user_mfa um where um.user_id = pg_temp.ctx_bigint('pol_user1') and um.mfa_type_code = 'totp')
    , pg_temp.ctx_jsonb('old_hashes'), 'denied resets left the recovery codes unchanged');

-- ============================================================================
-- Reset MFA - returns 10 new codes, stored as hashes, event logged
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('r', (select to_jsonb(r)
                                  from auth.reset_mfa('test', pg_temp.ctx_bigint('pol_reset_admin'), 'test-corr-mfapol-01'
                                      , pg_temp.ctx_bigint('pol_user1'), 'totp') r));
    perform pg_temp.ctx_set('new_hashes', (select to_jsonb(um.recovery_codes) from auth.user_mfa um
                                           where um.user_id = pg_temp.ctx_bigint('pol_user1') and um.mfa_type_code = 'totp'));
end $$;

select pg_temp.expect_eq(
    (pg_temp.ctx_jsonb('r') ->> '__user_mfa_id')::bigint
    , (select um.user_mfa_id from auth.user_mfa um where um.user_id = pg_temp.ctx_bigint('pol_user1') and um.mfa_type_code = 'totp')
    , 'reset_mfa returned the user''s user_mfa_id');

select pg_temp.expect_eq(jsonb_array_length(pg_temp.ctx_jsonb('r') -> '__recovery_codes'), 10, '10 new recovery codes returned');

-- every stored code is the sha256 of the returned plaintext code, in order
select pg_temp.expect_eq(
    pg_temp.ctx_jsonb('new_hashes')
    , (select jsonb_agg(encode(ext.digest(c.code, 'sha256'), 'hex') order by c.ord)
       from jsonb_array_elements_text(pg_temp.ctx_jsonb('r') -> '__recovery_codes') with ordinality c(code, ord))
    , 'All 10 new recovery codes stored as sha256 hashes of the returned codes');

select pg_temp.expect_eq(
    (select count(*)
     from jsonb_array_elements_text(pg_temp.ctx_jsonb('old_hashes')) o(h)
     where pg_temp.ctx_jsonb('new_hashes') ? o.h)
    , 0::bigint, 'none of the 10 old recovery codes survives the reset');

select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('requester', ue.requester_user_id, 'target', ue.target_user_id, 'data', ue.event_data))
     from auth.user_event ue
     where ue.correlation_id = 'test-corr-mfapol-01' and ue.event_type_code = 'mfa_recovery_reset')
    , jsonb_build_array(jsonb_build_object('requester', pg_temp.ctx_bigint('pol_reset_admin'), 'target', pg_temp.ctx_bigint('pol_user1')
        , 'data', jsonb_build_object('mfa_type', 'totp', 'user_mfa_id', (pg_temp.ctx_jsonb('r') ->> '__user_mfa_id')::bigint)))
    , 'one mfa_recovery_reset event: admin -> user1, with type and user_mfa_id');
