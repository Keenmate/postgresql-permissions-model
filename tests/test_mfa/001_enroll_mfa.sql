-- ============================================================================
-- Enroll MFA: denied without mfa.enroll_mfa in tenant 1
-- ============================================================================
select pg_temp.expect_raises('select * from auth.enroll_mfa(''t'', {mfa_nobody}, ''test-corr-mfa-01x'', {mfa_user}, ''totp'', ''secret'')'
    , '32001', 'caller without mfa.enroll_mfa cannot enroll another user');

-- backlog B-23 (decision pending): D-04 recommends own MFA without a permission (like own password);
-- v2.9 kept it permission-only, so a user without mfa.enroll_mfa cannot enroll themselves
select pg_temp.expect_raises('select * from auth.enroll_mfa(''t'', {mfa_nobody}, ''test-corr-mfa-01y'', {mfa_nobody}, ''totp'', ''secret'')'
    , '32001', 'caller without mfa.enroll_mfa cannot enroll themselves (no self-service)');

select pg_temp.expect_raises('select * from auth.enroll_mfa(''t'', {mfa_admin_b}, ''test-corr-mfa-01z'', {mfa_user}, ''totp'', ''secret'', null, {mfa_b})'
    , '32001', 'tenant-B admin cannot enroll a user (global user state, tenant 1 only)');

select pg_temp.expect_count('select from auth.user_mfa where user_id in ({mfa_user}, {mfa_nobody})'
    , 0, 'denied enrollments created nothing');

-- ============================================================================
-- Enroll MFA - returns recovery codes, record is pending
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('enroll', (select to_jsonb(r)
                                       from auth.enroll_mfa('test', pg_temp.ctx_bigint('mfa_admin'), 'test-corr-mfa-01'
                                           , pg_temp.ctx_bigint('mfa_user'), 'totp', 'encrypted_secret_here') r));
end $$;

select pg_temp.expect_eq(
    (select um.user_mfa_id from auth.user_mfa um where um.user_id = pg_temp.ctx_bigint('mfa_user') and um.mfa_type_code = 'totp')
    , (pg_temp.ctx_jsonb('enroll') ->> '__user_mfa_id')::bigint, 'enroll_mfa returned the user_mfa_id of the new record');

select pg_temp.expect_eq(pg_temp.ctx_jsonb('enroll') ->> '__mfa_type_code', 'totp', 'enroll_mfa returned mfa_type_code totp');

select pg_temp.expect_eq(jsonb_array_length(pg_temp.ctx_jsonb('enroll') -> '__recovery_codes'), 10, '10 recovery codes returned');

select pg_temp.expect_eq(
    (select jsonb_build_object('is_confirmed', um.is_confirmed, 'is_enabled', um.is_enabled, 'secret', um.secret_encrypted)
     from auth.user_mfa um
     where um.user_mfa_id = (pg_temp.ctx_jsonb('enroll') ->> '__user_mfa_id')::bigint)
    , jsonb_build_object('is_confirmed', false, 'is_enabled', false, 'secret', 'encrypted_secret_here')
    , 'MFA enrollment is pending (is_confirmed=false, is_enabled=false) with the given secret');

-- every stored code is the sha256 of the returned plaintext code, in order
select pg_temp.expect_eq(
    (select um.recovery_codes
     from auth.user_mfa um
     where um.user_mfa_id = (pg_temp.ctx_jsonb('enroll') ->> '__user_mfa_id')::bigint)
    , (select array_agg(encode(ext.digest(c.code, 'sha256'), 'hex') order by c.ord)
       from jsonb_array_elements_text(pg_temp.ctx_jsonb('enroll') -> '__recovery_codes') with ordinality c(code, ord))
    , 'All 10 recovery codes stored as sha256 hashes of the returned codes');

select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('requester', ue.requester_user_id, 'target', ue.target_user_id, 'data', ue.event_data))
     from auth.user_event ue
     where ue.correlation_id = 'test-corr-mfa-01' and ue.event_type_code = 'mfa_enrolled')
    , jsonb_build_array(jsonb_build_object('requester', pg_temp.ctx_bigint('mfa_admin'), 'target', pg_temp.ctx_bigint('mfa_user')
        , 'data', jsonb_build_object('mfa_type', 'totp', 'user_mfa_id', (pg_temp.ctx_jsonb('enroll') ->> '__user_mfa_id')::bigint)))
    , 'one mfa_enrolled event: admin -> user, with type and user_mfa_id');
