-- ============================================================================
-- Enroll MFA - returns recovery codes, record is pending
-- ============================================================================
do $$
declare
    __r jsonb := (select to_jsonb(r) from auth.enroll_mfa('test', 1, 'test-corr-mfa-01', pg_temp.ctx_bigint('mfa_user'), 'totp', 'encrypted_secret_here') r);
begin
    perform pg_temp.ctx_set('enroll', __r);
    perform pg_temp.ctx_set('recovery_code', __r -> '__recovery_codes' ->> 0);
end $$;

select pg_temp.expect_true(pg_temp.ctx_jsonb('enroll') ->> '__user_mfa_id' is not null, 'enroll_mfa returned user_mfa_id');

select pg_temp.expect_eq(jsonb_array_length(pg_temp.ctx_jsonb('enroll') -> '__recovery_codes'), 10, '10 recovery codes returned');

select pg_temp.expect_eq(
    (select jsonb_build_object('is_confirmed', um.is_confirmed, 'is_enabled', um.is_enabled)
     from auth.user_mfa um
     where um.user_mfa_id = (pg_temp.ctx_jsonb('enroll') ->> '__user_mfa_id')::bigint)
    , jsonb_build_object('is_confirmed', false, 'is_enabled', false), 'MFA enrollment is pending (is_confirmed=false, is_enabled=false)');

select pg_temp.expect_true(
    (select um.recovery_codes[1] <> pg_temp.ctx_get('recovery_code')
     from auth.user_mfa um
     where um.user_mfa_id = (pg_temp.ctx_jsonb('enroll') ->> '__user_mfa_id')::bigint)
    , 'Recovery codes stored as hashes (not plaintext)');

select pg_temp.expect_true(exists(select from auth.user_event ue
                                  where ue.target_user_id = pg_temp.ctx_bigint('mfa_user')
                                    and ue.event_type_code = 'mfa_enrolled')
    , 'mfa_enrolled event logged');
