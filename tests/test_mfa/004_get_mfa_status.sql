-- ============================================================================
-- Get MFA status returns correct data
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('status', (select to_jsonb(s) from auth.get_mfa_status(1, 'test-corr-mfa-04', pg_temp.ctx_bigint('mfa_user')) s limit 1));
end $$;

select pg_temp.expect_eq(pg_temp.ctx_jsonb('status') ->> '__mfa_type_code', 'totp', 'mfa_type_code = totp');

select pg_temp.expect_eq(
    jsonb_build_object('is_enabled', pg_temp.ctx_jsonb('status') -> '__is_enabled', 'is_confirmed', pg_temp.ctx_jsonb('status') -> '__is_confirmed')
    , jsonb_build_object('is_enabled', true, 'is_confirmed', true), 'is_enabled=true, is_confirmed=true');

select pg_temp.expect_eq((pg_temp.ctx_jsonb('status') ->> '__recovery_codes_remaining')::int, 10, 'recovery_codes_remaining = 10');

select pg_temp.expect_true(pg_temp.ctx_jsonb('status') ->> '__user_mfa_id' is not null, 'MFA status correct (get_mfa_status returned a row)');
