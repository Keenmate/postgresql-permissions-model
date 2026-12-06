-- ============================================================================
-- Re-enrolling while still unconfirmed replaces the pending record
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('recovery_code', (select r.__recovery_codes[1]
                                              from auth.enroll_mfa('test', 1, 'test-corr-mfa-02a', pg_temp.ctx_bigint('mfa_user'), 'totp', 'new_encrypted_secret') r));
end $$;

select pg_temp.expect_eq(
    (select count(*) from auth.user_mfa um where um.user_id = pg_temp.ctx_bigint('mfa_user') and um.mfa_type_code = 'totp')
    , 1::bigint, 'Re-enrollment replaced pending record (count = 1)');

-- ============================================================================
-- Re-enrolling after confirmation fails with 38001
-- ============================================================================
do $$
begin
    perform auth.confirm_mfa_enrollment('test', 1, 'test-corr-mfa-02b', pg_temp.ctx_bigint('mfa_user'), 'totp', true);
end $$;

select pg_temp.expect_raises('select auth.enroll_mfa(''test'', 1, ''test-corr-mfa-02b2'', {mfa_user}, ''totp'', ''another_secret'')'
    , '38001', 'Re-enrollment of confirmed MFA blocked');
