-- ============================================================================
-- Reset MFA errors - not enrolled (38002), not confirmed (38003)
-- ============================================================================
select pg_temp.expect_raises('select * from auth.reset_mfa(''test'', {pol_reset_admin}, ''test-corr-mfapol-02a'', {pol_user2}, ''totp'')'
    , '38002', 'reset_mfa raised 38002 for non-enrolled user');

-- enroll MFA for pol_unconfirmed but do not confirm
do $$
begin
    perform auth.enroll_mfa('test', pg_temp.ctx_bigint('pol_enroller'), 'test-corr-mfapol-02b', pg_temp.ctx_bigint('pol_unconfirmed'), 'totp', 'encrypted_secret_test');
end $$;

select pg_temp.expect_raises('select * from auth.reset_mfa(''test'', {pol_reset_admin}, ''test-corr-mfapol-02c'', {pol_unconfirmed}, ''totp'')'
    , '38003', 'reset_mfa raised 38003 for unconfirmed enrollment');
