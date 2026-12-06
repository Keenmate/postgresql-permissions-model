-- ============================================================================
-- Reset MFA errors - not enrolled (38002), not confirmed (38003)
-- ============================================================================
select pg_temp.expect_raises('select * from auth.reset_mfa(''test'', 1, ''test-corr-mfapol-02a'', {user2}, ''totp'')'
    , '38002', 'reset_mfa raised 38002 for non-enrolled user');

-- enroll MFA for user2 but do not confirm
do $$
begin
    perform auth.enroll_mfa('test', 1, 'test-corr-mfapol-02b', pg_temp.ctx_bigint('user2'), 'totp', 'encrypted_secret_test');
end $$;

select pg_temp.expect_raises('select * from auth.reset_mfa(''test'', 1, ''test-corr-mfapol-02c'', {user2}, ''totp'')'
    , '38003', 'reset_mfa raised 38003 for unconfirmed enrollment');

-- remove the unconfirmed enrollment
delete from auth.user_mfa where user_id = pg_temp.ctx_bigint('user2');
