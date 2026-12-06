-- ============================================================================
-- Policy errors - delete non-existent (38007), duplicate scope
-- ============================================================================
select pg_temp.expect_raises('select auth.delete_mfa_policy(''test'', {pol_admin}, ''test-corr-mfapol-09a'', 999999)'
    , '38007', 'delete_mfa_policy raised 38007 for non-existent policy');

-- the global policy already exists from 008
-- backlog B-05 (to check): a duplicate scope raises the raw unique_violation instead of a domain
-- error; no code is specified yet, so this pins the current behaviour
select pg_temp.expect_raises('select * from auth.create_mfa_policy(''test'', {pol_admin}, ''test-corr-mfapol-09b'')'
    , '23505', 'Duplicate global policy raises unique_violation');
