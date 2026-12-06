-- ============================================================================
-- Get MFA status returns correct data
-- ============================================================================
select pg_temp.expect_count('select from auth.get_mfa_status({mfa_admin}, ''test-corr-mfa-04c'', {mfa_user})'
    , 1, 'get_mfa_status returns one row (one enrolled type)');

do $$
begin
    perform pg_temp.ctx_set('r', (select to_jsonb(s)
                                  from auth.get_mfa_status(pg_temp.ctx_bigint('mfa_admin'), 'test-corr-mfa-04', pg_temp.ctx_bigint('mfa_user')) s
                                  order by s.__user_mfa_id
                                  limit 1));
end $$;

select pg_temp.expect_eq(
    jsonb_build_object('id', pg_temp.ctx_jsonb('r') -> '__user_mfa_id', 'type', pg_temp.ctx_jsonb('r') -> '__mfa_type_code'
        , 'is_enabled', pg_temp.ctx_jsonb('r') -> '__is_enabled', 'is_confirmed', pg_temp.ctx_jsonb('r') -> '__is_confirmed'
        , 'remaining', pg_temp.ctx_jsonb('r') -> '__recovery_codes_remaining')
    , jsonb_build_object('id', pg_temp.ctx_bigint('user_mfa_id'), 'type', 'totp', 'is_enabled', true, 'is_confirmed', true
        , 'remaining', 10)
    , 'status row: user_mfa_id, totp, enabled, confirmed, 10 recovery codes');

select pg_temp.expect_true(pg_temp.ctx_jsonb('r') ->> '__enrolled_at' is not null and pg_temp.ctx_jsonb('r') ->> '__confirmed_at' is not null
    , 'enrolled_at and confirmed_at returned');

-- ============================================================================
-- Denials
-- ============================================================================
select pg_temp.expect_raises('select * from auth.get_mfa_status({mfa_nobody}, ''test-corr-mfa-04x'', {mfa_user})'
    , '32001', 'caller without mfa.get_mfa_status cannot read MFA status');

-- MFA status is global user data: mfa.get_mfa_status in tenant 1, or your own (B-09, v2.27)
select pg_temp.expect_raises('select * from auth.get_mfa_status({mfa_admin_b}, ''test-corr-mfa-04y'', {mfa_user}, {mfa_b})'
    , '32001', 'tenant-B admin cannot read the MFA status of a user');

select pg_temp.expect_count('select from auth.get_mfa_status({mfa_user}, ''test-corr-mfa-04z'', {mfa_user})'
    , 1, 'a user reads its own MFA status without the permission');
