-- ============================================================================
-- Re-enrolling while still unconfirmed replaces the pending record
-- ============================================================================
do $$
declare
    __r record;
begin
    select r.__user_mfa_id, r.__recovery_codes[1] as code
    from auth.enroll_mfa('test', pg_temp.ctx_bigint('mfa_admin'), 'test-corr-mfa-02a', pg_temp.ctx_bigint('mfa_user'), 'totp', 'new_encrypted_secret') r
    into __r;
    perform pg_temp.ctx_set('user_mfa_id', __r.__user_mfa_id);
    perform pg_temp.ctx_set('recovery_code', __r.code);
end $$;

select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('id', um.user_mfa_id, 'secret', um.secret_encrypted))
     from auth.user_mfa um where um.user_id = pg_temp.ctx_bigint('mfa_user') and um.mfa_type_code = 'totp')
    , jsonb_build_array(jsonb_build_object('id', pg_temp.ctx_bigint('user_mfa_id'), 'secret', 'new_encrypted_secret'))
    , 'Re-enrollment replaced the pending record (one row, the new id and secret)');

select pg_temp.expect_false(pg_temp.ctx_bigint('user_mfa_id') = (pg_temp.ctx_jsonb('enroll') ->> '__user_mfa_id')::bigint
    , 'the replacing record has a new user_mfa_id');

-- ============================================================================
-- Confirm: denied without mfa.confirm_mfa_enrollment in tenant 1
-- ============================================================================
select pg_temp.expect_raises('select auth.confirm_mfa_enrollment(''t'', {mfa_nobody}, ''test-corr-mfa-02x'', {mfa_user}, ''totp'', true)'
    , '32001', 'caller without mfa.confirm_mfa_enrollment cannot confirm');

select pg_temp.expect_raises('select auth.confirm_mfa_enrollment(''t'', {mfa_admin_b}, ''test-corr-mfa-02y'', {mfa_user}, ''totp'', true, null, {mfa_b})'
    , '32001', 'tenant-B admin cannot confirm (global user state, tenant 1 only)');

select pg_temp.expect_eq(
    (select um.is_confirmed from auth.user_mfa um where um.user_mfa_id = pg_temp.ctx_bigint('user_mfa_id'))
    , false, 'denied confirmations left the enrollment pending');

-- ============================================================================
-- Re-enrolling after confirmation fails with 38001
-- ============================================================================
do $$
begin
    perform auth.confirm_mfa_enrollment('test', pg_temp.ctx_bigint('mfa_admin'), 'test-corr-mfa-02b', pg_temp.ctx_bigint('mfa_user'), 'totp', true);
end $$;

select pg_temp.expect_raises('select auth.enroll_mfa(''test'', {mfa_admin}, ''test-corr-mfa-02b2'', {mfa_user}, ''totp'', ''another_secret'')'
    , '38001', 'Re-enrollment of confirmed MFA blocked');
