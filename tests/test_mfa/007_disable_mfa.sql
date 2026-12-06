-- ============================================================================
-- Disable MFA deletes the record
-- ============================================================================
do $$
begin
    perform auth.disable_mfa('test', 1, 'test-corr-mfa-07', pg_temp.ctx_bigint('mfa_user'), 'totp');
end $$;

select pg_temp.expect_false(exists(select from auth.user_mfa um
                                   where um.user_id = pg_temp.ctx_bigint('mfa_user') and um.mfa_type_code = 'totp')
    , 'MFA record deleted after disable');

select pg_temp.expect_true(exists(select from auth.user_event ue
                                  where ue.target_user_id = pg_temp.ctx_bigint('mfa_user')
                                    and ue.event_type_code = 'mfa_disabled')
    , 'mfa_disabled event logged');

select pg_temp.expect_count('select from auth.get_mfa_status(1, ''test-corr-mfa-07s'', {mfa_user})'
    , 0, 'get_mfa_status returns empty after disable');
