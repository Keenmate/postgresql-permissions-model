-- ============================================================================
-- Reset MFA - returns 10 new codes, stored as hashes, event logged
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('old_hashes', (select to_jsonb(um.recovery_codes) from auth.user_mfa um
                                           where um.user_id = pg_temp.ctx_bigint('user1') and um.mfa_type_code = 'totp'));
    perform pg_temp.ctx_set('r', (select to_jsonb(r) from auth.reset_mfa('test', 1, 'test-corr-mfapol-01', pg_temp.ctx_bigint('user1'), 'totp') r));
    perform pg_temp.ctx_set('new_hashes', (select to_jsonb(um.recovery_codes) from auth.user_mfa um
                                           where um.user_id = pg_temp.ctx_bigint('user1') and um.mfa_type_code = 'totp'));
end $$;

select pg_temp.expect_true(pg_temp.ctx_jsonb('r') ->> '__user_mfa_id' is not null, 'reset_mfa returned user_mfa_id');

select pg_temp.expect_eq(jsonb_array_length(pg_temp.ctx_jsonb('r') -> '__recovery_codes'), 10, '10 new recovery codes returned');

select pg_temp.expect_true(pg_temp.ctx_jsonb('new_hashes') ->> 0 <> pg_temp.ctx_jsonb('r') -> '__recovery_codes' ->> 0
    , 'New recovery codes stored as hashes (not plaintext)');

select pg_temp.expect_true(pg_temp.ctx_jsonb('old_hashes') ->> 0 <> pg_temp.ctx_jsonb('new_hashes') ->> 0
    , 'Old recovery codes replaced with new ones');

select pg_temp.expect_true(exists(select from auth.user_event ue
                                  where ue.target_user_id = pg_temp.ctx_bigint('user1')
                                    and ue.event_type_code = 'mfa_recovery_reset')
    , 'mfa_recovery_reset event logged');
