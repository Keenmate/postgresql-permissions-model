-- ============================================================================
-- auth.create_blacklist_user needs users.manage_blacklist in tenant 1
-- ============================================================================
select pg_temp.expect_raises('select * from auth.create_blacklist_user(''t'', {nobody}, ''bl-n'', _username := ''denied@test.com'')'
    , '32001', 'a user without permission cannot blacklist');

select pg_temp.expect_raises('select * from auth.create_blacklist_user(''t'', {admin_b}, ''bl-b'', _username := ''denied@test.com'', _tenant_id := {b})'
    , '32001', 'tenant-B admin cannot blacklist');

select pg_temp.expect_false(auth.is_blacklisted(_username := 'denied@test.com'), 'nothing blacklisted by the denied calls');

select pg_temp.expect_raises('select * from auth.create_blacklist_user(''t'', {admin}, ''bl-sys'', _username := ''svc_registrator'')'
    , '33002', 'a system user cannot be blacklisted');

-- ============================================================================
-- username entry
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('bl_username',
        (select b.__blacklist_id
         from auth.create_blacklist_user('test_bl', pg_temp.ctx_bigint('admin'), 'bl-create'
             , _username := ' Blacklisted_User@test.com ', _reason := 'manual', _notes := 'Test blacklist entry') b));
end $$;

select pg_temp.expect_eq(
    (select jsonb_build_object('username', bl.username, 'reason', bl.reason, 'notes', bl.notes, 'provider', bl.provider_code)
     from auth.user_blacklist bl where bl.blacklist_id = pg_temp.ctx_bigint('bl_username'))
    , '{"username": "blacklisted_user@test.com", "reason": "manual", "notes": "Test blacklist entry", "provider": null}'::jsonb
    , 'username entry stored trimmed and lowercased');

-- ============================================================================
-- provider identity (uid) entry
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('bl_provider_uid',
        (select b.__blacklist_id
         from auth.create_blacklist_user('test_bl', pg_temp.ctx_bigint('admin'), 'bl-create'
             , _provider_code := 'fx_aad', _provider_uid := 'blacklisted-aad-uid-001'
             , _reason := 'policy_violation', _notes := 'Violated access policy') b));
end $$;

select pg_temp.expect_eq(
    (select jsonb_build_object('provider', bl.provider_code, 'uid', bl.provider_uid, 'oid', bl.provider_oid, 'reason', bl.reason)
     from auth.user_blacklist bl where bl.blacklist_id = pg_temp.ctx_bigint('bl_provider_uid'))
    , '{"provider": "fx_aad", "uid": "blacklisted-aad-uid-001", "oid": null, "reason": "policy_violation"}'::jsonb
    , 'provider uid entry stored');

-- ============================================================================
-- provider oid entry
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('bl_provider_oid',
        (select b.__blacklist_id
         from auth.create_blacklist_user('test_bl', pg_temp.ctx_bigint('admin'), 'bl-create'
             , _provider_code := 'fx_aad', _provider_oid := 'blacklisted-oid-001', _reason := 'security_incident') b));
end $$;

select pg_temp.expect_eq(
    (select jsonb_build_object('provider', bl.provider_code, 'uid', bl.provider_uid, 'oid', bl.provider_oid, 'reason', bl.reason)
     from auth.user_blacklist bl where bl.blacklist_id = pg_temp.ctx_bigint('bl_provider_oid'))
    , '{"provider": "fx_aad", "uid": null, "oid": "blacklisted-oid-001", "reason": "security_incident"}'::jsonb
    , 'provider oid entry stored');

-- ============================================================================
-- auth.is_blacklisted
-- ============================================================================
select pg_temp.expect_true(auth.is_blacklisted(_username := 'blacklisted_user@test.com'), 'username is blacklisted');

select pg_temp.expect_true(auth.is_blacklisted(_provider_code := 'fx_aad', _provider_uid := 'blacklisted-aad-uid-001')
    , 'provider uid is blacklisted');

select pg_temp.expect_false(auth.is_blacklisted(_provider_code := 'fx_other', _provider_uid := 'blacklisted-aad-uid-001')
    , 'the same uid at another provider is not blacklisted');

select pg_temp.expect_true(auth.is_blacklisted(_provider_oid := 'blacklisted-oid-001'), 'provider oid is blacklisted');

-- an oid entry matches whatever provider is passed (the oid is compared alone, unlike the uid)
select pg_temp.expect_true(auth.is_blacklisted(_provider_code := 'fx_other', _provider_oid := 'blacklisted-oid-001')
    , 'a blacklisted oid matches at another provider too');

select pg_temp.expect_false(auth.is_blacklisted(_username := 'not_blacklisted@test.com'), 'non-blacklisted username returns false');
