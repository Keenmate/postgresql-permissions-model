-- ============================================================================
-- register_user with the username of an existing SSO-only user must fail with
-- 33007 and must not attach an email identity to that user.
-- (Before v2.4 the existing user was returned and the attacker's password hash
-- became a login to the victim's account.)
-- ============================================================================
do $$
begin
    perform pg_temp.assert_raises(pg_temp.fill('select auth.register_user(''audit01'', {registrator}, ''audit01-t1'', ''jane.audit01@corp.com'', ''ATTACKER_HASH'', ''Mallory'')')
        , '33007', 'register_user with the exact username');
    perform pg_temp.assert_raises(pg_temp.fill('select auth.register_user(''audit01'', {registrator}, ''audit01-t1'', ''  JANE.Audit01@corp.COM '', ''ATTACKER_HASH'', ''Mallory'')')
        , '33007', 'register_user with a case/space variant');

    perform pg_temp.expect_eq(
        jsonb_build_object(
            'victim_identities', (select count(*) from auth.user_identity where user_id = pg_temp.ctx_bigint('jane')),
            'email_identity', exists(select from auth.user_identity where provider_code = 'email' and uid = 'jane.audit01@corp.com'))
        , '{"victim_identities": 1, "email_identity": false}'::jsonb
        , '33007 for exact and case/space variants, victim untouched');
end $$;

-- ============================================================================
-- regression: registering a genuinely new address still works and creates a
-- new user with an unverified email identity
-- ============================================================================
do $$
declare
    __new_id   bigint;
    __username text;
begin
    select r.__user_id, r.__username
    from auth.register_user('audit01', pg_temp.ctx_bigint('registrator'), 'audit01-t2', 'New.Audit01@Corp.com', 'NEW_HASH', 'New User') r
    into __new_id, __username;

    perform pg_temp.expect_eq(
        jsonb_build_object(
            'new_user', __new_id is not null and __new_id <> pg_temp.ctx_bigint('jane'),
            'username', __username,
            'is_verified', (select is_verified from auth.user_identity
                            where user_id = __new_id and provider_code = 'email' and uid = 'new.audit01@corp.com'))
        , '{"new_user": true, "username": "new.audit01@corp.com", "is_verified": false}'::jsonb
        , 'new user with unverified email identity');
end $$;
