-- ============================================================================
-- the user links an email identity to their own account. No permission is
-- needed for a self-link; the email identity starts unverified.
-- ============================================================================
do $$
declare
    __linked_user bigint;
    __is_verified boolean;
    __login_id    bigint;
begin
    select l.__user_id, l.__is_verified
    from auth.create_user_identity_link('audit01', pg_temp.ctx_bigint('jane'), 'audit01-t5', pg_temp.ctx_bigint('jane')
        , 'email', ' Jane.Audit01@Corp.com ', null, 'JANE_HASH') l
    into __linked_user, __is_verified;

    -- the email login lookup is done by the authenticator service user
    select a.__user_id
    from auth.get_user_by_email_for_authentication(
        (select user_id from auth.user_info where username = 'svc_authenticator'), 'audit01-t5', 'jane.audit01@corp.com') a
    into __login_id;

    perform pg_temp.expect_eq(
        jsonb_build_object(
            'linked_user', __linked_user,
            'is_verified', __is_verified,
            'email_login', __login_id,
            'event', exists(select from auth.user_event e
                            where e.target_user_id = pg_temp.ctx_bigint('jane') and e.event_type_code = 'identity_linked'))
        , jsonb_build_object('linked_user', pg_temp.ctx_bigint('jane'), 'is_verified', false
            , 'email_login', pg_temp.ctx_bigint('jane'), 'event', true)
        , 'email identity linked, unverified, login resolves to jane, event logged');
end $$;

-- ============================================================================
-- linking to someone else's account needs users.create_user_identity_link
-- ============================================================================
do $$
begin
    perform pg_temp.assert_raises(pg_temp.fill('select auth.create_user_identity_link(''audit01'', {plain}, ''audit01-t6'', {jane}, ''audit01_idp_b'', ''uid-b-jane'', ''oid-b-jane'')')
        , '32001', 'plain user links an identity to jane');

    perform pg_temp.expect_eq(
        (select l.__user_id
         from auth.create_user_identity_link('audit01', pg_temp.ctx_bigint('admin'), 'audit01-t6', pg_temp.ctx_bigint('jane')
             , 'audit01_idp_b', 'uid-b-jane', 'oid-b-jane') l)
        , pg_temp.ctx_bigint('jane')
        , 'plain 32001, admin linked idp_b identity');
end $$;

-- ============================================================================
-- an identity owned by another user cannot be linked (33007), by uid or oid
-- ============================================================================
do $$
begin
    perform pg_temp.assert_raises(pg_temp.fill('select auth.create_user_identity_link(''audit01'', {jane}, ''audit01-t7'', {jane}, ''audit01_idp_b'', ''uid-b-other'', null)')
        , '33007', 'same uid');
    perform pg_temp.expect_raises('select auth.create_user_identity_link(''audit01'', {jane}, ''audit01-t7'', {jane}, ''audit01_idp_b'', ''uid-b-something-else'', ''oid-b-other'')'
        , '33007', '33007 for uid and oid collisions');
end $$;

-- ============================================================================
-- unknown, disabled, locked and service-user targets are rejected
-- ============================================================================
do $$
begin
    perform pg_temp.assert_raises(pg_temp.fill('select auth.create_user_identity_link(''audit01'', {admin}, ''audit01-t8'', -42, ''audit01_idp_b'', ''uid-b-ghost'', null)')
        , '33001', 'unknown target');

    update auth.user_info set is_active = false where user_id = pg_temp.ctx_bigint('plain');
    perform pg_temp.assert_raises(pg_temp.fill('select auth.create_user_identity_link(''audit01'', {admin}, ''audit01-t8'', {plain}, ''audit01_idp_b'', ''uid-b-plain'', null)')
        , '33003', 'disabled target');

    update auth.user_info set is_active = true, is_locked = true where user_id = pg_temp.ctx_bigint('plain');
    perform pg_temp.assert_raises(pg_temp.fill('select auth.create_user_identity_link(''audit01'', {admin}, ''audit01-t8'', {plain}, ''audit01_idp_b'', ''uid-b-plain'', null)')
        , '33004', 'locked target');

    perform pg_temp.expect_raises('select auth.create_user_identity_link(''audit01'', {admin}, ''audit01-t8'', {registrator}, ''audit01_idp_b'', ''uid-b-svc'', null)'
        , '33005', 'unknown 33001, disabled 33003, locked 33004, service user 33005');
end $$;
