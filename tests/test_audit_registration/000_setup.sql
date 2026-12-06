-- ============================================================================
-- SETUP
--   two external providers (idp_a, idp_b)
--   jane    : SSO-only user created by an idp_a login, username = her UPN
--   other   : SSO user on idp_b, owns identity 'uid-b-other'
--   plain   : user with no permissions
--   admin   : full_admin perm set (NOT user 1 - user 1 bypasses every check)
--   registrator: the seeded svc_registrator service user (users.register_user)
--
-- context keys: registrator, jane, other, plain, admin
-- ============================================================================
do $$
declare
    __registrator bigint := (select user_id from auth.user_info where username = 'svc_registrator');
    __id          bigint;
begin
    if __registrator is null then
        raise exception 'SETUP FAIL: seeded svc_registrator user not found';
    end if;
    perform pg_temp.ctx_set('registrator', __registrator);

    insert into auth.provider (created_by, updated_by, code, is_active)
    values ('audit01', 'audit01', 'audit01_idp_a', true)
         , ('audit01', 'audit01', 'audit01_idp_b', true);

    select u.__user_id
    from auth.ensure_user_from_provider('audit01', __registrator, 'audit01-setup', 'audit01_idp_a'
        , 'uid-a-jane', 'oid-a-jane', 'Jane.Audit01@Corp.com', 'Jane Doe', 'jane.audit01@corp.com') u
    into __id;
    perform pg_temp.ctx_set('jane', __id);

    select u.__user_id
    from auth.ensure_user_from_provider('audit01', __registrator, 'audit01-setup', 'audit01_idp_b'
        , 'uid-b-other', 'oid-b-other', 'other.audit01@corp.com', 'Other User', 'other.audit01@corp.com') u
    into __id;
    perform pg_temp.ctx_set('other', __id);

    insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name, email, can_login)
    values ('audit01', 'audit01', 'normal', 'audit01_plain', 'audit01_plain', 'Audit01 Plain', 'plain.audit01@test.com', true)
    returning user_id into __id;
    perform pg_temp.ctx_set('plain', __id);

    insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name, email, can_login)
    values ('audit01', 'audit01', 'normal', 'audit01_admin', 'audit01_admin', 'Audit01 Admin', 'admin.audit01@test.com', true)
    returning user_id into __id;
    perform pg_temp.ctx_set('admin', __id);

    perform unsecure.assign_permission_as_system(null::integer, __id, 'full_admin');
end $$;
