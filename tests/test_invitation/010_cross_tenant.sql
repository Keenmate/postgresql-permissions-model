-- ============================================================================
-- Tenant B's admin holds every invitation permission, but in B only: it can't
-- read, create, accept, reject, revoke or template tenant A's invitations,
-- neither by calling as tenant A (32001) nor by passing A's ids as tenant B
-- (not found: 39001 invitation, 39006 template)
-- ============================================================================

-- admin_b's own invitation in B
do $$
begin
    perform pg_temp.ctx_set('b_inv',
        (select ci.__invitation_id
         from auth.create_invitation('svc_app', pg_temp.ctx_bigint('admin_b'), 'inv-corr-b-1', pg_temp.ctx_int('b'), 'b_invite@test.com') ci));
end $$;

select pg_temp.expect_eq(
    (select string_agg(i.__tenant_id || ':' || i.__target_email || ':' || i.__status_code, ', ')
     from auth.get_invitations('svc_app', pg_temp.ctx_bigint('admin_b'), 'inv-corr-b-2', pg_temp.ctx_int('b')) i)
    , pg_temp.ctx_get('b') || ':b_invite@test.com:pending', 'admin_b lists only tenant B''s invitation, none of A''s');

-- calling as tenant A: no permission there
select pg_temp.expect_raises('select * from auth.get_invitations(''svc_app'', {admin_b}, ''inv-corr-x'', {a})'
    , '32001', 'admin_b cannot list tenant A''s invitations');

select pg_temp.expect_raises('select * from auth.get_invitations(''svc_app'', {admin_b}, ''inv-corr-x'', {b}, _target_tenant_id := {a})'
    , '34002', 'admin_b cannot target tenant A from tenant B (cross-tenant only from tenant 1)');

select pg_temp.expect_raises('select * from auth.create_invitation(''svc_app'', {admin_b}, ''inv-corr-x'', {a}, ''x@test.com'')'
    , '32001', 'admin_b cannot create an invitation in tenant A');

select pg_temp.expect_raises('select * from auth.create_invitation_from_template(''svc_app'', {admin_b}, ''inv-corr-x'', {a}, ''sms_group_invite'', ''+420000000002'')'
    , '32001', 'admin_b cannot use tenant A''s template as tenant A');

select pg_temp.expect_raises('select * from auth.create_invitation_template(''svc_app'', {admin_b}, ''inv-corr-x'', {a}, ''x_tmpl'', ''X'')'
    , '32001', 'admin_b cannot create a template in tenant A');

select pg_temp.expect_raises('select * from auth.get_invitation_actions(''svc_app'', {admin_b}, ''inv-corr-x'', {inv_1}, _tenant_id := {a})'
    , '32001', 'admin_b cannot read tenant A''s invitation actions as tenant A');

select pg_temp.expect_raises('select * from auth.accept_invitation(''svc_app'', {admin_b}, ''inv-corr-x'', ''{sms_inv_uuid}''::uuid, {victim}, _tenant_id := {a})'
    , '32001', 'admin_b cannot accept tenant A''s invitation as tenant A');

select pg_temp.expect_raises('select auth.revoke_invitation(''svc_app'', {admin_b}, ''inv-corr-x'', {sms_inv}, _tenant_id := {a})'
    , '32001', 'admin_b cannot revoke tenant A''s invitation as tenant A');

-- passing tenant A's ids as tenant B: not found
select pg_temp.expect_raises('select * from auth.get_invitation_actions(''svc_app'', {admin_b}, ''inv-corr-x'', {inv_1}, _tenant_id := {b})'
    , '39001', 'admin_b cannot read tenant A''s invitation actions by id (not found)');

select pg_temp.expect_raises('select * from auth.accept_invitation(''svc_app'', {admin_b}, ''inv-corr-x'', ''{sms_inv_uuid}''::uuid, {victim}, _tenant_id := {b})'
    , '39001', 'admin_b cannot accept tenant A''s invitation by uuid (not found)');

select pg_temp.expect_raises('select * from auth.reject_invitation(''svc_app'', {admin_b}, ''inv-corr-x'', ''{sms_inv_uuid}''::uuid, _tenant_id := {b})'
    , '39001', 'admin_b cannot reject tenant A''s invitation by uuid (not found)');

select pg_temp.expect_raises('select auth.revoke_invitation(''svc_app'', {admin_b}, ''inv-corr-x'', {sms_inv}, _tenant_id := {b})'
    , '39001', 'admin_b cannot revoke tenant A''s invitation by id (not found)');

select pg_temp.expect_raises('select * from auth.create_invitation_from_template(''svc_app'', {admin_b}, ''inv-corr-x'', {b}, ''sms_group_invite'', ''+420000000003'')'
    , '39006', 'admin_b cannot use tenant A''s template code in tenant B (not found)');

select pg_temp.expect_raises('select auth.update_invitation_template(''svc_app'', {admin_b}, ''inv-corr-x'', {tmpl}, _title := ''Hijacked'', _tenant_id := {b})'
    , '39006', 'admin_b cannot update tenant A''s template by id (not found)');

select pg_temp.expect_raises('select auth.delete_invitation_template(''svc_app'', {admin_b}, ''inv-corr-x'', {tmpl}, _tenant_id := {b})'
    , '39006', 'admin_b cannot delete tenant A''s template by id (not found)');

-- nothing of tenant A changed
select pg_temp.expect_eq(
    (select i.status_code || ':' || coalesce(i.target_user_id::text, '-') from auth.invitation i
     where i.invitation_id = pg_temp.ctx_bigint('sms_inv'))
    , 'pending:-', 'tenant A''s sms invitation still pending, no target user');

select pg_temp.expect_eq(
    (select t.title || ':' || t.is_active::text from auth.invitation_template t where t.template_id = pg_temp.ctx_int('tmpl'))
    , 'SMS Group Invitation:true', 'tenant A''s template unchanged and still there');

-- ============================================================================
-- backlog B-30: an invitation in tenant B can put the invitee into a tenant-A
-- group. validate_invitation_permissions_held (069_update_permissions_v2-22.sql:215) only checks what the
-- group grants, and execute_database_action's add_group_member (072_update_permissions_v2-25.sql:1240) never
-- checks the group's tenant. A group that grants nothing passes D-19.
-- ============================================================================
do $$
begin
    begin
        perform pg_temp.ctx_set('x_inv_uuid',
            (select ci.__uuid
             from auth.create_invitation('svc_app', pg_temp.ctx_bigint('admin_b'), 'inv-corr-b30-1', pg_temp.ctx_int('b'), 'victim@test.com'
                 , _actions := format('[{"action_type_code": "add_group_member", "phase_code": "on_accept", "sequence": 0
                                        , "payload": {"user_group_id": %s}}]', pg_temp.ctx_int('group'))::jsonb) ci));

        perform auth.accept_invitation('svc_app', pg_temp.ctx_bigint('admin_b'), 'inv-corr-b30-2'
            , pg_temp.ctx_get('x_inv_uuid')::uuid, pg_temp.ctx_bigint('victim'), _tenant_id := pg_temp.ctx_int('b'));
    exception
        when others then
            null;  -- the fixed code may refuse the invitation; the check below holds either way
    end;
end $$;

select pg_temp.known_issue('B-30', $q$
    select pg_temp.expect_false(exists(select 1 from auth.user_group_member
                                       where user_group_id = pg_temp.ctx_int('group') and user_id = pg_temp.ctx_bigint('victim'))
        , 'a tenant-B invitation does not add the invitee to a tenant-A group')
$q$, 'tenant-B invitation with add_group_member for a tenant-A group');
