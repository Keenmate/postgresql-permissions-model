-- ============================================================================
-- SETUP: tenant A (where the invitations live) and tenant B, callers holding
-- exactly the invitation permissions they need, a group in A, users to invite
-- and a custom backend action type
--
--   inviter  - tenant A: create / accept / reject / revoke / get invitations,
--              manage templates, plus what A's Tenant Members group grants
--              (add_tenant_user hands it out, D-19)
--   reader   - tenant A: invitations.get_invitations only
--   nobody   - tenant A: an unrelated permission only
--   lister   - tenant 1: invitations.get_all_invitations
--   admin_b  - tenant B: every invitation permission, in B only
--
-- context keys: a, b, group, group_b, inviter, reader, nobody, lister, admin_b,
--               target, opt_user, cond_new, victim, inv_1, inv_1_uuid,
--               inv_1_on_create (001), sms_* (002), req_*, opt_inv (003),
--               rej_* (004), cond_inv, cond_new_inv (005), tmpl, tmpl_inv,
--               tmpl_on_create (006), rev_inv, exp_uuid, dbl_uuid (007),
--               e2e_*, new_user (009), b_inv*, x_* (010)
-- ============================================================================
do $$
declare
    __a int := pg_temp.new_tenant('a');
    __b int := pg_temp.new_tenant('b');
    __members_perms text[];
begin
    perform pg_temp.new_group('group', __a);
    perform pg_temp.new_group('group_b', __b);

    -- what A's Tenant Members group grants (add_tenant_user puts the invitee there)
    select unsecure.get_user_group_permission_codes(ug.user_group_id)
    from auth.user_group ug
    where ug.tenant_id = __a
      and ug.code = 'tenant_members'
    into __members_perms;

    perform pg_temp.new_admin('inviter', __a, array [
        'invitations.create_invitation', 'invitations.accept_invitation', 'invitations.reject_invitation',
        'invitations.revoke_invitation', 'invitations.get_invitations', 'invitations.manage_templates'
        ] || coalesce(__members_perms, array []::text[]));

    perform pg_temp.new_admin('reader', __a, array ['invitations.get_invitations']);
    perform pg_temp.new_admin('nobody', __a, array ['users.read_users']);
    perform pg_temp.new_admin('lister', 1, array ['invitations.get_all_invitations']);

    perform pg_temp.new_admin('admin_b', __b, array [
        'invitations.create_invitation', 'invitations.accept_invitation', 'invitations.reject_invitation',
        'invitations.revoke_invitation', 'invitations.get_invitations', 'invitations.manage_templates']);

    -- invitees: target (001/005), opt_user (003, never in the group before), cond_new (005), victim (010)
    perform pg_temp.new_user('target', 'inv_target@test.com');
    perform pg_temp.new_user('opt_user');
    perform pg_temp.new_user('cond_new');
    perform pg_temp.new_user('victim');

    -- custom action type: send_sms_invite
    insert into const.invitation_action_type (code, executor_code, payload_schema, source)
    values ('send_sms_invite', 'backend', '{
        "fields": {
            "mobile_phone":    {"type": "string",  "required": true,  "source": "invitation.target_email"},
            "invitation_uuid": {"type": "string",  "required": true,  "source": "invitation.uuid"},
            "message":         {"type": "string",  "required": false, "source": "invitation.message"},
            "tenant_id":       {"type": "integer", "required": true,  "source": "invitation.tenant_id"}
        }
    }'::jsonb, 'test');
end $$;
