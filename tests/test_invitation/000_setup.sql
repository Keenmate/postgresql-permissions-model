-- ============================================================================
-- SETUP: inviter (system_admin, a test user, not user 1), target user, group,
-- second tenant, custom action type
--
-- context keys: inviter, target, group, tenant_2, inv_1, inv_1_uuid, inv_1_on_create,
--               new_user (001), sms_* (002), req_*, opt_inv (003), rej_* (004),
--               cond_inv (005), tmpl, tmpl_inv, tmpl_on_create (006), rev_inv,
--               exp_uuid, dbl_uuid (007), e2e_* (009)
-- ============================================================================
do $$
declare
    __inviter_id bigint;
    __target_id  bigint;
    __group_id   integer;
    __tenant_id_2 integer;
begin
    -- inviter (admin-like, has every permission)
    insert into auth.user_info (created_by, updated_by, display_name, code, username, original_username, email, can_login)
    values ('test_inv', 'test_inv', 'Inv Inviter', 'inv_inviter', 'inv_inviter@test.com', 'inv_inviter@test.com', 'inv_inviter@test.com', true)
    returning user_id into __inviter_id;

    perform unsecure.assign_permission_as_system(null::integer, __inviter_id, 'system_admin');

    -- target (the one being invited, simulates someone who already registered)
    insert into auth.user_info (created_by, updated_by, display_name, code, username, original_username, email, can_login)
    values ('test_inv', 'test_inv', 'Inv Target', 'inv_target', 'inv_target@test.com', 'inv_target@test.com', 'inv_target@test.com', true)
    returning user_id into __target_id;

    insert into auth.user_group (created_by, updated_by, tenant_id, title, code, is_active, is_assignable)
    values ('test_inv', 'test_inv', 1, 'Inv Test Group ABC', 'inv_test_group_abc', true, true)
    returning user_group_id into __group_id;

    insert into auth.tenant (created_by, updated_by, title, code)
    values ('test_inv', 'test_inv', 'Inv Test Tenant 2', 'inv_test_tenant_2')
    returning tenant_id into __tenant_id_2;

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

    perform pg_temp.ctx_set('inviter', __inviter_id);
    perform pg_temp.ctx_set('target', __target_id);
    perform pg_temp.ctx_set('group', __group_id);
    perform pg_temp.ctx_set('tenant_2', __tenant_id_2);
end $$;
