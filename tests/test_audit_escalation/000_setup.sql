-- ============================================================================
-- SETUP
--   tenant ESC
--     perm set "Helpdesk": every management permission, users.read_users and the
--       whole journal node, none of tenant_admin's tenant permissions
--     perm set "Small":    users.read_users
--     perm set "Elevated": tenants.update_tenant
--     group "ESC Admins": tenant_admin perm set
--     group "ESC Small":  users.read_users
--   users
--     esc_helper  - Helpdesk in ESC
--     esc_owner   - tenant owner of ESC (owner row)
--     esc_gowner  - group owner of ESC Admins, nothing else
--     esc_target  - the user things are given to
--   provider esc_aad (group mapping)
--
-- context keys: esc, helper, owner, gowner, target, target2, ps_small, ps_elevated,
--   g_admins, g_small
-- ============================================================================
do $$
declare
    __esc  int;
    __id   bigint;
    __g    int;
    __ps   int;
    __name text;
begin
    insert into auth.provider (created_by, updated_by, code, is_active, allows_group_mapping, allows_group_sync)
    values ('esc', 'esc', 'esc_aad', true, true, false);

    select t.__tenant_id from auth.create_tenant('esc', 1, 'esc', 'ESC Tenant', 'esc_tenant') t into __esc;
    perform pg_temp.ctx_set('esc', __esc);

    foreach __name in array array['helper', 'owner', 'gowner', 'target', 'target2']
    loop
        insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name, email, can_login)
        values ('esc', 'esc', 'normal', 'esc_' || __name, 'esc_' || __name, 'ESC ' || __name, 'esc_' || __name || '@test.com', true)
        returning user_id into __id;
        perform pg_temp.ctx_set(__name, __id);
    end loop;

    perform unsecure.create_perm_set('esc', 1, 'esc', 'Helpdesk', _permissions := array[
        'permissions.assign_permission', 'permissions.unassign_permission',
        'permissions.create_permission_set', 'permissions.update_permission_set', 'permissions.delete_permission_set',
        'groups.create_member', 'groups.delete_member', 'groups.create_mapping', 'groups.delete_mapping',
        'rules.update_rule', 'api_keys.create_api_key', 'api_keys.update_permissions',
        'invitations.create_invitation', 'tenants.assign_owner', 'tenants.assign_group_owner',
        'users.read_users', 'journal'], _tenant_id := __esc);
    select p.perm_set_id from unsecure.create_perm_set('esc', 1, 'esc', 'Small', _permissions := array['users.read_users'], _tenant_id := __esc) p into __ps;
    perform pg_temp.ctx_set('ps_small', __ps);
    select p.perm_set_id from unsecure.create_perm_set('esc', 1, 'esc', 'Elevated', _permissions := array['tenants.update_tenant'], _tenant_id := __esc) p into __ps;
    perform pg_temp.ctx_set('ps_elevated', __ps);

    perform unsecure.assign_permission_as_system(null::integer, pg_temp.ctx_bigint('helper'), 'helpdesk', null, __esc);

    insert into auth.owner (created_by, tenant_id, user_id) values ('esc', __esc, pg_temp.ctx_bigint('owner'));

    select g.__user_group_id from unsecure.create_user_group('esc', 1, 'esc', 'ESC Admins', _tenant_id := __esc) g into __g;
    perform unsecure.assign_permission('esc', 1, 'esc', __g, null, 'tenant_admin', _tenant_id := __esc);
    perform pg_temp.ctx_set('g_admins', __g);
    insert into auth.owner (created_by, tenant_id, user_group_id, user_id) values ('esc', __esc, __g, pg_temp.ctx_bigint('gowner'));

    select g.__user_group_id from unsecure.create_user_group('esc', 1, 'esc', 'ESC Small', _tenant_id := __esc) g into __g;
    perform unsecure.assign_permission('esc', 1, 'esc', __g, null, null, 'users.read_users', _tenant_id := __esc);
    perform pg_temp.ctx_set('g_small', __g);
end $$;
