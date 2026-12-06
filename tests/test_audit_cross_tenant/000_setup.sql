-- ============================================================================
-- SETUP
--   tenant A, tenant B : created the normal way
--   admin_b  : perm set 'a02_admin' in B with every groups / api_keys /
--              invitations / mfa / tenants permission
--   owner_b  : tenant-wide owner of B, no perm set
--   tenant A : its tenant_admins group, an API key, an invitation, a template,
--              an MFA policy; B : a group of its own for the positive checks
--
-- context keys: a_id, b_id, admin_b_id, owner_b_id, member_id, ga_id, gb_id,
--   key_a_id, key_b_id, key_a_user_id, inv_a_id, inv_a_uuid, tmpl_a_id, tmpl_g_id,
--   mfa_a_id, mfa_count (MFA policies after setup)
-- ============================================================================
do $$
declare
    __a_id       int;
    __b_id       int;
    __id         bigint;
    __name       text;
    __ga_id      int;
    __ps_id      int;
    __inv_a_id   bigint;
    __inv_a_uuid uuid;
begin
    select t.__tenant_id from auth.create_tenant('audit02', 1, 'audit02-setup', 'Audit02 Tenant A', 'audit02_a') t into __a_id;
    select t.__tenant_id from auth.create_tenant('audit02', 1, 'audit02-setup', 'Audit02 Tenant B', 'audit02_b') t into __b_id;
    perform pg_temp.ctx_set('a_id', __a_id);
    perform pg_temp.ctx_set('b_id', __b_id);

    foreach __name in array array['admin_b', 'owner_b', 'member']
    loop
        insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name, can_login)
        values ('audit02', 'audit02', 'normal', 'audit02_' || __name, 'audit02_' || __name, 'Audit02 ' || initcap(replace(__name, '_b', ' B')), true)
        returning user_id into __id;
        perform pg_temp.ctx_set(__name || '_id', __id);
    end loop;

    insert into auth.perm_set (created_by, updated_by, tenant_id, code, is_system, is_assignable)
    values ('audit02', 'audit02', __b_id, 'a02_admin', false, true)
    returning perm_set_id into __ps_id;
    insert into auth.perm_set_perm (created_by, perm_set_id, permission_id)
    select 'audit02', __ps_id, p.permission_id
    from auth.permission p
    where subpath(p.full_code, 0, 1)::text in ('groups', 'api_keys', 'invitations', 'mfa', 'tenants');
    perform unsecure.assign_permission_as_system(null::integer, pg_temp.ctx_bigint('admin_b_id'), 'a02_admin', null, __b_id);

    insert into auth.owner (created_by, tenant_id, user_group_id, user_id)
    values ('audit02', __b_id, null, pg_temp.ctx_bigint('owner_b_id'));

    select user_group_id from auth.user_group where tenant_id = __a_id and code = 'tenant_admins' into __ga_id;
    perform pg_temp.ctx_set('ga_id', __ga_id);
    perform pg_temp.ctx_set('gb_id', (select user_group_id from auth.user_group where tenant_id = __b_id and code = 'tenant_members'));
    -- a manual member in A's group, so delete-member has something to remove
    insert into auth.user_group_member (created_by, user_group_id, user_id, member_type_code)
    values ('audit02', __ga_id, pg_temp.ctx_bigint('member_id'), 'manual');

    perform pg_temp.ctx_set('key_a_id', (select k.__api_key_id from auth.create_api_key('audit02', 1, 'audit02-setup', 'A02 key A', null, null, null, _tenant_id := __a_id) k));
    perform pg_temp.ctx_set('key_b_id', (select k.__api_key_id from auth.create_api_key('audit02', 1, 'audit02-setup', 'A02 key B', null, null, null, _tenant_id := __b_id) k));

    select i.__invitation_id, i.__uuid from auth.create_invitation('audit02', 1, 'audit02-setup', __a_id, 'audit02_target@example.com') i into __inv_a_id, __inv_a_uuid;
    perform pg_temp.ctx_set('inv_a_id', __inv_a_id);
    perform pg_temp.ctx_set('inv_a_uuid', __inv_a_uuid);
    perform pg_temp.ctx_set('tmpl_a_id', (select t.__template_id from auth.create_invitation_template('audit02', 1, 'audit02-setup', __a_id, 'a02_tmpl_a', 'A02 template A') t));
    perform pg_temp.ctx_set('tmpl_g_id', (select t.__template_id from auth.create_invitation_template('audit02', 1, 'audit02-setup', null, 'a02_tmpl_global', 'A02 global template') t));

    perform pg_temp.ctx_set('mfa_a_id', (select p.__mfa_policy_id from auth.create_mfa_policy('audit02', 1, 'audit02-setup', __a_id, null, null, true) p));

    -- the technical user of A's key, and how many MFA policies exist before the attacks
    perform pg_temp.ctx_set('key_a_user_id', (select ui.user_id
                                              from auth.api_key ak
                                                       inner join auth.user_info ui on ui.code = auth.generate_api_key_username(ak.api_key)
                                              where ak.api_key_id = pg_temp.ctx_int('key_a_id')));
    perform pg_temp.ctx_set('mfa_count', (select count(*) from auth.mfa_policy));
end $$;
