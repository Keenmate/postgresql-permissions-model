-- ============================================================================
-- SETUP
--   tenant T, tenant U : created the normal way (T with an owner)
--   in T, one user per way of belonging:
--     d03_admin    perm set d03_admin assigned directly (tenants/users/invitations)
--     d03_member   member of T's Tenant Members group
--     d03_direct   tenant_member perm set assigned directly, no group
--     d03_owner    tenant owner, nothing else
--     d03_res      a resource grant only
--     d03_role     a resource role only
--   not members of T:
--     d03_denied   a resource deny only
--     d03_inactive member of a disabled group of T only
--     d03_picker   member of an active group of T that grants nothing (a picker list)
--     d03_outsider member of U's Tenant Members group
--     d03_invitee  nothing yet (joins T by invitation in 003)
--   d03_sysadmin   full_admin in tenant 1
--
-- context keys: t, u, t_uuid, and one per user without the d03_ prefix (admin, member, ...)
-- ============================================================================
do $$
declare
    __t       int;
    __u       int;
    __ps_id   int;
    __off_g   int;
    __pick_g  int;
    __name    text;
    __id      bigint;
begin
    foreach __name in array array['admin', 'member', 'direct', 'owner', 'res', 'role', 'denied', 'inactive',
                                  'outsider', 'invitee', 'sysadmin', 'picker']
    loop
        insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name, email, can_login)
        values ('d03', 'd03', 'normal', 'd03_' || __name, 'd03_' || __name, 'D03 ' || __name, 'd03_' || __name || '@test.com', true)
        returning user_id into __id;
        perform pg_temp.ctx_set(__name, __id);
    end loop;

    select t.__tenant_id
    from auth.create_tenant('d03', 1, 'd03', 'D03 Tenant T', 'd03_t', _tenant_owner_id := pg_temp.ctx_bigint('owner')) t
    into __t;
    select t.__tenant_id from auth.create_tenant('d03', 1, 'd03', 'D03 Tenant U', 'd03_u') t into __u;
    perform pg_temp.ctx_set('t', __t);
    perform pg_temp.ctx_set('u', __u);
    perform pg_temp.ctx_set('t_uuid', (select uuid::text from auth.tenant where tenant_id = __t));

    -- admin of T
    insert into auth.perm_set (created_by, updated_by, tenant_id, code, is_system, is_assignable)
    values ('d03', 'd03', __t, 'd03_admin', false, true)
    returning perm_set_id into __ps_id;
    insert into auth.perm_set_perm (created_by, perm_set_id, permission_id)
    select 'd03', __ps_id, p.permission_id
    from auth.permission p
    where subpath(p.full_code, 0, 1)::text in ('tenants', 'users', 'invitations');
    perform unsecure.assign_permission_as_system(null::integer, pg_temp.ctx_bigint('admin'), 'd03_admin', null, __t);

    -- sysadmin in tenant 1
    perform unsecure.assign_permission_as_system(null::integer, pg_temp.ctx_bigint('sysadmin'), 'full_admin', null, 1);

    -- group member, direct grant
    insert into auth.user_group_member (created_by, user_group_id, user_id, member_type_code)
    select 'd03', ug.user_group_id, pg_temp.ctx_bigint('member'), 'manual'
    from auth.user_group ug where ug.tenant_id = __t and ug.code = 'tenant_members';
    perform unsecure.assign_permission_as_system(null::integer, pg_temp.ctx_bigint('direct'), 'tenant_member', null, __t);

    -- resource grant, resource role, resource deny
    insert into const.resource_type (code, source, path, key_schema) values ('d03_doc', 'd03', 'd03_doc', '{"doc": "int"}');
    insert into const.resource_type_flag (resource_type_code, access_flag_code) values ('d03_doc', 'read');
    perform unsecure.ensure_resource_access_partition('d03_doc');
    insert into const.resource_role (code, resource_type, is_active, source) values ('d03_reader', 'd03_doc', true, 'd03');
    insert into const.resource_role_flag (resource_role_code, access_flag_code) values ('d03_reader', 'read');

    insert into auth.resource_access (created_by, updated_by, tenant_id, resource_type, root_type, resource_id, resource_path, user_id, user_group_id, access_flag, is_deny) values
        ('d03', 'd03', __t, 'd03_doc', 'd03_doc', '{"doc":1}', null, pg_temp.ctx_bigint('res'),    null, 'read', false),
        ('d03', 'd03', __t, 'd03_doc', 'd03_doc', '{"doc":1}', null, pg_temp.ctx_bigint('denied'), null, 'read', true);
    insert into auth.resource_role_assignment (created_by, updated_by, tenant_id, resource_type, root_type, resource_id, resource_path, user_id, user_group_id, role_code) values
        ('d03', 'd03', __t, 'd03_doc', 'd03_doc', '{"doc":2}', null, pg_temp.ctx_bigint('role'), null, 'd03_reader');

    -- member of a disabled group of T only
    insert into auth.user_group (created_by, updated_by, tenant_id, title, code, is_assignable, is_active, is_external, is_system)
    values ('d03', 'd03', __t, 'D03 Off', 'd03_off', true, false, false, false)
    returning user_group_id into __off_g;
    insert into auth.user_group_member (created_by, user_group_id, user_id, member_type_code)
    values ('d03', __off_g, pg_temp.ctx_bigint('inactive'), 'manual');

    -- member of a group of T that grants nothing (list of candidates)
    insert into auth.user_group (created_by, updated_by, tenant_id, title, code, is_assignable, is_active, is_external, is_system)
    values ('d03', 'd03', __t, 'D03 Picker', 'd03_picker', true, true, false, false)
    returning user_group_id into __pick_g;
    insert into auth.user_group_member (created_by, user_group_id, user_id, member_type_code)
    values ('d03', __pick_g, pg_temp.ctx_bigint('picker'), 'manual');

    -- member of U only
    insert into auth.user_group_member (created_by, user_group_id, user_id, member_type_code)
    select 'd03', ug.user_group_id, pg_temp.ctx_bigint('outsider'), 'manual'
    from auth.user_group ug where ug.tenant_id = __u and ug.code = 'tenant_members';
end $$;
