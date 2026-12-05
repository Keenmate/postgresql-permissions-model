-- ============================================================================
-- SETUP (all in tenant B, one test permission 'audit04_perm')
--   u_group  : manual member of group G, G holds the permission
--   u_direct : permission assigned directly
--   u_mapped : identity on provider audit04_idp with claim 'audit04-grp', mapped
--              to group GM which holds the permission (membership is created by
--              the first permission check)
--   owner_b  : tenant-wide owner of B, no permissions
--
-- context keys: b_id, perm, g_id, gm_id, u_group, u_direct, u_mapped, owner_b
-- ============================================================================
do $$
declare
    __b_id  int;
    __perm  text;
    __g_id  int;
    __gm_id int;
    __id    bigint;
begin
    select t.__tenant_id from auth.create_tenant('audit04', 1, 'audit04-setup', 'Audit04 Tenant B', 'audit04_b') t
    into __b_id;

    select p.full_code::text from unsecure.create_permission_as_system('Audit04 perm', '', true) p into __perm;

    insert into auth.user_group (created_by, updated_by, tenant_id, title, code, is_assignable, is_active, is_external, is_system)
    values ('audit04', 'audit04', __b_id, 'Audit04 G', 'audit04_g', true, true, false, false)
    returning user_group_id into __g_id;
    insert into auth.user_group (created_by, updated_by, tenant_id, title, code, is_assignable, is_active, is_external, is_system)
    values ('audit04', 'audit04', __b_id, 'Audit04 GM', 'audit04_gm', true, true, true, false)
    returning user_group_id into __gm_id;

    perform unsecure.assign_permission_as_system(__g_id, null, null, __perm, __b_id);
    perform unsecure.assign_permission_as_system(__gm_id, null, null, __perm, __b_id);

    insert into auth.provider (created_by, updated_by, code, is_active, allows_group_mapping)
    values ('audit04', 'audit04', 'audit04_idp', true, true);
    insert into auth.user_group_mapping (created_by, user_group_id, provider_code, mapped_object_id, mapped_object_name)
    values ('audit04', __gm_id, 'audit04_idp', 'audit04-grp', 'Audit04 group');

    insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name, can_login)
    values ('audit04', 'audit04', 'normal', 'audit04_u_group', 'audit04_u_group', 'U group', true)
    returning user_id into __id;
    insert into auth.user_group_member (created_by, user_group_id, user_id, member_type_code)
    values ('audit04', __g_id, __id, 'manual');
    perform pg_temp.ctx_set('u_group', __id);

    insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name, can_login)
    values ('audit04', 'audit04', 'normal', 'audit04_u_direct', 'audit04_u_direct', 'U direct', true)
    returning user_id into __id;
    perform unsecure.assign_permission_as_system(null::integer, __id, null, __perm, __b_id);
    perform pg_temp.ctx_set('u_direct', __id);

    insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name, can_login, last_used_provider_code)
    values ('audit04', 'audit04', 'normal', 'audit04_u_mapped', 'audit04_u_mapped', 'U mapped', true, 'audit04_idp')
    returning user_id into __id;
    insert into auth.user_identity (created_by, updated_by, provider_code, user_id, uid, provider_oid, is_active, provider_groups)
    values ('audit04', 'audit04', 'audit04_idp', __id, 'uid-audit04-mapped', 'oid-audit04-mapped', true, array ['audit04-grp']);
    perform pg_temp.ctx_set('u_mapped', __id);

    insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name, can_login)
    values ('audit04', 'audit04', 'normal', 'audit04_owner_b', 'audit04_owner_b', 'Owner B', true)
    returning user_id into __id;
    insert into auth.owner (created_by, tenant_id, user_group_id, user_id) values ('audit04', __b_id, null, __id);
    perform pg_temp.ctx_set('owner_b', __id);

    perform pg_temp.ctx_set('b_id', __b_id);
    perform pg_temp.ctx_set('perm', __perm);
    perform pg_temp.ctx_set('g_id', __g_id);
    perform pg_temp.ctx_set('gm_id', __gm_id);
end $$;

-- silent check of the context user _who in tenant B; the owner is checked on a permission
-- of the tenant_owner perm set (owners hold that set, not arbitrary permissions - v2.12)
create or replace function pg_temp.can(_who text) returns boolean
    language sql
as $$
select auth.has_permission(pg_temp.ctx_bigint(_who), 'audit04',
                           case when _who = 'owner_b' then 'groups.create_group' else pg_temp.ctx_get('perm') end,
                           pg_temp.ctx_int('b_id'), false);
$$;

-- the four paths at once, for the all-grant / all-deny cases
create or replace function pg_temp.can_all() returns text
    language sql
as $$
select format('group %s, direct %s, mapped %s, owner %s',
              pg_temp.can('u_group')::text, pg_temp.can('u_direct')::text, pg_temp.can('u_mapped')::text, pg_temp.can('owner_b')::text);
$$;
