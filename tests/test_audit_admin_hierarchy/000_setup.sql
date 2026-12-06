-- ============================================================================
-- SETUP
--   tenant ah_abc (Tenant Admins / Tenant Members from the default template)
--   ABC perm set "AH Reader" (users.read_users), group "AH Readers" (AH Reader)
--   users
--     ah_owner - owner row in ABC
--     ah_admin - tenant_admin in ABC
--     ah_padmin - tenant_admin + AH Perms (permissions.assign/unassign/update) in ABC
--     ah_user, ah_user2 - nothing
--     ah_full  - full_admin in tenant 1
--   provider fx_aad (allows group mapping)
--
-- context keys: abc, owner, admin, padmin, user, user2, full, g_readers, g_admins,
--   g_members, ps_admin, aad
-- ============================================================================
do $$
declare
    __id   bigint;
    __t    int;
    __g    int;
    __name text;
begin
    select t.__tenant_id from auth.create_tenant('ah', 1, 'ah', 'AH ABC', 'ah_abc') t into __t;
    perform pg_temp.ctx_set('abc', __t);

    foreach __name in array array['owner', 'admin', 'padmin', 'user', 'user2', 'full']
    loop
        insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name, email, can_login)
        values ('ah', 'ah', 'normal', 'ah_' || __name, 'ah_' || __name, 'AH ' || __name, 'ah_' || __name || '@test.com', true)
        returning user_id into __id;
        perform pg_temp.ctx_set(__name, __id);
    end loop;

    insert into auth.owner (created_by, tenant_id, user_group_id, user_id)
    values ('ah', __t, null, pg_temp.ctx_bigint('owner'));
    perform unsecure.assign_permission_as_system(null::integer, pg_temp.ctx_bigint('admin'), 'tenant_admin', null, __t);
    perform unsecure.assign_permission_as_system(null::integer, pg_temp.ctx_bigint('full'), 'full_admin', null, 1);

    perform unsecure.create_perm_set('ah', 1, 'ah', 'AH Perms', _permissions := array['permissions.assign_permission'
        , 'permissions.unassign_permission', 'permissions.update_permission_set'], _tenant_id := __t);
    perform unsecure.assign_permission_as_system(null::integer, pg_temp.ctx_bigint('padmin'), 'tenant_admin', null, __t);
    perform unsecure.assign_permission_as_system(null::integer, pg_temp.ctx_bigint('padmin'), 'ah_perms', null, __t);
    perform unsecure.create_perm_set('ah', 1, 'ah', 'AH Reader', _permissions := array['users.read_users'], _tenant_id := __t);
    select g.__user_group_id from unsecure.create_user_group('ah', 1, 'ah', 'AH Readers', _tenant_id := __t) g into __g;
    perform pg_temp.ctx_set('g_readers', __g);
    perform unsecure.assign_permission('ah', 1, 'ah', __g, null, 'ah_reader', _tenant_id := __t);

    perform pg_temp.ctx_set('g_admins', (select ug.user_group_id from auth.user_group ug where ug.tenant_id = __t and ug.code = 'tenant_admins'));
    perform pg_temp.ctx_set('g_members', (select ug.user_group_id from auth.user_group ug where ug.tenant_id = __t and ug.code = 'tenant_members'));
    perform pg_temp.ctx_set('ps_admin', (select ps.perm_set_id from auth.perm_set ps where ps.tenant_id = __t and ps.code = 'tenant_admin'));
    perform pg_temp.new_provider('aad');
end $$;
