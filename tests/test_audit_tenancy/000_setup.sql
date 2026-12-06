-- ============================================================================
-- SETUP
--   tenant B, tenant C : created the normal way (create_tenant copies tenant_admin)
--   admin_b  : tenant_admin perm set in B only
--   owner_b  : tenant-wide owner of B, no perm set
--   sysadmin : full_admin (tenant 1), NOT user 1
--
-- context keys: b_id, b_uuid, c_id, c_uuid, admin_b, owner_b, sysadmin
--   (004 adds d_id)
-- ============================================================================
do $$
declare
    __tenant_id int;
    __uuid      uuid;
    __user_id   bigint;
begin
    select t.__tenant_id, t.__uuid from auth.create_tenant('audit05', 1, 'audit05-setup', 'Audit05 Tenant B', 'audit05_b') t
    into __tenant_id, __uuid;
    perform pg_temp.ctx_set('b_id', __tenant_id);
    perform pg_temp.ctx_set('b_uuid', __uuid);

    select t.__tenant_id, t.__uuid from auth.create_tenant('audit05', 1, 'audit05-setup', 'Audit05 Tenant C', 'audit05_c') t
    into __tenant_id, __uuid;
    perform pg_temp.ctx_set('c_id', __tenant_id);
    perform pg_temp.ctx_set('c_uuid', __uuid);

    insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name, can_login)
    values ('audit05', 'audit05', 'normal', 'audit05_admin_b', 'audit05_admin_b', 'Audit05 Admin B', true)
    returning user_id into __user_id;
    perform unsecure.assign_permission_as_system(null::integer, __user_id, 'tenant_admin', null, pg_temp.ctx_int('b_id'));
    perform pg_temp.ctx_set('admin_b', __user_id);

    insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name, can_login)
    values ('audit05', 'audit05', 'normal', 'audit05_owner_b', 'audit05_owner_b', 'Audit05 Owner B', true)
    returning user_id into __user_id;
    insert into auth.owner (created_by, tenant_id, user_group_id, user_id)
    values ('audit05', pg_temp.ctx_int('b_id'), null, __user_id);
    perform pg_temp.ctx_set('owner_b', __user_id);

    insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name, can_login)
    values ('audit05', 'audit05', 'normal', 'audit05_sysadmin', 'audit05_sysadmin', 'Audit05 Sysadmin', true)
    returning user_id into __user_id;
    perform unsecure.assign_permission_as_system(null::integer, __user_id, 'full_admin');
    perform pg_temp.ctx_set('sysadmin', __user_id);
end $$;
