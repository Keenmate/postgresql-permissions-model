-- ============================================================================
-- SETUP: admin user with system_admin (create_tenant, search_tenants) and a
--   second user for tenant membership / ownership; most other calls run as user 1
--
-- context keys: admin, target
-- ============================================================================
do $$
declare
    __admin_id  bigint;
    __target_id bigint;
begin
    insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name, email, can_login)
    values ('tenant_test', 'tenant_test', 'normal', 'tenant_test_admin', 'tenant_test_admin', 'Tenant Test Admin', 'tenant_test_admin@test.com', true)
    returning user_id into __admin_id;

    perform unsecure.assign_permission_as_system(null::integer, __admin_id, 'system_admin');

    insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name, email, can_login)
    values ('tenant_test', 'tenant_test', 'normal', 'tenant_test_member', 'tenant_test_member', 'Tenant Test Member', 'tenant_test_member@test.com', true)
    returning user_id into __target_id;

    perform pg_temp.ctx_set('admin', __admin_id);
    perform pg_temp.ctx_set('target', __target_id);
end $$;
