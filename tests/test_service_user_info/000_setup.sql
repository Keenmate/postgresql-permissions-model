-- ============================================================================
-- SETUP: the callers
--
-- context keys:
--   b          tenant B
--   svcadmin   tenant-1 admin: users.create_service_user
--   admin_b    tenant-B admin: users.create_service_user in tenant B only
--   nobody     user without any permission
-- ============================================================================
do $$
declare
    __b int := pg_temp.new_tenant('b');
begin
    perform pg_temp.new_admin('svcadmin', 1, array['users.create_service_user']);
    perform pg_temp.new_admin('admin_b', __b, array['users.create_service_user']);
    perform pg_temp.new_user('nobody');end $$;
