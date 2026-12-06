-- ============================================================================
-- SETUP: tenant B and the callers (nobody calls as user 1)
--   sys_admin - tenant 1: tenants.create_tenant, delete_tenant, purge_tenant, get_all_tenants
--   deleter   - tenant 1: tenants.delete_tenant only (no purge)
--   admin_b   - tenant B: tenants.delete_tenant (may soft-delete B only)
--   plain     - a user without permissions
--
-- context keys: b, sys_admin, deleter, admin_b, plain (and <key>_ps for the admins)
-- ============================================================================
do $$
declare
    __b int := pg_temp.new_tenant('b');
begin
    perform pg_temp.new_admin('sys_admin', 1, array ['tenants.create_tenant', 'tenants.delete_tenant', 'tenants.purge_tenant'
        , 'tenants.get_all_tenants']);
    perform pg_temp.new_admin('deleter', 1, array ['tenants.delete_tenant']);
    perform pg_temp.new_admin('admin_b', __b, array ['tenants.delete_tenant']);
    perform pg_temp.new_user('plain');
end $$;
