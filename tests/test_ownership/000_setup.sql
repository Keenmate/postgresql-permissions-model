-- ============================================================================
-- SETUP: tenants A and B, a group in A, the owner-to-be and three callers
--   own_admin - tenant A: everything in A's tenant_owner perm set (it holds
--               tenants.assign_owner / assign_group_owner; D-19 makes appointing
--               a tenant owner require the whole tenant_owner set)
--   admin_b   - tenant B: the same set in B, nothing in A
--   plain     - tenant A: tenants.get_users only (no owner permissions)
--
-- context keys: a, b, g, user_id, own_admin, own_admin_ps, admin_b, admin_b_ps, plain, plain_ps
-- ============================================================================
do $$
declare
    __a int := pg_temp.new_tenant('a');
    __b int := pg_temp.new_tenant('b');
begin
    perform pg_temp.new_group('g', __a);
    perform pg_temp.new_user('user_id');
    perform pg_temp.new_admin('own_admin', __a, unsecure.get_grant_permission_codes('tenant_owner', null, __a));
    perform pg_temp.new_admin('admin_b', __b, unsecure.get_grant_permission_codes('tenant_owner', null, __b));
    perform pg_temp.new_admin('plain', __a, array ['tenants.get_users']);
end $$;
