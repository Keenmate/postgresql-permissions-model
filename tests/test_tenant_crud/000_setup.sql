-- ============================================================================
-- SETUP: tenants A and B, a member-to-be and the callers (nobody calls as user 1)
--   sys_admin   - tenant 1: tenants.create_tenant, read_all_tenants, delete_tenant
--   code_admin  - tenants.update_tenant in tenant 1 and in A (a code change needs both)
--   admin_a     - tenant A: update_tenant, get_users, get_groups, groups.create_group,
--                 groups.create_member (it holds tenant_member's permissions, so D-19
--                 lets it add to Tenant Members)
--   owner_admin - tenant A: A's tenant_owner set (D-19: appointing a tenant owner
--                 needs the whole set)
--   admin_b     - tenant B: B's tenant_owner set plus tenants.create_tenant, nothing in A
--   plain       - tenant A: groups.get_groups only
--
-- context keys: a, b, target, sys_admin, code_admin, admin_a, owner_admin, admin_b, plain
--   (and <key>_ps for each caller's perm set)
-- ============================================================================
do $$
declare
    __a int := pg_temp.new_tenant('a');
    __b int := pg_temp.new_tenant('b');
begin
    perform pg_temp.new_user('target');
    perform pg_temp.new_admin('sys_admin', 1, array ['tenants.create_tenant', 'tenants.read_all_tenants', 'tenants.delete_tenant']);
    perform pg_temp.new_admin('code_admin', 1, array ['tenants.update_tenant']);
    perform pg_temp.grant_user(pg_temp.ctx_bigint('code_admin'), __a, null, 'tenants.update_tenant');
    perform pg_temp.new_admin('admin_a', __a, array ['tenants.update_tenant', 'tenants.get_users', 'tenants.get_groups'
        , 'groups.create_group', 'groups.create_member']);
    perform pg_temp.new_admin('owner_admin', __a, unsecure.get_grant_permission_codes('tenant_owner', null, __a));
    perform pg_temp.new_admin('admin_b', __b, unsecure.get_grant_permission_codes('tenant_owner', null, __b)
        || array ['tenants.create_tenant']);
    perform pg_temp.new_admin('plain', __a, array ['groups.get_groups']);
end $$;
