-- ============================================================================
-- SETUP: providers are global objects, so their permissions count in tenant 1
-- (v2.15, D-07). Nobody here is user 1.
--
-- context keys:
--   a           tenant holding the group for the mapping case
--   b           a second tenant
--   prov_admin  tenant 1: providers.create_provider, update_provider, delete_provider, get_users
--   prov_none   tenant 1: users.read_users only (no provider permission)
--   admin_b     tenant b: the same four providers.* permissions, but in b
--   mapper      tenant a: groups.create_mapping
--   group       group in tenant a
--   (later files) prov1, cap, user, identity, ensure_id
-- ============================================================================
do $$
declare
    __a int := pg_temp.new_tenant('a');
    __b int := pg_temp.new_tenant('b');
begin
    perform pg_temp.new_admin('prov_admin', 1, array['providers.create_provider', 'providers.update_provider'
        , 'providers.delete_provider', 'providers.get_users']);
    perform pg_temp.new_admin('prov_none', 1, array['users.read_users']);
    perform pg_temp.new_admin('admin_b', __b, array['providers.create_provider', 'providers.update_provider'
        , 'providers.delete_provider', 'providers.get_users']);
    perform pg_temp.new_admin('mapper', __a, array['groups.create_mapping']);
    perform pg_temp.new_group('group', __a);
end $$;
