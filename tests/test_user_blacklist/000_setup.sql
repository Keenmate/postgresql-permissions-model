-- ============================================================================
-- SETUP: providers and the callers
--
-- context keys:
--   b           tenant B
--   aad         provider code fx_aad; other: second provider code fx_other
--   admin       tenant-1 admin: users.manage_blacklist, users.search_blacklist
--   admin_b     tenant-B admin with the same permissions in tenant B only
--   registrar   tenant-1 admin: users.register_user (register_user, ensure_user_info)
--   nobody      user without any permission
-- ============================================================================
do $$
declare
    __b int := pg_temp.new_tenant('b');
begin
    perform pg_temp.new_provider('aad');
    perform pg_temp.new_provider('other');

    perform pg_temp.new_admin('admin', 1, array['users.manage_blacklist', 'users.search_blacklist']);
    perform pg_temp.new_admin('admin_b', __b, array['users.manage_blacklist', 'users.search_blacklist']);
    perform pg_temp.new_admin('registrar', 1, array['users.register_user']);
    perform pg_temp.new_user('nobody');end $$;
