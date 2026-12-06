-- ============================================================================
-- SETUP: two users holding users.read_users in tenant A with a filled permission
--        cache, and the callers
--
-- context keys:
--   a, b           tenants A and B
--   disable_user   user to be disabled (users.read_users in A, cache filled)
--   lock_user      user to be locked (users.read_users in A, cache filled)
--   useradmin      tenant-1 admin: users.disable_user, enable_user, lock_user, unlock_user
--   admin_b        tenant-B admin with the same permissions in tenant B only
--   nobody         user without any permission
-- ============================================================================
do $$
declare
    __a int := pg_temp.new_tenant('a');
    __b int := pg_temp.new_tenant('b');
    __disable_user bigint := pg_temp.new_user('disable_user');
    __lock_user bigint := pg_temp.new_user('lock_user');
begin
    perform pg_temp.grant_user(__disable_user, __a, null, 'users.read_users');
    perform pg_temp.grant_user(__lock_user, __a, null, 'users.read_users');

    -- fill the cache (a cached session)
    perform unsecure.recalculate_user_permissions('test', __disable_user, __a);
    perform unsecure.recalculate_user_permissions('test', __lock_user, __a);

    perform pg_temp.new_admin('useradmin', 1, array['users.disable_user', 'users.enable_user', 'users.lock_user', 'users.unlock_user']);
    perform pg_temp.new_admin('admin_b', __b, array['users.disable_user', 'users.enable_user', 'users.lock_user', 'users.unlock_user']);
    perform pg_temp.new_user('nobody');end $$;
