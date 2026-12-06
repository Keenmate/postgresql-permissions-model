-- ============================================================================
-- SETUP: permission checks in tenant A, user deletion, permission resolution
--   perm_a, perm_b  - fixture permissions (codes fx_perm_a, fx_perm_b)
--   user1           - perm_a directly (perm set pchk_set) and perm_b through group pchk_group, in tenant A
--   user2           - no permissions
--   deleter         - users.delete_user_info in tenant 1 (global user state)
--   deleter_a       - users.delete_user_info in tenant A only
--   resolver        - authentication.get_users_groups_and_permissions in tenant A
--   resolver_b      - the same in tenant B
--   delete_user, delete_bl_user - deleted without / with blacklist
--
-- context keys: a, b, perm_a, perm_b, pchk_set, pchk_group, user1, user2, deleter, deleter_a,
--   resolver, resolver_b, delete_user, delete_bl_user
-- ============================================================================
do $$
declare
    __a      int  := pg_temp.new_tenant('a');
    __b      int  := pg_temp.new_tenant('b');
    __perm_a text := pg_temp.new_permission('perm_a');
    __perm_b text := pg_temp.new_permission('perm_b');
    __group  int  := pg_temp.new_group('pchk_group', __a);
    __user1  bigint := pg_temp.new_user('user1');
begin
    perform pg_temp.new_perm_set('pchk_set', __a, array[__perm_a]);
    perform pg_temp.grant_user(__user1, __a, 'pchk_set');
    perform pg_temp.grant_group(__group, __a, null, __perm_b);
    perform pg_temp.add_member(__group, __user1, __a);

    perform pg_temp.new_user('user2');
    perform pg_temp.new_admin('deleter', 1, array['users.delete_user_info']);
    perform pg_temp.new_admin('deleter_a', __a, array['users.delete_user_info']);
    perform pg_temp.new_admin('resolver', __a, array['authentication.get_users_groups_and_permissions']);
    perform pg_temp.new_admin('resolver_b', __b, array['authentication.get_users_groups_and_permissions']);
    perform pg_temp.new_user('delete_user');
    perform pg_temp.new_user('delete_bl_user');
end $$;
