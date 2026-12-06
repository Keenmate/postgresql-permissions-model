-- ============================================================================
-- SETUP: tenants A and B, callers with explicit perm sets, a target user
--   perm_admin - permissions.create_permission in tenant 1 (permissions are global)
--   admin      - perm set and assignment permissions + users.get_permissions in
--                tenant A, and holds ps_perm / ind_perm there (D-19)
--   admin_b    - the same in tenant B, plus permissions.create_permission in B only
--   nobody     - no permissions anywhere
--   target     - receives the assignments
--   ps_perm, ind_perm - assignable permissions (fixture codes fx_ps_perm, fx_ind_perm)
--   upd_set, asg_set, copy_src - perm sets in tenant A (code = key)
--
-- context keys: a, b, perm_admin, admin, admin_b, nobody, target, ps_perm, ind_perm,
--   upd_set, asg_set, copy_src
--   (files add: root_perm_id, root_perm_code, child_perm_code, perm_set_id, perm_set_code,
--    upd_result, ps_assignment_id, ind_assignment_id, copy_null_id, copy_custom_id)
-- ============================================================================
do $$
declare
    __a        int  := pg_temp.new_tenant('a');
    __b        int  := pg_temp.new_tenant('b');
    __ps_perm  text := pg_temp.new_permission('ps_perm');
    __ind_perm text := pg_temp.new_permission('ind_perm');
    __admin_permissions text[] := array['permissions.create_permission_set', 'permissions.update_permission_set'
        , 'permissions.assign_permission', 'permissions.unassign_permission', 'users.get_permissions'];
begin
    perform pg_temp.new_admin('perm_admin', 1, array['permissions.create_permission']);
    perform pg_temp.new_admin('admin', __a, __admin_permissions || array[__ps_perm, __ind_perm]);
    perform pg_temp.new_admin('admin_b', __b, __admin_permissions || array['permissions.create_permission', __ps_perm, __ind_perm]);
    perform pg_temp.new_user('nobody');
    perform pg_temp.new_user('target');

    perform pg_temp.new_perm_set('upd_set', __a, array[__ps_perm]);
    perform pg_temp.new_perm_set('asg_set', __a, array[__ps_perm]);
    perform pg_temp.new_perm_set('copy_src', __a, array[__ps_perm, __ind_perm]);
end $$;
