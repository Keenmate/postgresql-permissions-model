-- ============================================================================
-- SETUP: tenants A and B, a group admin in each, a reader without group rights,
-- a target user, an assignable test permission and a provider with group mapping.
-- No call in this suite runs as user 1.
--
-- context keys:
--   a, b          tenant ids
--   perm          full code of the assignable test permission
--   prov          provider code (allows group mapping)
--   admin         holds every group / assign permission used here in A, plus {perm}
--   admin_b       the same permissions (and {perm}) in B only
--   reader        holds only groups.get_members in A (no create/update/delete/assign)
--   target        plain user added to and removed from the group
--   group_id      group created by admin in A (001)
--   mapping_id    mapping created by admin on group_id (001)
--   del_group_id  second group in A, deleted in 001
--   sys_group     system group in A (can't be deleted)
--   r             last returned value (an id in 001, the assignment row as jsonb in 002)
--   group_assignment_id  assignment of {perm} to group_id (002)
-- ============================================================================
do $$
declare
    __a     int  := pg_temp.new_tenant('a');
    __b     int  := pg_temp.new_tenant('b');
    __perm  text := pg_temp.new_permission('perm');
    __perms text[] := array['groups.create_group', 'groups.update_group', 'groups.delete_group'
        , 'groups.create_member', 'groups.delete_member', 'groups.create_mapping', 'groups.delete_mapping'
        , 'groups.get_permissions', 'permissions.assign_permission', 'permissions.unassign_permission', __perm];
begin
    perform pg_temp.new_provider('prov');
    perform pg_temp.new_admin('admin', __a, __perms);
    perform pg_temp.new_admin('admin_b', __b, __perms);
    perform pg_temp.new_admin('reader', __a, array['groups.get_members']);
    perform pg_temp.new_user('target');
    perform pg_temp.ctx_set('sys_group', (select g.__user_group_id
        from unsecure.create_user_group('fixture', 1, 'fixture', 'GC System Group', _is_system := true, _tenant_id := __a) g));
end $$;
