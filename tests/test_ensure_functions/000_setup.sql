-- ============================================================================
-- SETUP: a provider that allows group mapping and the callers
--
-- The ensure_* calls run as 'ensurer', a tenant-1 admin holding exactly the
-- create/delete permissions they check. ensure_perm_sets also needs the caller
-- to hold every permission it puts into a set (D-19); the files grant those
-- to the ensurer once the permissions exist.
--
-- context keys:
--   b          tenant B
--   prov       provider code fx_prov (allows group mapping)
--   ensurer    tenant-1 admin: permissions.create/delete_permission, permissions.create/delete_permission_set,
--              groups.create/delete_group, groups.create/delete_mapping, invitations.manage_templates
--   admin_b    tenant-B admin with the same permissions in tenant B only
--   holder     plain user, holds the doomed permission in 005
--   nobody     user without any permission
--   mapped_group, fs_map_group, other_map_group, doomed_group   (set in 004 / 007 / 008) group ids
--   doomed_perm, fs_doom_set (005), doomed_tmpl, tmpl_* (009 / 010)
-- ============================================================================
do $$
declare
    __b int := pg_temp.new_tenant('b');
    __perms text[] := array['permissions.create_permission', 'permissions.delete_permission'
        , 'permissions.create_permission_set', 'permissions.delete_permission_set'
        , 'groups.create_group', 'groups.delete_group', 'groups.create_mapping', 'groups.delete_mapping'
        , 'invitations.manage_templates'];
begin
    perform pg_temp.new_provider('prov');
    perform pg_temp.new_admin('ensurer', 1, __perms);
    perform pg_temp.new_admin('admin_b', __b, __perms);
    perform pg_temp.new_user('holder');
    perform pg_temp.new_user('nobody');end $$;
