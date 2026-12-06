-- ============================================================================
-- SETUP: tenants A and B, a group admin in each, a reader and a locker without
-- groups.update_group, a provider with group mapping, a member user and three
-- internal groups in A. No call in this suite runs as user 1.
--
-- context keys:
--   a, b          tenant ids
--   prov          provider code (allows group mapping)
--   admin         groups.create_group / update_group / lock_group / create_mapping / create_member in A
--   admin_b       the same permissions in B only
--   reader        only groups.get_members in A
--   locker        only groups.lock_group in A
--   member        plain user used as a group member
--   group1        internal group in A: type switching and round trip (001)
--   group2        internal group in A: enable / disable (002)
--   group3        internal group in A: lock / unlock (002)
--   ext_mem       internal group in A with a manual member, set external (001)
--   int_group     hybrid group in A (manual + external member, mapping), set internal (001)
--   int_mapping   the mapping on int_group
--   ext_group     group made by create_external_user_group (001)
--   role_group    group made by create_external_user_group with a mapped role (001)
--   before        value captured before a call
--   r             last returned row as jsonb (002)
-- ============================================================================
do $$
declare
    __a int := pg_temp.new_tenant('a');
    __b int := pg_temp.new_tenant('b');
    __perms text[] := array['groups.create_group', 'groups.update_group', 'groups.lock_group'
        , 'groups.create_mapping', 'groups.create_member'];
begin
    perform pg_temp.new_provider('prov');
    perform pg_temp.new_admin('admin', __a, __perms);
    perform pg_temp.new_admin('admin_b', __b, __perms);
    perform pg_temp.new_admin('reader', __a, array['groups.get_members']);
    perform pg_temp.new_admin('locker', __a, array['groups.lock_group']);
    perform pg_temp.new_user('member');

    perform pg_temp.new_group('group1', __a);
    perform pg_temp.new_group('group2', __a);
    perform pg_temp.new_group('group3', __a);
    perform pg_temp.new_group('ext_mem', __a);
    perform pg_temp.new_group('int_group', __a);
end $$;
