-- ============================================================================
-- SETUP: tenants A and B; group 'group' in A that grants something (else its
-- members are no tenant members, v2.19); a group admin in each tenant, a reader
-- without group rights, tenant owners of A and B, an owner of 'group', and a
-- second group whose members may manage each other. No call runs as user 1
-- except the one case that tests the user-1 shortcut on purpose (006).
--
-- context keys:
--   a, b          tenant ids
--   group         group in A granting perm set group_ps (users.read_users)
--   group2        group in A with can_members_manage_others, member peer
--   group_ps      perm set granted by group
--   admin         groups.create_member / delete_member / get_members, users.read_user_group_memberships,
--                 users.get_available_tenants and users.read_users (D-19: what group grants) in A
--   admin_b       the same permissions in B only
--   reader        only users.read_users in A
--   sys           users.get_available_tenants in tenant 1 (global user data, D-20)
--   owner         tenant owner of A (no perm set of its own)
--   owner_b       tenant owner of B
--   gowner        owner of group (not of the tenant)
--   peer          member of group2
--   target        plain user added to and removed from group
--   extra         plain user added by the tenant owner / group owner (006)
--   member        member id returned by create_user_group_member (001)
--   count_before  member count before the delete (003)
-- ============================================================================
do $$
declare
    __a     int := pg_temp.new_tenant('a');
    __b     int := pg_temp.new_tenant('b');
    __group int := pg_temp.new_group('group', __a);
    __group2 int := pg_temp.new_group('group2', __a);
    __perms text[] := array['groups.create_member', 'groups.delete_member', 'groups.get_members'
        , 'users.read_user_group_memberships', 'users.get_available_tenants', 'users.read_users'];
begin
    perform pg_temp.new_perm_set('group_ps', __a, array['users.read_users']);
    perform pg_temp.grant_group(__group, __a, 'group_ps');

    update auth.user_group set can_members_manage_others = true, updated_by = 'test_agmt' where user_group_id = __group2;
    perform pg_temp.add_member(__group2, pg_temp.new_user('peer'), __a);

    perform pg_temp.new_admin('admin', __a, __perms);
    perform pg_temp.new_admin('admin_b', __b, __perms);
    perform pg_temp.new_admin('reader', __a, array['users.read_users']);
    perform pg_temp.new_admin('sys', 1, array['users.get_available_tenants']);
    perform pg_temp.make_owner(pg_temp.new_user('owner'), __a);
    perform pg_temp.make_owner(pg_temp.new_user('owner_b'), __b);
    perform pg_temp.make_owner(pg_temp.new_user('gowner'), __a, __group);
    perform pg_temp.new_user('target');
    perform pg_temp.new_user('extra');
end $$;
