-- ============================================================================
-- SETUP
--   tenants a, b; admin: users.read_users in a; member of group g in a, g holds
--   perm set 'readers' (users.read_users); owner: tenant owner of b; perm: a new
--   permission granted directly to direct in b; provider aad
--
-- context keys: a, b, admin, admin_ps, member, g, readers, owner, direct, perm, aad
-- ============================================================================
do $$
declare
    __a int := pg_temp.new_tenant('a');
    __b int := pg_temp.new_tenant('b');
    __g int;
begin
    perform pg_temp.new_admin('admin', __a, array['users.read_users']);

    __g := pg_temp.new_group('g', __a);
    perform pg_temp.new_perm_set('readers', __a, array['users.read_users']);
    perform pg_temp.grant_group(__g, __a, 'readers');
    perform pg_temp.add_member(__g, pg_temp.new_user('member'), __a);

    perform pg_temp.make_owner(pg_temp.new_user('owner'), __b);

    perform pg_temp.grant_user(pg_temp.new_user('direct'), __b, null, pg_temp.new_permission('perm'));

    perform pg_temp.new_provider('aad');
end $$;
