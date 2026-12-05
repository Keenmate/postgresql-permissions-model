-- ============================================================================
-- User in tenant 1 WITHOUT read_all_* permissions cannot use cross-tenant
-- Having tenant_id = 1 is necessary but not sufficient - you also need the permission
-- ============================================================================

-- setup: admin-tenant user with only regular read permissions in tenant 1, NOT read_all_*
-- context key: limited_admin
do $$
declare
    __limited_admin bigint;
begin
    insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name, email, is_active, can_login)
    values ('test_ct', 'test_ct', 'normal', 'ct_limited_admin', 'ct_limited_admin', 'CT Limited Admin', 'ct_limited@test.com', true, true)
    returning user_id into __limited_admin;

    insert into auth.permission_assignment (created_by, tenant_id, user_id, permission_id)
    select 'test_ct', 1, __limited_admin, p.permission_id
    from auth.permission p
    where p.full_code in ('users.read_users'::ltree, 'groups.get_group'::ltree, 'tenants.get_tenants'::ltree,
                          'tenants.read_tenants'::ltree, 'permissions.get_perm_sets'::ltree);

    perform unsecure.clear_permission_cache('test_ct', __limited_admin, null);
    perform pg_temp.ctx_set('limited_admin', __limited_admin);
end $$;

-- without target: _tenant_id = 1 checks read_all_users, which the user lacks
select pg_temp.expect_raises('select * from auth.search_users({limited_admin}, ''test_ct'', _tenant_id := 1)'
    , '32001', 'permission denied for user without read_all_users in tenant 1');

-- with _target_tenant_id: also denied (no read_all_*)
select pg_temp.expect_raises('select * from auth.search_users({limited_admin}, ''test_ct'', _tenant_id := 1, _target_tenant_id := {tenant2})'
    , '32001', 'permission denied for user without read_all_users targeting tenant 2');

-- search_user_groups without get_all_groups also denied
select pg_temp.expect_raises('select * from auth.search_user_groups({limited_admin}, ''test_ct'', _tenant_id := 1)'
    , '32001', 'permission denied for user without get_all_groups in tenant 1');
