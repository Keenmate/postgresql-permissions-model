-- ============================================================================
-- SETUP: tenants 2 and 3 (tenant 1 exists), 3 users, a group and a perm set per tenant
--   admin - read_all_* permissions in tenants 1, 2 and 3
--   user2 - regular read_* permissions in tenant 2
--   user3 - regular read_* permissions in tenant 3
--   users belong to their tenants through these permission assignments (v2.17)
--
-- context keys: tenant2, tenant3, admin, user2, user3, group_t1, group_t2, group_t3
-- ============================================================================
do $$
declare
    __tenant2 int;
    __tenant3 int;
    __admin   bigint;
    __user2   bigint;
    __user3   bigint;
    __group   int;
begin
    insert into auth.tenant (created_by, updated_by, title, code, is_removable, is_assignable)
    values ('test_ct', 'test_ct', 'Cross-Tenant Test Tenant 2', 'ct_tenant_2', true, true)
    returning tenant_id into __tenant2;

    insert into auth.tenant (created_by, updated_by, title, code, is_removable, is_assignable)
    values ('test_ct', 'test_ct', 'Cross-Tenant Test Tenant 3', 'ct_tenant_3', true, true)
    returning tenant_id into __tenant3;

    perform pg_temp.ctx_set('tenant2', __tenant2);
    perform pg_temp.ctx_set('tenant3', __tenant3);

    insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name, email, is_active, can_login)
    values ('test_ct', 'test_ct', 'normal', 'ct_admin_user', 'ct_admin_user', 'CT Admin User', 'ct_admin@test.com', true, true)
    returning user_id into __admin;

    insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name, email, is_active, can_login)
    values ('test_ct', 'test_ct', 'normal', 'ct_regular_user2', 'ct_regular_user2', 'CT Regular User 2', 'ct_user2@test.com', true, true)
    returning user_id into __user2;

    insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name, email, is_active, can_login)
    values ('test_ct', 'test_ct', 'normal', 'ct_regular_user3', 'ct_regular_user3', 'CT Regular User 3', 'ct_user3@test.com', true, true)
    returning user_id into __user3;

    perform pg_temp.ctx_set('admin', __admin);
    perform pg_temp.ctx_set('user2', __user2);
    perform pg_temp.ctx_set('user3', __user3);

    -- a group in each tenant (for search_user_groups)
    insert into auth.user_group (created_by, updated_by, tenant_id, title, code, is_assignable, is_active, is_external, is_system)
    values ('test_ct', 'test_ct', 1, 'CT Admin Group', 'ct_admin_group', true, true, false, false)
    returning user_group_id into __group;
    perform pg_temp.ctx_set('group_t1', __group);

    insert into auth.user_group (created_by, updated_by, tenant_id, title, code, is_assignable, is_active, is_external, is_system)
    values ('test_ct', 'test_ct', __tenant2, 'CT Tenant2 Group', 'ct_tenant2_group', true, true, false, false)
    returning user_group_id into __group;
    perform pg_temp.ctx_set('group_t2', __group);

    insert into auth.user_group (created_by, updated_by, tenant_id, title, code, is_assignable, is_active, is_external, is_system)
    values ('test_ct', 'test_ct', __tenant3, 'CT Tenant3 Group', 'ct_tenant3_group', true, true, false, false)
    returning user_group_id into __group;
    perform pg_temp.ctx_set('group_t3', __group);

    -- a perm set in each tenant (for get_perm_sets)
    insert into auth.perm_set (created_by, updated_by, tenant_id, code, is_assignable, is_system)
    values ('test_ct', 'test_ct', 1, 'ct_perm_set_t1', true, false),
           ('test_ct', 'test_ct', __tenant2, 'ct_perm_set_t2', true, false),
           ('test_ct', 'test_ct', __tenant3, 'ct_perm_set_t3', true, false);

    -- one known permission in each perm set (get_perm_sets uses an inner join on perm_set_perm)
    insert into auth.perm_set_perm (created_by, perm_set_id, permission_id)
    select 'test_ct', ps.perm_set_id, p.permission_id
    from auth.perm_set ps
             cross join auth.permission p
    where ps.code in ('ct_perm_set_t1', 'ct_perm_set_t2', 'ct_perm_set_t3')
      and p.full_code = 'users.read_users'::ltree;

    -- read_all_* for admin in ALL tenants (the permission is checked against _target_tenant_id)
    insert into auth.permission_assignment (created_by, tenant_id, user_id, permission_id)
    select 'test_ct', t.tid, __admin, p.permission_id
    from auth.permission p
             cross join (values (1), (__tenant2), (__tenant3)) as t(tid)
    where p.full_code in ('users.read_all_users'::ltree, 'groups.get_all_groups'::ltree, 'groups.get_all_mappings'::ltree,
                          'tenants.get_all_tenants'::ltree, 'tenants.read_all_tenants'::ltree,
                          'permissions.get_all_perm_sets'::ltree);

    -- regular read_* for user2 in tenant 2 and user3 in tenant 3
    insert into auth.permission_assignment (created_by, tenant_id, user_id, permission_id)
    select 'test_ct', u.tid, u.uid, p.permission_id
    from auth.permission p
             cross join (values (__tenant2, __user2), (__tenant3, __user3)) as u(tid, uid)
    where p.full_code in ('users.read_users'::ltree, 'groups.get_group'::ltree, 'groups.get_mapping'::ltree,
                          'tenants.get_tenants'::ltree, 'tenants.read_tenants'::ltree, 'permissions.get_perm_sets'::ltree);

    perform unsecure.clear_permission_cache('test_ct', __admin, null);
    perform unsecure.clear_permission_cache('test_ct', __user2, __tenant2);
    perform unsecure.clear_permission_cache('test_ct', __user3, __tenant3);
end $$;
