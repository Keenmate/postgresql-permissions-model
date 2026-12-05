-- ============================================================================
-- A tenant owner holds the tenant_owner perm set of their tenant: run-own-
-- tenant permissions, cached and visible; nothing global, nothing elsewhere.
-- ============================================================================
select pg_temp.expect_true(exists(select from auth.perm_set where tenant_id = pg_temp.ctx_int('a') and code = 'tenant_owner')
    , 'every tenant has a tenant_owner perm set (A)');
select pg_temp.expect_true(exists(select from auth.perm_set where tenant_id = pg_temp.ctx_int('b') and code = 'tenant_owner')
    , 'every tenant has a tenant_owner perm set (B)');

-- run-own-tenant permissions
select pg_temp.expect_eq(auth.has_permission(pg_temp.ctx_bigint('owner_a'), 'c', 'groups.create_group', pg_temp.ctx_int('a'), false)
    , true, 'owner: groups.create_group in A');
select pg_temp.expect_eq(auth.has_permission(pg_temp.ctx_bigint('owner_a'), 'c', 'permissions.assign_permission', pg_temp.ctx_int('a'), false)
    , true, 'owner: permissions.assign_permission in A');
select pg_temp.expect_eq(auth.has_permission(pg_temp.ctx_bigint('owner_a'), 'c', 'invitations.create_invitation', pg_temp.ctx_int('a'), false)
    , true, 'owner: invitations.create_invitation in A');
select pg_temp.expect_eq(auth.has_permission(pg_temp.ctx_bigint('owner_a'), 'c', 'api_keys.create_api_key', pg_temp.ctx_int('a'), false)
    , true, 'owner: api_keys.create_api_key in A');
select pg_temp.expect_eq(auth.has_permission(pg_temp.ctx_bigint('owner_a'), 'c', 'tenants.update_tenant', pg_temp.ctx_int('a'), false)
    , true, 'owner: tenants.update_tenant in A');

-- the grant is an ordinary cache row, visible like any other
select pg_temp.expect_true(exists(select from auth.user_permission_cache
                                  where user_id = pg_temp.ctx_bigint('owner_a') and tenant_id = pg_temp.ctx_int('a')
                                    and 'groups.create_group' = any (permissions))
    , 'owner: tenant_owner permissions are in the permission cache');

-- nothing global, nothing cross-tenant
select pg_temp.expect_eq(auth.has_permission(pg_temp.ctx_bigint('owner_a'), 'c', 'tenants.create_tenant', pg_temp.ctx_int('a'), false)
    , false, 'owner: no tenants.create_tenant in A');
select pg_temp.expect_eq(auth.has_permission(pg_temp.ctx_bigint('owner_a'), 'c', 'providers.create_provider', pg_temp.ctx_int('a'), false)
    , false, 'owner: no providers.create_provider in A');
select pg_temp.expect_eq(auth.has_permission(pg_temp.ctx_bigint('owner_a'), 'c', 'users.read_all_users', pg_temp.ctx_int('a'), false)
    , false, 'owner: no users.read_all_users in A');
select pg_temp.expect_eq(auth.has_permission(pg_temp.ctx_bigint('owner_a'), 'c', 'permissions.create_permission', pg_temp.ctx_int('a'), false)
    , false, 'owner: no permissions.create_permission in A');
select pg_temp.expect_eq(auth.has_permission(pg_temp.ctx_bigint('owner_a'), 'c', 'users.lock_user', pg_temp.ctx_int('a'), false)
    , false, 'owner: no users.lock_user in A');
select pg_temp.expect_eq(auth.has_permission(pg_temp.ctx_bigint('owner_a'), 'c', 'groups.create_group', pg_temp.ctx_int('b'), false)
    , false, 'owner: nothing in B');

-- ============================================================================
-- Owner manages members through the perm set (no shortcut needed)
-- ============================================================================
do $$
begin
    perform auth.create_user_group_member('t', pg_temp.ctx_bigint('owner_a'), 'c', pg_temp.ctx_int('ga_admins'), pg_temp.ctx_bigint('member'), pg_temp.ctx_int('a'));
end $$;
select pg_temp.expect_true(exists(select from auth.user_group_member
                                  where user_group_id = pg_temp.ctx_int('ga_admins') and user_id = pg_temp.ctx_bigint('member'))
    , 'owner adds a member to A''s tenant_admins');
do $$
begin
    perform auth.delete_user_group_member('t', pg_temp.ctx_bigint('owner_a'), 'c', pg_temp.ctx_int('ga_admins'), pg_temp.ctx_bigint('member'), pg_temp.ctx_int('a'));
end $$;

-- ============================================================================
-- Ownership removed = permissions gone at the next check
-- ============================================================================
do $$
begin
    perform auth.has_permission(pg_temp.ctx_bigint('owner_a'), 'c', 'groups.create_group', pg_temp.ctx_int('a'), false);  -- warm the cache
    delete from auth.owner where user_id = pg_temp.ctx_bigint('owner_a') and tenant_id = pg_temp.ctx_int('a') and user_group_id is null;
end $$;
select pg_temp.expect_eq(auth.has_permission(pg_temp.ctx_bigint('owner_a'), 'c', 'groups.create_group', pg_temp.ctx_int('a'), false)
    , false, 'former owner: no groups.create_group in A');

insert into auth.owner (created_by, tenant_id, user_group_id, user_id)
values ('auditd05', pg_temp.ctx_int('a'), null, pg_temp.ctx_bigint('owner_a'));
select pg_temp.expect_eq(auth.has_permission(pg_temp.ctx_bigint('owner_a'), 'c', 'groups.create_group', pg_temp.ctx_int('a'), false)
    , true, 'owner again: groups.create_group in A');

-- ============================================================================
-- Changing the tenant_owner perm set reaches owners at once
-- ============================================================================
do $$
begin
    perform auth.has_permission(pg_temp.ctx_bigint('owner_a'), 'c', 'groups.lock_group', pg_temp.ctx_int('a'), false);  -- warm the cache
    perform unsecure.delete_perm_set_permissions('t', 1, 'c'
        , (select perm_set_id from auth.perm_set where tenant_id = pg_temp.ctx_int('a') and code = 'tenant_owner')
        , array ['groups.lock_group'], pg_temp.ctx_int('a'));
end $$;
select pg_temp.expect_eq(auth.has_permission(pg_temp.ctx_bigint('owner_a'), 'c', 'groups.lock_group', pg_temp.ctx_int('a'), false)
    , false, 'tenant_owner set without lock_group: owner loses it');
