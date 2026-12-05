-- ============================================================================
-- create a new tenant for the user/group tests
-- ============================================================================
do $$
declare
    __tenant_id int;
begin
    select ct.__tenant_id
    from auth.create_tenant('tenant_test', 1, 'tenant-test-ug', 'Test Tenant UG', 'test_tenant_ug') ct
    into __tenant_id;

    perform pg_temp.ctx_set('ug_tenant', __tenant_id);
    perform pg_temp.expect_true(__tenant_id is not null, 'tenant created');
end $$;

-- ============================================================================
-- add user to the tenant via the Tenant Members group
-- ============================================================================
do $$
declare
    __tenant_id int := pg_temp.ctx_int('ug_tenant');
    __group_id  int;
    __member_id bigint;
begin
    select user_group_id from auth.user_group
    where tenant_id = __tenant_id and title = 'Tenant Members'
    into __group_id;

    perform pg_temp.assert_not_null(__group_id, 'Tenant Members group found');

    select ugm.__user_group_member_id
    from auth.create_user_group_member('tenant_test', 1, 'tenant-test-ug-member', __group_id, pg_temp.ctx_bigint('target'), __tenant_id) ugm
    into __member_id;

    perform pg_temp.expect_true(__member_id is not null, 'user added to group');
end $$;

-- ============================================================================
-- get_tenant_users returns the added user
-- ============================================================================
select pg_temp.expect_eq(
    (select tu.__user_id
     from auth.get_tenant_users('tenant_test', 1, 'tenant-test-ug-users', 1, pg_temp.ctx_int('ug_tenant')) tu
     where tu.__user_id = pg_temp.ctx_bigint('target'))
    , pg_temp.ctx_bigint('target'), 'user found in tenant users');

-- ============================================================================
-- create an additional group in the tenant
-- ============================================================================
select pg_temp.expect_true(
    (select ug.__user_group_id
     from auth.create_user_group('tenant_test', 1, 'tenant-test-ug-grp', 'Test Extra Group', true, true, false, pg_temp.ctx_int('ug_tenant')) ug)
    is not null, 'extra group created');

-- ============================================================================
-- get_tenant_groups returns groups for the tenant
--   (at least Tenant Members, which has the target user as a member)
-- ============================================================================
select pg_temp.expect_true(
    (select count(*) from auth.get_tenant_groups('tenant_test', 1, 'tenant-test-ug-groups', 1, pg_temp.ctx_int('ug_tenant'))) >= 1
    , 'get_tenant_groups returned at least 1 group');
