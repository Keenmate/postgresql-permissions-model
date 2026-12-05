-- ============================================================================
-- Resources: an owner sees every resource of their tenant, but only while
-- active, not locked and the tenant is live; never in another tenant.
-- ============================================================================
select pg_temp.expect_eq(auth.has_resource_access(pg_temp.ctx_bigint('owner_a'), 'c', 'd05_doc', '{"id": 1}', 'read', pg_temp.ctx_int('a'), false)
    , true, 'owner: any resource of A');
select pg_temp.expect_eq(auth.has_resource_access(pg_temp.ctx_bigint('owner_a'), 'c', 'd05_doc', '{"id": 1}', 'read', pg_temp.ctx_int('b'), false)
    , false, 'owner: no resource of B');

update auth.user_info set is_locked = true where user_id = pg_temp.ctx_bigint('owner_a');
select pg_temp.expect_eq(auth.has_resource_access(pg_temp.ctx_bigint('owner_a'), 'c', 'd05_doc', '{"id": 1}', 'read', pg_temp.ctx_int('a'), false)
    , false, 'locked owner: no resource of A');

update auth.user_info set is_locked = false, is_active = false where user_id = pg_temp.ctx_bigint('owner_a');
select pg_temp.expect_eq(auth.has_resource_access(pg_temp.ctx_bigint('owner_a'), 'c', 'd05_doc', '{"id": 1}', 'read', pg_temp.ctx_int('a'), false)
    , false, 'disabled owner: no resource of A');
update auth.user_info set is_active = true where user_id = pg_temp.ctx_bigint('owner_a');

update auth.tenant set deleted_at = now() where tenant_id = pg_temp.ctx_int('a');
select pg_temp.expect_eq(auth.has_resource_access(pg_temp.ctx_bigint('owner_a'), 'c', 'd05_doc', '{"id": 1}', 'read', pg_temp.ctx_int('a'), false)
    , false, 'owner of a soft-deleted tenant: no resource of A');
update auth.tenant set deleted_at = null where tenant_id = pg_temp.ctx_int('a');

select pg_temp.expect_eq(auth.has_resource_access(pg_temp.ctx_bigint('owner_a'), 'c', 'd05_doc', '{"id": 1}', 'read', pg_temp.ctx_int('a'), false)
    , true, 'owner restored: any resource of A again');

-- ============================================================================
-- Group owners: member management of their own group only
-- ============================================================================
do $$
begin
    perform auth.create_user_group_member('t', pg_temp.ctx_bigint('group_owner'), 'c', pg_temp.ctx_int('ga_members'), pg_temp.ctx_bigint('member'), pg_temp.ctx_int('a'));
end $$;
select pg_temp.expect_true(exists(select from auth.user_group_member
                                  where user_group_id = pg_temp.ctx_int('ga_members') and user_id = pg_temp.ctx_bigint('member'))
    , 'group owner adds a member to their group');

-- another group of the tenant (which has no owner): needs the permission
select pg_temp.expect_raises('select auth.create_user_group_member(''t'', {group_owner}, ''c'', {ga_admins}, {group_owner}, {a})'
    , '32001', 'group owner cannot add members to another group');

-- appointing more owners is not member management
select pg_temp.expect_raises('select auth.create_owner(''t'', {group_owner}, ''c'', {member}, {ga_members}, {a})'
    , '32001', 'group owner cannot appoint group owners');

select pg_temp.expect_eq(auth.has_permission(pg_temp.ctx_bigint('group_owner'), 'c', 'groups.create_group', pg_temp.ctx_int('a'), false)
    , false, 'group owner holds no tenant permissions');
