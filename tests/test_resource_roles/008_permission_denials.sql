-- ============================================================================
-- 008: role assignment permission denials and revoke_all_resource_roles (G-17)
--   user_3  holds no permission at all
--   admin_b holds every resources.* permission, but only in tenant_2
-- ============================================================================

-- asset 600: asset_reader for user_2 and asset_editor for the viewers group (group_2)
select from auth.assign_resource_role('test', pg_temp.ctx_bigint('admin'), 'test-den-0a', 'asset', '{"id": 600}'::jsonb
    , _target_user_id := pg_temp.ctx_bigint('user_2'), _role_codes := array ['asset_reader']);

select from auth.assign_resource_role('test', pg_temp.ctx_bigint('admin'), 'test-den-0b', 'asset', '{"id": 600}'::jsonb
    , _user_group_id := pg_temp.ctx_int('group_2'), _role_codes := array ['asset_editor']);

-- ============================================================================
-- A caller without any permission
-- ============================================================================
select pg_temp.expect_raises('select auth.revoke_resource_role(''test'', {user_3}, ''test-den-1'', ''asset'', ''{"id": 600}''::jsonb
        , _target_user_id := {user_2}, _role_codes := array[''asset_reader''])'
    , '32001', 'a user without resources.revoke_access cannot revoke a role');

select pg_temp.expect_raises('select auth.revoke_all_resource_roles(''test'', {user_3}, ''test-den-2'', ''asset'', ''{"id": 600}''::jsonb)'
    , '32001', 'a user without resources.revoke_access cannot revoke all roles of a resource');

select pg_temp.expect_raises('select * from auth.get_resource_role_assignments({user_3}, ''test-den-3'', ''asset'', ''{"id": 600}''::jsonb)'
    , '32001', 'a user without resources.get_grants cannot list role assignments');

-- ============================================================================
-- Tenant-B admin on tenant 1's resources (holds the permissions only in tenant_2)
-- ============================================================================
select pg_temp.expect_raises('select auth.assign_resource_role(''test'', {admin_b}, ''test-den-4'', ''asset'', ''{"id": 600}''::jsonb
        , _target_user_id := {user_3}, _role_codes := array[''asset_editor''], _tenant_id := 1)'
    , '32001', 'tenant-B admin cannot assign a role on a tenant-1 resource');

select pg_temp.expect_raises('select auth.revoke_resource_role(''test'', {admin_b}, ''test-den-5'', ''asset'', ''{"id": 600}''::jsonb
        , _target_user_id := {user_2}, _tenant_id := 1)'
    , '32001', 'tenant-B admin cannot revoke a role on a tenant-1 resource');

select pg_temp.expect_raises('select auth.revoke_all_resource_roles(''test'', {admin_b}, ''test-den-6'', ''asset'', ''{"id": 600}''::jsonb, 1)'
    , '32001', 'tenant-B admin cannot revoke all roles of a tenant-1 resource');

select pg_temp.expect_raises('select * from auth.get_resource_role_assignments({admin_b}, ''test-den-7'', ''asset'', ''{"id": 600}''::jsonb, 1)'
    , '32001', 'tenant-B admin cannot list the role assignments of a tenant-1 resource');

select pg_temp.expect_raises('select auth.deny_resource_access(''test'', {admin_b}, ''test-den-8'', ''asset'', ''{"id": 600}''::jsonb
        , {user_2}, array[''read''], 1)'
    , '32001', 'tenant-B admin cannot deny a role-derived flag on a tenant-1 resource');

-- tenant_2's own revoke_all on the same resource id removes nothing of tenant 1
select pg_temp.expect_eq(
    auth.revoke_all_resource_roles('test', pg_temp.ctx_bigint('admin_b'), 'test-den-9', 'asset', '{"id": 600}'::jsonb
        , pg_temp.ctx_int('tenant_2'))
    , 0::bigint, 'tenant-B admin''s revoke_all in tenant_2 removes no tenant-1 role');

select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('user', a.__user_id, 'group', a.__user_group_id, 'role', a.__role_code
                                       , 'granted_by', a.__granted_by) order by a.__role_code)
     from auth.get_resource_role_assignments(pg_temp.ctx_bigint('admin'), 'test-den-10', 'asset', '{"id": 600}'::jsonb) a)
    , jsonb_build_array(
        jsonb_build_object('user', null, 'group', pg_temp.ctx_int('group_2'), 'role', 'asset_editor', 'granted_by', pg_temp.ctx_bigint('admin')),
        jsonb_build_object('user', pg_temp.ctx_bigint('user_2'), 'group', null, 'role', 'asset_reader', 'granted_by', pg_temp.ctx_bigint('admin')))
    , 'asset 600 still has exactly the group''s asset_editor and user_2''s asset_reader');

-- backlog B-25: assign_resource_role (044:242) doesn't check that _user_group_id belongs to _tenant_id,
-- so tenant_2's admin stores a tenant_2 role assignment for tenant 1's group (deny_resource_access refuses with 33011)
select pg_temp.known_issue('B-25', $q$
select pg_temp.expect_raises('select auth.assign_resource_role(''test'', {admin_b}, ''test-den-11'', ''asset'', ''{"id": 600}''::jsonb
        , _user_group_id := {group_1}, _role_codes := array[''asset_reader''], _tenant_id := {tenant_2})'
    , '33011', 'role assignment to a group of another tenant is refused (group not found)')
$q$, 'role assignment to a group of another tenant is refused');

-- ============================================================================
-- revoke_all_resource_roles removes every role assignment of the resource (user and group)
-- ============================================================================
select pg_temp.expect_eq(
    auth.revoke_all_resource_roles('test', pg_temp.ctx_bigint('admin'), 'test-den-12', 'asset', '{"id": 600}'::jsonb)
    , 2::bigint, 'revoke_all_resource_roles removed both assignments of asset 600');

select pg_temp.expect_eq(
    (select jsonb_object_agg(u.k, auth.has_resource_access(u.user_id, 'test-den-13', 'asset', '{"id": 600}'::jsonb, 'read', 1, false))
     from (values ('user_2', pg_temp.ctx_bigint('user_2')), ('user_3', pg_temp.ctx_bigint('user_3'))) u(k, user_id))
    , '{"user_2": false, "user_3": false}'::jsonb, 'neither user_2 (direct role) nor user_3 (group role) reads asset 600');
