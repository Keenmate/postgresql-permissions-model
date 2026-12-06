-- ============================================================================
-- 011: permission denials on paths (G-17)
--   user2   holds no permission at all
--   admin_b holds the resources.* permissions, but only in tenant2
-- ============================================================================

-- a path grant and a path role the refused revokes below would remove
select from auth.assign_resource_access(_created_by := 'test', _user_id := pg_temp.ctx_bigint('actor'), _correlation_id := null
    , _resource_type := 'fsitem', _target_user_id := pg_temp.ctx_bigint('user3'), _access_flags := array ['read']
    , _resource_path := 'denial_test.root');

select from auth.assign_resource_role(_created_by := 'test', _user_id := pg_temp.ctx_bigint('actor'), _correlation_id := null
    , _resource_type := 'fsitem', _target_user_id := pg_temp.ctx_bigint('user3'), _role_codes := array ['fsitem_editor']
    , _resource_path := 'denial_test.root');

-- ============================================================================
-- A caller without any permission
-- ============================================================================
select pg_temp.expect_raises('select auth.assign_resource_access(_created_by := ''test'', _user_id := {user2}, _correlation_id := null
    , _resource_type := ''fsitem'', _target_user_id := {user2}, _access_flags := array [''write'']
    , _resource_path := ''denial_test.root'')'
    , '32001', 'a user without resources.grant_access cannot grant on a path');

select pg_temp.expect_raises('select auth.deny_resource_access(_created_by := ''test'', _user_id := {user2}, _correlation_id := null
    , _resource_type := ''fsitem'', _target_user_id := {user3}, _access_flags := array [''read'']
    , _resource_path := ''denial_test.root.sub'')'
    , '32001', 'a user without resources.deny_access cannot deny on a path');

select pg_temp.expect_raises('select auth.revoke_resource_access(_deleted_by := ''test'', _user_id := {user2}, _correlation_id := null
    , _resource_type := ''fsitem'', _target_user_id := {user3}, _resource_path := ''denial_test.root'')'
    , '32001', 'a user without resources.revoke_access cannot revoke a path grant');

select pg_temp.expect_raises('select auth.assign_resource_role(_created_by := ''test'', _user_id := {user2}, _correlation_id := null
    , _resource_type := ''fsitem'', _target_user_id := {user2}, _role_codes := array [''fsitem_editor'']
    , _resource_path := ''denial_test.root'')'
    , '32001', 'a user without resources.grant_access cannot assign a role on a path');

select pg_temp.expect_raises('select auth.revoke_resource_role(_deleted_by := ''test'', _user_id := {user2}, _correlation_id := null
    , _resource_type := ''fsitem'', _target_user_id := {user3}, _role_codes := array [''fsitem_editor'']
    , _resource_path := ''denial_test.root'')'
    , '32001', 'a user without resources.revoke_access cannot revoke a role on a path');

select pg_temp.expect_raises('select auth.revoke_all_resource_roles(_deleted_by := ''test'', _user_id := {user2}, _correlation_id := null
    , _resource_type := ''fsitem'', _resource_path := ''denial_test'')'
    , '32001', 'a user without resources.revoke_access cannot revoke all roles under a path');

select pg_temp.expect_raises('select * from auth.get_resource_grants(_user_id := {user2}, _correlation_id := null
    , _resource_type := ''fsitem'', _resource_path := ''denial_test.root'')'
    , '32001', 'a user without resources.get_grants cannot list the grants of a path');

-- ============================================================================
-- Tenant-B admin on tenant 1's paths (holds the permissions only in tenant2)
-- ============================================================================
select pg_temp.expect_raises('select auth.assign_resource_access(_created_by := ''test'', _user_id := {admin_b}, _correlation_id := null
    , _resource_type := ''fsitem'', _target_user_id := {user2}, _access_flags := array [''write'']
    , _tenant_id := 1, _resource_path := ''denial_test.root'')'
    , '32001', 'tenant-B admin cannot grant on a tenant-1 path');

select pg_temp.expect_raises('select auth.deny_resource_access(_created_by := ''test'', _user_id := {admin_b}, _correlation_id := null
    , _resource_type := ''fsitem'', _target_user_id := {user3}, _access_flags := array [''read'']
    , _tenant_id := 1, _resource_path := ''denial_test.root.sub'')'
    , '32001', 'tenant-B admin cannot deny on a tenant-1 path');

select pg_temp.expect_raises('select auth.revoke_resource_access(_deleted_by := ''test'', _user_id := {admin_b}, _correlation_id := null
    , _resource_type := ''fsitem'', _target_user_id := {user3}, _tenant_id := 1, _resource_path := ''denial_test.root'')'
    , '32001', 'tenant-B admin cannot revoke a tenant-1 path grant');

select pg_temp.expect_raises('select auth.revoke_all_resource_access(_deleted_by := ''test'', _user_id := {admin_b}, _correlation_id := null
    , _resource_type := ''fsitem'', _tenant_id := 1, _resource_path := ''denial_test'')'
    , '32001', 'tenant-B admin cannot revoke everything under a tenant-1 path');

select pg_temp.expect_raises('select auth.assign_resource_role(_created_by := ''test'', _user_id := {admin_b}, _correlation_id := null
    , _resource_type := ''fsitem'', _target_user_id := {user2}, _role_codes := array [''fsitem_editor'']
    , _tenant_id := 1, _resource_path := ''denial_test.root'')'
    , '32001', 'tenant-B admin cannot assign a role on a tenant-1 path');

select pg_temp.expect_raises('select auth.revoke_resource_role(_deleted_by := ''test'', _user_id := {admin_b}, _correlation_id := null
    , _resource_type := ''fsitem'', _target_user_id := {user3}, _tenant_id := 1, _resource_path := ''denial_test.root'')'
    , '32001', 'tenant-B admin cannot revoke a role on a tenant-1 path');

-- tenant2's own revoke_all under the same path removes nothing of tenant 1
select pg_temp.expect_eq(auth.revoke_all_resource_access(_deleted_by := 'test', _user_id := pg_temp.ctx_bigint('admin_b')
    , _correlation_id := null, _resource_type := 'fsitem', _tenant_id := pg_temp.ctx_int('tenant2'), _resource_path := 'denial_test')
    , 0::bigint, 'tenant-B admin''s revoke_all in tenant2 removes no tenant-1 path grant');

-- the tenant-1 grant and role on denial_test.root are untouched
select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('user', g.__user_id, 'flag', g.__access_flag, 'deny', g.__is_deny) order by g.__access_flag, g.__resource_access_id)
     from auth.get_resource_grants(_user_id := pg_temp.ctx_bigint('actor'), _correlation_id := null
        , _resource_type := 'fsitem', _resource_path := 'denial_test.root') g)
    , jsonb_build_array(
        jsonb_build_object('user', pg_temp.ctx_bigint('user3'), 'flag', 'read', 'deny', false),
        jsonb_build_object('user', pg_temp.ctx_bigint('user3'), 'flag', 'read', 'deny', false),
        jsonb_build_object('user', pg_temp.ctx_bigint('user3'), 'flag', 'write', 'deny', false))
    , 'denial_test.root still has user3''s direct read and the fsitem_editor role (read + write)');

-- ============================================================================
-- Role assignments of a path
-- ============================================================================
-- backlog B-26: auth.get_resource_role_assignments (044:814) has no _resource_path and doesn't call
-- validate_resource_identifier: it can't list the roles of one path, and with the empty id of a path
-- type it returns every path role assignment of the type in the tenant (get_resource_grants raises 35010)
select pg_temp.known_issue('B-26', $q$
select pg_temp.expect_raises('select * from auth.get_resource_role_assignments({actor}, null, ''fsitem'', ''{}''::jsonb)'
    , '35010', 'get_resource_role_assignments rejects an empty id without a path')
$q$, 'get_resource_role_assignments rejects an empty id without a path');
