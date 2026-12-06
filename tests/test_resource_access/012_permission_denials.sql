-- ============================================================================
-- 012: permission denials (G-17)
--   user_3  holds no permission at all
--   granter holds only resources.grant_access in tenant 1
--   admin_b holds every resources.* permission, but only in tenant_2
-- Each function checks its own permission in the tenant of the resource.
-- ============================================================================

-- a grant on document 5000 the refused revokes below would remove
select from auth.assign_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-den-0', 'document', '{"id": 5000}'::jsonb
    , _target_user_id := pg_temp.ctx_bigint('user_2'), _access_flags := array ['read']);

-- ============================================================================
-- A caller without any permission
-- ============================================================================
select pg_temp.expect_raises(
    'select auth.deny_resource_access(''test'', {user_3}, ''test-den-1'', ''document'', ''{"id": 5000}''::jsonb
        , {user_2}, array [''read''])'
    , '32001', 'a user without resources.deny_access cannot deny');

select pg_temp.expect_raises(
    'select auth.revoke_resource_access(''test'', {user_3}, ''test-den-2'', ''document'', ''{"id": 5000}''::jsonb
        , _target_user_id := {user_2})'
    , '32001', 'a user without resources.revoke_access cannot revoke');

select pg_temp.expect_raises(
    'select auth.revoke_all_resource_access(''test'', {user_3}, ''test-den-3'', ''document'', ''{"id": 5000}''::jsonb)'
    , '32001', 'a user without resources.revoke_access cannot revoke all access to a resource');

select pg_temp.expect_raises(
    'select * from auth.get_resource_grants({user_3}, ''test-den-4'', ''document'', ''{"id": 5000}''::jsonb)'
    , '32001', 'a user without resources.get_grants cannot list the grants of a resource');

-- ============================================================================
-- resources.grant_access alone: grants, but nothing else
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('flag', r.__access_flag, 'has_id', r.__resource_access_id is not null))
     from auth.assign_resource_access('test', pg_temp.ctx_bigint('granter'), 'test-den-5', 'document', '{"id": 5001}'::jsonb
         , _target_user_id := pg_temp.ctx_bigint('user_3'), _access_flags := array ['write']) r)
    , '[{"flag": "write", "has_id": true}]'::jsonb, 'granter (resources.grant_access only) grants write');

select pg_temp.expect_raises(
    'select auth.deny_resource_access(''test'', {granter}, ''test-den-6'', ''document'', ''{"id": 5000}''::jsonb
        , {user_2}, array [''read''])'
    , '32001', 'granter without resources.deny_access cannot deny');

select pg_temp.expect_raises(
    'select auth.revoke_resource_access(''test'', {granter}, ''test-den-7'', ''document'', ''{"id": 5000}''::jsonb
        , _target_user_id := {user_2}, _access_flags := array [''read''])'
    , '32001', 'granter without resources.revoke_access cannot revoke');

select pg_temp.expect_raises(
    'select auth.revoke_all_resource_access(''test'', {granter}, ''test-den-8'', ''document'', ''{"id": 5000}''::jsonb)'
    , '32001', 'granter without resources.revoke_access cannot revoke all');

select pg_temp.expect_raises(
    'select * from auth.get_resource_grants({granter}, ''test-den-9'', ''document'', ''{"id": 5000}''::jsonb)'
    , '32001', 'granter without resources.get_grants cannot list grants');

-- ============================================================================
-- Tenant-B admin on tenant 1's resources (holds the permissions only in tenant_2)
-- ============================================================================
select pg_temp.expect_raises(
    'select auth.assign_resource_access(''test'', {admin_b}, ''test-den-10'', ''document'', ''{"id": 5000}''::jsonb
        , _target_user_id := {user_3}, _access_flags := array [''read''], _tenant_id := 1)'
    , '32001', 'tenant-B admin cannot grant on a tenant-1 resource');

select pg_temp.expect_raises(
    'select auth.deny_resource_access(''test'', {admin_b}, ''test-den-11'', ''document'', ''{"id": 5000}''::jsonb
        , {user_2}, array [''read''], 1)'
    , '32001', 'tenant-B admin cannot deny on a tenant-1 resource');

select pg_temp.expect_raises(
    'select auth.revoke_resource_access(''test'', {admin_b}, ''test-den-12'', ''document'', ''{"id": 5000}''::jsonb
        , _target_user_id := {user_2}, _tenant_id := 1)'
    , '32001', 'tenant-B admin cannot revoke on a tenant-1 resource');

select pg_temp.expect_raises(
    'select auth.revoke_all_resource_access(''test'', {admin_b}, ''test-den-13'', ''document'', ''{"id": 5000}''::jsonb, 1)'
    , '32001', 'tenant-B admin cannot revoke all access to a tenant-1 resource');

select pg_temp.expect_raises(
    'select * from auth.get_resource_grants({admin_b}, ''test-den-14'', ''document'', ''{"id": 5000}''::jsonb, 1)'
    , '32001', 'tenant-B admin cannot list the grants of a tenant-1 resource');

-- the tenant-1 grant on document 5000 is untouched (and readable for tenant 1's admin)
select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('user', g.__user_id, 'flag', g.__access_flag, 'deny', g.__is_deny
                                       , 'granted_by', g.__granted_by))
     from auth.get_resource_grants(pg_temp.ctx_bigint('user_1'), 'test-den-15', 'document', '{"id": 5000}'::jsonb) g)
    , jsonb_build_array(jsonb_build_object('user', pg_temp.ctx_bigint('user_2'), 'flag', 'read', 'deny', false
                                         , 'granted_by', pg_temp.ctx_bigint('user_1')))
    , 'document 5000 has exactly user_2''s read, granted by user_1');

-- ============================================================================
-- Group of another tenant
-- ============================================================================
-- deny validates the group's tenant (v2.13): tenant_2's admin can't deny on tenant 1's group
select pg_temp.expect_raises(
    'select auth.deny_resource_access(''test'', {admin_b}, ''test-den-16'', ''document'', ''{"id": 5002}''::jsonb
        , _access_flags := array [''read''], _tenant_id := {tenant_2}, _user_group_id := {group_1})'
    , '33011', 'deny on a group of another tenant is refused (group not found)');

-- a picker group in tenant 1 (grants nothing) with one member, who is therefore no tenant-1 member
do $$
begin
    perform pg_temp.add_member(pg_temp.new_group('picker', 1), pg_temp.new_user('picker_member'), 1);
end $$;

select pg_temp.expect_false(
    exists(select from auth.tenant_memberships tm where tm.tenant_id = 1 and tm.user_id = pg_temp.ctx_bigint('picker_member'))
    , 'a member of a picker group is not a tenant-1 member');

-- backlog B-25: assign_resource_access (035:841) and assign_resource_role (044:242) don't check that
-- _user_group_id belongs to _tenant_id (deny_resource_access does since v2.13), so tenant_2's admin
-- stores a tenant_2 grant for tenant 1's group
select pg_temp.known_issue('B-25', $q$
select pg_temp.expect_raises(
    'select auth.assign_resource_access(''test'', {admin_b}, ''test-den-17'', ''document'', ''{"id": 5002}''::jsonb
        , _user_group_id := {picker}, _access_flags := array [''read''], _tenant_id := {tenant_2})'
    , '33011', 'grant to a group of another tenant is refused (group not found)')
$q$, 'grant to a group of another tenant is refused');

-- backlog B-25: ... and that grant makes tenant 1's picker group count as granting in
-- auth.tenant_memberships (the view doesn't match gra.tenant_id to the group's tenant), so tenant_2's
-- admin turns the picker members into tenant-1 members
select pg_temp.known_issue('B-25', $q$
do $d$
begin
    begin
        perform auth.assign_resource_access('test', pg_temp.ctx_bigint('admin_b'), 'test-den-18', 'document', '{"id": 5002}'::jsonb
            , _user_group_id := pg_temp.ctx_int('picker'), _access_flags := array ['read'], _tenant_id := pg_temp.ctx_int('tenant_2'));
    exception when others then
        null;  -- refused is the correct outcome
    end;

    perform pg_temp.expect_false(
        exists(select from auth.tenant_memberships tm where tm.tenant_id = 1 and tm.user_id = pg_temp.ctx_bigint('picker_member'))
        , 'tenant_2''s admin cannot make a tenant-1 picker member a tenant-1 member');
end
$d$
$q$, 'tenant_2''s admin cannot make a tenant-1 picker member a tenant-1 member');

-- ============================================================================
-- Global resource types and flags need resources.create_resource_type in tenant 1
-- ============================================================================
select pg_temp.expect_raises(
    'select auth.ensure_resource_type_flags(''test'', {user_1}, ''test-den-19'', ''document'', array [''read''])'
    , '32001', 'the access admin without resources.create_resource_type cannot change a type''s flags');

select pg_temp.expect_raises(
    'select auth.create_resource_type(''test'', {admin_b}, ''test-den-20'', ''den_type'', ''Den Type''
        , _key_schema := ''{"id": "bigint"}''::jsonb, _source := ''test'', _tenant_id := {tenant_2})'
    , '32001', 'tenant-B admin with resources.create_resource_type in tenant_2 cannot create a global type');

select pg_temp.expect_raises(
    'select auth.ensure_access_flags(''test'', {admin_b}, ''test-den-21'', ''[{"code": "den_flag", "title": "Den"}]''::jsonb
        , _source := ''test'', _tenant_id := {tenant_2})'
    , '32001', 'tenant-B admin cannot create a global access flag');
