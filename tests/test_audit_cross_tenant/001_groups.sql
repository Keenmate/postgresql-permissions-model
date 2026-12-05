-- ============================================================================
-- Groups: tenant B's owner and admin call with A's group id and _tenant_id = B.
-- Every call raises 33011 (group not found) and A's group is unchanged.
-- ============================================================================
select pg_temp.expect_raises('select * from auth.create_user_group_member(''t'', {owner_b_id}, ''c'', {ga_id}, {owner_b_id}, {b_id})'
    , '33011', 'owner_b_id create_user_group_member');
select pg_temp.expect_raises('select auth.delete_user_group_member(''t'', {owner_b_id}, ''c'', {ga_id}, {member_id}, {b_id})'
    , '33011', 'owner_b_id delete_user_group_member');
select pg_temp.expect_raises('select * from auth.create_owner(''t'', {owner_b_id}, ''c'', {owner_b_id}, {ga_id}, {b_id})'
    , '33011', 'owner_b_id create_owner (group)');
select pg_temp.expect_raises('select auth.delete_owner(''t'', {owner_b_id}, ''c'', {member_id}, {ga_id}, {b_id})'
    , '33011', 'owner_b_id delete_owner (group)');

select pg_temp.expect_raises('select * from auth.create_user_group_member(''t'', {admin_b_id}, ''c'', {ga_id}, {admin_b_id}, {b_id})'
    , '33011', 'admin_b_id create_user_group_member');
select pg_temp.expect_raises('select auth.delete_user_group_member(''t'', {admin_b_id}, ''c'', {ga_id}, {member_id}, {b_id})'
    , '33011', 'admin_b_id delete_user_group_member');
select pg_temp.expect_raises('select * from auth.create_owner(''t'', {admin_b_id}, ''c'', {admin_b_id}, {ga_id}, {b_id})'
    , '33011', 'admin_b_id create_owner (group)');
select pg_temp.expect_raises('select auth.delete_owner(''t'', {admin_b_id}, ''c'', {member_id}, {ga_id}, {b_id})'
    , '33011', 'admin_b_id delete_owner (group)');

select pg_temp.expect_raises('select * from auth.update_user_group(''t'', {admin_b_id}, ''c'', {ga_id}, ''hijacked'', true, true, false, {b_id})'
    , '33011', 'update_user_group');
select pg_temp.expect_raises('select * from auth.enable_user_group(''t'', {admin_b_id}, ''c'', {ga_id}, {b_id})', '33011', 'enable_user_group');
select pg_temp.expect_raises('select * from auth.disable_user_group(''t'', {admin_b_id}, ''c'', {ga_id}, {b_id})', '33011', 'disable_user_group');
select pg_temp.expect_raises('select * from auth.lock_user_group(''t'', {admin_b_id}, ''c'', {ga_id}, {b_id})', '33011', 'lock_user_group');
select pg_temp.expect_raises('select * from auth.unlock_user_group(''t'', {admin_b_id}, ''c'', {ga_id}, {b_id})', '33011', 'unlock_user_group');
select pg_temp.expect_raises('select * from auth.delete_user_group(''t'', {admin_b_id}, ''c'', {ga_id}, {b_id})', '33011', 'delete_user_group');
select pg_temp.expect_raises('select auth.set_user_group_as_external(''t'', {admin_b_id}, ''c'', {ga_id}, {b_id})', '33011', 'set_user_group_as_external');
select pg_temp.expect_raises('select auth.set_user_group_as_hybrid(''t'', {admin_b_id}, ''c'', {ga_id}, {b_id})', '33011', 'set_user_group_as_hybrid');
select pg_temp.expect_raises('select auth.set_user_group_as_internal(''t'', {admin_b_id}, ''c'', {ga_id}, {b_id})', '33011', 'set_user_group_as_internal');
select pg_temp.expect_raises('select * from auth.ensure_user_group_mapping(''t'', {admin_b_id}, ''c'', {ga_id}, ''aad'', ''a02-object'', null, null, {b_id})'
    , '33011', 'ensure_user_group_mapping');
select pg_temp.expect_raises('select * from auth.get_user_group_by_id(''t'', {admin_b_id}, ''c'', {ga_id}, {b_id})', '33011', 'get_user_group_by_id');
select pg_temp.expect_raises('select * from auth.get_user_group_members(''t'', {admin_b_id}, ''c'', {ga_id}, {b_id})', '33011', 'get_user_group_members');
select pg_temp.expect_raises('select * from auth.get_assigned_group_permissions(''t'', {admin_b_id}, ''c'', {ga_id}, {b_id})'
    , '33011', 'get_assigned_group_permissions');

-- ============================================================================
-- A's group and its membership are unchanged; nobody from B gained anything in A
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('hijacked', title = 'hijacked', 'is_active', is_active, 'is_assignable', is_assignable, 'is_external', is_external)
     from auth.user_group where user_group_id = pg_temp.ctx_int('ga_id'))
    , '{"hijacked": false, "is_active": true, "is_assignable": true, "is_external": false}'::jsonb, 'A''s group is unchanged');

select pg_temp.expect_count('select from auth.user_group_member where user_group_id = {ga_id} and user_id in ({owner_b_id}, {admin_b_id})'
    , 0, 'no tenant B user is a member of A''s group');
select pg_temp.expect_count('select from auth.user_group_member where user_group_id = {ga_id} and user_id = {member_id}'
    , 1, 'A''s existing member was not removed');
select pg_temp.expect_count('select from auth.owner where user_group_id = {ga_id}', 0, 'no owner row for A''s group');

select pg_temp.expect_eq(
    jsonb_build_object(
        'owner_b', auth.has_permission(pg_temp.ctx_bigint('owner_b_id'), 'c', 'tenants.update_tenant', pg_temp.ctx_int('a_id'), false),
        'admin_b', auth.has_permission(pg_temp.ctx_bigint('admin_b_id'), 'c', 'tenants.update_tenant', pg_temp.ctx_int('a_id'), false))
    , '{"owner_b": false, "admin_b": false}'::jsonb, 'no tenant B user holds tenants.update_tenant in A');

-- ============================================================================
-- Own tenant still works: admin_b adds and removes a member of B's group
-- ============================================================================
do $$
begin
    perform auth.create_user_group_member('t', pg_temp.ctx_bigint('admin_b_id'), 'c', pg_temp.ctx_int('gb_id')
        , pg_temp.ctx_bigint('member_id'), pg_temp.ctx_int('b_id'));
end $$;

select pg_temp.expect_count('select from auth.user_group_member where user_group_id = {gb_id} and user_id = {member_id}'
    , 1, 'own tenant: member added to B''s group');

select pg_temp.expect_eq(
    (select g.__title from auth.get_user_group_by_id('t', pg_temp.ctx_bigint('admin_b_id'), 'c', pg_temp.ctx_int('gb_id'), pg_temp.ctx_int('b_id')) g)
    , (select title from auth.user_group where user_group_id = pg_temp.ctx_int('gb_id'))
    , 'own tenant: get_user_group_by_id returns B''s group');

do $$
begin
    perform auth.delete_user_group_member('t', pg_temp.ctx_bigint('admin_b_id'), 'c', pg_temp.ctx_int('gb_id')
        , pg_temp.ctx_bigint('member_id'), pg_temp.ctx_int('b_id'));
end $$;

select pg_temp.expect_count('select from auth.user_group_member where user_group_id = {gb_id} and user_id = {member_id}'
    , 0, 'own tenant: member removed from B''s group');
