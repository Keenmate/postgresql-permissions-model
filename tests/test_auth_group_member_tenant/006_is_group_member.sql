-- ============================================================================
-- is_group_member (target re-added; removed in 003, re-added and removed in 005)
-- ============================================================================
select auth.create_user_group_member('test_agmt', pg_temp.ctx_bigint('admin'), 'agmt-8'
    , pg_temp.ctx_int('group'), pg_temp.ctx_bigint('target'), pg_temp.ctx_int('a'));

select pg_temp.expect_eq(auth.is_group_member(pg_temp.ctx_bigint('target'), 'agmt-8', pg_temp.ctx_int('group'), pg_temp.ctx_int('a'))
    , true, 'is_group_member returned true');

select pg_temp.expect_eq(auth.is_group_member(pg_temp.ctx_bigint('admin'), 'agmt-8', pg_temp.ctx_int('group'), pg_temp.ctx_int('a'))
    , false, 'is_group_member returned false for non-member');

select pg_temp.expect_eq(auth.is_group_member(pg_temp.ctx_bigint('target'), 'agmt-8', pg_temp.ctx_int('group'), pg_temp.ctx_int('b'))
    , false, 'is_group_member returned false in another tenant');

select auth.delete_user_group_member('test_agmt', pg_temp.ctx_bigint('admin'), 'agmt-8'
    , pg_temp.ctx_int('group'), pg_temp.ctx_bigint('target'), pg_temp.ctx_int('a'));

select pg_temp.expect_eq(auth.is_group_member(pg_temp.ctx_bigint('target'), 'agmt-8', pg_temp.ctx_int('group'), pg_temp.ctx_int('a'))
    , false, 'is_group_member false after removal');

-- ============================================================================
-- can_manage_user_group: permission holder, tenant owner, group owner, managing members
-- ============================================================================
select pg_temp.expect_eq(auth.can_manage_user_group(pg_temp.ctx_bigint('admin'), 'agmt-9', pg_temp.ctx_int('group'), 'groups.create_member', pg_temp.ctx_int('a'))
    , true, 'can_manage_user_group: admin holding groups.create_member');

select pg_temp.expect_raises('select auth.can_manage_user_group({reader}, ''agmt-9d'', {group}, ''groups.create_member'', {a})'
    , '32001', 'can_manage_user_group: user without the permission');

select pg_temp.expect_eq(auth.can_manage_user_group(pg_temp.ctx_bigint('owner'), 'agmt-9', pg_temp.ctx_int('group'), 'groups.create_member', pg_temp.ctx_int('a'))
    , true, 'can_manage_user_group: tenant owner of A (through tenant_owner)');

select pg_temp.expect_raises('select auth.can_manage_user_group({owner_b}, ''agmt-9e'', {group}, ''groups.create_member'', {a})'
    , '32001', 'can_manage_user_group: tenant owner of B on A''s group');

select pg_temp.expect_eq(auth.can_manage_user_group(pg_temp.ctx_bigint('gowner'), 'agmt-9', pg_temp.ctx_int('group'), 'groups.create_member', pg_temp.ctx_int('a'))
    , true, 'can_manage_user_group: owner of the group');

select pg_temp.expect_raises('select auth.can_manage_user_group({gowner}, ''agmt-9f'', {group2}, ''groups.create_member'', {a})'
    , '32001', 'can_manage_user_group: group owner on a group it does not own');

select pg_temp.expect_eq(auth.can_manage_user_group(pg_temp.ctx_bigint('peer'), 'agmt-9', pg_temp.ctx_int('group2'), 'groups.create_member', pg_temp.ctx_int('a'))
    , true, 'can_manage_user_group: member of a group whose members manage each other');

select pg_temp.expect_raises('select auth.can_manage_user_group({peer}, ''agmt-9g'', {group}, ''groups.create_member'', {a})'
    , '32001', 'can_manage_user_group: that member on a group it is not in');

-- user 1 passes every permission check straight away; this case tests that shortcut on purpose
select pg_temp.expect_eq(auth.can_manage_user_group(1, 'agmt-9', pg_temp.ctx_int('group'), 'groups.create_member', pg_temp.ctx_int('a'))
    , true, 'can_manage_user_group: user 1 shortcut');

-- ============================================================================
-- tenant owner and group owner add members through create_user_group_member
-- ============================================================================
select auth.create_user_group_member('test_agmt', pg_temp.ctx_bigint('owner'), 'agmt-10'
    , pg_temp.ctx_int('group'), pg_temp.ctx_bigint('extra'), pg_temp.ctx_int('a'));

select pg_temp.expect_count('select from auth.user_group_member where user_group_id = {group} and user_id = {extra} and member_type_code = ''manual'''
    , 1, 'tenant owner of A added a member');

select auth.create_user_group_member('test_agmt', pg_temp.ctx_bigint('gowner'), 'agmt-11'
    , pg_temp.ctx_int('group'), pg_temp.ctx_bigint('target'), pg_temp.ctx_int('a'));

select pg_temp.expect_count('select from auth.user_group_member where user_group_id = {group} and user_id = {target} and member_type_code = ''manual'''
    , 1, 'group owner added a member');

select pg_temp.expect_raises('select auth.create_user_group_member(''test_agmt'', {gowner}, ''agmt-11d'', {group2}, {target}, {a})'
    , '32001', 'group owner adds a member to a group it does not own');
