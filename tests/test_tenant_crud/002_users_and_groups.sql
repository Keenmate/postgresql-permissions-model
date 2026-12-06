-- ============================================================================
-- tenant A's Tenant Members group (from the default template)
-- context keys: members_group
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('members_group',
        (select user_group_id from auth.user_group where tenant_id = pg_temp.ctx_int('a') and title = 'Tenant Members'));
end $$;

-- ============================================================================
-- create_user_group_member: denials
-- ============================================================================
select pg_temp.expect_raises(
    'select auth.create_user_group_member(''tenant_test'', {plain}, ''tenant-test-ug-deny'', {members_group}, {target}, {a})'
    , '32001', 'adding a member without groups.create_member rejected');

-- tenant B's admin passes its own tenant with A's group id
select pg_temp.expect_raises(
    'select auth.create_user_group_member(''tenant_test'', {admin_b}, ''tenant-test-ug-deny-b'', {members_group}, {target}, {b})'
    , '33011', 'tenant B admin cannot add a member to tenant A''s group');

select pg_temp.expect_count('select from auth.user_group_member where user_group_id = {members_group}', 0
    , 'Tenant Members still empty after the rejected calls');

-- ============================================================================
-- the tenant's admin adds the target user to Tenant Members
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('member_id',
        (select ugm.__user_group_member_id
         from auth.create_user_group_member('tenant_test', pg_temp.ctx_bigint('admin_a'), 'tenant-test-ug-member'
             , pg_temp.ctx_int('members_group'), pg_temp.ctx_bigint('target'), pg_temp.ctx_int('a')) ugm));
end $$;

select pg_temp.expect_eq(
    (select jsonb_build_object('user_group_id', user_group_id, 'user_id', user_id, 'member_type_code', member_type_code)
     from auth.user_group_member
     where member_id = pg_temp.ctx_bigint('member_id'))
    , jsonb_build_object('user_group_id', pg_temp.ctx_int('members_group'), 'user_id', pg_temp.ctx_bigint('target')
        , 'member_type_code', 'manual')
    , 'user added to Tenant Members');

-- ============================================================================
-- get_tenant_users: the tenant's members (the target through Tenant Members,
-- the callers holding a direct assignment in A)
-- ============================================================================
select pg_temp.expect_eq(
    (select array_agg(tu.__user_id order by tu.__user_id)
     from auth.get_tenant_users('tenant_test', pg_temp.ctx_bigint('admin_a'), 'tenant-test-ug-users', pg_temp.ctx_int('a')) tu)
    , (select array_agg(u order by u)
       from unnest(array [pg_temp.ctx_bigint('target'), pg_temp.ctx_bigint('code_admin'), pg_temp.ctx_bigint('admin_a')
           , pg_temp.ctx_bigint('owner_admin'), pg_temp.ctx_bigint('plain')]) u)
    , 'get_tenant_users lists exactly the members of A');

select pg_temp.expect_eq(
    (select jsonb_build_object('username', tu.__username, 'groups', tu.__user_groups)
     from auth.get_tenant_users('tenant_test', pg_temp.ctx_bigint('admin_a'), 'tenant-test-ug-users', pg_temp.ctx_int('a')) tu
     where tu.__user_id = pg_temp.ctx_bigint('target'))
    , jsonb_build_object('username', 'fx_target', 'groups', jsonb_build_array(jsonb_build_object(
          'user_group_id', pg_temp.ctx_get('members_group'), 'code', 'tenant_members', 'title', 'Tenant Members')::text))
    , 'get_tenant_users returns the target with its group');

select pg_temp.expect_raises(
    'select auth.get_tenant_users(''tenant_test'', {plain}, ''tenant-test-ug-users-deny'', {a})'
    , '32001', 'get_tenant_users without tenants.get_users rejected');

select pg_temp.expect_raises(
    'select auth.get_tenant_users(''tenant_test'', {admin_b}, ''tenant-test-ug-users-deny-b'', {b}, {a})'
    , '34002', 'tenant B admin cannot list tenant A''s users');

-- ============================================================================
-- create_user_group: denials, then the tenant's admin creates a group
-- ============================================================================
select pg_temp.expect_raises(
    'select auth.create_user_group(''tenant_test'', {plain}, ''tenant-test-ug-grp-deny'', ''Tcrud Denied Group'', _tenant_id := {a})'
    , '32001', 'create_user_group without groups.create_group rejected');

select pg_temp.expect_raises(
    'select auth.create_user_group(''tenant_test'', {admin_b}, ''tenant-test-ug-grp-deny-b'', ''Tcrud Denied Group'', _tenant_id := {a})'
    , '32001', 'tenant B admin cannot create a group in tenant A');

select pg_temp.expect_count('select from auth.user_group where title = ''Tcrud Denied Group''', 0
    , 'no group created by the rejected calls');

do $$
begin
    perform pg_temp.ctx_set('extra_group',
        (select ug.__user_group_id
         from auth.create_user_group('tenant_test', pg_temp.ctx_bigint('admin_a'), 'tenant-test-ug-grp', 'Tcrud Extra Group'
             , true, true, false, pg_temp.ctx_int('a')) ug));
end $$;

select pg_temp.expect_eq(
    (select jsonb_build_object('tenant_id', tenant_id, 'title', title, 'is_assignable', is_assignable, 'is_active', is_active
                             , 'is_external', is_external)
     from auth.user_group
     where user_group_id = pg_temp.ctx_int('extra_group'))
    , jsonb_build_object('tenant_id', pg_temp.ctx_int('a'), 'title', 'Tcrud Extra Group', 'is_assignable', true, 'is_active', true
        , 'is_external', false)
    , 'extra group created in tenant A');

-- ============================================================================
-- get_tenant_groups: every group of A with its member count
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('title', tg.__group_title, 'members', tg.__members_count) order by tg.__group_title)
     from auth.get_tenant_groups('tenant_test', pg_temp.ctx_bigint('admin_a'), 'tenant-test-ug-groups', pg_temp.ctx_int('a')) tg)
    , '[{"title": "Tcrud Extra Group", "members": 0},
        {"title": "Tenant Admins", "members": 0},
        {"title": "Tenant Members", "members": 1}]'::jsonb
    , 'get_tenant_groups returns A''s three groups');

select pg_temp.expect_raises(
    'select auth.get_tenant_groups(''tenant_test'', {plain}, ''tenant-test-ug-groups-deny'', {a})'
    , '32001', 'get_tenant_groups without tenants.get_groups rejected');

select pg_temp.expect_raises(
    'select auth.get_tenant_groups(''tenant_test'', {admin_b}, ''tenant-test-ug-groups-deny-b'', {b}, {a})'
    , '34002', 'tenant B admin cannot list tenant A''s groups');
