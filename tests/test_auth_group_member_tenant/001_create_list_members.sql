-- ============================================================================
-- auth.create_user_group_member: permission and tenant checks
-- ============================================================================
select pg_temp.expect_raises('select auth.create_user_group_member(''test_agmt'', {reader}, ''agmt-1d'', {group}, {target}, {a})'
    , '32001', 'create_user_group_member without groups.create_member');

select pg_temp.expect_raises('select auth.create_user_group_member(''test_agmt'', {admin_b}, ''agmt-1e'', {group}, {target}, {b})'
    , '33011', 'create_user_group_member on A''s group by the admin of B');

select pg_temp.expect_raises('select auth.create_user_group_member(''test_agmt'', {owner_b}, ''agmt-1f'', {group}, {target}, {b})'
    , '33011', 'create_user_group_member on A''s group by the owner of B');

select pg_temp.expect_count('select from auth.user_group_member where user_group_id = {group}'
    , 0, 'denied adds left the group empty');

-- ============================================================================
-- auth.create_user_group_member by the admin of A
-- ============================================================================
select pg_temp.ctx_set('member', (select m.__user_group_member_id
    from auth.create_user_group_member('test_agmt', pg_temp.ctx_bigint('admin'), 'agmt-1'
             , pg_temp.ctx_int('group'), pg_temp.ctx_bigint('target'), pg_temp.ctx_int('a')) m));

select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('member_id', ugm.member_id, 'user_id', ugm.user_id, 'type', ugm.member_type_code))
     from auth.user_group_member ugm
     where ugm.user_group_id = pg_temp.ctx_int('group'))
    , jsonb_build_array(jsonb_build_object('member_id', pg_temp.ctx_bigint('member'), 'user_id', pg_temp.ctx_bigint('target'), 'type', 'manual'))
    , 'Member created');

-- ============================================================================
-- auth.get_user_group_members returns the added member
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('member_id', m.__member_id, 'user_id', m.__user_id, 'type', m.__member_type_code
                                       , 'display_name', m.__user_display_name, 'mapping_id', m.__mapping_id))
     from auth.get_user_group_members('test_agmt', pg_temp.ctx_bigint('admin'), 'agmt-2', pg_temp.ctx_int('group'), pg_temp.ctx_int('a')) m)
    , jsonb_build_array(jsonb_build_object('member_id', pg_temp.ctx_bigint('member'), 'user_id', pg_temp.ctx_bigint('target')
                                         , 'type', 'manual', 'display_name', 'Fx target', 'mapping_id', null))
    , 'get_user_group_members returns exactly the target');

select pg_temp.expect_raises('select auth.get_user_group_members(''test_agmt'', {reader}, ''agmt-2d'', {group}, {a})'
    , '32001', 'get_user_group_members without groups.get_members');

select pg_temp.expect_raises('select auth.get_user_group_members(''test_agmt'', {admin_b}, ''agmt-2e'', {group}, {b})'
    , '33011', 'get_user_group_members of A''s group by the admin of B');

-- ============================================================================
-- auth.get_user_assigned_groups shows the group for target user
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('group_id', g.__user_group_id, 'code', g.__user_group_code, 'type', g.__user_group_member_type_code
                                       , 'tenant_id', g.__tenant_id))
     from auth.get_user_assigned_groups(pg_temp.ctx_bigint('admin'), 'agmt-3', pg_temp.ctx_bigint('target'), pg_temp.ctx_int('a')) g)
    , jsonb_build_array(jsonb_build_object('group_id', pg_temp.ctx_int('group'), 'code', 'fx_group', 'type', 'manual', 'tenant_id', pg_temp.ctx_int('a')))
    , 'Target user found in group (only)');

select pg_temp.expect_raises('select auth.get_user_assigned_groups({reader}, ''agmt-3d'', {target}, {a})'
    , '32001', 'get_user_assigned_groups without users.read_user_group_memberships');

select pg_temp.expect_count('select from auth.get_user_assigned_groups({admin_b}, ''agmt-3e'', {target}, {b})'
    , 0, 'get_user_assigned_groups by the admin of B shows nothing of A');

select pg_temp.expect_raises('select auth.get_user_assigned_groups({admin_b}, ''agmt-3f'', {target}, {b}, {a})'
    , '34002', 'get_user_assigned_groups with target tenant A from tenant B');
