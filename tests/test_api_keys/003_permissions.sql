-- ============================================================================
-- denial: assign_api_key_permissions
-- ============================================================================
select pg_temp.expect_raises('select * from auth.assign_api_key_permissions(''ak_test'', {ak_none}, ''ak-test-assign-deny'', {key1_id}
        , ''ak_readers'', null, {a})'
    , '32001', 'caller without api_keys.update_permissions cannot assign key permissions');

select pg_temp.expect_raises('select * from auth.assign_api_key_permissions(''ak_test'', {admin_b}, ''ak-test-assign-deny-b'', {key1_id}
        , null, array[''users.read_users''], {b})'
    , '30007', 'tenant-b admin cannot assign permissions to tenant a''s key');

-- D-19: the admin does not hold users.lock_user
select pg_temp.expect_raises('select * from auth.assign_api_key_permissions(''ak_test'', {admin}, ''ak-test-assign-esc'', {key1_id}
        , null, array[''users.lock_user''], {a})'
    , '32010', 'admin cannot give a key a permission it does not hold');

select pg_temp.expect_count('select * from auth.permission_assignment pa
        inner join auth.user_info ui on ui.user_id = pa.user_id
        where ui.code = ''api_key_{key1_key}'''
    , 0, 'the denied assignments left the key without permissions');

-- ============================================================================
-- assign_api_key_permissions with perm_set_code
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('tenant', r.__tenant_id, 'perm_set', r.__perm_set_code, 'permission', r.__permission_full_code))
     from auth.assign_api_key_permissions('ak_test', pg_temp.ctx_bigint('admin'), 'ak-test-assign', pg_temp.ctx_int('key1_id')
         , 'ak_readers', null, pg_temp.ctx_int('a')) r)
    , jsonb_build_array(jsonb_build_object('tenant', pg_temp.ctx_int('a'), 'perm_set', 'ak_readers', 'permission', null))
    , 'assign_api_key_permissions returned the perm set assignment');

-- ============================================================================
-- get_api_key_permissions returns the key's assignments in the tenant (11 columns)
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('has_assignment_id', r.__assignment_id is not null
                                       , 'perm_set_code', r.__perm_set_code, 'perm_set_title', r.__perm_set_title
                                       , 'member_id', r.__user_group_member_id, 'group_title', r.__user_group_title
                                       , 'inheritance', r.__permission_inheritance_type
                                       , 'permission', r.__permission_full_code
                                       , 'tenant_id', r.__tenant_id, 'tenant_code', r.__tenant_code))
     from auth.get_api_key_permissions(pg_temp.ctx_bigint('admin'), 'ak-test-getperm', pg_temp.ctx_int('key1_id'), pg_temp.ctx_int('a')) r)
    , jsonb_build_array(jsonb_build_object('has_assignment_id', true
                                         , 'perm_set_code', 'ak_readers', 'perm_set_title', 'ak_readers'
                                         , 'member_id', null, 'group_title', null
                                         , 'inheritance', 'perm_set'
                                         , 'permission', 'users.read_users'
                                         , 'tenant_id', pg_temp.ctx_int('a'), 'tenant_code', 'fx_a'))
    , 'get_api_key_permissions returned the perm set and its permission');

select pg_temp.expect_raises('select * from auth.get_api_key_permissions({admin_b}, ''ak-test-getperm-b'', {key1_id}, {b})'
    , '30007', 'tenant-b admin cannot read tenant a''s key permissions');

-- ============================================================================
-- assign_api_key_permissions with individual permission_codes
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('key2_id'
        , (select r.__api_key_id
           from auth.create_api_key('ak_test', pg_temp.ctx_bigint('admin'), 'ak-test-indiv-perm', 'Key With Individual Perms'
               , 'For testing individual permission assignment', null, null, _tenant_id := pg_temp.ctx_int('a')) r));
end $$;

select pg_temp.expect_eq(
    (select jsonb_agg(r.__permission_full_code order by r.__permission_full_code)
     from auth.assign_api_key_permissions('ak_test', pg_temp.ctx_bigint('admin'), 'ak-test-indiv-assign', pg_temp.ctx_int('key2_id')
         , null, array ['users.read_users', 'users.read_all_users'], pg_temp.ctx_int('a')) r)
    , jsonb_build_array('users.read_all_users', 'users.read_users')
    , 'assigned 2 individual permissions');

-- ============================================================================
-- unassign_api_key_permissions removes perm_set
-- ============================================================================
select auth.unassign_api_key_permissions('ak_test', pg_temp.ctx_bigint('admin'), 'ak-test-unassign', pg_temp.ctx_int('key1_id')
    , 'ak_readers', null, pg_temp.ctx_int('a'));

select pg_temp.expect_count('select * from auth.get_api_key_permissions({admin}, ''ak-test-check-unassign'', {key1_id}, {a})'
    , 0, 'all permissions removed after unassign');

-- ============================================================================
-- unassign_api_key_permissions removes individual permissions
-- ============================================================================
select auth.unassign_api_key_permissions('ak_test', pg_temp.ctx_bigint('admin'), 'ak-test-unassign-indiv', pg_temp.ctx_int('key2_id')
    , null, array ['users.read_users', 'users.read_all_users'], pg_temp.ctx_int('a'));

select pg_temp.expect_count('select * from auth.get_api_key_permissions({admin}, ''ak-test-check-unassign2'', {key2_id}, {a})'
    , 0, 'individual permissions removed');
