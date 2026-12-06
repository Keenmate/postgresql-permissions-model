-- ============================================================================
-- assign_api_key_permissions with perm_set_code
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('assigned'
        , (select count(*)
           from auth.assign_api_key_permissions('ak_test', pg_temp.ctx_bigint('admin'), 'ak-test-assign', pg_temp.ctx_int('key1_id')
               , 'system_admin', null, 1)));
end $$;

select pg_temp.expect_true(pg_temp.ctx_int('assigned') > 0, 'assign_api_key_permissions returned rows');

-- ============================================================================
-- get_api_key_permissions returns 11 columns
-- ============================================================================
select pg_temp.expect_eq(
    jsonb_build_object('has_assignment_id'
                     , (select r.__assignment_id is not null
                        from (select r.__assignment_id, r.__perm_set_code, r.__perm_set_title
                                   , r.__user_group_member_id, r.__user_group_title
                                   , r.__permission_inheritance_type, r.__permission_full_code, r.__permission_title
                                   , r.__tenant_id, r.__tenant_code, r.__tenant_title
                              from auth.get_api_key_permissions(pg_temp.ctx_bigint('admin'), 'ak-test-getperm', pg_temp.ctx_int('key1_id'), 1) r
                              limit 1) r)
                     , 'has_rows'
                     , (select count(*) > 0
                        from auth.get_api_key_permissions(pg_temp.ctx_bigint('admin'), 'ak-test-getperm', pg_temp.ctx_int('key1_id'), 1)))
    , jsonb_build_object('has_assignment_id', true, 'has_rows', true)
    , 'get_api_key_permissions returned rows, 11 columns verified');

-- ============================================================================
-- assign_api_key_permissions with individual permission_codes
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('key2_id'
        , (select r.__api_key_id
           from auth.create_api_key('ak_test', pg_temp.ctx_bigint('admin'), 'ak-test-indiv-perm', 'Key With Individual Perms'
               , 'For testing individual permission assignment', null, null, _tenant_id := 1) r));
end $$;

do $$
begin
    perform pg_temp.ctx_set('indiv_assigned'
        , (select count(*)
           from auth.assign_api_key_permissions('ak_test', pg_temp.ctx_bigint('admin'), 'ak-test-indiv-assign', pg_temp.ctx_int('key2_id')
               , null, array ['users.read_users', 'users.read_all_users'], 1)));
end $$;

select pg_temp.expect_eq(pg_temp.ctx_int('indiv_assigned'), 2, 'assigned 2 individual permissions');

-- ============================================================================
-- unassign_api_key_permissions removes perm_set
-- ============================================================================
select auth.unassign_api_key_permissions('ak_test', pg_temp.ctx_bigint('admin'), 'ak-test-unassign', pg_temp.ctx_int('key1_id')
    , 'system_admin', null, 1);

select pg_temp.expect_count('select * from auth.get_api_key_permissions({admin}, ''ak-test-check-unassign'', {key1_id}, 1)'
    , 0, 'all permissions removed after unassign');

-- ============================================================================
-- unassign_api_key_permissions removes individual permissions
-- ============================================================================
select auth.unassign_api_key_permissions('ak_test', pg_temp.ctx_bigint('admin'), 'ak-test-unassign-indiv', pg_temp.ctx_int('key2_id')
    , null, array ['users.read_users', 'users.read_all_users'], 1);

select pg_temp.expect_count('select * from auth.get_api_key_permissions({admin}, ''ak-test-check-unassign2'', {key2_id}, 1)'
    , 0, 'individual permissions removed');
