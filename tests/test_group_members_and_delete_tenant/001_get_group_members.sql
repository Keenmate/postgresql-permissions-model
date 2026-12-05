-- ==========================================
-- get_user_group_members executes without error
-- (was failing with: column ugm.created_at_by does not exist)
-- ==========================================
select pg_temp.expect_ok('select * from unsecure.get_user_group_members(''test_gm_dt'', {user_id}, {group_id}, 1)'
    , 'get_user_group_members executes without column error');

-- ==========================================
-- get_user_group_members returns correct columns
-- ==========================================
select pg_temp.expect_eq(
    (select format('%s, %s, %s', m.__created_by, m.__user_display_name, m.__member_type_code)
     from unsecure.get_user_group_members('test_gm_dt', pg_temp.ctx_bigint('user_id'), pg_temp.ctx_int('group_id'), 1) m
     limit 1)
    , 'test_gm_dt, Test GM DT User, manual', 'Returned correct created_by, display_name, type');

-- ==========================================
-- get_user_group_members with invalid group raises error
-- ==========================================
select pg_temp.expect_raises('select * from unsecure.get_user_group_members(''test_gm_dt'', {user_id}, -999, 1)'
    , '33011', 'Correctly raised error for non-existent group');
