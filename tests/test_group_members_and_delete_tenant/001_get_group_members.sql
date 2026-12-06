-- ==========================================
-- get_user_group_members returns the group's one member
-- (was failing with: column ugm.created_at_by does not exist)
-- ==========================================
select pg_temp.expect_eq(
    (select string_agg(m.__user_id::text, ',')
     from unsecure.get_user_group_members('test_gm_dt', pg_temp.ctx_bigint('member'), pg_temp.ctx_int('group'), 1) m)
    , pg_temp.ctx_get('member'), 'get_user_group_members returns exactly the group''s member');

-- ==========================================
-- get_user_group_members returns correct columns
-- ==========================================
select pg_temp.expect_eq(
    (select format('%s, %s, %s', m.__created_by, m.__user_display_name, m.__member_type_code)
     from unsecure.get_user_group_members('test_gm_dt', pg_temp.ctx_bigint('member'), pg_temp.ctx_int('group'), 1) m
     where m.__user_id = pg_temp.ctx_bigint('member'))
    , 'fixture, Fx member, manual', 'Returned correct created_by, display_name, type');

-- ==========================================
-- get_user_group_members with invalid group raises error
-- ==========================================
select pg_temp.expect_raises('select * from unsecure.get_user_group_members(''test_gm_dt'', {member}, -999, 1)'
    , '33011', 'Correctly raised error for non-existent group');
