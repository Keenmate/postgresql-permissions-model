-- ============================================================================
-- auth.create_user_group_member succeeds (exercises can_manage_user_group)
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('member', (select __user_group_member_id
                                       from auth.create_user_group_member('test_agmt', pg_temp.ctx_bigint('caller'), 'test-agmt-corr'
                                           , pg_temp.ctx_int('group'), pg_temp.ctx_bigint('target'))));
end $$;

select pg_temp.expect_true(pg_temp.ctx_bigint('member') is not null, 'Member created');

-- ============================================================================
-- auth.get_user_group_members returns the added member
-- ============================================================================
select pg_temp.expect_true(
    (select count(*)
     from auth.get_user_group_members('test_agmt', pg_temp.ctx_bigint('caller'), 'test-agmt-corr', pg_temp.ctx_int('group'))) >= 1
    , 'Found member(s) in group');

-- ============================================================================
-- auth.get_user_assigned_groups shows the group for target user
-- ============================================================================
select pg_temp.expect_count('select from auth.get_user_assigned_groups({caller}, ''test-agmt-corr'', {target})
                             where __user_group_code = ''agmt_test_group'''
    , 1, 'Target user found in agmt_test_group');
