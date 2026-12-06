-- ============================================================================
-- SETUP: re-add target to group (removed in 003, re-added/removed in 005)
-- ============================================================================
select auth.create_user_group_member('test_agmt', pg_temp.ctx_bigint('caller'), 'test-agmt-corr', pg_temp.ctx_int('group'), pg_temp.ctx_bigint('target'));

-- ============================================================================
-- is_group_member returns true for actual member
-- ============================================================================
select pg_temp.expect_eq(auth.is_group_member(pg_temp.ctx_bigint('target'), 'test-agmt-corr', pg_temp.ctx_int('group'), 1)
    , true, 'is_group_member returned true');

-- ============================================================================
-- is_group_member returns false for non-member (the system user is not a member)
-- ============================================================================
select pg_temp.expect_eq(auth.is_group_member(pg_temp.ctx_bigint('caller'), 'test-agmt-corr', pg_temp.ctx_int('group'), 1)
    , false, 'is_group_member returned false for non-member');

-- ============================================================================
-- is_group_member returns false after member removal
-- ============================================================================
do $$
declare
    __before boolean := auth.is_group_member(pg_temp.ctx_bigint('target'), 'test-agmt-corr', pg_temp.ctx_int('group'), 1);
begin
    perform auth.delete_user_group_member('test_agmt', pg_temp.ctx_bigint('caller'), 'test-agmt-corr', pg_temp.ctx_int('group'), pg_temp.ctx_bigint('target'));

    perform pg_temp.expect_eq(jsonb_build_object('before', __before
                                  , 'after', auth.is_group_member(pg_temp.ctx_bigint('target'), 'test-agmt-corr', pg_temp.ctx_int('group'), 1))
        , jsonb_build_object('before', true, 'after', false), 'is_group_member true -> false after removal');
end $$;

-- ============================================================================
-- can_manage_user_group succeeds for system user (tenant owner)
-- ============================================================================
select pg_temp.expect_eq(auth.can_manage_user_group(pg_temp.ctx_bigint('caller'), 'test-agmt-corr', pg_temp.ctx_int('group'), 'groups.create_member', 1)
    , true, 'can_manage_user_group returned true');
