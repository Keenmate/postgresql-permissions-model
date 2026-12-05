-- ============================================================================
-- baseline: every path grants
-- ============================================================================
select pg_temp.expect_eq(pg_temp.can_all(), 'group true, direct true, mapped true, owner true'
    , 'group, direct, mapped and owner all grant');

-- ============================================================================
-- a disabled group grants nothing; membership kept; re-enable restores
-- (before v2.7 the rebuild after the disable re-granted everything)
-- ============================================================================
do $$
begin
    update auth.user_group set is_active = false where user_group_id = pg_temp.ctx_int('g_id');

    perform pg_temp.assert_false(pg_temp.can('u_group'), 'member of a disabled group still has the permission');
    perform pg_temp.assert_raises(pg_temp.fill('select auth.has_permission({u_group}, ''audit04'', ''{perm}'', {b_id})')
        , '32001', 'throwing check of a disabled group member');
    perform pg_temp.assert_true(exists(select from auth.user_group_member where user_group_id = pg_temp.ctx_int('g_id'))
        , 'membership was kept');

    update auth.user_group set is_active = true where user_group_id = pg_temp.ctx_int('g_id');
    perform pg_temp.expect_true(pg_temp.can('u_group'), 'disabled group denies (32001), membership kept, re-enable restores');
end $$;

-- ============================================================================
-- mapped membership counts only while the provider is active and the user's
-- identity at that provider is not disabled
-- ============================================================================
do $$
begin
    update auth.provider set is_active = false where code = 'audit04_idp';
    perform pg_temp.assert_false(pg_temp.can('u_mapped'), 'mapped membership of an inactive provider still grants');
    update auth.provider set is_active = true where code = 'audit04_idp';
    perform pg_temp.assert_true(pg_temp.can('u_mapped'), 're-enabled provider grants again');

    update auth.user_identity set is_active = false where user_id = pg_temp.ctx_bigint('u_mapped') and provider_code = 'audit04_idp';
    perform pg_temp.assert_false(pg_temp.can('u_mapped'), 'mapped membership of a disabled identity still grants');
    update auth.user_identity set is_active = true where user_id = pg_temp.ctx_bigint('u_mapped') and provider_code = 'audit04_idp';
    perform pg_temp.expect_true(pg_temp.can('u_mapped'), 'provider and identity disable deny, re-enable restores');
end $$;
