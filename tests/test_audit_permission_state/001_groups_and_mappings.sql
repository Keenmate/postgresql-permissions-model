-- ============================================================================
-- baseline: every path grants
-- ============================================================================
select pg_temp.expect_eq(pg_temp.can_all(), 'group true, direct true, mapped true, owner true'
    , 'group, direct, mapped and owner all grant');

-- ============================================================================
-- a disabled group grants nothing; membership kept; re-enable restores
-- (before v2.7 the rebuild after the disable re-granted everything)
-- ============================================================================
update auth.user_group set is_active = false where user_group_id = pg_temp.ctx_int('g_id');

select pg_temp.expect_false(pg_temp.can('u_group'), 'member of a disabled group has no permission (silent check)');

select pg_temp.expect_raises('select auth.has_permission({u_group}, ''audit04'', ''{perm}'', {b_id})'
    , '32001', 'throwing check of a disabled group member');

select pg_temp.expect_count('select 1 from auth.user_group_member where user_group_id = {g_id} and user_id = {u_group}'
    , 1, 'the disabled group''s membership is kept');

update auth.user_group set is_active = true where user_group_id = pg_temp.ctx_int('g_id');

select pg_temp.expect_true(pg_temp.can('u_group'), 're-enabled group grants again');

-- ============================================================================
-- mapped membership counts only while the provider is active and the user's
-- identity at that provider is not disabled
-- ============================================================================
update auth.provider set is_active = false where code = 'audit04_idp';

select pg_temp.expect_false(pg_temp.can('u_mapped'), 'mapped membership of an inactive provider grants nothing');

update auth.provider set is_active = true where code = 'audit04_idp';

select pg_temp.expect_true(pg_temp.can('u_mapped'), 're-enabled provider grants again');

update auth.user_identity set is_active = false
where user_id = pg_temp.ctx_bigint('u_mapped') and provider_code = 'audit04_idp';

select pg_temp.expect_false(pg_temp.can('u_mapped'), 'mapped membership of a disabled identity grants nothing');

update auth.user_identity set is_active = true
where user_id = pg_temp.ctx_bigint('u_mapped') and provider_code = 'audit04_idp';

select pg_temp.expect_true(pg_temp.can('u_mapped'), 're-enabled identity grants again');
