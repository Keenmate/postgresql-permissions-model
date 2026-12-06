-- ============================================================================
-- auth.create_user_group_member on inactive group fails
-- ============================================================================
update auth.user_group set is_active = false, updated_by = 'test_agmt' where user_group_id = pg_temp.ctx_int('group');

select pg_temp.expect_raises('select auth.create_user_group_member(''test_agmt'', {caller}, ''test-agmt-corr'', {group}, {target})'
    , '33012', 'Correctly rejected inactive group');

update auth.user_group set is_active = true, updated_by = 'test_agmt' where user_group_id = pg_temp.ctx_int('group');

-- ============================================================================
-- auth.create_user_group_member on external group fails
-- ============================================================================
update auth.user_group set is_external = true, updated_by = 'test_agmt' where user_group_id = pg_temp.ctx_int('group');

select pg_temp.expect_raises('select auth.create_user_group_member(''test_agmt'', {caller}, ''test-agmt-corr'', {group}, {target})'
    , '33013', 'Correctly rejected external group');

update auth.user_group set is_external = false, updated_by = 'test_agmt' where user_group_id = pg_temp.ctx_int('group');

-- ============================================================================
-- auth.create_user_group_member on nonexistent group fails
-- ============================================================================
select pg_temp.expect_raises('select auth.create_user_group_member(''test_agmt'', {caller}, ''test-agmt-corr'', -999, {target})'
    , '33011', 'Correctly raised group not found');
