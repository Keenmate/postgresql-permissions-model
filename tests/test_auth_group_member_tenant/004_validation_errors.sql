-- ============================================================================
-- auth.create_user_group_member on inactive group fails
-- ============================================================================
update auth.user_group set is_active = false, updated_by = 'test_agmt' where user_group_id = pg_temp.ctx_int('group');

select pg_temp.expect_raises('select auth.create_user_group_member(''test_agmt'', {admin}, ''agmt-6'', {group}, {target}, {a})'
    , '33012', 'Correctly rejected inactive group');

update auth.user_group set is_active = true, updated_by = 'test_agmt' where user_group_id = pg_temp.ctx_int('group');

-- ============================================================================
-- auth.create_user_group_member on external group fails
-- ============================================================================
update auth.user_group set is_external = true, updated_by = 'test_agmt' where user_group_id = pg_temp.ctx_int('group');

select pg_temp.expect_raises('select auth.create_user_group_member(''test_agmt'', {admin}, ''agmt-6'', {group}, {target}, {a})'
    , '33013', 'Correctly rejected external group');

update auth.user_group set is_external = false, updated_by = 'test_agmt' where user_group_id = pg_temp.ctx_int('group');

-- ============================================================================
-- auth.create_user_group_member on nonexistent group fails
-- ============================================================================
select pg_temp.expect_raises('select auth.create_user_group_member(''test_agmt'', {admin}, ''agmt-6'', -999, {target}, {a})'
    , '33011', 'Correctly raised group not found');

select pg_temp.expect_count('select from auth.user_group_member where user_group_id = {group}'
    , 0, 'rejected adds left the group empty');
