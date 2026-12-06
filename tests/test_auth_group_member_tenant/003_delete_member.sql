-- ============================================================================
-- auth.delete_user_group_member: permission and tenant checks
-- ============================================================================
select pg_temp.expect_raises('select auth.delete_user_group_member(''test_agmt'', {reader}, ''agmt-5d'', {group}, {target}, {a})'
    , '32001', 'delete_user_group_member without groups.delete_member');

select pg_temp.expect_raises('select auth.delete_user_group_member(''test_agmt'', {admin_b}, ''agmt-5e'', {group}, {target}, {b})'
    , '33011', 'delete_user_group_member on A''s group by the admin of B');

-- ============================================================================
-- auth.delete_user_group_member by the admin of A
-- ============================================================================
select pg_temp.ctx_set('count_before', (select count(*) from auth.user_group_member
                                        where user_group_id = pg_temp.ctx_int('group') and user_id = pg_temp.ctx_bigint('target')));

select auth.delete_user_group_member('test_agmt', pg_temp.ctx_bigint('admin'), 'agmt-5'
    , pg_temp.ctx_int('group'), pg_temp.ctx_bigint('target'), pg_temp.ctx_int('a'));

select pg_temp.expect_eq(
    format('%s -> %s', pg_temp.ctx_get('count_before')
        , (select count(*) from auth.user_group_member
           where user_group_id = pg_temp.ctx_int('group') and user_id = pg_temp.ctx_bigint('target')))
    , '1 -> 0', 'Member removed (denied calls left it in place)');

-- ============================================================================
-- auth.get_user_available_tenants returns empty after removal
-- ============================================================================
select pg_temp.expect_count('select from auth.get_user_available_tenants({admin}, ''agmt-5t'', {target}, {a})'
    , 0, 'No available tenants after group removal');
