-- ============================================================================
-- auth.delete_user_group_member succeeds
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('count_before', (select count(*) from auth.user_group_member
                                             where user_group_id = pg_temp.ctx_int('group') and user_id = pg_temp.ctx_bigint('target')));
    perform auth.delete_user_group_member('test_agmt', pg_temp.ctx_bigint('caller'), 'test-agmt-corr'
        , pg_temp.ctx_int('group'), pg_temp.ctx_bigint('target'));
end $$;

select pg_temp.expect_eq(
    format('%s -> %s', pg_temp.ctx_get('count_before')
        , (select count(*) from auth.user_group_member
           where user_group_id = pg_temp.ctx_int('group') and user_id = pg_temp.ctx_bigint('target')))
    , '1 -> 0', 'Member removed');

-- ============================================================================
-- auth.get_user_available_tenants returns empty after removal
-- ============================================================================
select pg_temp.expect_count('select from auth.get_user_available_tenants({caller}, ''test-agmt-corr'', {target})'
    , 0, 'No available tenants after group removal');
