-- ============================================================================
-- Round trip: add member, A becomes available, remove member, A is gone
-- ============================================================================
select auth.create_user_group_member('test_agmt', pg_temp.ctx_bigint('admin'), 'agmt-7'
    , pg_temp.ctx_int('group'), pg_temp.ctx_bigint('target'), pg_temp.ctx_int('a'));

select pg_temp.expect_eq(
    (select string_agg(t.__tenant_id::text, ',')
     from auth.get_user_available_tenants(pg_temp.ctx_bigint('admin'), 'agmt-7', pg_temp.ctx_bigint('target'), pg_temp.ctx_int('a')) t)
    , pg_temp.ctx_get('a'), 'Round trip: re-added member sees A');

select auth.delete_user_group_member('test_agmt', pg_temp.ctx_bigint('admin'), 'agmt-7'
    , pg_temp.ctx_int('group'), pg_temp.ctx_bigint('target'), pg_temp.ctx_int('a'));

select pg_temp.expect_eq(
    jsonb_build_object('members', (select count(*) from auth.user_group_member where user_group_id = pg_temp.ctx_int('group'))
        , 'tenants', (select count(*) from auth.get_user_available_tenants(pg_temp.ctx_bigint('admin'), 'agmt-7', pg_temp.ctx_bigint('target'), pg_temp.ctx_int('a'))))
    , jsonb_build_object('members', 0, 'tenants', 0), 'Round trip: removed member sees no tenant');
