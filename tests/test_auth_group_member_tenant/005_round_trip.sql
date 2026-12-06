-- ============================================================================
-- Re-add and verify round-trip works: add member, check tenant, remove member
-- ============================================================================
do $$
declare
    __member_id    bigint;
    __tenant_count int;
begin
    select __user_group_member_id into __member_id
    from auth.create_user_group_member('test_agmt', pg_temp.ctx_bigint('caller'), 'test-agmt-corr', pg_temp.ctx_int('group'), pg_temp.ctx_bigint('target'));

    select count(*) into __tenant_count
    from auth.get_user_available_tenants(pg_temp.ctx_bigint('caller'), 'test-agmt-corr', pg_temp.ctx_bigint('target'));

    perform auth.delete_user_group_member('test_agmt', pg_temp.ctx_bigint('caller'), 'test-agmt-corr', pg_temp.ctx_int('group'), pg_temp.ctx_bigint('target'));

    perform pg_temp.expect_eq(jsonb_build_object('member', __member_id is not null, 'tenants', __tenant_count >= 1)
        , jsonb_build_object('member', true, 'tenants', true), 'Round-trip complete');
end $$;
