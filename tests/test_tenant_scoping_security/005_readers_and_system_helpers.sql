-- ============================================================================
-- get_tenant_groups returns code in __group_code and title in __group_title
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('code', g.__group_code, 'title', g.__group_title)
     from auth.get_tenant_groups('tss_test', pg_temp.ctx_bigint('admin'), 'tss-10', 1) g
     where g.__user_group_id = pg_temp.ctx_int('group_a'))
    , '{"code": "tss_group_a", "title": "TSS Group A"}'::jsonb, 'code and title in the right columns');

-- ============================================================================
-- *_as_system group helpers return their row; member helper stays in _tenant_id
-- ============================================================================
do $$
declare
    __tenant_b_id int := pg_temp.ctx_int('tenant_b');
    __group       auth.user_group;
    __member      auth.user_group_member;
begin
    -- same title in both tenants; the member helper must pick the one in _tenant_id
    select * from unsecure.create_user_group_as_system('TSS Shared Title', _tenant_id := 1) into __group;
    perform pg_temp.assert_not_null(__group.user_group_id, 'create_user_group_as_system returned a row');

    select * from unsecure.create_user_group_as_system('TSS Shared Title', _tenant_id := __tenant_b_id) into __group;
    perform pg_temp.assert_eq(__group.tenant_id, __tenant_b_id, 'create_user_group_as_system returned the tenant B row');

    select * from unsecure.create_user_group_member_as_system('tss_plain', 'TSS Shared Title', __tenant_b_id) into __member;
    perform pg_temp.assert_not_null(__member.member_id, 'create_user_group_member_as_system returned a row');
    perform pg_temp.expect_eq(__member.user_group_id, __group.user_group_id
        , 'helpers return rows and resolve the group in _tenant_id');
end $$;
