-- ============================================================================
-- Restore reverses a soft delete and re-grants access
-- ============================================================================
do $$
declare
    __member bigint;
    __uuid   uuid;
    __tid    int;
    __gid    int;
begin
    select r.__user_id
    from auth.register_user('sd_test', 1, 'c', 'sd_restore@test.com', 'h', 'SD Restore') r
    into __member;

    select ct.__uuid from auth.create_tenant('sd_test', 1, 'c', 'SD Restore Tenant', 'sd_restore') ct into __uuid;
    select tenant_id from auth.tenant where uuid = __uuid into __tid;
    select user_group_id from auth.user_group where tenant_id = __tid and title = 'Tenant Members' into __gid;
    perform unsecure.create_user_group_member('sd_test', 1, 'c', __gid, __member, __tid);

    perform auth.delete_tenant('sd_test', 1, 'c', __uuid);
    perform auth.restore_tenant('sd_test', 1, 'c', __uuid);

    perform pg_temp.ctx_set('restore_member', __member);
    perform pg_temp.ctx_set('restore', __tid);
end $$;

select pg_temp.expect_eq(
    (select deleted_at from auth.tenant where tenant_id = pg_temp.ctx_int('restore'))
    , null::timestamptz, 'deleted_at cleared after restore');

select pg_temp.expect_eq(
    (select count(*) from auth.get_user_available_tenants(1, 'c', pg_temp.ctx_bigint('restore_member'))
     where __tenant_id = pg_temp.ctx_int('restore'))
    , 1::bigint, 'tenant available again after restore');
