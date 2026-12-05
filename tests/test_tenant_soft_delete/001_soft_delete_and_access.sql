-- ============================================================================
-- Soft delete marks the tenant, keeps the row, and blocks access at the boundary
-- ============================================================================
do $$
declare
    __member bigint;
    __uuid   uuid;
    __tid    int;
    __gid    int;
begin
    -- a member user we can check availability for
    select r.__user_id
    from auth.register_user('sd_test', 1, 'sd-corr', 'sd_member@test.com', 'h', 'SD Member') r
    into __member;

    -- fresh tenant + make the member a Tenant Member
    select ct.__uuid from auth.create_tenant('sd_test', 1, 'sd-corr', 'SD Lifecycle', 'sd_life') ct into __uuid;
    select tenant_id from auth.tenant where uuid = __uuid into __tid;
    select user_group_id from auth.user_group where tenant_id = __tid and title = 'Tenant Members' into __gid;
    perform unsecure.create_user_group_member('sd_test', 1, 'c', __gid, __member, __tid);

    perform pg_temp.ctx_set('member', __member);
    perform pg_temp.ctx_set('life_uuid', __uuid);
    perform pg_temp.ctx_set('life', __tid);
end $$;

select pg_temp.expect_eq(
    (select count(*) from auth.get_user_available_tenants(1, 'sd-corr', pg_temp.ctx_bigint('member'))
     where __tenant_id = pg_temp.ctx_int('life'))
    , 1::bigint, 'tenant available before delete');

-- soft delete
select auth.delete_tenant('sd_test', 1, 'sd-corr', pg_temp.ctx_get('life_uuid')::uuid);

select pg_temp.expect_eq(
    (select jsonb_build_object('rows', count(*), 'deleted_at', max(deleted_at) is not null, 'purged_at', max(purged_at) is not null)
     from auth.tenant where tenant_id = pg_temp.ctx_int('life'))
    , '{"rows": 1, "deleted_at": true, "purged_at": false}'::jsonb, 'row retained, deleted_at set, purged_at null');

select pg_temp.expect_eq(
    (select count(*) from auth.get_user_available_tenants(1, 'sd-corr', pg_temp.ctx_bigint('member'))
     where __tenant_id = pg_temp.ctx_int('life'))
    , 0::bigint, 'soft-deleted tenant excluded from available tenants');

select pg_temp.expect_true(
    (select gt.__deleted_at is not null from auth.get_tenants(1, 'sd-corr', 1, pg_temp.ctx_int('life')) gt)
    , 'get_tenants exposes deleted_at for management');

select pg_temp.expect_eq(
    (select jsonb_build_object('deleted_at', gt.__deleted_at is not null, 'purged_at', gt.__purged_at is not null)
     from auth.get_tenant_by_id(pg_temp.ctx_int('life')) gt)
    , '{"deleted_at": true, "purged_at": false}'::jsonb, 'get_tenant_by_id exposes deleted_at / purged_at');
