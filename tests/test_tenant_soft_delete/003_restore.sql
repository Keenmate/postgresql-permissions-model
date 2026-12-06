-- ============================================================================
-- Restore reverses a soft delete and re-grants access
-- context keys: restore, restore_uuid, restore_member
-- ============================================================================
do $$
declare
    __tid    int := pg_temp.new_tenant('restore');
    __member bigint := pg_temp.new_user('restore_member');
begin
    perform pg_temp.add_member(
        (select user_group_id from auth.user_group where tenant_id = __tid and title = 'Tenant Members'), __member, __tid);
    perform pg_temp.ctx_set('restore_uuid', (select uuid from auth.tenant where tenant_id = __tid));
    perform auth.delete_tenant('sd_test', pg_temp.ctx_bigint('sys_admin'), 'c', (select uuid from auth.tenant where tenant_id = __tid));
end $$;

-- ============================================================================
-- restore_tenant needs tenants.delete_tenant in tenant 1
-- ============================================================================
select pg_temp.expect_raises('select auth.restore_tenant(''sd_test'', {plain}, ''c'', ''{restore_uuid}'')'
    , '32001', 'restore_tenant without the permission rejected');

select pg_temp.expect_raises('select auth.restore_tenant(''sd_test'', {admin_b}, ''c'', ''{restore_uuid}'', {b})'
    , '32001', 'tenant B admin cannot restore another tenant');

select pg_temp.expect_true(
    (select deleted_at is not null from auth.tenant where tenant_id = pg_temp.ctx_int('restore'))
    , 'tenant still soft-deleted after the rejected restores');

-- ============================================================================
-- the tenant-1 admin restores it
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('restored',
        (select jsonb_build_object('tenant_id', rt.__tenant_id, 'uuid', rt.__uuid::text, 'code', rt.__code)
         from auth.restore_tenant('sd_test', pg_temp.ctx_bigint('sys_admin'), 'c', pg_temp.ctx_get('restore_uuid')::uuid) rt));
end $$;

select pg_temp.expect_eq(
    pg_temp.ctx_jsonb('restored')
    , jsonb_build_object('tenant_id', pg_temp.ctx_int('restore'), 'uuid', pg_temp.ctx_get('restore_uuid'), 'code', 'fx_restore')
    , 'restore_tenant returned the tenant');

select pg_temp.expect_eq(
    (select deleted_at from auth.tenant where tenant_id = pg_temp.ctx_int('restore'))
    , null::timestamptz, 'deleted_at cleared after restore');

select pg_temp.expect_eq(
    (select array_agg(at.__tenant_id)
     from auth.get_user_available_tenants(pg_temp.ctx_bigint('restore_member'), 'c', pg_temp.ctx_bigint('restore_member')) at)
    , array [pg_temp.ctx_int('restore')], 'tenant available again after restore');
