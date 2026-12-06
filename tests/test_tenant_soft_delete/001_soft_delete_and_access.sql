-- ============================================================================
-- Soft delete marks the tenant, keeps the row, and blocks access at the boundary
-- context keys: life, life_uuid, member
-- ============================================================================
do $$
declare
    __life   int := pg_temp.new_tenant('life');
    __member bigint := pg_temp.new_user('member');
begin
    perform pg_temp.add_member(
        (select user_group_id from auth.user_group where tenant_id = __life and title = 'Tenant Members'), __member, __life);
    perform pg_temp.ctx_set('life_uuid', (select uuid from auth.tenant where tenant_id = __life));
end $$;

-- the member asks for its own tenants (self-service, no permission)
select pg_temp.expect_eq(
    (select array_agg(at.__tenant_id)
     from auth.get_user_available_tenants(pg_temp.ctx_bigint('member'), 'sd-corr', pg_temp.ctx_bigint('member')) at)
    , array [pg_temp.ctx_int('life')], 'tenant available before delete');

-- ============================================================================
-- delete_tenant: denials (nothing changes)
-- ============================================================================
select pg_temp.expect_raises('select auth.delete_tenant(''sd_test'', {plain}, ''sd-corr-deny'', ''{life_uuid}'')'
    , '32001', 'delete_tenant without the permission rejected');

-- admin_b holds tenants.delete_tenant in B; another tenant needs it in tenant 1
select pg_temp.expect_raises('select auth.delete_tenant(''sd_test'', {admin_b}, ''sd-corr-deny-b'', ''{life_uuid}'', {b})'
    , '32001', 'tenant B admin cannot soft-delete another tenant');

select pg_temp.expect_eq(
    (select deleted_at from auth.tenant where tenant_id = pg_temp.ctx_int('life'))
    , null::timestamptz, 'tenant live after the rejected deletes');

-- ============================================================================
-- soft delete by the tenant-1 admin
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('deleted',
        (select jsonb_build_object('tenant_id', dt.__tenant_id, 'uuid', dt.__uuid::text, 'code', dt.__code)
         from auth.delete_tenant('sd_test', pg_temp.ctx_bigint('sys_admin'), 'sd-corr', pg_temp.ctx_get('life_uuid')::uuid) dt));
end $$;

select pg_temp.expect_eq(
    pg_temp.ctx_jsonb('deleted')
    , jsonb_build_object('tenant_id', pg_temp.ctx_int('life'), 'uuid', pg_temp.ctx_get('life_uuid'), 'code', 'fx_life')
    , 'delete_tenant returned the tenant');

select pg_temp.expect_eq(
    (select jsonb_build_object('rows', count(*), 'deleted_at', max(deleted_at) is not null, 'purged_at', max(purged_at) is not null)
     from auth.tenant where tenant_id = pg_temp.ctx_int('life'))
    , '{"rows": 1, "deleted_at": true, "purged_at": false}'::jsonb, 'row retained, deleted_at set, purged_at null');

select pg_temp.expect_eq(
    (select count(*)
     from auth.get_user_available_tenants(pg_temp.ctx_bigint('member'), 'sd-corr', pg_temp.ctx_bigint('member')))
    , 0::bigint, 'soft-deleted tenant excluded from available tenants');

-- management view: tenant 1 lists every tenant, the soft-deleted one included
select pg_temp.expect_eq(
    (select jsonb_build_object('rows', count(*), 'deleted_at', bool_and(gt.__deleted_at is not null)
                             , 'purged_at', bool_or(gt.__purged_at is not null))
     from auth.get_tenants(pg_temp.ctx_bigint('sys_admin'), 'sd-corr', 1) gt
     where gt.__tenant_id = pg_temp.ctx_int('life'))
    , '{"rows": 1, "deleted_at": true, "purged_at": false}'::jsonb, 'get_tenants exposes deleted_at for management');

-- with _target_tenant_id, tenants.get_all_tenants is checked in tenant 1 (B-15, v2.27), so the
-- tenant-1 admin looks up the soft-deleted tenant by id, e.g. to restore or purge it
select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('id', gt.__tenant_id, 'deleted_at', gt.__deleted_at is not null))
     from auth.get_tenants(pg_temp.ctx_bigint('sys_admin'), 'sd-corr', 1, pg_temp.ctx_int('life')) gt)
    , jsonb_build_array(jsonb_build_object('id', pg_temp.ctx_int('life'), 'deleted_at', true))
    , 'get_tenants by target id finds the soft-deleted tenant');

select pg_temp.expect_eq(
    (select jsonb_build_object('deleted_at', gt.__deleted_at is not null, 'purged_at', gt.__purged_at is not null)
     from auth.get_tenant_by_id(pg_temp.ctx_int('life')) gt)
    , '{"deleted_at": true, "purged_at": false}'::jsonb, 'get_tenant_by_id exposes deleted_at / purged_at');
