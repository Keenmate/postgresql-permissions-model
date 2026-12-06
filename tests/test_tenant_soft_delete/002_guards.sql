-- ============================================================================
-- Guards: protected tenants, double-delete, restore/purge state requirements
--   (all calls by sys_admin, so the guard - not the permission - decides)
-- context keys: t1_uuid, norem_uuid, double_uuid, live_uuid
-- ============================================================================
do $$
declare
    __sys  bigint := pg_temp.ctx_bigint('sys_admin');
    __uuid uuid;
begin
    perform pg_temp.ctx_set('t1_uuid', (select uuid from auth.tenant where tenant_id = 1));

    select ct.__uuid from auth.create_tenant('sd_test', __sys, 'c', 'SD NonRemovable', 'sd_norem', _is_removable := false) ct into __uuid;
    perform pg_temp.ctx_set('norem_uuid', __uuid);

    select ct.__uuid from auth.create_tenant('sd_test', __sys, 'c', 'SD Double', 'sd_double') ct into __uuid;
    perform auth.delete_tenant('sd_test', __sys, 'c', __uuid);
    perform pg_temp.ctx_set('double_uuid', __uuid);

    select ct.__uuid from auth.create_tenant('sd_test', __sys, 'c', 'SD Live', 'sd_live') ct into __uuid;
    perform pg_temp.ctx_set('live_uuid', __uuid);
end $$;

-- (a) system tenant 1 cannot be soft-deleted
select pg_temp.expect_raises('select auth.delete_tenant(''sd_test'', {sys_admin}, ''c'', ''{t1_uuid}'')'
    , '34007', 'tenant 1 protected');

-- (b) is_removable = false is protected
select pg_temp.expect_raises('select auth.delete_tenant(''sd_test'', {sys_admin}, ''c'', ''{norem_uuid}'')'
    , '34007', 'non-removable tenant protected');

-- (c) double soft-delete is rejected
select pg_temp.expect_raises('select auth.delete_tenant(''sd_test'', {sys_admin}, ''c'', ''{double_uuid}'')'
    , '34005', 'already-deleted rejected');

-- (d) restoring a live (not-deleted) tenant is rejected
select pg_temp.expect_raises('select auth.restore_tenant(''sd_test'', {sys_admin}, ''c'', ''{live_uuid}'')'
    , '34006', 'restore requires a soft-deleted tenant');

-- (e) purge requires soft-delete first
select pg_temp.expect_raises('select auth.purge_tenant(''sd_test'', {sys_admin}, ''c'', ''{live_uuid}'')'
    , '34006', 'purge requires soft-delete first');

-- (f) an unknown uuid is not found
select pg_temp.expect_raises('select auth.delete_tenant(''sd_test'', {sys_admin}, ''c'', ''00000000-0000-0000-0000-000000000000'')'
    , '34003', 'unknown tenant uuid not found');

-- the guards left every tenant as it was
select pg_temp.expect_eq(
    (select jsonb_object_agg(code, deleted_at is not null)
     from auth.tenant where code in ('sd_norem', 'sd_double', 'sd_live'))
    , '{"sd_norem": false, "sd_double": true, "sd_live": false}'::jsonb, 'guarded tenants unchanged');
