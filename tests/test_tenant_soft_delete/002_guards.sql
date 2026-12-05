-- ============================================================================
-- Guards: protected tenants, double-delete, restore/purge state requirements
-- ============================================================================
do $$
declare
    __uuid uuid;
begin
    perform pg_temp.ctx_set('t1_uuid', (select uuid from auth.tenant where tenant_id = 1));

    select ct.__uuid from auth.create_tenant('sd_test', 1, 'c', 'SD NonRemovable', 'sd_norem', _is_removable := false) ct into __uuid;
    perform pg_temp.ctx_set('norem_uuid', __uuid);

    select ct.__uuid from auth.create_tenant('sd_test', 1, 'c', 'SD Double', 'sd_double') ct into __uuid;
    perform auth.delete_tenant('sd_test', 1, 'c', __uuid);
    perform pg_temp.ctx_set('double_uuid', __uuid);

    select ct.__uuid from auth.create_tenant('sd_test', 1, 'c', 'SD Live', 'sd_live') ct into __uuid;
    perform pg_temp.ctx_set('live_uuid', __uuid);
end $$;

-- (a) system tenant 1 cannot be soft-deleted
select pg_temp.expect_raises('select auth.delete_tenant(''sd_test'', 1, ''c'', ''{t1_uuid}'')'
    , '34007', 'tenant 1 protected');

-- (b) is_removable = false is protected
select pg_temp.expect_raises('select auth.delete_tenant(''sd_test'', 1, ''c'', ''{norem_uuid}'')'
    , '34007', 'non-removable tenant protected');

-- (c) double soft-delete is rejected
select pg_temp.expect_raises('select auth.delete_tenant(''sd_test'', 1, ''c'', ''{double_uuid}'')'
    , '34005', 'already-deleted rejected');

-- (d) restoring a live (not-deleted) tenant is rejected
select pg_temp.expect_raises('select auth.restore_tenant(''sd_test'', 1, ''c'', ''{live_uuid}'')'
    , '34006', 'restore requires a soft-deleted tenant');

-- (e) purge requires soft-delete first
select pg_temp.expect_raises('select auth.purge_tenant(''sd_test'', 1, ''c'', ''{live_uuid}'')'
    , '34006', 'purge requires soft-delete first');
