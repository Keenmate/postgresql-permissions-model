-- ============================================================================
-- Purge destroys the tenant and burns its code forever (identity ledger)
-- context keys: purge, purge_uuid
-- ============================================================================
do $$
declare
    __sys  bigint := pg_temp.ctx_bigint('sys_admin');
    __uuid uuid;
begin
    select ct.__uuid from auth.create_tenant('sd_test', __sys, 'c', 'SD Purge', 'sd_purge') ct into __uuid;
    perform pg_temp.ctx_set('purge', (select tenant_id from auth.tenant where uuid = __uuid));
    perform pg_temp.ctx_set('purge_uuid', __uuid);
    perform auth.delete_tenant('sd_test', __sys, 'c', __uuid);
end $$;

-- ============================================================================
-- purge_tenant needs tenants.purge_tenant in tenant 1 (delete_tenant is not enough)
-- ============================================================================
select pg_temp.expect_raises('select auth.purge_tenant(''sd_test'', {deleter}, ''c'', ''{purge_uuid}'')'
    , '32001', 'purge_tenant with only tenants.delete_tenant rejected');

select pg_temp.expect_raises('select auth.purge_tenant(''sd_test'', {admin_b}, ''c'', ''{purge_uuid}'', {b})'
    , '32001', 'tenant B admin cannot purge another tenant');

select pg_temp.expect_count('select from auth.tenant where tenant_id = {purge}', 1, 'tenant row kept after the rejected purges');

-- ============================================================================
-- soft delete then purge (two-step); a title-derived code; a soft-deleted-only tenant
-- ============================================================================
do $$
declare
    __sys  bigint := pg_temp.ctx_bigint('sys_admin');
    __uuid uuid;
begin
    perform auth.purge_tenant('sd_test', __sys, 'c', pg_temp.ctx_get('purge_uuid')::uuid);

    -- title-derived code: create by title only, soft delete, purge
    select ct.__uuid from auth.create_tenant('sd_test', __sys, 'c', 'SD Derived Name') ct into __uuid;
    perform auth.delete_tenant('sd_test', __sys, 'c', __uuid);
    perform auth.purge_tenant('sd_test', __sys, 'c', __uuid);

    -- soft deleted only, the row lives
    select ct.__uuid from auth.create_tenant('sd_test', __sys, 'c', 'SD Soft Only', 'sd_soft_only') ct into __uuid;
    perform auth.delete_tenant('sd_test', __sys, 'c', __uuid);
end $$;

select pg_temp.expect_count('select from auth.tenant where tenant_id = {purge}', 0, 'tenant row physically removed after purge');

select pg_temp.expect_eq(
    (select jsonb_build_object('rows', count(*), 'purged_at', max(purged_at) is not null
                             , 'original_tenant_id', max(original_tenant_id), 'uuid', max(uuid::text))
     from auth.tenant_identity where code = 'sd_purge')
    , jsonb_build_object('rows', 1, 'purged_at', true, 'original_tenant_id', pg_temp.ctx_int('purge')
        , 'uuid', pg_temp.ctx_get('purge_uuid'))
    , 'identity ledger retained + purged_at stamped');

-- explicit code can never be reused
select pg_temp.expect_raises('select auth.create_tenant(''sd_test'', {sys_admin}, ''c'', ''SD Purge Redux'', ''sd_purge'')'
    , '34004', 'purged code cannot be reused');

-- the title-derived code is burned too
select pg_temp.expect_raises('select auth.create_tenant(''sd_test'', {sys_admin}, ''c'', ''SD Derived Name'')'
    , '34004', 'same-title / derived-code reuse blocked');

-- a soft-deleted (not purged) code is also unreusable while the row lives
select pg_temp.expect_raises('select auth.create_tenant(''sd_test'', {sys_admin}, ''c'', ''SD Soft Only Redux'', ''sd_soft_only'')'
    , '34004', 'soft-deleted code cannot be reused');
