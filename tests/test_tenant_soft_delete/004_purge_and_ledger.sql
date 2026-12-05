-- ============================================================================
-- Purge destroys the tenant and burns its code forever (identity ledger)
-- ============================================================================
do $$
declare
    __uuid uuid;
begin
    -- soft delete then purge (two-step)
    select ct.__uuid from auth.create_tenant('sd_test', 1, 'c', 'SD Purge', 'sd_purge') ct into __uuid;
    perform pg_temp.ctx_set('purge', (select tenant_id from auth.tenant where uuid = __uuid));
    perform auth.delete_tenant('sd_test', 1, 'c', __uuid);
    perform auth.purge_tenant('sd_test', 1, 'c', __uuid);

    -- title-derived code: create by title only, soft delete, purge
    select ct.__uuid from auth.create_tenant('sd_test', 1, 'c', 'SD Derived Name') ct into __uuid;
    perform auth.delete_tenant('sd_test', 1, 'c', __uuid);
    perform auth.purge_tenant('sd_test', 1, 'c', __uuid);

    -- soft deleted only, the row lives
    select ct.__uuid from auth.create_tenant('sd_test', 1, 'c', 'SD Soft Only', 'sd_soft_only') ct into __uuid;
    perform auth.delete_tenant('sd_test', 1, 'c', __uuid);
end $$;

select pg_temp.expect_eq(
    (select count(*) from auth.tenant where tenant_id = pg_temp.ctx_int('purge'))
    , 0::bigint, 'tenant row physically removed after purge');

select pg_temp.expect_eq(
    (select jsonb_build_object('rows', count(*), 'purged_at', max(purged_at) is not null)
     from auth.tenant_identity where code = 'sd_purge')
    , '{"rows": 1, "purged_at": true}'::jsonb, 'identity ledger retained + purged_at stamped');

-- explicit code can never be reused
select pg_temp.expect_raises('select auth.create_tenant(''sd_test'', 1, ''c'', ''SD Purge Redux'', ''sd_purge'')'
    , '34004', 'purged code cannot be reused');

-- the title-derived code is burned too
select pg_temp.expect_raises('select auth.create_tenant(''sd_test'', 1, ''c'', ''SD Derived Name'')'
    , '34004', 'same-title / derived-code reuse blocked');

-- a soft-deleted (not purged) code is also unreusable while the row lives
select pg_temp.expect_raises('select auth.create_tenant(''sd_test'', 1, ''c'', ''SD Soft Only Redux'', ''sd_soft_only'')'
    , '34004', 'soft-deleted code cannot be reused');
