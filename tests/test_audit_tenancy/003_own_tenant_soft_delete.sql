-- ============================================================================
-- Admin of B may soft-delete B itself; restoring or purging it needs tenant 1.
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('deleted_id', (select d.__tenant_id from auth.delete_tenant('audit05', pg_temp.ctx_bigint('admin_b')
        , 'audit05-t3', pg_temp.ctx_get('b_uuid')::uuid, pg_temp.ctx_int('b_id')) d));
end $$;

do $$
begin
    perform pg_temp.assert_eq(pg_temp.ctx_int('deleted_id'), pg_temp.ctx_int('b_id'), 'delete_tenant returns B');
    perform pg_temp.assert_raises(pg_temp.fill('select auth.restore_tenant(''audit05'', {admin_b}, ''audit05-t3'', ''{b_uuid}'', {b_id})')
        , '32001', 'restore own');
    perform pg_temp.assert_raises(pg_temp.fill('select auth.purge_tenant(''audit05'', {admin_b}, ''audit05-t3'', ''{b_uuid}'', {b_id})')
        , '32001', 'purge own');

    perform pg_temp.expect_eq(
        (select deleted_at is not null from auth.tenant where tenant_id = pg_temp.ctx_int('b_id')), true
        , 'B soft-deleted by its admin; restore and purge 32001');
end $$;
