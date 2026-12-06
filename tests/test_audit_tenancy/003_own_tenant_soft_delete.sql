-- ============================================================================
-- Admin of B may soft-delete B itself; restoring or purging it needs tenant 1.
-- ============================================================================
select pg_temp.expect_eq(
    (select d.__tenant_id from auth.delete_tenant('audit05', pg_temp.ctx_bigint('admin_b')
        , 'audit05-t3', pg_temp.ctx_get('b_uuid')::uuid, pg_temp.ctx_int('b_id')) d)
    , pg_temp.ctx_int('b_id'), 'admin of B soft-deletes B, delete_tenant returns B');

select pg_temp.expect_true(
    (select deleted_at is not null from auth.tenant where tenant_id = pg_temp.ctx_int('b_id'))
    , 'B is soft-deleted');

select pg_temp.expect_raises('select auth.restore_tenant(''audit05'', {admin_b}, ''audit05-t3'', ''{b_uuid}'', {b_id})'
    , '32001', 'admin of B restores B');

select pg_temp.expect_raises('select auth.purge_tenant(''audit05'', {admin_b}, ''audit05-t3'', ''{b_uuid}'', {b_id})'
    , '32001', 'admin of B purges B');

select pg_temp.expect_true(
    (select deleted_at is not null from auth.tenant where tenant_id = pg_temp.ctx_int('b_id'))
    , 'B is still soft-deleted, not purged');
