-- ============================================================================
-- Admin of B and owner of B cannot delete / restore / purge tenant C, and
-- cannot create tenants (all 32001). C stays live.
-- (Before v2.5 the permission was checked in the caller's _tenant_id and the
-- action applied to whatever _tenant_uuid named.)
-- ============================================================================
select pg_temp.expect_raises('select auth.delete_tenant(''audit05'', {admin_b}, ''audit05-t1'', ''{c_uuid}'', {b_id})'
    , '32001', 'admin_b: delete_tenant C');
select pg_temp.expect_raises('select auth.restore_tenant(''audit05'', {admin_b}, ''audit05-t1'', ''{c_uuid}'', {b_id})'
    , '32001', 'admin_b: restore_tenant C');
select pg_temp.expect_raises('select auth.purge_tenant(''audit05'', {admin_b}, ''audit05-t1'', ''{c_uuid}'', {b_id})'
    , '32001', 'admin_b: purge_tenant C');
select pg_temp.expect_raises('select auth.create_tenant(''audit05'', {admin_b}, ''audit05-t1'', ''Audit05 Rogue'', ''audit05_rogue_a'', _tenant_id := {b_id})'
    , '32001', 'admin_b: create_tenant');

select pg_temp.expect_raises('select auth.delete_tenant(''audit05'', {owner_b}, ''audit05-t1'', ''{c_uuid}'', {b_id})'
    , '32001', 'owner_b: delete_tenant C');
select pg_temp.expect_raises('select auth.restore_tenant(''audit05'', {owner_b}, ''audit05-t1'', ''{c_uuid}'', {b_id})'
    , '32001', 'owner_b: restore_tenant C');
select pg_temp.expect_raises('select auth.purge_tenant(''audit05'', {owner_b}, ''audit05-t1'', ''{c_uuid}'', {b_id})'
    , '32001', 'owner_b: purge_tenant C');
select pg_temp.expect_raises('select auth.create_tenant(''audit05'', {owner_b}, ''audit05-t1'', ''Audit05 Rogue'', ''audit05_rogue_o'', _tenant_id := {b_id})'
    , '32001', 'owner_b: create_tenant');

select pg_temp.expect_eq(
    (select deleted_at is null from auth.tenant where uuid = pg_temp.ctx_get('c_uuid')::uuid), true
    , 'C is still live');

select pg_temp.expect_count('select 1 from auth.tenant where code like ''audit05_rogue%'''
    , 0, 'no rogue tenant was created');
