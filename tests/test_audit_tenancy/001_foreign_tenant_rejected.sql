-- ============================================================================
-- Admin of B and owner of B cannot delete / restore / purge tenant C, and
-- cannot create tenants (all 32001). C stays live.
-- (Before v2.5 the permission was checked in the caller's _tenant_id and the
-- action applied to whatever _tenant_uuid named.)
-- ============================================================================
do $$
declare
    __caller text;
    __sql    text;
begin
    foreach __caller in array array['admin_b', 'owner_b'] loop
        foreach __sql in array array[
            'select auth.delete_tenant(''audit05'', {caller}, ''audit05-t1'', ''{c_uuid}'', {b_id})',
            'select auth.restore_tenant(''audit05'', {caller}, ''audit05-t1'', ''{c_uuid}'', {b_id})',
            'select auth.purge_tenant(''audit05'', {caller}, ''audit05-t1'', ''{c_uuid}'', {b_id})',
            'select auth.create_tenant(''audit05'', {caller}, ''audit05-t1'', ''Audit05 Rogue'', ''audit05_rogue_{caller}'', _tenant_id := {b_id})'
        ] loop
            perform pg_temp.assert_raises(pg_temp.fill(replace(__sql, '{caller}', '{' || __caller || '}')), '32001'
                , __caller || ': ' || split_part(__sql, '(', 1));
        end loop;
    end loop;

    perform pg_temp.expect_eq(
        (select deleted_at is null from auth.tenant where uuid = pg_temp.ctx_get('c_uuid')::uuid), true
        , 'admin and owner of B get 32001 for delete/restore/purge of C and create; C live');
end $$;
