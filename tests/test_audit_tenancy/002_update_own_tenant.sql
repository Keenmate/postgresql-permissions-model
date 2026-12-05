-- ============================================================================
-- Admin of B may rename B, but changing is_removable or code needs tenant 1
-- (otherwise B could make itself undeletable, or reuse a code past the
-- identity ledger).
-- ============================================================================
do $$
begin
    perform pg_temp.assert_eq(
        (select t.__title from auth.update_tenant('audit05', pg_temp.ctx_bigint('admin_b'), 'audit05-t2'
            , pg_temp.ctx_int('b_id'), 'Audit05 Tenant B renamed') t)
        , 'Audit05 Tenant B renamed', 'rename returns the new title');
    perform pg_temp.assert_raises(pg_temp.fill('select auth.update_tenant(''audit05'', {admin_b}, ''audit05-t2'', {b_id}, ''Audit05 Tenant B renamed'', _is_removable := false)')
        , '32001', 'is_removable change');
    perform pg_temp.assert_raises(pg_temp.fill('select auth.update_tenant(''audit05'', {admin_b}, ''audit05-t2'', {b_id}, ''Audit05 Tenant B renamed'', _code := ''audit05_b_new'')')
        , '32001', 'code change');

    perform pg_temp.expect_eq(
        (select format('removable %s, code %s', is_removable, code) from auth.tenant where tenant_id = pg_temp.ctx_int('b_id'))
        , 'removable t, code audit05_b', 'rename ok, is_removable and code changes 32001');
end $$;
