-- ============================================================================
-- Admin of B may rename B, but changing is_removable or code needs tenant 1
-- (otherwise B could make itself undeletable, or reuse a code past the
-- identity ledger).
-- ============================================================================
select pg_temp.expect_eq(
    (select t.__title from auth.update_tenant('audit05', pg_temp.ctx_bigint('admin_b'), 'audit05-t2'
        , pg_temp.ctx_int('b_id'), 'Audit05 Tenant B renamed') t)
    , 'Audit05 Tenant B renamed', 'admin of B renames B');

select pg_temp.expect_raises('select auth.update_tenant(''audit05'', {admin_b}, ''audit05-t2'', {b_id}, ''Audit05 Tenant B renamed'', _is_removable := false)'
    , '32001', 'admin of B changes is_removable');

select pg_temp.expect_raises('select auth.update_tenant(''audit05'', {admin_b}, ''audit05-t2'', {b_id}, ''Audit05 Tenant B renamed'', _code := ''audit05_b_new'')'
    , '32001', 'admin of B changes the code');

select pg_temp.expect_eq(
    (select format('%s, removable %s, code %s', title, is_removable, code) from auth.tenant where tenant_id = pg_temp.ctx_int('b_id'))
    , 'Audit05 Tenant B renamed, removable t, code audit05_b', 'B renamed, is_removable and code unchanged');
