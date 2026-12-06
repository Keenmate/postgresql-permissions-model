-- ============================================================================
-- A tenant-1 admin (not user 1) still runs the full lifecycle:
-- restore B, delete + purge C, create a tenant D, change B's is_removable and code
-- ============================================================================
select pg_temp.expect_ok('select auth.restore_tenant(''audit05'', {sysadmin}, ''audit05-t4'', ''{b_uuid}'', 1)'
    , 'sysadmin restores B');

select pg_temp.expect_eq((select deleted_at from auth.tenant where tenant_id = pg_temp.ctx_int('b_id'))
    , null::timestamptz, 'B is live again');

select pg_temp.expect_ok('select auth.delete_tenant(''audit05'', {sysadmin}, ''audit05-t4'', ''{c_uuid}'', 1)'
    , 'sysadmin soft-deletes C');

select pg_temp.expect_ok('select auth.purge_tenant(''audit05'', {sysadmin}, ''audit05-t4'', ''{c_uuid}'', 1)'
    , 'sysadmin purges C');

select pg_temp.expect_count('select 1 from auth.tenant where tenant_id = {c_id}'
    , 0, 'C no longer exists');

do $$
begin
    perform pg_temp.ctx_set('d_id', (select t.__tenant_id
        from auth.create_tenant('audit05', pg_temp.ctx_bigint('sysadmin'), 'audit05-t4', 'Audit05 Tenant D', 'audit05_d') t));
end $$;

select pg_temp.expect_eq(
    (select format('%s, %s', title, code) from auth.tenant where tenant_id = pg_temp.ctx_int('d_id'))
    , 'Audit05 Tenant D, audit05_d', 'sysadmin created tenant D');

-- ============================================================================
-- is_removable and code of B need tenants.update_tenant in tenant 1
-- backlog B-16: the function checks the permission in B itself first (_tenant_id), so sysadmin
-- (full_admin in tenant 1 only) is refused with 32001
-- ============================================================================
select pg_temp.known_issue('B-16', $q$
select pg_temp.expect_eq(
    (select format('removable %s, code %s', t.__is_removable, t.__code)
     from auth.update_tenant('audit05', pg_temp.ctx_bigint('sysadmin'), 'audit05-t4-ki', pg_temp.ctx_int('b_id')
         , 'Audit05 Tenant B renamed', _code := 'audit05_b_new', _is_removable := false) t)
    , 'removable f, code audit05_b_new', 'sysadmin (tenant 1 only) changes B''s is_removable and code')
$q$, 'sysadmin (tenant 1 only) changes B''s is_removable and code');

-- the known issue runs in a rolled-back subtransaction, so B is unchanged either way

select pg_temp.expect_eq(
    (select format('removable %s, code %s', is_removable, code) from auth.tenant where tenant_id = pg_temp.ctx_int('b_id'))
    , 'removable t, code audit05_b', 'B''s is_removable and code unchanged');

-- with tenants.update_tenant in B as well, the tenant-1 check passes
select pg_temp.grant_user(pg_temp.ctx_bigint('sysadmin'), pg_temp.ctx_int('b_id'), null, 'tenants.update_tenant');

select pg_temp.expect_eq(
    (select format('removable %s, code %s', t.__is_removable, t.__code)
     from auth.update_tenant('audit05', pg_temp.ctx_bigint('sysadmin'), 'audit05-t4', pg_temp.ctx_int('b_id')
         , 'Audit05 Tenant B renamed', _code := 'audit05_b_new', _is_removable := false) t)
    , 'removable f, code audit05_b_new', 'sysadmin (also allowed in B) changes B''s is_removable and code');
