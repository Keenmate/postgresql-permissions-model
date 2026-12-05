-- ============================================================================
-- A tenant-1 admin (not user 1) still runs the full lifecycle:
-- restore B, delete + purge C, create a tenant
-- ============================================================================
do $$
declare
    __sysadmin bigint := pg_temp.ctx_bigint('sysadmin');
    __c_uuid   uuid   := pg_temp.ctx_get('c_uuid')::uuid;
    __d_id     int;
begin
    perform auth.restore_tenant('audit05', __sysadmin, 'audit05-t4', pg_temp.ctx_get('b_uuid')::uuid, 1);
    perform auth.delete_tenant('audit05', __sysadmin, 'audit05-t4', __c_uuid, 1);
    perform auth.purge_tenant('audit05', __sysadmin, 'audit05-t4', __c_uuid, 1);
    select t.__tenant_id from auth.create_tenant('audit05', __sysadmin, 'audit05-t4', 'Audit05 Tenant D', 'audit05_d') t
    into __d_id;

    perform pg_temp.expect_eq(jsonb_build_object(
            'b_live', (select deleted_at is null from auth.tenant where tenant_id = pg_temp.ctx_int('b_id')),
            'c_exists', exists(select from auth.tenant where tenant_id = pg_temp.ctx_int('c_id')),
            'd_created', __d_id is not null)
        , '{"b_live": true, "c_exists": false, "d_created": true}'::jsonb
        , 'restore B, delete+purge C, create D');
end $$;
