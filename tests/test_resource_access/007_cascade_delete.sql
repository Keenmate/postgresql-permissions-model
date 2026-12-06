-- ============================================================================
-- FK cascade on user delete removes user grants
-- ============================================================================
do $$
declare
    __temp_user_id bigint;
begin
    insert into auth.user_info (created_by, updated_by, display_name, code, username, original_username, email, can_login)
    values ('test', 'test', 'RA Temp Delete User', 'ra_temp_delete', 'ra_temp_delete@test.com', 'ra_temp_delete@test.com', 'ra_temp_delete@test.com', true)
    returning user_id into __temp_user_id;

    perform auth.assign_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-corr-cascade-1a', 'document', '{"id": 4001}'::jsonb
        , _target_user_id := __temp_user_id, _access_flags := array ['read', 'write']);

    perform pg_temp.assert_eq((select count(*) from auth.resource_access where user_id = __temp_user_id), 2::bigint
        , 'grants before user delete');

    delete from auth.user_info where user_id = __temp_user_id;

    perform pg_temp.expect_eq((select count(*) from auth.resource_access where user_id = __temp_user_id), 0::bigint
        , 'User delete cascaded to resource_access');
end $$;

-- ============================================================================
-- FK cascade on group delete removes group grants
-- ============================================================================
do $$
declare
    __temp_group_id integer;
begin
    insert into auth.user_group (created_by, updated_by, tenant_id, title, code, is_active, is_assignable)
    values ('test', 'test', 1, 'RA Temp Delete Group', 'ra_temp_delete_group', true, true)
    returning user_group_id into __temp_group_id;

    perform auth.assign_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-corr-cascade-2a', 'document', '{"id": 4002}'::jsonb
        , _user_group_id := __temp_group_id, _access_flags := array ['read', 'write', 'share']);

    perform pg_temp.assert_eq((select count(*) from auth.resource_access where user_group_id = __temp_group_id), 3::bigint
        , 'grants before group delete');

    delete from auth.user_group where user_group_id = __temp_group_id;

    perform pg_temp.expect_eq((select count(*) from auth.resource_access where user_group_id = __temp_group_id), 0::bigint
        , 'Group delete cascaded to resource_access');
end $$;

-- ============================================================================
-- FK cascade on tenant delete removes all tenant grants
-- ============================================================================
do $$
declare
    __temp_tenant_id integer;
    __temp_user_id   bigint;
begin
    insert into auth.tenant (created_by, updated_by, title, code)
    values ('test', 'test', 'RA Temp Delete Tenant', 'ra_temp_delete_tenant')
    returning tenant_id into __temp_tenant_id;

    insert into auth.user_info (created_by, updated_by, display_name, code, username, original_username, email, can_login)
    values ('test', 'test', 'RA Temp Tenant User', 'ra_temp_tenant_user', 'ra_temp_tenant_user@test.com', 'ra_temp_tenant_user@test.com', 'ra_temp_tenant_user@test.com', true)
    returning user_id into __temp_user_id;

    -- system_admin perm set in the temp tenant (only exists in tenant 1 by default)
    perform unsecure.create_perm_set_as_system('System admin', true, _is_assignable := true
        , _permissions := array ['resources'], _tenant_id := __temp_tenant_id);
    perform unsecure.assign_permission_as_system(null::integer, pg_temp.ctx_bigint('user_1'), 'system_admin', _tenant_id := __temp_tenant_id);

    perform auth.assign_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-corr-cascade-3a', 'document', '{"id": 4003}'::jsonb
        , _target_user_id := __temp_user_id, _access_flags := array ['read'], _tenant_id := __temp_tenant_id);

    perform pg_temp.assert_true((select count(*) from auth.resource_access where tenant_id = __temp_tenant_id) >= 1
        , 'grants before tenant delete');

    -- clear dependent tables before deleting the tenant (not all FKs cascade)
    delete from auth.user_permission_cache where tenant_id = __temp_tenant_id;
    delete from auth.user_group_id_cache where tenant_id = __temp_tenant_id;
    delete from auth.permission_assignment where tenant_id = __temp_tenant_id;
    delete from auth.perm_set_perm where perm_set_id in (select perm_set_id from auth.perm_set where tenant_id = __temp_tenant_id);
    delete from auth.perm_set where tenant_id = __temp_tenant_id;
    delete from auth.user_group_member where user_group_id in (select user_group_id from auth.user_group where tenant_id = __temp_tenant_id);
    delete from auth.user_group where tenant_id = __temp_tenant_id;
    delete from public.journal where tenant_id = __temp_tenant_id;
    delete from auth.tenant where tenant_id = __temp_tenant_id;

    perform pg_temp.expect_eq((select count(*) from auth.resource_access where tenant_id = __temp_tenant_id), 0::bigint
        , 'Tenant delete cascaded');
end $$;

-- ============================================================================
-- granted_by set to null on granting user delete (on delete set null)
-- ============================================================================
do $$
declare
    __temp_granter_id bigint;
begin
    insert into auth.user_info (created_by, updated_by, display_name, code, username, original_username, email, can_login)
    values ('test', 'test', 'RA Temp Granter', 'ra_temp_granter', 'ra_temp_granter@test.com', 'ra_temp_granter@test.com', 'ra_temp_granter@test.com', true)
    returning user_id into __temp_granter_id;

    perform unsecure.assign_permission_as_system(null::integer, __temp_granter_id, 'system_admin');

    perform auth.assign_resource_access('test', __temp_granter_id, 'test-corr-cascade-4a', 'document', '{"id": 4004}'::jsonb
        , _target_user_id := pg_temp.ctx_bigint('user_2'), _access_flags := array ['read']);

    perform pg_temp.assert_eq(
        (select granted_by from auth.resource_access
         where resource_type = 'document' and resource_id = '{"id": 4004}'::jsonb and user_id = pg_temp.ctx_bigint('user_2'))
        , __temp_granter_id, 'granted_by before granter delete');

    -- clear dependent data before deleting the granter
    delete from auth.permission_assignment where user_id = __temp_granter_id;
    delete from auth.user_permission_cache where user_id = __temp_granter_id;
    delete from auth.user_group_id_cache where user_id = __temp_granter_id;
    delete from auth.user_info where user_id = __temp_granter_id;

    perform pg_temp.expect_eq(
        (select granted_by from auth.resource_access
         where resource_type = 'document' and resource_id = '{"id": 4004}'::jsonb and user_id = pg_temp.ctx_bigint('user_2'))
        , null::bigint, 'granted_by set to null after granter delete');
end $$;
