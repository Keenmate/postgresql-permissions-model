do
$$
declare
    __user_id   bigint;
    __group_id  integer;
    __tenant_id integer;
    __tenant_uuid uuid;
begin
    insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name, email)
    values ('test_gm_dt', 'test_gm_dt', 'normal', 'test_gm_dt_user', 'test_gm_dt_user', 'Test GM DT User', 'test_gm_dt@test.com')
    on conflict (username) do update set display_name = 'Test GM DT User'
    returning user_id into __user_id;

    insert into auth.user_group (created_by, updated_by, tenant_id, title, code, is_assignable, is_active)
    values ('test_gm_dt', 'test_gm_dt', 1, 'Test GM DT Group', 'test_gm_dt_group', true, true)
    on conflict do nothing;

    select user_group_id into __group_id from auth.user_group where code = 'test_gm_dt_group';

    insert into auth.user_group_member (created_by, user_group_id, user_id, member_type_code)
    values ('test_gm_dt', __group_id, __user_id, 'manual')
    on conflict (user_group_id, user_id, coalesce(mapping_id, 0)) do nothing;

    -- tenant for the delete_tenant cases
    insert into auth.tenant (created_by, updated_by, title, code, is_removable, is_assignable)
    values ('test_gm_dt', 'test_gm_dt', 'Test GM DT Tenant', 'test_gm_dt_tenant', true, true)
    on conflict do nothing;

    select tenant_id, uuid into __tenant_id, __tenant_uuid from auth.tenant where code = 'test_gm_dt_tenant';

    perform pg_temp.ctx_set('user_id', __user_id);
    perform pg_temp.ctx_set('group_id', __group_id);
    perform pg_temp.ctx_set('tenant_id', __tenant_id);
    perform pg_temp.ctx_set('tenant_uuid', __tenant_uuid);
end;
$$;
