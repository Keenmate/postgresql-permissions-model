-- ============================================================================
-- SETUP: test provider and an admin user with the blacklist permissions
-- ============================================================================
do $$
declare
    __admin_id bigint;
begin
    insert into auth.provider (created_by, updated_by, code, is_active, allows_group_mapping)
    values ('test_bl', 'test_bl', 'test_bl_aad', true, true)
    on conflict do nothing;

    select user_id into __admin_id
    from unsecure.create_user_info('test_bl', 1, 'test_blacklist', 'bl_admin_user@test.com', 'bl_admin@test.com', 'Blacklist Admin', null);

    insert into auth.permission_assignment (created_by, tenant_id, user_id, permission_id)
    select 'test_bl', 1, __admin_id, p.permission_id
    from auth.permission p
    where p.full_code in ('users.manage_blacklist'::ext.ltree, 'users.search_blacklist'::ext.ltree)
    on conflict do nothing;

    perform unsecure.clear_permission_cache('test_bl', __admin_id, 1);

    perform pg_temp.ctx_set('admin', __admin_id);
end $$;
