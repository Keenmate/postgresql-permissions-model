-- ============================================================================
-- SETUP: test user with an email identity, member of a tenant 1 group
-- ============================================================================
do $$
declare
    __user_id bigint;
begin
    insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name, email, is_active)
    values ('audit_test', 'audit_test', 'normal', 'audit_test_user', 'audit_test_user', 'Audit Test User', 'audit_test@test.com', true)
    on conflict (username) do update set display_name = 'Audit Test User'
    returning user_id into __user_id;

    -- email identity, needed for the password update
    insert into auth.user_identity (created_by, updated_by, user_id, provider_code, uid, provider_oid, password_hash, is_active)
    values ('audit_test', 'audit_test', __user_id, 'email', 'audit_test@test.com', 'audit_test_oid', 'initial_hash', true)
    on conflict do nothing;

    -- member of a tenant 1 group, so update_user_last_selected_tenant finds them there
    insert into auth.user_group_member (created_by, user_id, user_group_id)
    select 'audit_test', __user_id, ug.user_group_id
    from auth.user_group ug
    where ug.tenant_id = 1
      and ug.is_active = true
    limit 1
    on conflict do nothing;

    perform pg_temp.ctx_set('user', __user_id);
    perform pg_temp.ctx_set('tenant_uuid', (select t.uuid::text from auth.tenant t where t.tenant_id = 1));
end $$;
