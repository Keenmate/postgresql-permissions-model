-- ============================================================================
-- SETUP
--   tenant B
--   admin_b   : perm set 'd07_all' in B holding EVERY permission of the tree
--   sysadmin  : the same perm set in tenant 1
--   nobody    : a user without any permission
--   a translation of tenant 1 to aim at
--
-- context keys: b_id, admin_b_id, sysadmin_id, nobody_id, tr_id, tr_value
-- ============================================================================
do $$
declare
    __b_id int;
    __id   bigint;
    __ps_b int;
    __ps_1 int;
    __name text;
begin
    select t.__tenant_id from auth.create_tenant('auditd07', 1, 'auditd07-setup', 'AuditD07 Tenant B', 'auditd07_b') t into __b_id;
    perform pg_temp.ctx_set('b_id', __b_id);

    foreach __name in array array['admin_b', 'sysadmin', 'nobody']
    loop
        insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name, can_login)
        values ('auditd07', 'auditd07', 'normal', 'auditd07_' || __name, 'auditd07_' || __name, 'AuditD07 ' || __name, true)
        returning user_id into __id;
        perform pg_temp.ctx_set(__name || '_id', __id);
    end loop;

    insert into auth.perm_set (created_by, updated_by, tenant_id, code, is_system, is_assignable)
    values ('auditd07', 'auditd07', __b_id, 'd07_all', false, true) returning perm_set_id into __ps_b;
    insert into auth.perm_set (created_by, updated_by, tenant_id, code, is_system, is_assignable)
    values ('auditd07', 'auditd07', 1, 'd07_all', false, true) returning perm_set_id into __ps_1;
    insert into auth.perm_set_perm (created_by, perm_set_id, permission_id)
    select 'auditd07', ps.id, p.permission_id
    from auth.permission p
       , unnest(array[__ps_b, __ps_1]) as ps(id);
    perform unsecure.assign_permission_as_system(null::integer, pg_temp.ctx_bigint('admin_b_id'), 'd07_all', null, __b_id);
    perform unsecure.assign_permission_as_system(null::integer, pg_temp.ctx_bigint('sysadmin_id'), 'd07_all', null, 1);

    perform pg_temp.ctx_set('tr_id', (select translation_id from public.translation where tenant_id = 1 order by translation_id limit 1));
    perform pg_temp.ctx_set('tr_value', (select value from public.translation where translation_id = pg_temp.ctx_int('tr_id')));
end $$;
