-- ============================================================================
-- SETUP
--   tenant B   : created the normal way
--   admin_b    : perm set 'd04_admin' in B with every users.* and mfa.* permission
--   sysadmin   : the same permissions in tenant 1 (perm set 'd04_admin' in tenant 1)
--   target     : a normal user with an email identity
--   blacklist  : one blacklist entry
--
-- context keys: b, admin_b, sysadmin, target, blacklist
-- ============================================================================
do $$
declare
    __b    int;
    __id   bigint;
    __ps_b int;
    __ps_1 int;
    __name text;
begin
    select t.__tenant_id from auth.create_tenant('auditd04', 1, 'auditd04-setup', 'AuditD04 Tenant B', 'auditd04_b') t into __b;
    perform pg_temp.ctx_set('b', __b);

    foreach __name in array array['admin_b', 'sysadmin', 'target']
    loop
        insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name, can_login)
        values ('auditd04', 'auditd04', 'normal', 'auditd04_' || __name, 'auditd04_' || __name, 'AuditD04 ' || __name, true)
        returning user_id into __id;
        perform pg_temp.ctx_set(__name, __id);
    end loop;

    insert into auth.user_identity (created_by, updated_by, provider_code, uid, provider_oid, user_id, password_hash, is_active)
    values ('auditd04', 'auditd04', 'email', 'auditd04_target@example.com', 'auditd04_target@example.com', pg_temp.ctx_bigint('target'), 'hash', true);

    insert into auth.perm_set (created_by, updated_by, tenant_id, code, is_system, is_assignable)
    values ('auditd04', 'auditd04', __b, 'd04_admin', false, true)
    returning perm_set_id into __ps_b;
    insert into auth.perm_set (created_by, updated_by, tenant_id, code, is_system, is_assignable)
    values ('auditd04', 'auditd04', 1, 'd04_admin', false, true)
    returning perm_set_id into __ps_1;
    insert into auth.perm_set_perm (created_by, perm_set_id, permission_id)
    select 'auditd04', ps.id, p.permission_id
    from auth.permission p
       , unnest(array[__ps_b, __ps_1]) as ps(id)
    where subpath(p.full_code, 0, 1)::text in ('users', 'mfa');
    perform unsecure.assign_permission_as_system(null::integer, pg_temp.ctx_bigint('admin_b'), 'd04_admin', null, __b);
    perform unsecure.assign_permission_as_system(null::integer, pg_temp.ctx_bigint('sysadmin'), 'd04_admin', null, 1);

    insert into auth.user_blacklist (created_by, username, reason)
    values ('auditd04', 'auditd04_banned', 'manual')
    returning blacklist_id into __id;
    perform pg_temp.ctx_set('blacklist', __id);
end $$;
