-- ============================================================================
-- SETUP
--   tenant A, tenant B : created the normal way
--   owner_a     : tenant-wide owner of A, no perm set
--   group_owner : owner of A's tenant_members group only, no perm set
--   member      : plain user
--   resource type 'd05_doc' for the resource-access checks
--
-- context keys: a, b, owner_a, group_owner, member, ga_members, ga_admins
-- ============================================================================
do $$
declare
    __a    int;
    __id   bigint;
    __name text;
begin
    select t.__tenant_id from auth.create_tenant('auditd05', 1, 'auditd05-setup', 'AuditD05 Tenant A', 'auditd05_a') t into __a;
    perform pg_temp.ctx_set('a', __a);
    perform pg_temp.ctx_set('b', (select t.__tenant_id from auth.create_tenant('auditd05', 1, 'auditd05-setup', 'AuditD05 Tenant B', 'auditd05_b') t));

    foreach __name in array array['owner_a', 'group_owner', 'member']
    loop
        insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name, can_login)
        values ('auditd05', 'auditd05', 'normal', 'auditd05_' || __name, 'auditd05_' || __name, 'AuditD05 ' || __name, true)
        returning user_id into __id;
        perform pg_temp.ctx_set(__name, __id);
    end loop;

    perform pg_temp.ctx_set('ga_members', (select user_group_id from auth.user_group where tenant_id = __a and code = 'tenant_members'));
    perform pg_temp.ctx_set('ga_admins', (select user_group_id from auth.user_group where tenant_id = __a and code = 'tenant_admins'));

    insert into auth.owner (created_by, tenant_id, user_group_id, user_id)
    values ('auditd05', __a, null, pg_temp.ctx_bigint('owner_a'))
         , ('auditd05', __a, pg_temp.ctx_int('ga_members'), pg_temp.ctx_bigint('group_owner'));

    insert into const.resource_type (code, path, source) values ('d05_doc', 'd05_doc', 'auditd05')
    on conflict do nothing;
end $$;
