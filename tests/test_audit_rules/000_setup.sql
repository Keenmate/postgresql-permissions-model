-- ============================================================================
-- SETUP
--   providers ru_aad (group mapping) and ru_pwd (no group mapping)
--   tenant FGH: ru_fgh_admin holds tenant_admin there and owns the tenant
--     group "FGH Admins"  (tenant_admin perm set)  - rule mappings in 003
--     group "FGH Members" (tenant_member perm set) - rule mappings in 003
--     group "FGH Synced"  (is_synced)
--   tenant CDE: ru_cde_admin holds tenant_admin there and owns the tenant
--   tenant 1:   ru_full (full_admin), ru_sys (system_admin)
--   svc_authenticator (3) logs users in
--
-- context keys: fgh, cde, fgh_admin, cde_admin, full, sys, g_admins, g_members, g_synced
-- ============================================================================
do $$
declare
    __fgh  int;
    __cde  int;
    __id   bigint;
    __g    int;
    __name text;
begin
    insert into auth.provider (created_by, updated_by, code, is_active, allows_group_mapping, allows_group_sync)
    values ('ru', 'ru', 'ru_aad', true, true, true),
           ('ru', 'ru', 'ru_pwd', true, false, false);

    select t.__tenant_id from auth.create_tenant('ru', 1, 'ru', 'RU FGH', 'ru_fgh') t into __fgh;
    select t.__tenant_id from auth.create_tenant('ru', 1, 'ru', 'RU CDE', 'ru_cde') t into __cde;
    perform pg_temp.ctx_set('fgh', __fgh);
    perform pg_temp.ctx_set('cde', __cde);

    foreach __name in array array['fgh_admin', 'cde_admin', 'full', 'sys']
    loop
        insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name, email, can_login)
        values ('ru', 'ru', 'normal', 'ru_' || __name, 'ru_' || __name, 'RU ' || __name, 'ru_' || __name || '@test.com', true)
        returning user_id into __id;
        perform pg_temp.ctx_set(__name, __id);
    end loop;

    perform unsecure.assign_permission_as_system(null::integer, pg_temp.ctx_bigint('fgh_admin'), 'tenant_admin', null, __fgh);
    perform unsecure.assign_permission_as_system(null::integer, pg_temp.ctx_bigint('cde_admin'), 'tenant_admin', null, __cde);
    -- they own their tenants: mapping into Tenant Admins (owner-only tenant_admin, v2.26) needs an owner
    insert into auth.owner (created_by, tenant_id, user_group_id, user_id)
    values ('ru', __fgh, null, pg_temp.ctx_bigint('fgh_admin')),
           ('ru', __cde, null, pg_temp.ctx_bigint('cde_admin'));
    perform unsecure.assign_permission_as_system(null::integer, pg_temp.ctx_bigint('full'), 'full_admin', null, 1);
    perform unsecure.assign_permission_as_system(null::integer, pg_temp.ctx_bigint('sys'), 'system_admin', null, 1);

    select g.__user_group_id from unsecure.create_user_group('ru', 1, 'ru', 'FGH Admins', _tenant_id := __fgh) g into __g;
    perform unsecure.assign_permission('ru', 1, 'ru', __g, null, 'tenant_admin', _tenant_id := __fgh);
    perform pg_temp.ctx_set('g_admins', __g);

    select g.__user_group_id from unsecure.create_user_group('ru', 1, 'ru', 'FGH Members', _tenant_id := __fgh) g into __g;
    perform unsecure.assign_permission('ru', 1, 'ru', __g, null, 'tenant_member', _tenant_id := __fgh);
    perform pg_temp.ctx_set('g_members', __g);

    select g.__user_group_id from unsecure.create_user_group('ru', 1, 'ru', 'FGH Synced', _is_external := true, _tenant_id := __fgh) g into __g;
    update auth.user_group set is_synced = true where user_group_id = __g;
    perform pg_temp.ctx_set('g_synced', __g);
end $$;

-- logs a user in through a provider with the given groups and claims, returns the user id
create or replace function pg_temp.ru_login(_name text, _provider text, _groups text[], _claims jsonb default null,
                                            _email text default null) returns bigint
    language plpgsql
as
$$
declare
    __r record;
begin
    select * from auth.ensure_user_from_provider('ru', 3, 'ru', _provider, 'uid-' || _name, 'oid-' || _name
        , 'ru_' || _name, initcap(_name), coalesce(_email, _name || '@fgh.com'), _claims) into __r;
    if __r.__user_id is null then
        raise exception 'FAIL: login of % failed: %', _name, __r.__outcome_code;
    end if;
    perform auth.ensure_groups_and_permissions('ru', 3, 'ru', __r.__user_id, _provider, _groups, null);
    return __r.__user_id;
end;
$$;

-- group codes the user is a member of, in tenant FGH
create or replace function pg_temp.ru_groups(_user_id bigint) returns text
    language sql
as
$$
select coalesce(string_agg(ug.code, ',' order by ug.code), '')
from auth.user_group_member m
         inner join auth.user_group ug on ug.user_group_id = m.user_group_id
where m.user_id = _user_id
  and ug.tenant_id = pg_temp.ctx_int('fgh');
$$;
