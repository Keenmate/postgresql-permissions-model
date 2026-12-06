-- ============================================================================
-- SETUP
--   tenants ABC, CDE, FGH
--   tenant 1 perm sets: "PG Admin" (groups.create_group, groups.get_groups,
--     users.read_users, tenants.update_tenant), "PG Support" (users.read_users)
--   users
--     pg_full      - full_admin in tenant 1 (holds the platform permissions)
--     pg_sys       - system_admin in tenant 1 (no platform permissions)
--     pg_abc_admin - tenant_admin + tenant_owner perm sets in ABC
--     pg_anna, pg_gina - support staff, no direct rights anywhere
--   provider pg_aad (group mapping), svc_authenticator (3) logs users in
--
-- context keys: abc, cde, fgh, full, sys, abc_admin, anna, gina
-- ============================================================================
do $$
declare
    __id   bigint;
    __t    int;
    __name text;
begin
    insert into auth.provider (created_by, updated_by, code, is_active, allows_group_mapping, allows_group_sync)
    values ('pg', 'pg', 'pg_aad', true, true, false);

    foreach __name in array array['abc', 'cde', 'fgh']
    loop
        select t.__tenant_id from auth.create_tenant('pg', 1, 'pg', 'PG ' || upper(__name), 'pg_' || __name) t into __t;
        perform pg_temp.ctx_set(__name, __t);
    end loop;

    foreach __name in array array['full', 'sys', 'abc_admin', 'anna', 'gina']
    loop
        insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name, email, can_login)
        values ('pg', 'pg', 'normal', 'pg_' || __name, 'pg_' || __name, 'PG ' || __name, 'pg_' || __name || '@test.com', true)
        returning user_id into __id;
        perform pg_temp.ctx_set(__name, __id);
    end loop;

    perform unsecure.assign_permission_as_system(null::integer, pg_temp.ctx_bigint('full'), 'full_admin', null, 1);
    perform unsecure.assign_permission_as_system(null::integer, pg_temp.ctx_bigint('sys'), 'system_admin', null, 1);
    perform unsecure.assign_permission_as_system(null::integer, pg_temp.ctx_bigint('abc_admin'), 'tenant_admin', null, pg_temp.ctx_int('abc'));
    perform unsecure.assign_permission_as_system(null::integer, pg_temp.ctx_bigint('abc_admin'), 'tenant_owner', null, pg_temp.ctx_int('abc'));

    perform unsecure.create_perm_set('pg', 1, 'pg', 'PG Admin', _permissions := array[
        'groups.create_group', 'groups.get_groups', 'users.read_users', 'tenants.update_tenant'], _tenant_id := 1);
    perform unsecure.create_perm_set('pg', 1, 'pg', 'PG Support', _permissions := array['users.read_users'], _tenant_id := 1);
end $$;

-- the tenants (codes) in which the user holds the permission, tenant 1 included
create or replace function pg_temp.pg_holds(_user_id bigint, _perm text) returns text
    language sql
as
$$
select coalesce(string_agg(t.code, ',' order by t.code), '')
from auth.tenant t
where (t.tenant_id = 1 or t.code like 'pg\_%')
  and auth.has_permission(_user_id, 'pg', _perm, t.tenant_id, _throw_err := false);
$$;
