-- ============================================================================
-- SETUP
--   tenants ac_abc, ac_cde
--   ABC: perm set "AC Reader" (users.read_users), group "AC Staff" (AC Reader)
--   users
--     ac_full      - full_admin in tenant 1
--     ac_abc_owner - owner row in ABC
--     ac_abc_admin - tenant_admin in ABC (no users.read_users, no groups.*)
--     ac_cde_admin - tenant_admin in CDE
--     ac_nobody    - nothing
--   provider ac_aad (group mapping); svc_authenticator (3) logs users in
--
-- context keys: abc, cde, full, abc_owner, abc_admin, cde_admin, nobody, g_staff, g_cde_staff,
--               a_join, a_platform (001), anna, anna_login, step_welcome, step_platform, kate, bob (002)
-- ============================================================================
do $$
declare
    __id   bigint;
    __t    int;
    __g    int;
    __name text;
begin
    insert into auth.provider (created_by, updated_by, code, is_active, allows_group_mapping, allows_group_sync)
    values ('ac', 'ac', 'ac_aad', true, true, false);

    foreach __name in array array['abc', 'cde']
    loop
        select t.__tenant_id from auth.create_tenant('ac', 1, 'ac', 'AC ' || upper(__name), 'ac_' || __name) t into __t;
        perform pg_temp.ctx_set(__name, __t);
    end loop;

    foreach __name in array array['full', 'abc_owner', 'abc_admin', 'cde_admin', 'nobody']
    loop
        insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name, email, can_login)
        values ('ac', 'ac', 'normal', 'ac_' || __name, 'ac_' || __name, 'AC ' || __name, 'ac_' || __name || '@test.com', true)
        returning user_id into __id;
        perform pg_temp.ctx_set(__name, __id);
    end loop;

    perform unsecure.assign_permission_as_system(null::integer, pg_temp.ctx_bigint('full'), 'full_admin', null, 1);
    perform unsecure.assign_permission_as_system(null::integer, pg_temp.ctx_bigint('abc_admin'), 'tenant_admin', null, pg_temp.ctx_int('abc'));
    perform unsecure.assign_permission_as_system(null::integer, pg_temp.ctx_bigint('cde_admin'), 'tenant_admin', null, pg_temp.ctx_int('cde'));
    insert into auth.owner (created_by, tenant_id, user_group_id, user_id)
    values ('ac', pg_temp.ctx_int('abc'), null, pg_temp.ctx_bigint('abc_owner'));

    __t := pg_temp.ctx_int('abc');
    perform unsecure.create_perm_set('ac', 1, 'ac', 'AC Reader', _permissions := array['users.read_users'], _tenant_id := __t);
    select g.__user_group_id from unsecure.create_user_group('ac', 1, 'ac', 'AC Staff', _tenant_id := __t) g into __g;
    perform pg_temp.ctx_set('g_staff', __g);
    perform unsecure.assign_permission('ac', 1, 'ac', __g, null, 'ac_reader', _tenant_id := __t);

    select g.__user_group_id from unsecure.create_user_group('ac', 1, 'ac', 'CDE Staff', _tenant_id := pg_temp.ctx_int('cde')) g into __g;
    perform pg_temp.ctx_set('g_cde_staff', __g);
end $$;

-- a user's runs: action code:status:[step type:status, ...], oldest first
create or replace function pg_temp.ac_runs(_user_id bigint) returns text
    language sql
as
$$
select coalesce(string_agg(a.code || ':' || r.status_code || ':[' ||
                           (select string_agg(s.step_type_code || ':' || s.status_code, ',' order by s.sequence, s.action_run_step_id)
                            from auth.action_run_step s
                            where s.action_run_id = r.action_run_id) || ']', ' | ' order by r.action_run_id), '')
from auth.action_run r
         inner join auth.action a on a.action_id = r.action_id
where r.user_id = _user_id
  and a.code like 'ac\_%';
$$;

-- the user's groups in a tenant
create or replace function pg_temp.ac_groups(_user_id bigint, _tenant_id int) returns text
    language sql
as
$$
select coalesce(string_agg(g.code, ',' order by g.code), '')
from auth.user_group_member m
         inner join auth.user_group g on g.user_group_id = m.user_group_id
where m.user_id = _user_id
  and g.tenant_id = _tenant_id;
$$;
