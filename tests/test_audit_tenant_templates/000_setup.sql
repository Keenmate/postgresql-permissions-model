-- ============================================================================
-- SETUP
--   tenant tt_abc with its admin
--   tenant 1 perm set "TT Finance" (users.read_users)
--   rules in tenant 1: tt_fin (global), tt_local (tenant rule)
--   users
--     tt_full    - full_admin in tenant 1
--     tt_sys     - system_admin in tenant 1
--     tt_lim     - only the template permissions in tenant 1
--     tt_creator - only tenants.create_tenant in tenant 1
--     tt_abc_admin - tenant_admin + tenant_owner in tt_abc
--   provider tt_aad (group mapping), tt_nomap (no group mapping)
--
-- context keys: abc, full, sys, lim, creator, abc_admin, rule_fin, rule_local
-- ============================================================================
do $$
declare
    __id   bigint;
    __abc  int;
    __name text;
begin
    insert into auth.provider (created_by, updated_by, code, is_active, allows_group_mapping, allows_group_sync)
    values ('tt', 'tt', 'tt_aad', true, true, false),
           ('tt', 'tt', 'tt_nomap', true, false, false);

    select t.__tenant_id from auth.create_tenant('tt', 1, 'tt', 'TT ABC', 'tt_abc') t into __abc;
    perform pg_temp.ctx_set('abc', __abc);

    foreach __name in array array['full', 'sys', 'lim', 'creator', 'abc_admin']
    loop
        insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name, email, can_login)
        values ('tt', 'tt', 'normal', 'tt_' || __name, 'tt_' || __name, 'TT ' || __name, 'tt_' || __name || '@test.com', true)
        returning user_id into __id;
        perform pg_temp.ctx_set(__name, __id);
    end loop;

    perform unsecure.create_perm_set('tt', 1, 'tt', 'TT Finance', _permissions := array['users.read_users'], _tenant_id := 1);
    perform unsecure.create_perm_set('tt', 1, 'tt', 'TT Templates', _permissions := array[
        'tenants.manage_tenant_templates', 'tenants.read_tenant_templates'], _tenant_id := 1);
    perform unsecure.create_perm_set('tt', 1, 'tt', 'TT Creator', _permissions := array['tenants.create_tenant'], _tenant_id := 1);

    perform unsecure.assign_permission_as_system(null::integer, pg_temp.ctx_bigint('full'), 'full_admin', null, 1);
    perform unsecure.assign_permission_as_system(null::integer, pg_temp.ctx_bigint('sys'), 'system_admin', null, 1);
    perform unsecure.assign_permission_as_system(null::integer, pg_temp.ctx_bigint('lim'), 'tt_templates', null, 1);
    perform unsecure.assign_permission_as_system(null::integer, pg_temp.ctx_bigint('creator'), 'tt_creator', null, 1);
    perform unsecure.assign_permission_as_system(null::integer, pg_temp.ctx_bigint('abc_admin'), 'tenant_admin', null, __abc);
    perform unsecure.assign_permission_as_system(null::integer, pg_temp.ctx_bigint('abc_admin'), 'tenant_owner', null, __abc);

    insert into auth.rule (created_by, updated_by, tenant_id, code, title, rule, is_global)
    values ('tt', 'tt', 1, 'tt_fin', 'TT Finance people'
           , '{"mode": "conditional", "conditions": [{"field": "provider_groups", "op": "includes", "values": ["tt-finance"]}]}', true)
    returning rule_id into __id;
    perform pg_temp.ctx_set('rule_fin', __id);

    insert into auth.rule (created_by, updated_by, tenant_id, code, title, rule, is_global)
    values ('tt', 'tt', 1, 'tt_local', 'TT local', '{"mode": "always"}', false)
    returning rule_id into __id;
    perform pg_temp.ctx_set('rule_local', __id);
end $$;

-- a tenant's shape: groups (code:title:perm sets), perm sets, mappings
create or replace function pg_temp.tt_groups(_tenant_id int) returns text
    language sql
as
$$
select coalesce(string_agg(g.code || ':' || g.title || ':' || g.is_external || ':' || g.is_system || ':[' || coalesce(
        (select string_agg(ps.code, ',' order by ps.code)
         from auth.permission_assignment pa
                  inner join auth.perm_set ps on ps.perm_set_id = pa.perm_set_id
         where pa.user_group_id = g.user_group_id), '') || ']', ' | ' order by g.code), '')
from auth.user_group g
where g.tenant_id = _tenant_id;
$$;

create or replace function pg_temp.tt_perm_sets(_tenant_id int) returns text
    language sql
as
$$
select coalesce(string_agg(ps.code, ',' order by ps.code), '')
from auth.perm_set ps
where ps.tenant_id = _tenant_id;
$$;

create or replace function pg_temp.tt_mappings(_tenant_id int) returns text
    language sql
as
$$
select coalesce(string_agg(g.code || ':' || coalesce(m.provider_code, '-') || ':' || coalesce(m.mapped_object_id, '-')
                               || ':' || coalesce(m.mapped_object_name, '-') || ':' || coalesce(m.mapped_role, '-')
                               || ':' || coalesce(r.code, '-'), ' | ' order by g.code, m.user_group_mapping_id), '')
from auth.user_group_mapping m
         inner join auth.user_group g on g.user_group_id = m.user_group_id
         left join auth.rule r on r.rule_id = m.rule_id
where g.tenant_id = _tenant_id;
$$;
