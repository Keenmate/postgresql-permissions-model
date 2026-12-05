-- ============================================================================
-- SETUP: user cache_test_user, member of group cache_test_group (tenant 1),
--   permission cache_test_perm, perm set cache_test_perm_set (tenant 1)
--
-- context keys: user, group, perm_set
-- fixtures: pg_temp.seed_cache(user) puts a valid (1 hour) tenant-1 cache row,
--   pg_temp.cache_count(user, valid_only) counts the user's tenant-1 cache rows
-- ============================================================================
do $$
declare
    __user_id bigint;
begin
    insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name, email)
    values ('test', 'test', 'normal', 'cache_test_user', 'cache_test_user', 'Cache Test User', 'cache_test@test.com')
    on conflict (username) do update set display_name = 'Cache Test User'
    returning user_id into __user_id;
    perform pg_temp.ctx_set('user', __user_id);

    insert into auth.user_group (created_by, updated_by, tenant_id, title, code, is_assignable, is_active)
    values ('test', 'test', 1, 'Cache Test Group', 'cache_test_group', true, true)
    on conflict do nothing;
    perform pg_temp.ctx_set('group', (select user_group_id from auth.user_group where code = 'cache_test_group'));

    insert into auth.user_group_member (created_by, user_group_id, user_id, member_type_code)
    values ('test', pg_temp.ctx_int('group'), __user_id, 'manual')
    on conflict do nothing;

    insert into auth.permission (created_by, updated_by, code, full_code, node_path, is_assignable)
    values ('test', 'test', 'cache_test_perm', 'cache_test_perm'::ltree, '999'::ltree, true)
    on conflict do nothing;

    insert into auth.perm_set (created_by, updated_by, tenant_id, code, is_assignable)
    values ('test', 'test', 1, 'cache_test_perm_set', true)
    on conflict do nothing;
    perform pg_temp.ctx_set('perm_set', (select perm_set_id from auth.perm_set where code = 'cache_test_perm_set' and tenant_id = 1));
end $$;

create function pg_temp.seed_cache(_user_id bigint) returns void
    language sql
as
$$
insert into auth.user_permission_cache (created_by, user_id, tenant_id, tenant_uuid, groups, permissions, expiration_date)
select 'test', _user_id, 1, t.uuid, array['test'], array['test'], now() + interval '1 hour'
from auth.tenant t
where t.tenant_id = 1
on conflict (user_id, tenant_id) do update set expiration_date = now() + interval '1 hour';
$$;

create function pg_temp.cache_count(_user_id bigint, _valid_only boolean) returns int
    language sql
as
$$
select count(*)::int
from auth.user_permission_cache
where user_id = _user_id
  and tenant_id = 1
  and (not _valid_only or expiration_date > now());
$$;
