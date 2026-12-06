-- ============================================================================
-- SETUP: cache invalidation in tenant A, owner functions by dedicated admins
--   user          - member of group (tenant A), holds perm sets ps (empty) and ps_full (perm)
--   perm          - fixture permission (code fx_perm)
--   owned         - group in tenant A for the owner functions; old_owner already owns it
--   owner_admin   - tenants.assign_group_owner in tenant A
--   owner_admin_b - tenants.assign_group_owner in tenant B
--   nobody        - no permissions
--
-- context keys: a, b, user, group, owned, perm, ps, ps_full, owner_admin, owner_admin_b,
--   nobody, old_owner (005 adds owner_id)
-- fixtures: pg_temp.seed_cache(user) puts a valid (1 hour) tenant-A cache row,
--   pg_temp.cache_count(user, valid_only) counts the user's tenant-A cache rows
-- ============================================================================
do $$
declare
    __a     int    := pg_temp.new_tenant('a');
    __b     int    := pg_temp.new_tenant('b');
    __user  bigint := pg_temp.new_user('user');
    __group int    := pg_temp.new_group('group', __a);
    __owned int    := pg_temp.new_group('owned', __a);
    __perm  text   := pg_temp.new_permission('perm');
begin
    perform pg_temp.add_member(__group, __user, __a);

    perform pg_temp.new_perm_set('ps', __a, array[]::text[]);
    perform pg_temp.new_perm_set('ps_full', __a, array[__perm]);
    perform pg_temp.grant_user(__user, __a, 'ps');
    perform pg_temp.grant_user(__user, __a, 'ps_full');

    perform pg_temp.new_admin('owner_admin', __a, array['tenants.assign_group_owner']);
    perform pg_temp.new_admin('owner_admin_b', __b, array['tenants.assign_group_owner']);
    perform pg_temp.new_user('nobody');
    perform pg_temp.make_owner(pg_temp.new_user('old_owner'), __a, __owned);
end $$;

create function pg_temp.seed_cache(_user_id bigint) returns void
    language sql
as
$$
insert into auth.user_permission_cache (created_by, user_id, tenant_id, tenant_uuid, groups, permissions, expiration_date)
select 'test', _user_id, t.tenant_id, t.uuid, array['test'], array['test'], now() + interval '1 hour'
from auth.tenant t
where t.tenant_id = pg_temp.ctx_int('a')
on conflict (user_id, tenant_id) do update set expiration_date = now() + interval '1 hour';
$$;

create function pg_temp.cache_count(_user_id bigint, _valid_only boolean) returns int
    language sql
as
$$
select count(*)::int
from auth.user_permission_cache
where user_id = _user_id
  and tenant_id = pg_temp.ctx_int('a')
  and (not _valid_only or expiration_date > now());
$$;
