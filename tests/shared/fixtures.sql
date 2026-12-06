-- ============================================================================
-- Fixture builders: the setup steps every suite repeats
--
-- Each builder takes a context key first, stores the new id under it
-- (pg_temp.ctx_set) and returns the id, so later files and {key} placeholders
-- can use it. Names and codes are 'fx_<key>', so keys must be unique per suite.
-- Everything is created as the system, bypassing permission checks; the
-- transaction rollback removes it.
--
--   pg_temp.new_tenant('a')                          tenant via auth.create_tenant (default template)
--   pg_temp.new_user('helper')                       plain user that can log in
--   pg_temp.new_perm_set('helpdesk', __a, array[...]) perm set in a tenant, code = key
--   pg_temp.new_admin('admin_b', __b, array[...])    user + own perm set with those permissions in that tenant
--   pg_temp.new_group('g', __a)                      group in a tenant
--   pg_temp.new_permission('perm')                   assignable permission, ctx holds its full code
--   pg_temp.new_provider('aad')                      active provider with group mapping, code = 'fx_<key>'
--   pg_temp.grant_user(__u, __a, 'helpdesk')         perm set (or _permission := 'users.read_users') to a user
--   pg_temp.grant_group(__g, __a, 'helpdesk')        ... to a group
--   pg_temp.add_member(__g, __u, __a)                manual group member
--   pg_temp.make_owner(__u, __a)                     tenant owner, or group owner with _group_id
-- ============================================================================

create or replace function pg_temp.new_tenant(_key text, _title text default null) returns integer
    language plpgsql
as
$$
declare
    __id integer;
begin
    select t.__tenant_id
    from auth.create_tenant('fixture', 1, 'fixture', coalesce(_title, 'Fx ' || _key), 'fx_' || _key) t
    into __id;
    perform pg_temp.ctx_set(_key, __id);
    return __id;
end;
$$;

create or replace function pg_temp.new_user(_key text, _email text default null) returns bigint
    language plpgsql
as
$$
declare
    __id bigint;
begin
    insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name, email, can_login)
    values ('fixture', 'fixture', 'normal', 'fx_' || _key, 'fx_' || _key, 'Fx ' || _key
           , coalesce(_email, 'fx_' || _key || '@test.com'), true)
    returning user_id into __id;
    perform pg_temp.ctx_set(_key, __id);
    return __id;
end;
$$;

create or replace function pg_temp.new_perm_set(_key text, _tenant_id integer, _permissions text[]) returns integer
    language plpgsql
as
$$
declare
    __id integer;
begin
    select p.perm_set_id
    from unsecure.create_perm_set('fixture', 1, 'fixture', _key, _permissions := _permissions, _tenant_id := _tenant_id) p
    into __id;
    perform pg_temp.ctx_set(_key, __id);
    return __id;
end;
$$;

create or replace function pg_temp.grant_user(_user_id bigint, _tenant_id integer, _perm_set_code text
                                             , _permission text default null) returns void
    language plpgsql
as
$$
begin
    perform unsecure.assign_permission_as_system(null::integer, _user_id, _perm_set_code, _permission, _tenant_id);
end;
$$;

create or replace function pg_temp.grant_group(_user_group_id integer, _tenant_id integer, _perm_set_code text
                                              , _permission text default null) returns void
    language plpgsql
as
$$
begin
    perform unsecure.assign_permission_as_system(_user_group_id, null, _perm_set_code, _permission, _tenant_id);
end;
$$;

-- a user holding exactly these permissions in one tenant, through a perm set '<key>_ps'
create or replace function pg_temp.new_admin(_key text, _tenant_id integer, _permissions text[]) returns bigint
    language plpgsql
as
$$
declare
    __id bigint := pg_temp.new_user(_key);
begin
    perform pg_temp.new_perm_set(_key || '_ps', _tenant_id, _permissions);
    perform pg_temp.grant_user(__id, _tenant_id, _key || '_ps');
    return __id;
end;
$$;

create or replace function pg_temp.new_group(_key text, _tenant_id integer
                                            , _is_external boolean default false, _is_active boolean default true) returns integer
    language plpgsql
as
$$
declare
    __id integer;
begin
    select g.__user_group_id
    from unsecure.create_user_group('fixture', 1, 'fixture', 'fx_' || _key
        , _is_active := _is_active, _is_external := _is_external, _tenant_id := _tenant_id) g
    into __id;
    perform pg_temp.ctx_set(_key, __id);
    return __id;
end;
$$;

create or replace function pg_temp.add_member(_user_group_id integer, _user_id bigint, _tenant_id integer) returns void
    language plpgsql
as
$$
begin
    perform unsecure.create_user_group_member('fixture', 1, 'fixture', _user_group_id, _user_id, _tenant_id);
end;
$$;

create or replace function pg_temp.make_owner(_user_id bigint, _tenant_id integer, _user_group_id integer default null) returns void
    language plpgsql
as
$$
begin
    insert into auth.owner (created_by, tenant_id, user_group_id, user_id)
    values ('fixture', _tenant_id, _user_group_id, _user_id);
end;
$$;

create or replace function pg_temp.new_permission(_key text) returns text
    language plpgsql
as
$$
declare
    __code text;
begin
    select p.full_code::text from unsecure.create_permission_as_system('fx_' || _key, '', true) p into __code;
    perform pg_temp.ctx_set(_key, __code);
    return __code;
end;
$$;

create or replace function pg_temp.new_provider(_key text, _allows_group_mapping boolean default true
                                               , _allows_group_sync boolean default false) returns text
    language plpgsql
as
$$
begin
    insert into auth.provider (created_by, updated_by, code, is_active, allows_group_mapping, allows_group_sync)
    values ('fixture', 'fixture', 'fx_' || _key, true, _allows_group_mapping, _allows_group_sync);
    perform pg_temp.ctx_set(_key, 'fx_' || _key);
    return 'fx_' || _key;
end;
$$;
