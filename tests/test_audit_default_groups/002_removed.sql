-- ============================================================================
-- The flag, its functions, its permission and its parameters/columns are gone.
-- ============================================================================

-- user_group.is_default and active_user_groups.is_default are gone
select pg_temp.expect_eq(
    jsonb_build_object(
        'is_default_on', (select string_agg(table_name, ', ') from information_schema.columns
                          where table_schema = 'auth' and table_name in ('user_group', 'active_user_groups')
                            and column_name = 'is_default'),
        'tenant_is_default', exists(select from information_schema.columns
                                    where table_schema = 'auth' and table_name = 'tenant' and column_name = 'is_default'))
    , jsonb_build_object('is_default_on', null, 'tenant_is_default', true)
    , 'the column is gone, tenant.is_default stays');

-- assign_user_default_groups and users.add_to_default_groups are gone
select pg_temp.expect_eq(
    jsonb_build_object(
        'functions', (select string_agg(n.nspname || '.' || p.proname, ', ')
                      from pg_proc p inner join pg_namespace n on n.oid = p.pronamespace
                      where p.proname = 'assign_user_default_groups'),
        'permission', exists(select from auth.permission where full_code = 'users.add_to_default_groups'::ext.ltree))
    , jsonb_build_object('functions', null, 'permission', false)
    , 'the functions and the permission are gone');

-- no group function takes _is_default or returns __is_default
select pg_temp.expect_eq(
    (select string_agg(distinct n.nspname || '.' || p.proname, ', ')
     from pg_proc p inner join pg_namespace n on n.oid = p.pronamespace
     where n.nspname in ('auth', 'unsecure', 'internal', 'public')
       and p.proname like '%group%'
       and ('_is_default' = any (p.proargnames) or '__is_default' = any (p.proargnames)))
    , null::text, 'no _is_default / __is_default left');

-- the group functions still work without the flag
do $$
declare
    __b     int := pg_temp.ctx_int('b');
    __owner bigint := pg_temp.ctx_bigint('owner');
    __g     int;
    __got   record;
    __ens   record;
begin
    select g.__user_group_id
    from auth.create_user_group('dg', __owner, 'dg', 'DG Plain', true, true, false, __b) g
    into __g;
    perform auth.update_user_group('dg', __owner, 'dg', __g, 'DG Plain 2', true, true, false, __b);

    select * from auth.get_user_group_by_id('dg', __owner, 'dg', __g, __b) into __got;

    -- an old payload with is_default is accepted, the key is ignored
    select * from auth.ensure_user_groups('dg', __owner, 'dg'
        , '[{"title": "DG Ensured", "is_default": true}]'::jsonb, __b) into __ens;

    perform pg_temp.expect_eq(
        jsonb_build_object(
            'get_title', __got.__title, 'get_tenant', __got.__tenant_id,
            'ensured_code', __ens.__code, 'ensured_tenant', __ens.__tenant_id,
            'found', (select count(*) from auth.search_user_groups(__owner, 'dg', '{"search_text": "DG "}'::jsonb, _tenant_id := __b)))
        , jsonb_build_object(
            'get_title', 'DG Plain 2', 'get_tenant', __b,
            'ensured_code', 'dg_ensured', 'ensured_tenant', __b,
            'found', 2)
        , 'create / update / get / ensure / search work');
end $$;
