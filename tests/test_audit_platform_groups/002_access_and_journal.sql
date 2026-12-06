-- ============================================================================
-- Platform members see the tenants in their own tenant list
-- ============================================================================
select pg_temp.expect_eq(
    (select string_agg(t.__tenant_code || ':' || t.__is_platform_access, ',' order by t.__tenant_code)
     from auth.get_user_available_tenants(pg_temp.ctx_bigint('anna'), 'pg', pg_temp.ctx_bigint('anna')) t)
    , 'pg_abc:true,pg_cde:true', 'anna''s tenants, marked as platform access');

select auth.update_user_last_selected_tenant('pg', pg_temp.ctx_bigint('anna'), 'pg', pg_temp.ctx_bigint('anna')
    , (select uuid::text from auth.tenant where tenant_id = pg_temp.ctx_int('abc')));
select pg_temp.expect_eq((select last_selected_tenant_id from auth.user_info where user_id = pg_temp.ctx_bigint('anna'))
    , pg_temp.ctx_int('abc'), 'anna selected ABC');

select pg_temp.expect_raises('select * from auth.update_user_last_selected_tenant(''pg'', {anna}, ''pg'', {anna}, (select uuid::text from auth.tenant where tenant_id = {fgh}))'
    , '34001', 'anna selects FGH (not in scope)');

-- ============================================================================
-- Journal: the tenant sees "Platform support", tenant 1 sees the person
-- ============================================================================
do $$
declare
    __g int;
begin
    select g.__user_group_id
    from auth.create_user_group('pg_anna', pg_temp.ctx_bigint('anna'), 'pg', 'Anna Group', _tenant_id := pg_temp.ctx_int('abc')) g
    into __g;
    perform pg_temp.ctx_set('g_anna', __g);
    perform pg_temp.ctx_set('j_anna', (select j.journal_id from public.journal j
                                       where j.tenant_id = pg_temp.ctx_int('abc') and j.event_id = 13001
                                         and j.keys ->> 'group' = __g::text));
end $$;

select pg_temp.expect_eq((select tenant_id from auth.user_group where user_group_id = pg_temp.ctx_int('g_anna'))
    , pg_temp.ctx_int('abc'), 'anna (platform support) created a group in ABC');

select pg_temp.expect_eq(
    (select j.created_by || ' ' || coalesce(j.user_id::text, 'null') from public.journal j where j.journal_id = pg_temp.ctx_bigint('j_anna'))
    , 'Platform support null', 'stored as Platform support');
select pg_temp.expect_eq(
    (select j.platform_user_id::text || ' ' || j.platform_created_by from public.journal j where j.journal_id = pg_temp.ctx_bigint('j_anna'))
    , pg_temp.ctx_get('anna') || ' pg_anna', 'the person is kept apart');

select pg_temp.expect_eq(
    (select s.__created_by || ' ' || coalesce(s.__user_id::text, 'null')
     from public.search_journal(pg_temp.ctx_bigint('abc_admin'), 'pg', _event_id := 13001, _page_size := 100, _tenant_id := pg_temp.ctx_int('abc')) s
     where s.__journal_id = pg_temp.ctx_bigint('j_anna'))
    , 'Platform support null', 'ABC admin sees Platform support');
select pg_temp.expect_eq(
    (select e.__created_by from public.get_journal_entry(pg_temp.ctx_bigint('abc_admin'), 'pg', pg_temp.ctx_int('abc'), pg_temp.ctx_bigint('j_anna')) e)
    , 'Platform support', 'ABC admin''s entry shows Platform support');
select pg_temp.expect_eq(
    (select s.__created_by || ' ' || s.__user_id::text
     from public.search_journal(pg_temp.ctx_bigint('full'), 'pg', _event_id := 13001, _page_size := 100, _tenant_id := 1) s
     where s.__journal_id = pg_temp.ctx_bigint('j_anna'))
    , 'pg_anna ' || pg_temp.ctx_get('anna'), 'full_admin sees anna from tenant 1');
select pg_temp.expect_eq(
    (select s.__created_by
     from public.search_journal(pg_temp.ctx_bigint('sys'), 'pg', _event_id := 13001, _page_size := 100, _tenant_id := 1) s
     where s.__journal_id = pg_temp.ctx_bigint('j_anna'))
    , 'Platform support', 'system_admin sees Platform support from tenant 1');

-- a tenant admin acting in their own tenant is journaled by name
select pg_temp.ctx_set('g_admin', (select g.__user_group_id
    from auth.create_user_group('pg_abc_admin', pg_temp.ctx_bigint('abc_admin'), 'pg', 'Admin Group', _tenant_id := pg_temp.ctx_int('abc')) g));
select pg_temp.expect_eq(
    (select string_agg(j.created_by || ' ' || coalesce(j.user_id::text, 'null'), ',') from public.journal j
     where j.tenant_id = pg_temp.ctx_int('abc') and j.event_id = 13001 and j.keys ->> 'group' = pg_temp.ctx_get('g_admin'))
    , 'pg_abc_admin ' || pg_temp.ctx_get('abc_admin'), 'a member is journaled by name');

-- ============================================================================
-- Changes reach the members right away
-- ============================================================================
-- tenant opt-out
select auth.update_tenant_platform_access('pg', pg_temp.ctx_bigint('full'), 'pg', pg_temp.ctx_int('cde'), false);
select pg_temp.expect_eq(pg_temp.pg_holds(pg_temp.ctx_bigint('anna'), 'tenants.update_tenant'), 'pg_abc', 'anna lost CDE');
select pg_temp.expect_eq(pg_temp.pg_holds(pg_temp.ctx_bigint('gina'), 'tenants.update_tenant'), 'pg_abc,pg_fgh', 'gina lost CDE (even from "all")');
select pg_temp.expect_eq(
    (select string_agg(t.__tenant_code, ',' order by t.__tenant_code)
     from auth.get_user_available_tenants(pg_temp.ctx_bigint('anna'), 'pg', pg_temp.ctx_bigint('anna')) t)
    , 'pg_abc', 'CDE left anna''s tenant list');
select auth.update_tenant_platform_access('pg', pg_temp.ctx_bigint('full'), 'pg', pg_temp.ctx_int('cde'), true);
select pg_temp.expect_eq(pg_temp.pg_holds(pg_temp.ctx_bigint('anna'), 'tenants.update_tenant'), 'pg_abc,pg_cde', 'opting back in restores it');

-- scope changes
select auth.update_platform_group_scope('pg', pg_temp.ctx_bigint('full'), 'pg', pg_temp.ctx_int('g_eu'), false
    , array[pg_temp.ctx_int('abc'), pg_temp.ctx_int('fgh')]);
select pg_temp.expect_eq(pg_temp.pg_holds(pg_temp.ctx_bigint('anna'), 'tenants.update_tenant'), 'pg_abc,pg_fgh', 'anna: ABC and FGH now');
select pg_temp.expect_eq(
    (select array_to_string(p.__scope_tenant_ids, ',') from auth.get_platform_groups(pg_temp.ctx_bigint('full'), 'pg') p
     where p.__user_group_id = pg_temp.ctx_int('g_eu'))
    , pg_temp.ctx_get('abc') || ',' || pg_temp.ctx_get('fgh'), 'get_platform_groups shows the new scope');

-- tenant 1 only when listed
select auth.update_platform_group_scope('pg', pg_temp.ctx_bigint('full'), 'pg', pg_temp.ctx_int('g_eu'), false, array[1]);
select pg_temp.expect_eq(pg_temp.pg_holds(pg_temp.ctx_bigint('anna'), 'tenants.update_tenant'), 'primary', 'anna: tenant 1 only');
select pg_temp.expect_eq((select count(*) from auth.tenant_memberships where user_id = pg_temp.ctx_bigint('anna')), 0::bigint
    , 'anna is still no member of tenant 1');

-- the group's perm set and members
select auth.update_platform_group_scope('pg', pg_temp.ctx_bigint('full'), 'pg', pg_temp.ctx_int('g_eu'), false, array[pg_temp.ctx_int('abc')]);
select pg_temp.expect_eq(pg_temp.pg_holds(pg_temp.ctx_bigint('anna'), 'tenants.update_tenant'), 'pg_abc', 'anna: ABC');
select unsecure.delete_perm_set_permissions('pg', 1, 'pg'
    , (select perm_set_id from auth.perm_set where tenant_id = 1 and code = 'pg_admin'), array['tenants.update_tenant'], 1);
select pg_temp.expect_eq(pg_temp.pg_holds(pg_temp.ctx_bigint('anna'), 'tenants.update_tenant'), '', 'the perm set edit reaches anna in ABC');
select pg_temp.expect_eq(pg_temp.pg_holds(pg_temp.ctx_bigint('anna'), 'users.read_users'), 'pg_abc', 'anna still reads users in ABC');
select auth.disable_user_group('pg', pg_temp.ctx_bigint('full'), 'pg', pg_temp.ctx_int('g_eu'), 1);
select pg_temp.expect_eq(pg_temp.pg_holds(pg_temp.ctx_bigint('anna'), 'users.read_users'), '', 'a disabled platform group grants nothing');
select auth.enable_user_group('pg', pg_temp.ctx_bigint('full'), 'pg', pg_temp.ctx_int('g_eu'), 1);
select pg_temp.expect_eq(pg_temp.pg_holds(pg_temp.ctx_bigint('anna'), 'users.read_users'), 'pg_abc', 'enabled again');
select auth.delete_user_group_member('pg', pg_temp.ctx_bigint('full'), 'pg', pg_temp.ctx_int('g_eu'), pg_temp.ctx_bigint('anna'), 1);
select pg_temp.expect_eq(pg_temp.pg_holds(pg_temp.ctx_bigint('anna'), 'users.read_users'), '', 'anna removed: nothing');
select pg_temp.expect_eq((select count(*) from auth.get_user_available_tenants(pg_temp.ctx_bigint('anna'), 'pg', pg_temp.ctx_bigint('anna'))), 0::bigint
    , 'anna''s tenant list is empty');
