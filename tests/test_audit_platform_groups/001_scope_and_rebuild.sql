-- ============================================================================
-- Creating platform groups (tenant 1, platform.manage_platform_objects)
--   Global Support : all tenants, PG Admin       - gina
--   EU Support     : ABC, CDE,    PG Admin       - anna
--   FGH Key Account: FGH,         PG Support     - rule mapping "in Azure KA-FGH"
-- ============================================================================
select pg_temp.expect_raises('select * from auth.create_platform_group(''pg'', {sys}, ''pg'', ''X'', true)'
    , '32001', 'system_admin creates a platform group');
select pg_temp.expect_raises('select * from auth.create_platform_group(''pg'', {abc_admin}, ''pg'', ''X'', true)'
    , '32001', 'a tenant admin creates a platform group');
select pg_temp.expect_raises('select * from auth.create_platform_group(''pg'', {full}, ''pg'', ''X'', false, array[-5])'
    , '34003', 'a scope with an unknown tenant');

do $$
declare
    __full bigint := pg_temp.ctx_bigint('full');
    __g    int;
begin
    select g.__user_group_id from auth.create_platform_group('pg', __full, 'pg', 'Global Support', true) g into __g;
    perform pg_temp.ctx_set('g_global', __g);
    perform auth.assign_permission('pg', __full, 'pg', __g, null, 'pg_admin', null, 1);
    perform auth.create_user_group_member('pg', __full, 'pg', __g, pg_temp.ctx_bigint('gina'), 1);

    select g.__user_group_id from auth.create_platform_group('pg', __full, 'pg', 'EU Support', false
        , array[pg_temp.ctx_int('abc'), pg_temp.ctx_int('cde')]) g into __g;
    perform pg_temp.ctx_set('g_eu', __g);
    perform auth.assign_permission('pg', __full, 'pg', __g, null, 'pg_admin', null, 1);
    perform auth.create_user_group_member('pg', __full, 'pg', __g, pg_temp.ctx_bigint('anna'), 1);

    select g.__user_group_id from auth.create_platform_group('pg', __full, 'pg', 'FGH Key Account', false
        , array[pg_temp.ctx_int('fgh')]) g into __g;
    perform pg_temp.ctx_set('g_ka', __g);
    perform auth.assign_permission('pg', __full, 'pg', __g, null, 'pg_support', null, 1);
    perform auth.create_user_group_rule_mapping('pg', __full, 'pg', __g
        , _rule := '{"mode": "conditional", "conditions": [{"field": "provider_groups", "op": "includes", "values": [{"value": "ka-fgh-oid", "label": "KA-FGH"}]}]}'
        , _tenant_id := 1);
end $$;

select pg_temp.expect_eq(
    (select string_agg(ug.code || ':' || ug.tenant_id || ':' || ug.is_platform || ':' || ug.is_for_all_tenants, ',' order by ug.code)
     from auth.user_group ug
     where ug.user_group_id in (pg_temp.ctx_int('g_global'), pg_temp.ctx_int('g_eu'), pg_temp.ctx_int('g_ka')))
    , 'eu_support:1:true:false,fgh_key_account:1:true:false,global_support:1:true:true'
    , 'the groups live in tenant 1, flagged as platform');

select pg_temp.expect_eq(
    (select string_agg(p.__code || ':' || p.__is_for_all_tenants || ':' || coalesce(array_length(p.__scope_tenant_ids, 1), 0) || ':' || p.__member_count, ',' order by p.__code)
     from auth.get_platform_groups(pg_temp.ctx_bigint('full'), 'pg') p
     where p.__user_group_id in (pg_temp.ctx_int('g_global'), pg_temp.ctx_int('g_eu'), pg_temp.ctx_int('g_ka')))
    , 'eu_support:false:2:1,fgh_key_account:false:1:0,global_support:true:0:1'
    , 'get_platform_groups shows the scopes');

-- through the API: the scope of a tenant group can't be set
select pg_temp.expect_raises('select auth.update_platform_group_scope(''pg'', {full}, ''pg'', (select user_group_id from auth.user_group where tenant_id = {abc} and code = ''tenant_members''), true)'
    , '33011', 'update_platform_group_scope on an ABC group');
select pg_temp.expect_count('select from auth.user_group where tenant_id = {abc} and (is_platform or is_for_all_tenants)'
    , 0, 'no ABC group became a platform group');
-- and the table refuses it
select pg_temp.expect_raises('update auth.user_group set is_platform = true where user_group_id = (select user_group_id from auth.user_group where tenant_id = {abc} and code = ''tenant_members'')'
    , '23514', 'a platform group outside tenant 1 (table constraint)');

-- ============================================================================
-- The permission rebuild: platform members hold the group's perm set in the
-- tenants in scope, and nothing in tenant 1
-- ============================================================================
select pg_temp.expect_eq(pg_temp.pg_holds(pg_temp.ctx_bigint('anna'), 'tenants.update_tenant'), 'pg_abc,pg_cde', 'anna: ABC and CDE');
select pg_temp.expect_eq(pg_temp.pg_holds(pg_temp.ctx_bigint('gina'), 'tenants.update_tenant'), 'pg_abc,pg_cde,pg_fgh', 'gina: every tenant but tenant 1');

-- kate signs in with the Azure group KA-FGH
do $$
declare
    __kate bigint;
begin
    select u.__user_id from auth.ensure_user_from_provider('pg', 3, 'pg', 'pg_aad', 'uid-kate', 'oid-kate'
        , 'pg_kate', 'Kate', 'kate@platform.com', null) u into __kate;
    perform pg_temp.ctx_set('kate', __kate);
    perform auth.ensure_groups_and_permissions('pg', 3, 'pg', __kate, 'pg_aad', array['ka-fgh-oid'], null);
end $$;

select pg_temp.expect_eq(pg_temp.pg_holds(pg_temp.ctx_bigint('kate'), 'users.read_users'), 'pg_fgh', 'kate (rule mapping): PG Support in FGH');
select pg_temp.expect_eq(pg_temp.pg_holds(pg_temp.ctx_bigint('kate'), 'tenants.update_tenant'), '', 'kate: nothing more');

-- ============================================================================
-- The tenants see nothing
-- ============================================================================
select pg_temp.expect_eq((select count(*) from auth.tenant_memberships where user_id = pg_temp.ctx_bigint('anna')), 0::bigint
    , 'anna is not a member of any tenant');
select pg_temp.expect_eq(
    (select count(*) from auth.get_tenant_users('pg', pg_temp.ctx_bigint('abc_admin'), 'pg', pg_temp.ctx_int('abc')) u
     where u.__user_id = pg_temp.ctx_bigint('anna'))
    , 0::bigint, 'ABC''s user list doesn''t show anna');
select pg_temp.expect_eq(
    (select coalesce(array_to_string(p.__groups, ','), '')
     from unsecure.recalculate_user_permissions('pg', pg_temp.ctx_bigint('anna'), pg_temp.ctx_int('abc')) p)
    , '', 'anna''s groups in ABC are empty');
select pg_temp.expect_eq(
    (select count(*) from auth.search_user_groups(pg_temp.ctx_bigint('abc_admin'), 'pg', null, 1, 100, pg_temp.ctx_int('abc')) g
     where g.__code in ('eu_support', 'global_support', 'fgh_key_account'))
    , 0::bigint, 'ABC''s group search doesn''t show platform groups');

select pg_temp.expect_raises('select * from auth.get_user_group_by_id(''pg'', {abc_admin}, ''pg'', {g_eu}, {abc})'
    , '33011', 'ABC admin reads the platform group by id');

-- ============================================================================
-- Tenant 1: only with the platform permissions
-- ============================================================================
select pg_temp.expect_eq(
    (select count(*) from auth.search_user_groups(pg_temp.ctx_bigint('sys'), 'pg', null, 1, 100, 1) g
     where g.__code in ('eu_support', 'global_support', 'fgh_key_account'))
    , 0::bigint, 'system_admin''s group search hides platform groups');
select pg_temp.expect_eq(
    (select count(*) from auth.get_tenant_groups('pg', pg_temp.ctx_bigint('sys'), 'pg', 1) g
     where g.__group_code in ('eu_support', 'global_support', 'fgh_key_account'))
    , 0::bigint, 'system_admin''s tenant groups hide platform groups');
select pg_temp.expect_eq(
    (select count(*) from auth.search_user_groups(pg_temp.ctx_bigint('full'), 'pg', null, 1, 100, 1) g
     where g.__code in ('eu_support', 'global_support', 'fgh_key_account'))
    , 3::bigint, 'full_admin''s group search shows them');

select pg_temp.expect_raises('select * from auth.get_user_group_by_id(''pg'', {sys}, ''pg'', {g_eu}, 1)'
    , '32001', 'system_admin reads a platform group');
select pg_temp.expect_raises('select * from auth.get_user_group_members(''pg'', {sys}, ''pg'', {g_eu}, 1)'
    , '32001', 'system_admin reads its members');
select pg_temp.expect_raises('select * from auth.get_user_group_mappings(''pg'', {sys}, ''pg'', {g_ka}, 1)'
    , '32001', 'system_admin reads its mappings');
select pg_temp.expect_raises('select * from auth.create_user_group_member(''pg'', {sys}, ''pg'', {g_eu}, {sys}, 1)'
    , '32001', 'system_admin adds a member');
select pg_temp.expect_raises('select * from auth.assign_permission(''pg'', {sys}, ''pg'', {g_eu}, null, ''pg_support'', null, 1)'
    , '32001', 'system_admin assigns a perm set to it');
select pg_temp.expect_raises('select * from auth.create_user_group_mapping(''pg'', {sys}, ''pg'', {g_eu}, ''pg_aad'', ''everyone'', _tenant_id := 1)'
    , '32001', 'system_admin maps an Azure group to it');
select pg_temp.expect_raises('select * from auth.update_user_group(''pg'', {sys}, ''pg'', {g_eu}, ''Mine'', true, true, false, 1)'
    , '32001', 'system_admin renames it');
select pg_temp.expect_raises('select * from auth.disable_user_group(''pg'', {sys}, ''pg'', {g_eu}, 1)'
    , '32001', 'system_admin disables it');
select pg_temp.expect_raises('select auth.delete_user_group(''pg'', {sys}, ''pg'', {g_eu}, 1)'
    , '32001', 'system_admin deletes it');
select pg_temp.expect_raises('select auth.update_platform_group_scope(''pg'', {sys}, ''pg'', {g_eu}, true, null)'
    , '32001', 'system_admin changes its scope');
select pg_temp.expect_raises('select * from auth.get_platform_groups({sys}, ''pg'')'
    , '32001', 'system_admin lists platform groups');
select pg_temp.expect_raises('select auth.update_platform_group_scope(''pg'', {full}, ''pg'', (select user_group_id from auth.user_group where tenant_id = 1 and code = ''tenant_members''), true, null)'
    , '33027', 'scope of an ordinary group');
