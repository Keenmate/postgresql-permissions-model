-- ============================================================================
-- Who may manage templates (tenant 1)
-- ============================================================================
select pg_temp.expect_raises('select * from auth.create_tenant_template(''tt'', {abc_admin}, ''tt'', ''X'')'
    , '32001', 'a tenant admin creates a template');
select pg_temp.expect_raises('select * from auth.get_tenant_templates({abc_admin}, ''tt'')'
    , '32001', 'a tenant admin reads templates');
select pg_temp.expect_raises('select * from auth.get_tenant_templates({creator}, ''tt'')'
    , '32001', 'the tenant creator reads templates');

-- ============================================================================
-- A named template: "Granular"
--   {tenant.code} Admins : tenant_admin, Azure group {data.admin_group.id}
--   Finance              : TT Finance, the global rule tt_fin
--   Readers              : tenant_member, Azure role reader (external)
-- ============================================================================
do $$
declare
    __full bigint := pg_temp.ctx_bigint('full');
    __tpl  int;
    __g    int;
begin
    select t.__tenant_template_id from auth.create_tenant_template('tt', __full, 'tt', 'Granular', _description := 'admins from Azure') t into __tpl;
    perform pg_temp.ctx_set('tpl', __tpl);

    select g.__tenant_template_group_id from auth.create_tenant_template_group('tt', __full, 'tt', __tpl
        , '{tenant.code} Admins', array['tenant_admin']) g into __g;
    perform pg_temp.ctx_set('tg_admins', __g);
    perform auth.create_tenant_template_group_mapping('tt', __full, 'tt', __g, 'tt_aad'
        , _mapped_object_id := '{data.admin_group.id}', _mapped_object_name := '{data.admin_group.name}');

    select g.__tenant_template_group_id from auth.create_tenant_template_group('tt', __full, 'tt', __tpl
        , 'Finance', array['tt_finance']) g into __g;
    perform pg_temp.ctx_set('tg_finance', __g);
    perform auth.create_tenant_template_group_mapping('tt', __full, 'tt', __g, _rule_id := pg_temp.ctx_int('rule_fin'));

    select g.__tenant_template_group_id from auth.create_tenant_template_group('tt', __full, 'tt', __tpl
        , 'Readers', array['tenant_member'], _is_external := true) g into __g;
    perform pg_temp.ctx_set('tg_readers', __g);
    perform auth.create_tenant_template_group_mapping('tt', __full, 'tt', __g, 'tt_aad', _mapped_role := 'Reader');
end $$;

select pg_temp.expect_eq(
    (select t.__code || ':' || t.__title || ':' || t.__is_default || ':' || jsonb_array_length(t.__groups)
         || ':' || (select sum(jsonb_array_length(g -> 'mappings')) from jsonb_array_elements(t.__groups) g)
     from auth.get_tenant_templates(pg_temp.ctx_bigint('full'), 'tt') t where t.__tenant_template_id = pg_temp.ctx_int('tpl'))
    , 'granular:Granular:false:3:3', 'get_tenant_templates shows it');
select pg_temp.expect_eq(
    (select count(*) from public.journal j where j.event_id = 11013 and j.keys ->> 'tenant_template' = pg_temp.ctx_get('tpl'))
    , 1, 'the creation is journaled');
select pg_temp.expect_eq(
    (select count(*) from auth.get_tenant_templates(pg_temp.ctx_bigint('sys'), 'tt') t where t.__tenant_template_id = pg_temp.ctx_int('tpl'))
    , 1, 'system_admin reads templates');

-- ============================================================================
-- Validation when saving
-- ============================================================================
select pg_temp.expect_raises('select * from auth.create_tenant_template(''tt'', {full}, ''tt'', ''Granular'')'
    , '34013', 'the code is taken');
select pg_temp.expect_raises('select * from auth.create_tenant_template_group(''tt'', {full}, ''tt'', {tpl}, ''X'', array[''nope''])'
    , '32004', 'an unknown perm set');
select pg_temp.expect_raises('select * from auth.create_tenant_template_group(''tt'', {full}, ''tt'', {tpl}, ''{tenant.title} X'')'
    , '34012', 'an unknown placeholder');
select pg_temp.expect_raises('select * from auth.create_tenant_template_group_mapping(''tt'', {full}, ''tt'', {tg_admins}, ''tt_aad'', _mapped_object_id := ''{data.}'')'
    , '34012', 'a placeholder with an empty path');
select pg_temp.expect_raises('select * from auth.create_tenant_template_group_mapping(''tt'', {full}, ''tt'', {tg_admins})'
    , '34015', 'a mapping with neither provider nor rule');
select pg_temp.expect_raises('select * from auth.create_tenant_template_group_mapping(''tt'', {full}, ''tt'', {tg_admins}, ''tt_aad'', ''x'', _rule_id := {rule_fin})'
    , '34015', 'a mapping with both provider and rule');
select pg_temp.expect_raises('select * from auth.create_tenant_template_group_mapping(''tt'', {full}, ''tt'', {tg_admins}, ''tt_aad'')'
    , '31004', 'a provider mapping without object or role');
select pg_temp.expect_raises('select * from auth.create_tenant_template_group_mapping(''tt'', {full}, ''tt'', {tg_admins}, ''tt_nomap'', ''x'')'
    , '33016', 'a provider without group mapping');
select pg_temp.expect_raises('select * from auth.create_tenant_template_group_mapping(''tt'', {full}, ''tt'', {tg_admins}, _rule_id := {rule_local})'
    , '40002', 'a tenant rule (not global)');
select pg_temp.expect_raises('select * from auth.create_tenant_template_group(''tt'', {full}, ''tt'', -1, ''X'')'
    , '34009', 'an unknown template');
select pg_temp.expect_raises('select * from auth.create_tenant_template_group_mapping(''tt'', {full}, ''tt'', -1, ''tt_aad'', ''x'')'
    , '34014', 'an unknown template group');
select pg_temp.expect_raises('select auth.delete_rule(''tt'', {full}, ''tt'', {rule_fin}, 1)'
    , '40003', 'the global rule is used by a template');

-- D-19: a template hands out its perm sets in every new tenant
select pg_temp.expect_raises('select * from auth.create_tenant_template_group(''tt'', {lim}, ''tt'', {tpl}, ''X'', array[''tenant_admin''])'
    , '32010', 'tt_lim puts tenant_admin into a template');
select pg_temp.expect_raises('select auth.update_tenant_template_group(''tt'', {lim}, ''tt'', {tg_finance}, ''Finance'', array[''tenant_admin''])'
    , '32010', 'tt_lim puts tenant_admin into an existing group');

do $$
declare
    __lim bigint := pg_temp.ctx_bigint('lim');
    __tpl int;
begin
    select t.__tenant_template_id from auth.create_tenant_template('tt', __lim, 'tt', 'Bare') t into __tpl;
    perform pg_temp.ctx_set('tpl_bare', __tpl);
    perform auth.create_tenant_template_group('tt', __lim, 'tt', __tpl, 'Everyone');
end $$;

select pg_temp.expect_eq(
    (select jsonb_array_length(t.__groups) from auth.get_tenant_templates(pg_temp.ctx_bigint('lim'), 'tt') t
     where t.__tenant_template_id = pg_temp.ctx_int('tpl_bare'))
    , 1, 'tt_lim builds a template without perm sets');

-- ============================================================================
-- Creating a tenant from the template
-- ============================================================================
do $$
declare
    __t    int;
    __kate bigint;
begin
    select t.__tenant_id from auth.create_tenant('tt', pg_temp.ctx_bigint('creator'), 'tt', 'TT X', 'tt_x'
        , _template_code := 'granular'
        , _extra_data := '{"admin_group": {"id": "OID-123", "name": "X Admins"}}') t into __t;
    perform pg_temp.ctx_set('x', __t);

    -- kate signs in with the Azure admin group and the finance group
    select u.__user_id from auth.ensure_user_from_provider('tt', 3, 'tt', 'tt_aad', 'uid-kate', 'oid-kate'
        , 'tt_kate', 'Kate', 'kate@tt.com', null) u into __kate;
    perform pg_temp.ctx_set('kate', __kate);
    perform auth.ensure_groups_and_permissions('tt', 3, 'tt', __kate, 'tt_aad', array['oid-123', 'tt-finance'], null);
end $$;

select pg_temp.expect_eq(pg_temp.tt_groups(pg_temp.ctx_int('x'))
    , 'finance:Finance:false:false:[tt_finance] | readers:Readers:true:false:[tenant_member] | tt_x_admins:tt_x Admins:false:false:[tenant_admin]'
    , 'the groups');
select pg_temp.expect_eq(pg_temp.tt_perm_sets(pg_temp.ctx_int('x')), 'tenant_admin,tenant_member,tenant_owner,tt_finance'
    , 'the perm sets (tenant_owner always)');
select pg_temp.expect_eq(pg_temp.tt_mappings(pg_temp.ctx_int('x'))
    , 'finance:-:-:-:-:tt_fin | readers:tt_aad:-:-:reader:- | tt_x_admins:tt_aad:oid-123:X Admins:-:-'
    , 'the mappings, placeholders filled in');
select pg_temp.expect_eq(
    (select (j.data_payload ->> 'template_code') || ':' || (j.data_payload -> 'extra_data' -> 'admin_group' ->> 'id')
     from public.journal j where j.event_id = 11001 and j.keys ->> 'tenant' = pg_temp.ctx_get('x'))
    , 'granular:OID-123', 'the journal names the template');
select pg_temp.expect_eq(
    auth.has_permission(pg_temp.ctx_bigint('kate'), 'tt', 'tenants.update_tenant', pg_temp.ctx_int('x'), _throw_err := false)
    , true, 'the Azure admin group makes kate an admin of X');
select pg_temp.expect_eq(
    (select string_agg(g.code, ',' order by g.code) from auth.user_group_member m
         inner join auth.user_group g on g.user_group_id = m.user_group_id
     where m.user_id = pg_temp.ctx_bigint('kate') and g.tenant_id = pg_temp.ctx_int('x'))
    , 'finance,tt_x_admins', 'the Azure group and the global rule make kate a member');

select pg_temp.expect_raises('select * from auth.create_tenant(''tt'', {creator}, ''tt'', ''TT Y'', ''tt_y'', _template_code := ''granular'', _extra_data := ''{"admin_group": {"id": "OID-9"}}'')'
    , '34011', 'a missing value fails create_tenant');
select pg_temp.expect_raises('select * from auth.create_tenant(''tt'', {creator}, ''tt'', ''TT Y'', ''tt_y'', _template_code := ''granular'')'
    , '34011', 'no extra data at all');
select pg_temp.expect_raises('select * from auth.create_tenant(''tt'', {creator}, ''tt'', ''TT Y'', ''tt_y'', _template_code := ''granular'', _extra_data := ''{"admin_group": {"id": {"a": 1}, "name": "Y"}}'')'
    , '34011', 'an object is no value');
select pg_temp.expect_raises('select * from auth.create_tenant(''tt'', {creator}, ''tt'', ''TT Y'', ''tt_y'', _template_code := ''nope'')'
    , '34009', 'an unknown template code');

select pg_temp.expect_eq((select count(*) from auth.tenant_identity where code = 'tt_y'), 0, 'nothing of tt_y was left behind');

-- ============================================================================
-- Editing and deleting
-- ============================================================================
select auth.update_tenant_template('tt', pg_temp.ctx_bigint('full'), 'tt', pg_temp.ctx_int('tpl'), 'Granular', 'off for now', false);

select pg_temp.expect_raises('select * from auth.create_tenant(''tt'', {creator}, ''tt'', ''TT Y'', ''tt_y'', _template_code := ''granular'', _extra_data := ''{"admin_group": {"id": "a", "name": "b"}}'')'
    , '34009', 'an inactive template');

do $$
declare
    __full bigint := pg_temp.ctx_bigint('full');
begin
    perform auth.update_tenant_template('tt', __full, 'tt-edit', pg_temp.ctx_int('tpl'), 'Granular', null, true);
    perform auth.update_tenant_template_group('tt', __full, 'tt-edit', pg_temp.ctx_int('tg_readers'), 'Viewers', array['tt_finance'], _is_external := false);
    perform auth.delete_tenant_template_group_mapping('tt', __full, 'tt-edit'
        , (select m.tenant_template_group_mapping_id from auth.tenant_template_group_mapping m
           where m.tenant_template_group_id = pg_temp.ctx_int('tg_readers')));
    perform auth.delete_tenant_template_group('tt', __full, 'tt-edit', pg_temp.ctx_int('tg_admins'));
    perform auth.delete_tenant_template_group('tt', __full, 'tt-edit', pg_temp.ctx_int('tg_finance'));
end $$;

select pg_temp.expect_eq(
    (select string_agg((g ->> 'code') || ':' || (g ->> 'title') || ':' || (g ->> 'is_external') || ':' || (g -> 'perm_set_codes')::text
                           || ':' || jsonb_array_length(g -> 'mappings'), ' | ')
     from auth.get_tenant_templates(pg_temp.ctx_bigint('full'), 'tt') t cross join jsonb_array_elements(t.__groups) g
     where t.__tenant_template_id = pg_temp.ctx_int('tpl'))
    , 'viewers:Viewers:false:["tt_finance"]:0', 'the edited template');
select pg_temp.expect_eq(
    (select string_agg(j.data_payload ->> 'change', ',' order by j.journal_id) from public.journal j
     where j.event_id = 11014 and j.correlation_id = 'tt-edit' and j.keys ->> 'tenant_template' = pg_temp.ctx_get('tpl'))
    , 'template_updated,group_updated,mapping_deleted,group_deleted,group_deleted', 'the edits are journaled, one row each');

-- tenant X's own mapping uses the rule as well
delete from auth.user_group_mapping where rule_id = pg_temp.ctx_int('rule_fin');
select auth.delete_rule('tt', pg_temp.ctx_bigint('full'), 'tt', pg_temp.ctx_int('rule_fin'), 1);
select pg_temp.expect_eq((select count(*) from auth.rule where rule_id = pg_temp.ctx_int('rule_fin'))
    , 0, 'the rule is free once the template no longer uses it');

select auth.delete_tenant_template('tt', pg_temp.ctx_bigint('full'), 'tt', pg_temp.ctx_int('tpl'));
select pg_temp.expect_eq((select count(*) from auth.tenant_template_group where tenant_template_id = pg_temp.ctx_int('tpl'))
    , 0, 'the template is gone, its groups too');
select pg_temp.expect_eq(pg_temp.tt_groups(pg_temp.ctx_int('x'))
    , 'finance:Finance:false:false:[tt_finance] | readers:Readers:true:false:[tenant_member] | tt_x_admins:tt_x Admins:false:false:[tenant_admin]'
    , 'tenant X keeps everything');

select pg_temp.expect_raises('select * from auth.create_tenant(''tt'', {creator}, ''tt'', ''TT Y'', ''tt_y'', _template_code := ''granular'')'
    , '34009', 'a deleted template');
