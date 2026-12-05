-- ============================================================================
-- The default template reproduces what create_tenant always created
-- ============================================================================
select pg_temp.expect_eq(
    (select string_agg(coalesce(t.__code, 'null') || ':' || t.__is_active, ',')
     from auth.get_tenant_templates(pg_temp.ctx_bigint('full'), 'tt') t where t.__is_default)
    , 'null:true', 'one default template, no code');

select pg_temp.expect_eq(
    (select string_agg((g ->> 'code') || ':' || (g ->> 'title') || ':' || (g -> 'perm_set_codes')::text, ' | ' order by g ->> 'code')
     from auth.get_tenant_templates(pg_temp.ctx_bigint('full'), 'tt') t
              cross join jsonb_array_elements(t.__groups) g
     where t.__is_default)
    , 'tenant_admins:Tenant Admins:["tenant_admin"] | tenant_members:Tenant Members:["tenant_member"]', 'its groups');

select pg_temp.expect_eq(pg_temp.tt_groups(pg_temp.ctx_int('abc'))
    , 'tenant_admins:Tenant Admins:false:true:[tenant_admin] | tenant_members:Tenant Members:false:true:[tenant_member]'
    , 'a tenant created without a template looks as before');
select pg_temp.expect_eq(pg_temp.tt_perm_sets(pg_temp.ctx_int('abc')), 'tenant_admin,tenant_member,tenant_owner', 'its perm sets');
select pg_temp.expect_eq(pg_temp.tt_mappings(pg_temp.ctx_int('abc')), '', 'no mappings');

select pg_temp.expect_eq(
    (select count(*) from pg_trigger where tgname = 'trg_notify_tenant_created' and tgrelid = 'auth.tenant'::regclass)
    , 1, 'the tenant_created notification trigger');

-- the default template can be edited
do $$
declare
    __full bigint := pg_temp.ctx_bigint('full');
    __t    int;
begin
    perform auth.create_tenant_template_group('tt', __full, 'tt'
        , (select t.__tenant_template_id from auth.get_tenant_templates(__full, 'tt') t where t.__is_default)
        , 'Auditors', array['tt_finance']);
    select t.__tenant_id from auth.create_tenant('tt', __full, 'tt', 'TT Default', 'tt_default') t into __t;
    perform pg_temp.ctx_set('default', __t);
end $$;

select pg_temp.expect_eq(pg_temp.tt_groups(pg_temp.ctx_int('default'))
    , 'auditors:Auditors:false:false:[tt_finance] | tenant_admins:Tenant Admins:false:true:[tenant_admin] | tenant_members:Tenant Members:false:true:[tenant_member]'
    , 'an edited default template');
select pg_temp.expect_eq(pg_temp.tt_perm_sets(pg_temp.ctx_int('default'))
    , 'tenant_admin,tenant_member,tenant_owner,tt_finance', 'copies the perm sets it needs');
select pg_temp.expect_eq(
    (select coalesce(j.data_payload ->> 'template_code', 'default') from public.journal j
     where j.event_id = 11001 and j.keys ->> 'tenant' = pg_temp.ctx_get('default'))
    , 'default', 'the journal names the template');

select pg_temp.expect_raises('select auth.delete_tenant_template(''tt'', {full}, ''tt'', (select tenant_template_id from auth.tenant_template where code is null))'
    , '34010', 'the default template can''t be deleted');
select pg_temp.expect_raises('select auth.update_tenant_template(''tt'', {full}, ''tt'', (select tenant_template_id from auth.tenant_template where code is null), ''Default'', null, false)'
    , '34010', 'the default template can''t be disabled');
select pg_temp.expect_raises('insert into auth.tenant_template (title) values (''Another default'')'
    , '23505', 'a second default template');
