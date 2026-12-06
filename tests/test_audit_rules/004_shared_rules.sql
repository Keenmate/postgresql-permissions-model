-- ============================================================================
-- Shared rules: who may create, edit, delete and read them
-- ============================================================================

-- rule permissions
select pg_temp.expect_raises('select * from auth.create_rule(''ru'', {bob}, ''ru'', ''x'', ''{"mode": "always"}'', _tenant_id := {fgh})'
    , '32001', 'a user without rules permissions');
select pg_temp.expect_raises('select * from auth.create_rule(''ru'', {fgh_admin}, ''ru'', ''x'', ''{"mode": "always"}'', _is_global := true, _tenant_id := 1)'
    , '32001', 'a tenant admin creating a global rule');
select pg_temp.expect_raises('select * from auth.create_rule(''ru'', {fgh_admin}, ''ru'', ''x'', ''{"mode": "always"}'', _is_global := true, _tenant_id := {fgh})'
    , '32001', 'a tenant admin creating a global rule from their tenant');
select pg_temp.expect_raises('select * from auth.create_rule(''ru'', {sys}, ''ru'', ''x'', ''{"mode": "always"}'', _is_global := true, _tenant_id := 1)'
    , '32001', 'system_admin creating a global rule (full_admin only)');
select pg_temp.expect_raises('select * from auth.update_rule(''ru'', {fgh_admin}, ''ru'', {rule_global}, ''x'', ''{"mode": "always"}'', _tenant_id := {fgh})'
    , '32001', 'a tenant admin editing a global rule');
select pg_temp.expect_raises('select auth.delete_rule(''ru'', {fgh_admin}, ''ru'', {rule_global}, _tenant_id := {fgh})'
    , '32001', 'a tenant admin deleting a global rule');
select pg_temp.expect_raises('select * from auth.update_rule(''ru'', {cde_admin}, ''ru'', {rule_staff}, ''x'', ''{"mode": "always"}'', _tenant_id := {cde})'
    , '40002', 'CDE admin editing an FGH rule from CDE');
select pg_temp.expect_raises('select * from auth.update_rule(''ru'', {cde_admin}, ''ru'', {rule_staff}, ''x'', ''{"mode": "always"}'', _tenant_id := {fgh})'
    , '32001', 'CDE admin editing an FGH rule as FGH');
select pg_temp.expect_raises('select auth.delete_rule(''ru'', {cde_admin}, ''ru'', {rule_staff}, _tenant_id := {cde})'
    , '40002', 'CDE admin deleting an FGH rule from CDE');
select pg_temp.expect_raises('select * from auth.update_rule(''ru'', {fgh_admin}, ''ru'', {rule_staff}, ''x'', ''{"mode": "conditional"}'', _tenant_id := {fgh})'
    , '40001', 'an invalid edit');
select pg_temp.expect_raises('select auth.delete_rule(''ru'', {fgh_admin}, ''ru'', {rule_staff}, _tenant_id := {fgh})'
    , '40003', 'a rule in use cannot be deleted');
select pg_temp.expect_raises('select * from auth.create_rule(''ru'', {fgh_admin}, ''ru'', ''FGH staff'', ''{"mode": "always"}'', _tenant_id := {fgh})'
    , '40004', 'a code used twice in the tenant');

-- allowed changes
do $$
declare
    __id int;
begin
    select r.__rule_id from auth.create_rule('ru', pg_temp.ctx_bigint('fgh_admin'), 'ru', 'FGH temp', '{"mode": "never"}', 'temp rule'
        , _tenant_id := pg_temp.ctx_int('fgh')) r into __id;
    perform pg_temp.ctx_set('rule_temp', __id);
end $$;

select pg_temp.expect_eq(
    (select code || ' ' || description || ' ' || tenant_id::text || ' ' || is_global::text from auth.rule where rule_id = pg_temp.ctx_int('rule_temp'))
    , 'fgh_temp temp rule ' || pg_temp.ctx_get('fgh') || ' false', 'created with code and description');

select auth.delete_rule('ru', pg_temp.ctx_bigint('fgh_admin'), 'ru', pg_temp.ctx_int('rule_temp'), _tenant_id := pg_temp.ctx_int('fgh'));
select pg_temp.expect_false(exists(select from auth.rule where rule_id = pg_temp.ctx_int('rule_temp')), 'an unused tenant rule can be deleted');

select * from auth.update_rule('ru', pg_temp.ctx_bigint('full'), 'ru', pg_temp.ctx_int('rule_global'), 'Platform staff'
    , '{"mode": "conditional", "conditions": [{"field": "email_domain", "op": "is_one_of", "values": ["platform.com", "platform.cz"]}]}'
    , 'all platform staff', _tenant_id := 1);
select pg_temp.expect_eq((select rule -> 'conditions' -> 0 ->> 'op' from auth.rule where rule_id = pg_temp.ctx_int('rule_global'))
    , 'is_one_of', 'full_admin edits the global rule');

-- the journal keeps the old and the new rule (the edit in 003, correlation ru-edit-staff)
select pg_temp.expect_eq(
    (select j.data_payload -> 'old_rule'
     from public.journal j
     where j.event_id = 23002 and j.correlation_id = 'ru-edit-staff' and j.keys ->> 'rule' = pg_temp.ctx_get('rule_staff'))
    , '{"mode": "conditional", "conditions": [{"field": "email_domain", "op": "is", "values": ["fgh.com"]}]}'::jsonb
    , 'old rule');
select pg_temp.expect_eq(
    (select j.data_payload -> 'new_rule'
     from public.journal j
     where j.event_id = 23002 and j.correlation_id = 'ru-edit-staff' and j.keys ->> 'rule' = pg_temp.ctx_get('rule_staff'))
    , '{"mode": "conditional", "conditions": [{"field": "email_domain", "op": "is", "values": ["fgh.cz"]}]}'::jsonb
    , 'new rule');

-- get_rules lists the tenant's rules and the global ones, with their mapping counts
select pg_temp.expect_eq(
    (select string_agg(r.__code || ':' || r.__is_global::text || ':' || r.__mapping_count::text, ',' order by r.__code)
     from auth.get_rules(pg_temp.ctx_bigint('fgh_admin'), 'ru', pg_temp.ctx_int('fgh')) r
     where r.__code in ('fgh_staff', 'cde_staff', 'platform_staff'))
    , 'fgh_staff:false:' || (select count(*) from auth.user_group_mapping where rule_id = pg_temp.ctx_int('rule_staff'))
          || ',platform_staff:true:' || (select count(*) from auth.user_group_mapping where rule_id = pg_temp.ctx_int('rule_global'))
    , 'FGH sees its rule and the global one, not CDE''s');

select pg_temp.expect_raises('select * from auth.get_rules({bob}, ''ru'', {fgh})', '32001', 'get_rules needs rules.read_rules');

-- who holds the rules permissions: the rules.* permissions of a perm set
create or replace function pg_temp.ru_rules_perms(_tenant_id int, _perm_set_code text) returns text
    language sql
as
$$
select string_agg(p.full_code::text, ',' order by p.full_code::text)
from auth.perm_set s
         inner join auth.perm_set_perm psp on psp.perm_set_id = s.perm_set_id
         inner join auth.permission p on p.permission_id = psp.permission_id
where s.tenant_id = _tenant_id and s.code = _perm_set_code and p.full_code <@ 'rules'::ext.ltree;
$$;

select pg_temp.expect_eq(pg_temp.ru_rules_perms(pg_temp.ctx_int('fgh'), 'tenant_admin')
    , 'rules.create_rule,rules.delete_rule,rules.read_rules,rules.update_rule', 'tenant_admin in FGH');
select pg_temp.expect_eq(pg_temp.ru_rules_perms(pg_temp.ctx_int('fgh'), 'tenant_owner')
    , 'rules.create_rule,rules.delete_rule,rules.read_rules,rules.update_rule', 'tenant_owner in FGH');
select pg_temp.expect_eq(pg_temp.ru_rules_perms(1, 'system_admin')
    , 'rules.create_rule,rules.delete_rule,rules.read_rules,rules.update_rule', 'system_admin in 1');
select pg_temp.expect_eq(pg_temp.ru_rules_perms(1, 'full_admin')
    , 'rules.create_rule,rules.delete_rule,rules.manage_global_rules,rules.read_rules,rules.update_rule', 'full_admin in 1');
