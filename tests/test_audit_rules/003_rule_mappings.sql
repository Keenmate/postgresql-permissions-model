-- ============================================================================
-- Rule mappings on groups
--   FGH Admins : ordinary mapping to Azure "fghadmins"
--                + inline rule: provider_groups includes FGH and Finance Leads
--   FGH Members: shared tenant rule "FGH staff": email_domain is fgh.com
-- ============================================================================

-- the tenant admin creates rule mappings
do $$
declare
    __fgh   int := pg_temp.ctx_int('fgh');
    __admin bigint := pg_temp.ctx_bigint('fgh_admin');
    __id    int;
begin
    perform auth.create_user_group_mapping('ru', __admin, 'ru', pg_temp.ctx_int('g_admins'), 'ru_aad', 'fghadmins'
        , 'Azure FGH Admins', _tenant_id := __fgh);

    select m.__user_group_mapping_id
    from auth.create_user_group_rule_mapping('ru', __admin, 'ru', pg_temp.ctx_int('g_admins')
        , _rule := '{"mode": "conditional", "combinator": "and", "conditions": [
                      {"field": "provider_groups", "op": "includes", "values": ["FGH", "Finance Leads"]}]}'
        , _tenant_id := __fgh) m
    into __id;
    perform pg_temp.ctx_set('m_admins_rule', __id);

    select r.__rule_id
    from auth.create_rule('ru', __admin, 'ru', 'FGH staff'
        , '{"mode": "conditional", "conditions": [{"field": "email_domain", "op": "is", "values": ["fgh.com"]}]}'
        , _tenant_id := __fgh) r
    into __id;
    perform pg_temp.ctx_set('rule_staff', __id);

    select m.__user_group_mapping_id
    from auth.create_user_group_rule_mapping('ru', __admin, 'ru', pg_temp.ctx_int('g_members')
        , _rule_id := __id, _tenant_id := __fgh) m
    into __id;
    perform pg_temp.ctx_set('m_members_rule', __id);
end $$;

select pg_temp.expect_eq(
    (select m.__rule -> 'conditions' -> 0 ->> 'op'
     from auth.get_user_group_mappings('ru', pg_temp.ctx_bigint('fgh_admin'), 'ru', pg_temp.ctx_int('g_admins'), pg_temp.ctx_int('fgh')) m
     where m.__user_group_mapping_id = pg_temp.ctx_int('m_admins_rule'))
    , 'includes', 'get_user_group_mappings shows the inline rule');
select pg_temp.expect_eq(
    (select m.__rule_id::text || ' ' || (m.__rule -> 'conditions' -> 0 ->> 'field')
     from auth.get_user_group_mappings('ru', pg_temp.ctx_bigint('fgh_admin'), 'ru', pg_temp.ctx_int('g_members'), pg_temp.ctx_int('fgh')) m)
    , pg_temp.ctx_get('rule_staff') || ' email_domain', 'get_user_group_mappings shows the shared rule');

-- login adds the users the rules match
do $$
begin
    perform pg_temp.ctx_set('anna', pg_temp.ru_login('anna', 'ru_aad', array['FGH', 'Finance Leads']));
    perform pg_temp.ctx_set('bob', pg_temp.ru_login('bob', 'ru_aad', array['FGH']));
    perform pg_temp.ctx_set('carl', pg_temp.ru_login('carl', 'ru_pwd', null));
    perform pg_temp.ctx_set('dan', pg_temp.ru_login('dan', 'ru_aad', array['fghadmins'], _email := 'dan@abc.com'));
end $$;

select pg_temp.expect_eq(pg_temp.ru_groups(pg_temp.ctx_bigint('anna')), 'fgh_admins,fgh_members', 'anna: both rules');
select pg_temp.expect_eq(pg_temp.ru_groups(pg_temp.ctx_bigint('bob')), 'fgh_members', 'bob: only the email rule');
select pg_temp.expect_eq(pg_temp.ru_groups(pg_temp.ctx_bigint('carl')), 'fgh_members', 'carl (provider without group mapping): the email rule');
select pg_temp.expect_eq(pg_temp.ru_groups(pg_temp.ctx_bigint('dan')), 'fgh_admins', 'dan: the ordinary mapping only');

select pg_temp.expect_eq(
    (select m.member_type_code || ' ' || (m.mapping_id = pg_temp.ctx_int('m_admins_rule'))::text
     from auth.user_group_member m
     where m.user_id = pg_temp.ctx_bigint('anna') and m.user_group_id = pg_temp.ctx_int('g_admins'))
    , 'rule true', 'rule membership: type rule, the rule mapping');

select pg_temp.expect_true(auth.has_permission(pg_temp.ctx_bigint('anna'), 'ru', 'tenants.update_tenant', pg_temp.ctx_int('fgh'), _throw_err := false)
    , 'anna holds tenant_admin permissions in FGH');
select pg_temp.expect_true(exists(select from auth.tenant_memberships where tenant_id = pg_temp.ctx_int('fgh') and user_id = pg_temp.ctx_bigint('carl'))
    , 'carl is a member of FGH');
select pg_temp.expect_eq(
    (select array_to_string(p.__groups, ',')
     from auth.ensure_groups_and_permissions('ru', 3, 'ru', pg_temp.ctx_bigint('carl'), 'ru_pwd') p
     where p.__tenant_id = pg_temp.ctx_int('fgh'))
    , 'fgh_members', 'carl''s permission rebuild at login lists FGH Members in FGH');

-- users who stop matching are removed
select pg_temp.ru_login('anna', 'ru_aad', array['FGH']);
select pg_temp.expect_eq(pg_temp.ru_groups(pg_temp.ctx_bigint('anna')), 'fgh_members', 'anna left Finance Leads: admins gone');
select pg_temp.expect_false(auth.has_permission(pg_temp.ctx_bigint('anna'), 'ru', 'tenants.update_tenant', pg_temp.ctx_int('fgh'), _throw_err := false)
    , 'anna lost tenant_admin permissions');

-- the shared rule changes; the members follow at their next login (permission rebuild)
select auth.update_rule('ru', pg_temp.ctx_bigint('fgh_admin'), 'ru-edit-staff', pg_temp.ctx_int('rule_staff'), 'FGH staff'
    , '{"mode": "conditional", "conditions": [{"field": "email_domain", "op": "is", "values": ["fgh.cz"]}]}'
    , _tenant_id := pg_temp.ctx_int('fgh'));

select auth.ensure_groups_and_permissions('ru', 3, 'ru', pg_temp.ctx_bigint('bob'), 'ru_aad', array['FGH']);
select auth.ensure_groups_and_permissions('ru', 3, 'ru', pg_temp.ctx_bigint('carl'), 'ru_pwd');

select pg_temp.expect_eq(pg_temp.ru_groups(pg_temp.ctx_bigint('bob')), '', 'bob no longer matches the edited rule');
select pg_temp.expect_eq(pg_temp.ru_groups(pg_temp.ctx_bigint('carl')), '', 'carl no longer matches the edited rule');
select pg_temp.expect_false(exists(select from auth.tenant_memberships where tenant_id = pg_temp.ctx_int('fgh') and user_id = pg_temp.ctx_bigint('carl'))
    , 'carl is no longer a member of FGH');

-- rule mapping errors
do $$
declare
    __id int;
begin
    select r.__rule_id from auth.create_rule('ru', pg_temp.ctx_bigint('cde_admin'), 'ru', 'CDE staff'
        , '{"mode": "always"}', _tenant_id := pg_temp.ctx_int('cde')) r into __id;
    perform pg_temp.ctx_set('rule_cde', __id);

    select r.__rule_id from auth.create_rule('ru', pg_temp.ctx_bigint('full'), 'ru', 'Platform staff'
        , '{"mode": "conditional", "conditions": [{"field": "email_domain", "op": "is", "values": ["platform.com"]}]}'
        , _is_global := true, _tenant_id := 1) r into __id;
    perform pg_temp.ctx_set('rule_global', __id);
end $$;

select pg_temp.expect_raises('select * from auth.create_user_group_rule_mapping(''ru'', {fgh_admin}, ''ru'', {g_synced}, _rule := ''{"mode": "always"}'', _tenant_id := {fgh})'
    , '33026', 'a synced group takes no rule mapping');
select pg_temp.expect_raises('select * from auth.create_user_group_rule_mapping(''ru'', {fgh_admin}, ''ru'', {g_members}, _rule_id := {rule_cde}, _tenant_id := {fgh})'
    , '40002', 'a rule of another tenant');
select pg_temp.expect_raises('select * from auth.create_user_group_rule_mapping(''ru'', {fgh_admin}, ''ru'', {g_members}, _rule := ''{"mode": "always"}'', _rule_id := {rule_staff}, _tenant_id := {fgh})'
    , '40001', 'both a rule and a rule id');
select pg_temp.expect_raises('select * from auth.create_user_group_rule_mapping(''ru'', {fgh_admin}, ''ru'', {g_members}, _tenant_id := {fgh})'
    , '40001', 'neither a rule nor a rule id');
select pg_temp.expect_raises('select * from auth.create_user_group_rule_mapping(''ru'', {fgh_admin}, ''ru'', {g_members}, _rule := ''{"mode": "conditional"}'', _tenant_id := {fgh})'
    , '40001', 'an invalid inline rule');
select pg_temp.expect_raises('select * from auth.create_user_group_rule_mapping(''ru'', {cde_admin}, ''ru'', {g_members}, _rule := ''{"mode": "always"}'', _tenant_id := {cde})'
    , '33011', 'CDE admin on an FGH group');
select pg_temp.expect_raises('select * from auth.create_user_group_rule_mapping(''ru'', {cde_admin}, ''ru'', {g_members}, _rule := ''{"mode": "always"}'', _tenant_id := {fgh})'
    , '32001', 'CDE admin with FGH as tenant');

-- a global rule can be used in a tenant
do $$
declare
    __id int;
begin
    select m.__user_group_mapping_id
    from auth.create_user_group_rule_mapping('ru', pg_temp.ctx_bigint('fgh_admin'), 'ru', pg_temp.ctx_int('g_admins')
        , _rule_id := pg_temp.ctx_int('rule_global'), _tenant_id := pg_temp.ctx_int('fgh')) m
    into __id;
    perform pg_temp.ctx_set('m_global', __id);
    perform pg_temp.ctx_set('pat', pg_temp.ru_login('pat', 'ru_pwd', null, _email := 'pat@platform.com'));
end $$;

select pg_temp.expect_eq(pg_temp.ru_groups(pg_temp.ctx_bigint('pat')), 'fgh_admins', 'pat matches the global rule');

-- deleting the rule mapping removes its members
select auth.delete_user_group_mapping('ru', pg_temp.ctx_bigint('fgh_admin'), 'ru', pg_temp.ctx_int('m_global'), pg_temp.ctx_int('fgh'));
select pg_temp.expect_eq(pg_temp.ru_groups(pg_temp.ctx_bigint('pat')), '', 'pat is gone');
select pg_temp.ru_login('pat', 'ru_pwd', null, _email := 'pat@platform.com');
select pg_temp.expect_eq(pg_temp.ru_groups(pg_temp.ctx_bigint('pat')), '', 'pat stays out after the next login');
