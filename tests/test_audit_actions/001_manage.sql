-- ============================================================================
-- Who may manage actions
-- ============================================================================
select pg_temp.expect_raises('select * from auth.create_action(''ac'', {nobody}, ''ac'', ''X'', ''on_entry'', ''{"mode": "always"}'', _tenant_id := {abc})'
    , '32001', 'a user without permissions creates an action');
select pg_temp.expect_raises('select * from auth.create_action(''ac'', {cde_admin}, ''ac'', ''X'', ''on_entry'', ''{"mode": "always"}'', _tenant_id := {abc})'
    , '32001', 'CDE''s admin creates an action in ABC');
select pg_temp.expect_raises('select * from auth.create_action(''ac'', {abc_owner}, ''ac'', ''X'', ''on_entry'', ''{"mode": "always"}'', _is_platform := true, _tenant_id := {abc})'
    , '32001', 'ABC''s owner creates a platform action');

-- ============================================================================
-- Validation when saving
-- ============================================================================
select pg_temp.expect_raises('select * from auth.create_action(''ac'', {abc_owner}, ''ac'', ''X'', ''on_entry'', null, _tenant_id := {abc})'
    , '40001', 'no rule');
select pg_temp.expect_raises('select * from auth.create_action(''ac'', {abc_owner}, ''ac'', ''X'', ''on_entry'', ''{"mode": "sometimes"}'', _tenant_id := {abc})'
    , '40001', 'an invalid rule');
select pg_temp.expect_raises('select * from auth.create_action(''ac'', {abc_owner}, ''ac'', ''X'', ''on_lunch'', ''{"mode": "always"}'', _tenant_id := {abc})'
    , '41003', 'an unknown event');

-- A1: new @abc.com users join ABC, get AC Reader and a welcome email
do $$
declare
    __owner bigint := pg_temp.ctx_bigint('abc_owner');
    __abc   int := pg_temp.ctx_int('abc');
    __a     int;
begin
    select a.__action_id from auth.create_action('ac', __owner, 'ac', 'AC Join', 'on_registration'
        , '{"mode": "conditional", "conditions": [{"field": "email_domain", "op": "is", "values": ["abc.com"]}]}'
        , _code := 'ac_join', _tenant_id := __abc) a into __a;
    perform pg_temp.ctx_set('a_join', __a);
    perform auth.create_action_step('ac', __owner, 'ac', __a, 'add_tenant_user', _sequence := 1, _tenant_id := __abc);
    perform auth.create_action_step('ac', __owner, 'ac', __a, 'assign_perm_set', '{"perm_set_code": "ac_reader"}', _sequence := 2, _tenant_id := __abc);
    perform auth.create_action_step('ac', __owner, 'ac', __a, 'send_welcome_email', '{"message": "Welcome to {tenant.code}, {user.email}"}', _sequence := 3, _tenant_id := __abc);
end $$;

select pg_temp.expect_raises('select * from auth.create_action(''ac'', {abc_owner}, ''ac'', ''X'', ''on_entry'', ''{"mode": "always"}'', _code := ''ac_join'', _tenant_id := {abc})'
    , '41002', 'the code is taken');
select pg_temp.expect_raises('select * from auth.create_action_step(''ac'', {abc_owner}, ''ac'', {a_join}, ''bake_cake'', _tenant_id := {abc})'
    , '41003', 'an unknown step type');
select pg_temp.expect_raises('select * from auth.create_action_step(''ac'', {abc_owner}, ''ac'', {a_join}, ''add_group_member'', _tenant_id := {abc})'
    , '41003', 'add_group_member without a group');
select pg_temp.expect_raises('select * from auth.create_action_step(''ac'', {abc_owner}, ''ac'', {a_join}, ''add_group_member'', ''{"user_group_id": {g_cde_staff}}'', _tenant_id := {abc})'
    , '33011', 'add_group_member with CDE''s group');
select pg_temp.expect_raises('select * from auth.create_action_step(''ac'', {abc_owner}, ''ac'', {a_join}, ''assign_perm_set'', ''{"perm_set_code": "full_admin"}'', _tenant_id := {abc})'
    , '32004', 'a perm set the tenant doesn''t have');
select pg_temp.expect_raises('select * from auth.create_action_step(''ac'', {abc_owner}, ''ac'', {a_join}, ''add_tenant_user'', _condition_code := ''if_raining'', _tenant_id := {abc})'
    , '41003', 'an unknown condition');
select pg_temp.expect_raises('select * from auth.create_action_step(''ac'', {abc_owner}, ''ac'', {a_join}, ''send_welcome_email'', ''{"message": "{tenant.title}"}'', _tenant_id := {abc})'
    , '41003', 'an unknown placeholder');
select pg_temp.expect_raises('select * from auth.create_action_step(''ac'', {cde_admin}, ''ac'', {a_join}, ''add_tenant_user'', _tenant_id := {cde})'
    , '41001', 'CDE''s admin adds a step to ABC''s action');
select pg_temp.expect_raises('select auth.delete_action(''ac'', {cde_admin}, ''ac'', {a_join}, {cde})'
    , '41001', 'CDE''s admin deletes ABC''s action');

-- D-19: the author must hold what the steps hand out
select pg_temp.expect_raises('select * from auth.create_action_step(''ac'', {abc_admin}, ''ac'', {a_join}, ''assign_perm_set'', ''{"perm_set_code": "ac_reader"}'', _tenant_id := {abc})'
    , '32010', 'ABC''s admin hands out AC Reader');
select pg_temp.expect_raises('select * from auth.create_action_step(''ac'', {abc_admin}, ''ac'', {a_join}, ''add_group_member'', ''{"user_group_id": {g_staff}}'', _tenant_id := {abc})'
    , '32010', 'ABC''s admin adds users to AC Staff');
select pg_temp.expect_raises('select * from auth.create_action_step(''ac'', {abc_admin}, ''ac'', {a_join}, ''unassign_perm_set'', ''{"perm_set_code": "ac_reader"}'', _tenant_id := {abc})'
    , '32010', 'ABC''s admin takes AC Reader away');

-- platform actions: backend and external steps only, tenant-1 permission
do $$
declare
    __full bigint := pg_temp.ctx_bigint('full');
    __a    int;
begin
    select a.__action_id from auth.create_action('ac', __full, 'ac', 'AC Platform Welcome', 'on_registration', '{"mode": "always"}'
        , _code := 'ac_platform', _is_platform := true) a into __a;
    perform pg_temp.ctx_set('a_platform', __a);
    perform auth.create_action_step('ac', __full, 'ac', __a, 'provision_external');
end $$;

select pg_temp.expect_raises('select * from auth.create_action_step(''ac'', {full}, ''ac'', {a_platform}, ''add_tenant_user'')'
    , '41003', 'a database step in a platform action');
select pg_temp.expect_raises('select auth.update_action(''ac'', {abc_owner}, ''ac'', {a_platform}, ''Mine'', ''{"mode": "always"}'', _tenant_id := {abc})'
    , '41001', 'ABC''s owner edits the platform action');

-- ============================================================================
-- What may be built
-- ============================================================================
do $$
declare
    __owner bigint := pg_temp.ctx_bigint('abc_owner');
    __admin bigint := pg_temp.ctx_bigint('abc_admin');
    __cde_admin bigint := pg_temp.ctx_bigint('cde_admin');
    __abc   int := pg_temp.ctx_int('abc');
    __cde   int := pg_temp.ctx_int('cde');
    __a     int;
begin
    -- ABC's admin may build what they hold: joining the tenant (Tenant Members' permissions)
    select a.__action_id from auth.create_action('ac', __admin, 'ac', 'AC Admin Join', 'on_entry'
        , '{"mode": "conditional", "conditions": [{"field": "email_domain", "op": "is", "values": ["never.abc"]}]}'
        , _code := 'ac_admin_join', _tenant_id := __abc) a into __a;
    perform auth.create_action_step('ac', __admin, 'ac', __a, 'add_tenant_user', _tenant_id := __abc);

    -- A2: Azure ABC staff join AC Staff, once
    select a.__action_id from auth.create_action('ac', __owner, 'ac', 'AC Staff', 'on_entry'
        , '{"mode": "conditional", "conditions": [{"field": "provider_groups", "op": "includes", "values": ["abc-staff"]}]}'
        , _code := 'ac_staff', _run_once_per_user := true, _tenant_id := __abc) a into __a;
    perform auth.create_action_step('ac', __owner, 'ac', __a, 'add_group_member'
        , jsonb_build_object('user_group_id', pg_temp.ctx_int('g_staff')), _condition_code := 'user_not_in_group', _tenant_id := __abc);

    -- A3: every login of an ABC user is reported to an external system
    select a.__action_id from auth.create_action('ac', __owner, 'ac', 'AC Audit', 'on_entry'
        , '{"mode": "conditional", "conditions": [{"field": "email_domain", "op": "is", "values": ["abc.com"]}]}'
        , _code := 'ac_audit', _tenant_id := __abc) a into __a;
    perform auth.create_action_step('ac', __owner, 'ac', __a, 'provision_external', '{"department": "{data.department}"}', _tenant_id := __abc);

    -- A4: disabled, never runs
    select a.__action_id from auth.create_action('ac', __owner, 'ac', 'AC Off', 'on_registration', '{"mode": "always"}'
        , _code := 'ac_off', _tenant_id := __abc) a into __a;
    perform auth.create_action_step('ac', __owner, 'ac', __a, 'add_tenant_user', _tenant_id := __abc);
    perform auth.update_action('ac', __owner, 'ac', __a, 'AC Off', '{"mode": "always"}', _is_active := false, _tenant_id := __abc);

    -- A5: leaving ABC is reported
    select a.__action_id from auth.create_action('ac', __owner, 'ac', 'AC Leave', 'on_leave', '{"mode": "always"}'
        , _code := 'ac_leave', _tenant_id := __abc) a into __a;
    perform auth.create_action_step('ac', __owner, 'ac', __a, 'provision_external', '{"reason": "left"}', _tenant_id := __abc);

    -- C1: CDE's registration action for @cde.com
    select a.__action_id from auth.create_action('ac', __cde_admin, 'ac', 'AC CDE Join', 'on_registration'
        , '{"mode": "conditional", "conditions": [{"field": "email_domain", "op": "is", "values": ["cde.com"]}]}'
        , _code := 'ac_cde_join', _tenant_id := __cde) a into __a;
    perform auth.create_action_step('ac', __cde_admin, 'ac', __a, 'add_tenant_user', _tenant_id := __cde);
end $$;

select pg_temp.expect_eq(
    (select string_agg(a.__code || ':' || a.__event_code || ':' || a.__is_active || ':' || jsonb_array_length(a.__steps), ',' order by a.__code)
     from auth.get_actions(pg_temp.ctx_bigint('abc_owner'), 'ac', pg_temp.ctx_int('abc')) a)
    , 'ac_admin_join:on_entry:true:1,ac_audit:on_entry:true:1,ac_join:on_registration:true:3,ac_leave:on_leave:true:1,ac_off:on_registration:false:1,ac_staff:on_entry:true:1'
    , 'get_actions lists ABC''s actions with their steps');
select pg_temp.expect_eq(
    (select string_agg((s ->> 'step_type_code') || ':' || (s ->> 'executor_code'), ',' order by (s ->> 'sequence')::int)
     from auth.get_actions(pg_temp.ctx_bigint('abc_owner'), 'ac', pg_temp.ctx_int('abc')) a
              cross join jsonb_array_elements(a.__steps) s
     where a.__code = 'ac_join')
    , 'add_tenant_user:database,assign_perm_set:database,send_welcome_email:backend', 'the steps of AC Join');
select pg_temp.expect_eq(
    (select string_agg(a.__code, ',') from auth.get_actions(pg_temp.ctx_bigint('cde_admin'), 'ac', pg_temp.ctx_int('cde')) a)
    , 'ac_cde_join', 'CDE''s admin sees only CDE''s');
select pg_temp.expect_eq(
    (select string_agg(a.__code || ':' || a.__is_platform, ',') from auth.get_actions(pg_temp.ctx_bigint('full'), 'ac', 1) a
     where a.__code like 'ac\_%')
    , 'ac_platform:true', 'tenant 1 with the platform permission sees the platform action');
select pg_temp.expect_eq(
    (select count(*) from public.journal j
     where j.event_id in (24001, 24002) and j.correlation_id = 'ac' and j.keys ->> 'action' = pg_temp.ctx_get('a_join'))
    , 4::bigint, 'the changes are journaled');
