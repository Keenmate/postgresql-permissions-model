-- ============================================================================
-- on_registration: anna@abc.com registers with a password
-- ============================================================================
select pg_temp.ctx_set('anna', (select u.__user_id from auth.register_user('ac', pg_temp.ctx_bigint('full'), 'ac', 'anna@abc.com', 'hash', 'Anna') u));

select pg_temp.expect_eq(pg_temp.ac_runs(pg_temp.ctx_bigint('anna'))
    , 'ac_platform:processing:[provision_external:processing] | ac_join:processing:[add_tenant_user:completed,assign_perm_set:completed,send_welcome_email:processing]'
    , 'anna''s runs');
select pg_temp.expect_eq(pg_temp.ac_groups(pg_temp.ctx_bigint('anna'), pg_temp.ctx_int('abc')), 'tenant_members', 'anna joined ABC''s Tenant Members');
select pg_temp.expect_eq(auth.has_permission(pg_temp.ctx_bigint('anna'), 'ac', 'users.read_users', pg_temp.ctx_int('abc'), _throw_err := false)
    , true, 'anna holds AC Reader in ABC');
select pg_temp.expect_eq(pg_temp.ac_groups(pg_temp.ctx_bigint('anna'), pg_temp.ctx_int('cde')), '', 'nothing in CDE');
select pg_temp.expect_eq(
    (select string_agg(s.__action_code || ':' || s.__step_type_code || ':' || coalesce(s.__tenant_id::text, 'null')
                           || ':' || coalesce(s.__payload ->> 'message', '-') || ':' || coalesce(s.__payload ->> 'email', s.__payload ->> 'target_email', '-')
                       , ' | ' order by s.__action_run_step_id)
     from auth.get_pending_action_steps(3, 'ac', pg_temp.ctx_bigint('anna')) s)
    , 'ac_platform:provision_external:null:-:anna@abc.com | ac_join:send_welcome_email:' || pg_temp.ctx_get('abc') || ':Welcome to ac_abc, anna@abc.com:anna@abc.com'
    , 'the app gets the backend steps with their payload');

select pg_temp.expect_raises('select * from auth.get_pending_action_steps({abc_owner}, ''ac'')'
    , '32001', 'ABC''s owner fetches the pending steps');

-- ============================================================================
-- the app reports back
-- ============================================================================
do $$
declare
    __anna bigint := pg_temp.ctx_bigint('anna');
    __step bigint;
begin
    select s.__action_run_step_id from auth.get_pending_action_steps(3, 'ac', __anna) s where s.__action_code = 'ac_join' into __step;
    perform pg_temp.ctx_set('step_welcome', __step);
    perform auth.complete_action_step('ac', 3, 'ac', __step, '{"message_id": "m-1"}');

    select s.__action_run_step_id from auth.get_pending_action_steps(3, 'ac', __anna) s where s.__action_code = 'ac_platform' into __step;
    perform pg_temp.ctx_set('step_platform', __step);
    perform auth.fail_action_step('ac', 3, 'ac', __step, 'HR system is down');
end $$;

select pg_temp.expect_eq(pg_temp.ac_runs(pg_temp.ctx_bigint('anna'))
    , 'ac_platform:failed:[provision_external:failed] | ac_join:completed:[add_tenant_user:completed,assign_perm_set:completed,send_welcome_email:completed]'
    , 'the runs are finished');
select pg_temp.expect_eq((select count(*) from auth.get_pending_action_steps(3, 'ac', pg_temp.ctx_bigint('anna'))), 0::bigint, 'nothing is pending');
select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('error_message', j.data_payload ->> 'error_message', 'step_type', j.data_payload ->> 'step_type'
                , 'target_user_id', (j.data_payload ->> 'target_user_id')::bigint))
     from public.journal j
     where j.event_id = 24004
       and (j.data_payload ->> 'action_run_id')::bigint = (select rs.action_run_id from auth.action_run_step rs
                                                           where rs.action_run_step_id = pg_temp.ctx_bigint('step_platform')))
    , jsonb_build_array(jsonb_build_object('error_message', 'HR system is down', 'step_type', 'provision_external'
        , 'target_user_id', pg_temp.ctx_bigint('anna')))
    , 'the failure of the step is journaled once, for its run');

select pg_temp.expect_raises('select auth.complete_action_step(''ac'', 3, ''ac'', {step_welcome})'
    , '41004', 'a finished step is reported again');

-- ============================================================================
-- on_entry: kate signs in through Azure, in the ABC staff group
-- ============================================================================
select pg_temp.ctx_set('kate', (select r.__user_id from auth.ensure_user_from_provider('ac', 3, 'ac', 'ac_aad', 'uid-kate', 'oid-kate'
    , 'ac_kate', 'Kate', 'kate@abc.com', '{"department": "Sales"}') r));

select pg_temp.expect_eq(pg_temp.ac_runs(pg_temp.ctx_bigint('kate'))
    , 'ac_platform:processing:[provision_external:processing] | ac_join:processing:[add_tenant_user:completed,assign_perm_set:completed,send_welcome_email:processing]'
    , 'registration ran the registration actions');

do $$
begin
    perform auth.ensure_groups_and_permissions('ac', 3, 'ac', pg_temp.ctx_bigint('kate'), 'ac_aad', array['abc-staff'], null);
end $$;

select pg_temp.expect_eq(pg_temp.ac_runs(pg_temp.ctx_bigint('kate'))
    , 'ac_platform:processing:[provision_external:processing] | ac_join:processing:[add_tenant_user:completed,assign_perm_set:completed,send_welcome_email:processing]'
      || ' | ac_staff:completed:[add_group_member:completed] | ac_audit:processing:[provision_external:processing]'
    , 'the login ran the entry actions (fresh provider groups)');
select pg_temp.expect_eq(pg_temp.ac_groups(pg_temp.ctx_bigint('kate'), pg_temp.ctx_int('abc')), 'ac_staff,tenant_members', 'kate is in AC Staff');
select pg_temp.expect_eq(
    (select s.__payload ->> 'department' from auth.get_pending_action_steps(3, 'ac', pg_temp.ctx_bigint('kate')) s where s.__action_code = 'ac_audit')
    , 'Sales', 'the claims fill the payload');

do $$
begin
    perform auth.ensure_groups_and_permissions('ac', 3, 'ac', pg_temp.ctx_bigint('kate'), 'ac_aad', array['abc-staff'], null);
end $$;

select pg_temp.expect_eq(
    (select string_agg(a.code, ',' order by r.action_run_id)
     from auth.action_run r
              inner join auth.action a on a.action_id = r.action_id
     where r.user_id = pg_temp.ctx_bigint('kate') and a.event_code = 'on_entry')
    , 'ac_staff,ac_audit,ac_audit', 'the next login: AC Staff runs once, AC Audit every time');

-- ============================================================================
-- on_entry through the password, failures don't break the login
-- ============================================================================
select pg_temp.ctx_set('anna_login', (select r.__outcome_code from auth.create_user_login_attempt('ac', 3, 'ac', 'email', 'anna@abc.com', pg_temp.ctx_bigint('anna'), true) r));

select pg_temp.expect_eq(pg_temp.ctx_get('anna_login'), 'user_logged_in', 'the login succeeds');
select pg_temp.expect_eq(
    (select r.status_code || ':' || s.status_code || ':' || coalesce(s.error_message, '')
     from auth.action_run r
              inner join auth.action a on a.action_id = r.action_id
              inner join auth.action_run_step s on s.action_run_id = r.action_run_id
     where r.user_id = pg_temp.ctx_bigint('anna') and a.code = 'ac_audit')
    , 'failed:failed:Action placeholder {data.department} has no value', 'AC Audit failed: no department in the data');
select pg_temp.expect_eq(
    (select count(*) from auth.action_run r inner join auth.action a on a.action_id = r.action_id
     where r.user_id = pg_temp.ctx_bigint('anna') and a.code = 'ac_staff')
    , 0::bigint, 'AC Staff: no provider groups, no run');

-- ============================================================================
-- a required step fails, the rest is skipped
-- ============================================================================
do $$
declare
    __abc int := pg_temp.ctx_int('abc');
begin
    -- AC Reader disappears after the action was saved
    delete from auth.permission_assignment where perm_set_id = (select perm_set_id from auth.perm_set where tenant_id = __abc and code = 'ac_reader');
    delete from auth.perm_set where tenant_id = __abc and code = 'ac_reader';
end $$;

select pg_temp.ctx_set('bob', (select u.__user_id from auth.register_user('ac', pg_temp.ctx_bigint('full'), 'ac', 'bob@abc.com', 'hash', 'Bob') u));

select pg_temp.expect_eq(pg_temp.ac_runs(pg_temp.ctx_bigint('bob'))
    , 'ac_platform:processing:[provision_external:processing] | ac_join:failed:[add_tenant_user:completed,assign_perm_set:failed,send_welcome_email:skipped]'
    , 'bob is registered; AC Join failed at the perm set');
select pg_temp.expect_eq(pg_temp.ac_groups(pg_temp.ctx_bigint('bob'), pg_temp.ctx_int('abc')), 'tenant_members', 'the completed step stays');

-- ============================================================================
-- rules
-- ============================================================================
do $$
begin
    perform auth.register_user('ac', pg_temp.ctx_bigint('full'), 'ac', 'cid@cde.com', 'hash', 'Cid');
end $$;

select pg_temp.expect_eq(
    (select string_agg(a.code || ':' || coalesce(r.tenant_id::text, 'null'), ',' order by a.code)
     from auth.action_run r
              inner join auth.action a on a.action_id = r.action_id
              inner join auth.user_info u on u.user_id = r.user_id
     where u.email = 'cid@cde.com')
    , 'ac_cde_join:' || pg_temp.ctx_get('cde') || ',ac_platform:null', 'cid@cde.com: CDE''s action, not ABC''s');

-- ============================================================================
-- run logs
-- ============================================================================
select pg_temp.expect_eq(
    (select string_agg(distinct r.__action_code, ',' order by r.__action_code)
     from auth.get_action_runs(pg_temp.ctx_bigint('abc_owner'), 'ac', _tenant_id := pg_temp.ctx_int('abc')) r)
    , 'ac_audit,ac_join,ac_staff', 'ABC''s owner reads ABC''s runs only');
select pg_temp.expect_eq(
    (select count(*) from auth.get_action_runs(pg_temp.ctx_bigint('abc_owner'), 'ac', pg_temp.ctx_bigint('kate'), _tenant_id := pg_temp.ctx_int('abc')) r)
    , 4::bigint, 'kate''s runs in ABC');

select pg_temp.expect_raises('select auth.complete_action_step(''ac'', {abc_owner}, ''ac'', {step_welcome})'
    , '32001', 'ABC''s owner completes a step');

-- ============================================================================
-- on_leave: anna is deleted
-- ============================================================================
do $$
begin
    perform auth.delete_user_info('ac', pg_temp.ctx_bigint('full'), 'ac', pg_temp.ctx_bigint('anna'));
end $$;

select pg_temp.expect_eq(
    (select r.status_code || ':' || r.username || ':' || coalesce(r.tenant_id::text, 'null')
     from auth.action_run r
              inner join auth.action a on a.action_id = r.action_id
     where r.user_id = pg_temp.ctx_bigint('anna') and a.code = 'ac_leave')
    , 'processing:anna@abc.com:' || pg_temp.ctx_get('abc'), 'AC Leave ran for ABC, the run outlives the user');
select pg_temp.expect_eq(
    (select s.__payload ->> 'reason' || ':' || (s.__payload ->> 'target_email')
     from auth.get_pending_action_steps(3, 'ac', pg_temp.ctx_bigint('anna')) s
     where s.__action_code = 'ac_leave')
    , 'left:anna@abc.com', 'the app gets the step');
