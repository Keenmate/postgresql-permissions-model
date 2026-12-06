-- ============================================================================
-- Auto-lockout sys_params exist with their defaults and are system rows
-- ============================================================================
select pg_temp.expect_eq(
    (select to_jsonb(s) from unsecure.get_login_lockout_settings() s)
    , jsonb_build_object('__max_failed_attempts', 5, '__window_minutes', 15, '__lockout_reset_hours', 24
                       , '__lockout_durations_minutes', jsonb_build_array(15, 60, 240, 960, 1440))
    , 'login_lockout sys_params correct');

select pg_temp.expect_eq(
    (select jsonb_build_object('total', count(*), 'system', count(*) filter (where is_system))
     from const.sys_param
     where group_code = 'login_lockout')
    , jsonb_build_object('total', 4, 'system', 4)
    , 'all 4 login_lockout params are system params');
