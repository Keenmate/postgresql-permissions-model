-- ============================================================================
-- SETUP: a perm set in tenant 1 holding the test child permission
-- context keys: sc_ps (perm set id)
-- ============================================================================
select pg_temp.new_perm_set('sc_ps', 1, array['short_code_test_root.short_code_test_child']);

-- ============================================================================
-- effective_permissions view carries the permission's short code
-- ============================================================================
select pg_temp.expect_eq(
    (select string_agg(permission_short_code, ',')
     from auth.effective_permissions
     where perm_set_id = pg_temp.ctx_int('sc_ps'))
    , pg_temp.ctx_get('child_short_code'), 'effective_permissions has the child''s permission_short_code');

-- ============================================================================
-- get_permissions_map returns __short_code
-- ============================================================================
select pg_temp.expect_eq(
    (select string_agg(__full_code || '=' || __short_code, ',' order by __full_code)
     from public.get_permissions_map()
     where __full_code in ('short_code_test_root', 'short_code_test_root.short_code_test_child'))
    , 'short_code_test_root=' || pg_temp.ctx_get('root_short_code')
          || ',short_code_test_root.short_code_test_child=' || pg_temp.ctx_get('child_short_code')
    , 'get_permissions_map returns the test permissions'' __short_code');

-- ============================================================================
-- get_all_permissions returns __short_code (custom codes too)
-- ============================================================================
select pg_temp.expect_eq(
    (select string_agg(__short_code, ',' order by __full_code)
     from unsecure.get_all_permissions('test', 1)
     where __full_code in ('short_code_test_root.custom_code_perm', 'short_code_test_root.system_custom_code'))
    , 'CUSTOM_01,SYS_X7F9', 'get_all_permissions returns the custom __short_code values');
