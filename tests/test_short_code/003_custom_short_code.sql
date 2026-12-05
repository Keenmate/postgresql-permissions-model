-- ============================================================================
-- Custom _short_code is used instead of auto-computed
-- ============================================================================
select pg_temp.expect_eq(
    (select short_code
     from unsecure.create_permission('test', 1, null, 'Custom Code Perm', 'short_code_test_root', true, 'CUSTOM_01'))
    , 'CUSTOM_01', 'Custom short_code is used');

-- ============================================================================
-- create_permission_as_system passes through _short_code
-- ============================================================================
select pg_temp.expect_eq(
    (select short_code
     from unsecure.create_permission_as_system('System Custom Code', 'short_code_test_root', true, 'SYS_X7F9'))
    , 'SYS_X7F9', 'System custom short_code is used');

-- ============================================================================
-- create_permission_as_system without _short_code auto-computes
-- ============================================================================
select pg_temp.expect_true(
    (select short_code ~ '^[0-9]{2}\.[0-9]{2}$'
     from unsecure.create_permission_as_system('System Auto Code', 'short_code_test_root', true))
    , 'System permission without _short_code gets auto-computed NN.NN');
