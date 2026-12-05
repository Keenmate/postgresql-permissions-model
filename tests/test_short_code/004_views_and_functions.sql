-- ============================================================================
-- effective_permissions view has permission_short_code
-- ============================================================================
select pg_temp.expect_count(
    'select 1 from information_schema.columns
     where table_schema = ''auth'' and table_name = ''effective_permissions'' and column_name = ''permission_short_code'''
    , 1, 'permission_short_code column exists in effective_permissions view');

-- ============================================================================
-- get_permissions_map returns __short_code
-- ============================================================================
select pg_temp.expect_true(
    (select count(*) > 0 and count(*) = count(__short_code) from public.get_permissions_map())
    , 'get_permissions_map returns rows, all with __short_code');

-- ============================================================================
-- get_all_permissions returns __short_code
-- ============================================================================
select pg_temp.expect_true(
    (select count(*) > 0 and count(*) = count(__short_code) from unsecure.get_all_permissions('test', 1))
    , 'get_all_permissions returns rows, all with __short_code');
