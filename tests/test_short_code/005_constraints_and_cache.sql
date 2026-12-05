-- ============================================================================
-- Unique constraint on short_code prevents duplicates (CUSTOM_01 from 003)
-- ============================================================================
select pg_temp.expect_raises(
    'insert into auth.permission (created_by, updated_by, code, full_code, node_path, is_assignable, short_code)
     values (''test'', ''test'', ''dup_sc'', ''dup_sc''::ltree, ''998''::ltree, true, ''CUSTOM_01'')'
    , '23505', 'Unique constraint prevents duplicate short_code');

-- ============================================================================
-- short_code_permissions column exists in user_permission_cache
-- ============================================================================
select pg_temp.expect_count(
    'select 1 from information_schema.columns
     where table_schema = ''auth'' and table_name = ''user_permission_cache'' and column_name = ''short_code_permissions'''
    , 1, 'short_code_permissions column exists in user_permission_cache');

-- ============================================================================
-- recalculate_user_permissions populates short_code_permissions
-- ============================================================================
do $$
declare
    __user_id     bigint;
    __short_codes text[];
begin
    insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name)
    values ('test_sc', 'test_sc', 'normal', 'sc_recalc_user', 'sc_recalc_user', 'SC Recalc User')
    returning user_id into __user_id;
    perform pg_temp.ctx_set('recalc_user', __user_id);

    -- system_admin has many permissions
    perform unsecure.assign_permission('test_sc', 1, null, null, __user_id, 'system_admin', null, 1);

    select __short_code_permissions into __short_codes
    from unsecure.recalculate_user_permissions('test_sc', __user_id, 1);

    perform pg_temp.expect_true(array_length(__short_codes, 1) > 0, 'recalculate returns short_code_permissions');
end $$;

select pg_temp.expect_count(
    'select 1 from auth.user_permission_cache
     where user_id = {recalc_user} and tenant_id = 1 and array_length(short_code_permissions, 1) > 0'
    , 1, 'Cache row has short_code_permissions populated');

-- ============================================================================
-- compute_short_code returns null for nonexistent permission
-- ============================================================================
select pg_temp.expect_eq(unsecure.compute_short_code(999999), null::text, 'Returns null for nonexistent permission_id');
