-- ============================================================================
-- Unique constraint on short_code prevents duplicates (CUSTOM_01 from 003)
-- ============================================================================
select pg_temp.expect_raises(
    'insert into auth.permission (created_by, updated_by, code, full_code, node_path, is_assignable, short_code)
     values (''test'', ''test'', ''dup_sc'', ''dup_sc''::ltree, ''998''::ltree, true, ''CUSTOM_01'')'
    , '23505', 'Unique constraint prevents duplicate short_code');

-- ============================================================================
-- SETUP: a user holding the sc_ps perm set (the test child permission) in tenant 1
-- context keys: recalc_user
-- ============================================================================
do $$
begin
    perform pg_temp.grant_user(pg_temp.new_user('recalc_user'), 1, 'sc_ps');
end $$;

-- ============================================================================
-- recalculate_user_permissions returns exactly the child's short code
-- ============================================================================
select pg_temp.expect_eq(
    (select __short_code_permissions
     from unsecure.recalculate_user_permissions('test_sc', pg_temp.ctx_bigint('recalc_user'), 1))
    , array[pg_temp.ctx_get('child_short_code')], 'recalculate returns the child''s short_code_permissions');

select pg_temp.expect_eq(
    (select short_code_permissions
     from auth.user_permission_cache
     where user_id = pg_temp.ctx_bigint('recalc_user') and tenant_id = 1)
    , array[pg_temp.ctx_get('child_short_code')], 'Cache row holds the child''s short_code_permissions');

-- ============================================================================
-- compute_short_code returns null for nonexistent permission
-- ============================================================================
select pg_temp.expect_eq(
    unsecure.compute_short_code((select max(permission_id) + 1 from auth.permission))
    , null::text, 'Returns null for nonexistent permission_id');
