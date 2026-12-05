-- ============================================================================
-- create_permission auto-computes short_code
-- ============================================================================
do $$
declare
    __perm auth.permission;
begin
    select * into __perm
    from unsecure.create_permission('test', 1, null, 'Short Code Test Root', null, true);

    perform pg_temp.ctx_set('root_short_code', __perm.short_code);
    perform pg_temp.expect_true(__perm.short_code ~ '^[0-9]{2}$', 'Auto-computed root short_code is NN');
end $$;

-- ============================================================================
-- Child permission gets parent-prefixed short_code
-- ============================================================================
select pg_temp.expect_true(
    (select short_code like pg_temp.ctx_get('root_short_code') || '.%' and short_code ~ '^[0-9]{2}\.[0-9]{2}$'
     from unsecure.create_permission('test', 1, null, 'Short Code Test Child', 'short_code_test_root', true))
    , 'Child short_code is <parent>.NN');
