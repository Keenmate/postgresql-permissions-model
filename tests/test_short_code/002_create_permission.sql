-- ============================================================================
-- SETUP: a root and a child permission created through unsecure.create_permission
-- (no permission check in unsecure; the short code computation is what's tested)
-- context keys: root_expected (short code the root must get), root_short_code,
--               child_short_code
-- ============================================================================
do $$
begin
    -- the new root's ordinal = number of root permissions once it exists
    perform pg_temp.ctx_set('root_expected'
        , lpad(((select count(*) from auth.permission where nlevel(node_path) = 1) + 1)::text, 2, '0'));
end $$;

do $$
declare
    __perm auth.permission;
begin
    select * into __perm
    from unsecure.create_permission('test', 1, null, 'Short Code Test Root', null, true);
    perform pg_temp.ctx_set('root_short_code', __perm.short_code);
end $$;

select pg_temp.expect_eq(pg_temp.ctx_get('root_short_code'), pg_temp.ctx_get('root_expected')
    , 'Auto-computed root short_code is the next root ordinal');

-- ============================================================================
-- Child permission gets parent-prefixed short_code (first child = .01)
-- ============================================================================
do $$
declare
    __perm auth.permission;
begin
    select * into __perm
    from unsecure.create_permission('test', 1, null, 'Short Code Test Child', 'short_code_test_root', true);
    perform pg_temp.ctx_set('child_short_code', __perm.short_code);
end $$;

select pg_temp.expect_eq(pg_temp.ctx_get('child_short_code'), pg_temp.ctx_get('root_short_code') || '.01'
    , 'Child short_code is <parent>.01');
