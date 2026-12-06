-- ============================================================================
-- User deny overrides role grant (user_2 has asset_reader on asset 100)
-- ============================================================================
do $$
begin
    perform auth.deny_resource_access('test', pg_temp.ctx_bigint('admin'), 'test-deny-1', 'asset', '{"id": 100}'::jsonb,
        pg_temp.ctx_bigint('user_2'), array['read']);
end $$;

select pg_temp.expect_eq(
    auth.has_resource_access(pg_temp.ctx_bigint('user_2'), 'test-deny-1', 'asset', '{"id": 100}'::jsonb, 'read', 1, false)
    , false, 'Deny overrides role-derived read access');

-- ============================================================================
-- User deny overrides group role grant (editors group has asset_editor on asset 200)
-- ============================================================================
do $$
begin
    perform auth.deny_resource_access('test', pg_temp.ctx_bigint('admin'), 'test-deny-2', 'asset', '{"id": 200}'::jsonb,
        pg_temp.ctx_bigint('user_2'), array['write']);
end $$;

select pg_temp.expect_eq(
    auth.has_resource_access(pg_temp.ctx_bigint('user_2'), 'test-deny-2', 'asset', '{"id": 200}'::jsonb, 'write', 1, false)
    , false, 'User deny overrides group role write access');

-- ============================================================================
-- Deny on write does not affect read/delete from the same role
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_object_agg(f, auth.has_resource_access(pg_temp.ctx_bigint('user_2'), 'test-deny-3', 'asset', '{"id": 200}'::jsonb, f, 1, false))
     from unnest(array['read', 'delete']) f)
    , '{"read": true, "delete": true}'::jsonb
    , 'Read and delete still work despite write deny');

-- ============================================================================
-- get_resource_access_flags excludes denied flags
-- ============================================================================
select pg_temp.expect_eq(
    (select array_agg(distinct f.__access_flag order by f.__access_flag)
     from auth.get_resource_access_flags(pg_temp.ctx_bigint('user_2'), 'test-deny-4', 'asset', '{"id": 200}'::jsonb) f)
    , array ['delete', 'export', 'read'], 'Write excluded from flags: exactly delete, export, read remain');

-- ============================================================================
-- Revoking the read deny on asset 100 restores role-derived access
-- ============================================================================
do $$
begin
    perform auth.revoke_resource_access('test', pg_temp.ctx_bigint('admin'), 'test-deny-5',
        'asset', '{"id": 100}'::jsonb,
        _target_user_id := pg_temp.ctx_bigint('user_2'),
        _access_flags := array['read']);
end $$;

select pg_temp.expect_eq(
    auth.has_resource_access(pg_temp.ctx_bigint('user_2'), 'test-deny-5', 'asset', '{"id": 100}'::jsonb, 'read', 1, false)
    , true, 'Role-derived read restored after deny revoked');
