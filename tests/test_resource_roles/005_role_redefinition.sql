-- ============================================================================
-- Redefining role flags takes effect immediately - no cascade, no re-assignment
-- (user_2 has asset_reader [read] on asset 100)
-- ============================================================================
select pg_temp.ctx_set('share_before',
    auth.has_resource_access(pg_temp.ctx_bigint('user_2'), 'test-redef-1a', 'asset', '{"id": 100}'::jsonb, 'share', 1, false));

do $$
begin
    perform auth.ensure_resource_role_flags('test', pg_temp.ctx_bigint('role_admin'), 'test-redef-1b',
        'asset_reader', array['read', 'share']);
end $$;

select pg_temp.expect_eq(
    jsonb_build_object('before', pg_temp.ctx_bool('share_before'),
                       'after', auth.has_resource_access(pg_temp.ctx_bigint('user_2'), 'test-redef-1c', 'asset', '{"id": 100}'::jsonb, 'share', 1, false))
    , '{"before": false, "after": true}'::jsonb
    , 'share was false before, true after role redefinition');

-- ============================================================================
-- Removing flag from role takes effect immediately (asset_reader back to [read])
-- ============================================================================
do $$
begin
    perform auth.ensure_resource_role_flags('test', pg_temp.ctx_bigint('role_admin'), 'test-redef-2a',
        'asset_reader', array['read']);
end $$;

select pg_temp.expect_eq(
    (select jsonb_object_agg(f, auth.has_resource_access(pg_temp.ctx_bigint('user_2'), 'test-redef-2b', 'asset', '{"id": 100}'::jsonb, f, 1, false))
     from unnest(array['share', 'read']) f)
    , '{"share": false, "read": true}'::jsonb
    , 'Share removed, read preserved');

-- ============================================================================
-- Direct flag grant survives role redefinition (direct write on asset 100 from 003)
-- ============================================================================
select pg_temp.expect_eq(
    auth.has_resource_access(pg_temp.ctx_bigint('user_2'), 'test-redef-3', 'asset', '{"id": 100}'::jsonb, 'write', 1, false)
    , true, 'Direct write grant unaffected by role changes');

-- ============================================================================
-- Group role redefinition affects all members instantly (asset_editor via group on asset 200)
-- ============================================================================
-- revoke the write deny from 004
do $$
begin
    perform auth.revoke_resource_access('test', pg_temp.ctx_bigint('admin'), 'test-redef-4-cleanup',
        'asset', '{"id": 200}'::jsonb,
        _target_user_id := pg_temp.ctx_bigint('user_2'),
        _access_flags := array['write']);
end $$;

select pg_temp.ctx_set('share_before',
    auth.has_resource_access(pg_temp.ctx_bigint('user_2'), 'test-redef-4a', 'asset', '{"id": 200}'::jsonb, 'share', 1, false));

do $$
begin
    perform auth.ensure_resource_role_flags('test', pg_temp.ctx_bigint('role_admin'), 'test-redef-4b',
        'asset_editor', array['read', 'write', 'delete', 'export', 'share']);
end $$;

select pg_temp.expect_eq(
    jsonb_build_object('before', pg_temp.ctx_bool('share_before'),
                       'after', auth.has_resource_access(pg_temp.ctx_bigint('user_2'), 'test-redef-4c', 'asset', '{"id": 200}'::jsonb, 'share', 1, false))
    , '{"before": false, "after": true}'::jsonb
    , 'Group role redefinition visible to all members immediately');

-- asset_editor back to its original flags
do $$
begin
    perform auth.ensure_resource_role_flags('test', pg_temp.ctx_bigint('role_admin'), 'test-redef-4d',
        'asset_editor', array['read', 'write', 'delete', 'export']);
end $$;
