-- ============================================================================
-- User deny overrides group grant
-- ============================================================================
do $$
begin
    perform auth.assign_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-corr-deny-1a', 'document', '{"id": 700}'::jsonb
        , _user_group_id := pg_temp.ctx_int('group_1'), _access_flags := array ['read']);

    perform pg_temp.assert_true(
        auth.has_resource_access(pg_temp.ctx_bigint('user_2'), 'test-corr-deny-1b', 'document', '{"id": 700}'::jsonb, 'read', 1, false)
        , 'User should have group read access before deny');

    perform auth.deny_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-corr-deny-1c', 'document', '{"id": 700}'::jsonb
        , pg_temp.ctx_bigint('user_2'), _access_flags := array ['read']);
end $$;

select pg_temp.expect_false(
    auth.has_resource_access(pg_temp.ctx_bigint('user_2'), 'test-corr-deny-1d', 'document', '{"id": 700}'::jsonb, 'read', 1, false)
    , 'User deny overrides group grant');

-- ============================================================================
-- Deny only affects the denied flag
-- ============================================================================
do $$
begin
    perform auth.assign_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-corr-deny-2a', 'document', '{"id": 710}'::jsonb
        , _user_group_id := pg_temp.ctx_int('group_1'), _access_flags := array ['read', 'write']);

    perform auth.deny_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-corr-deny-2b', 'document', '{"id": 710}'::jsonb
        , pg_temp.ctx_bigint('user_2'), _access_flags := array ['read']);
end $$;

select pg_temp.expect_eq(
    jsonb_build_object(
        'read', auth.has_resource_access(pg_temp.ctx_bigint('user_2'), 'test-corr-deny-2c', 'document', '{"id": 710}'::jsonb, 'read', 1, false),
        'write', auth.has_resource_access(pg_temp.ctx_bigint('user_2'), 'test-corr-deny-2d', 'document', '{"id": 710}'::jsonb, 'write', 1, false))
    , '{"read": false, "write": true}'::jsonb, 'read denied, write allowed');

-- ============================================================================
-- Revoking deny restores group access (document 700: group grant + user deny)
-- ============================================================================
do $$
begin
    perform pg_temp.assert_false(
        auth.has_resource_access(pg_temp.ctx_bigint('user_2'), 'test-corr-deny-3a', 'document', '{"id": 700}'::jsonb, 'read', 1, false)
        , 'Should be denied before revoke');

    perform auth.revoke_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-corr-deny-3b', 'document', '{"id": 700}'::jsonb
        , _target_user_id := pg_temp.ctx_bigint('user_2'), _access_flags := array ['read']);
end $$;

select pg_temp.expect_true(
    auth.has_resource_access(pg_temp.ctx_bigint('user_2'), 'test-corr-deny-3c', 'document', '{"id": 700}'::jsonb, 'read', 1, false)
    , 'Revoking deny restores group access');

-- ============================================================================
-- Granting after deny flips is_deny to false (row flipped, not duplicated)
-- ============================================================================
do $$
begin
    perform auth.deny_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-corr-deny-4a', 'document', '{"id": 720}'::jsonb
        , pg_temp.ctx_bigint('user_2'), _access_flags := array ['read']);

    perform pg_temp.assert_false(
        auth.has_resource_access(pg_temp.ctx_bigint('user_2'), 'test-corr-deny-4b', 'document', '{"id": 720}'::jsonb, 'read', 1, false)
        , 'Should be denied initially');

    perform auth.assign_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-corr-deny-4c', 'document', '{"id": 720}'::jsonb
        , _target_user_id := pg_temp.ctx_bigint('user_2'), _access_flags := array ['read']);
end $$;

select pg_temp.expect_eq(
    jsonb_build_object(
        'is_deny', (select ra.is_deny from auth.resource_access ra
                    where ra.resource_type = 'document' and ra.resource_id = '{"id": 720}'::jsonb
                      and ra.user_id = pg_temp.ctx_bigint('user_2') and ra.access_flag = 'read'),
        'access', auth.has_resource_access(pg_temp.ctx_bigint('user_2'), 'test-corr-deny-4d', 'document', '{"id": 720}'::jsonb, 'read', 1, false))
    , '{"is_deny": false, "access": true}'::jsonb, 'Grant flipped deny to grant');
