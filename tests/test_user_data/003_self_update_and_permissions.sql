-- ============================================================================
-- Self-update - no permission required (user_1 has no permissions)
-- ============================================================================
select pg_temp.expect_eq(
    (select (u.__preferences ->> 'self_updated')::boolean
     from auth.update_user_data('test', pg_temp.ctx_bigint('user_1'), 'test-perm-1', pg_temp.ctx_bigint('user_1')
         , _preferences := '{"self_updated": true}'::jsonb) u)
    , true, 'Self-update succeeded without permissions');

-- ============================================================================
-- Updating another user without permission - denied
-- ============================================================================
select pg_temp.expect_raises('select * from auth.update_user_data(''test'', {user_1}, ''test-perm-2'', {user_2}, _settings := ''{"hacked": true}''::jsonb)'
    , '32001', 'Permission denied as expected');

-- ============================================================================
-- Admin updating another user - succeeds
-- ============================================================================
select pg_temp.expect_eq(
    (select (u.__custom_data ->> 'admin_set')::boolean
     from auth.update_user_data('test', pg_temp.ctx_bigint('admin'), 'test-perm-3', pg_temp.ctx_bigint('user_1')
         , _custom_data := '{"admin_set": true}'::jsonb) u)
    , true, 'Admin update succeeded');

-- ============================================================================
-- get_user_data - self access is free
-- ============================================================================
select pg_temp.expect_eq(
    (select g.__user_id from auth.get_user_data(pg_temp.ctx_bigint('user_1'), 'test-perm-4', pg_temp.ctx_bigint('user_1')) g)
    , pg_temp.ctx_bigint('user_1'), 'Self-read succeeded');

-- ============================================================================
-- get_user_data - reading another user requires permission
-- ============================================================================
select pg_temp.expect_raises('select * from auth.get_user_data({user_1}, ''test-perm-5'', {user_2})'
    , '32001', 'Permission denied as expected');
