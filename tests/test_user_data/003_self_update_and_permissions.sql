-- user data is global user state (D-04, D-20): reading or changing another user's data needs the
-- permission in tenant 1; self-service is free. user_2's data was set in 002 (Bob, de, 50, CC-100).

-- ============================================================================
-- update_user_data - self-update is free (user_1 holds no permissions)
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('user_id', u.__user_id, 'updated_by', u.__updated_by, 'preferences', u.__preferences)
     from auth.update_user_data('test_ud_self', pg_temp.ctx_bigint('user_1'), 'test-perm-1', pg_temp.ctx_bigint('user_1')
         , _preferences := '{"self_updated": true}'::jsonb) u)
    , jsonb_build_object('user_id', pg_temp.ctx_bigint('user_1'), 'updated_by', 'test_ud_self'
                       , 'preferences', '{"theme": "dark", "sidebar_collapsed": true, "self_updated": true}'::jsonb)
    , 'self-update succeeded without permissions');

-- ============================================================================
-- update_user_data - another user's data
-- ============================================================================
select pg_temp.expect_raises('select * from auth.update_user_data(''test_ud'', {nobody}, ''test-perm-2'', {user_2}, _settings := ''{"hacked": true}''::jsonb)'
    , '32001', 'caller without users.update_user_data is denied');

select pg_temp.expect_raises('select * from auth.update_user_data(''test_ud'', {reader}, ''test-perm-3'', {user_2}, _settings := ''{"hacked": true}''::jsonb)'
    , '32001', 'caller with only users.get_data (tenant 1) cannot update');

-- G-07: the permission held only in tenant B does not count, also not when B is passed as _tenant_id
select pg_temp.expect_raises('select * from auth.update_user_data(''test_ud'', {writer_b}, ''test-perm-4'', {user_2}, _settings := ''{"hacked": true}''::jsonb)'
    , '32001', 'users.update_user_data only in tenant B is denied (default tenant)');

select pg_temp.expect_raises('select * from auth.update_user_data(''test_ud'', {writer_b}, ''test-perm-5'', {user_2}
        , _settings := ''{"hacked": true}''::jsonb, _tenant_id := {b})'
    , '32001', 'users.update_user_data only in tenant B is denied (_tenant_id := B)');

select pg_temp.expect_eq(
    (select jsonb_build_object('first', first_name, 'settings', settings, 'updated_by', updated_by)
     from auth.user_data
     where user_id = pg_temp.ctx_bigint('user_2'))
    , jsonb_build_object('first', 'Bob', 'settings', '{"locale": "de"}'::jsonb, 'updated_by', 'test_ud')
    , 'user_2 data unchanged after the denied updates');

select pg_temp.expect_eq(
    (select jsonb_build_object('user_id', u.__user_id, 'settings', u.__settings, 'custom_data', u.__custom_data)
     from auth.update_user_data('test_ud', pg_temp.ctx_bigint('writer'), 'test-perm-6', pg_temp.ctx_bigint('user_2')
         , _custom_data := '{"admin_set": true}'::jsonb) u)
    , jsonb_build_object('user_id', pg_temp.ctx_bigint('user_2'), 'settings', '{"locale": "de"}'::jsonb
                       , 'custom_data', '{"cost_center": "CC-100", "admin_set": true}'::jsonb)
    , 'users.update_user_data in tenant 1 updates another user');

-- ============================================================================
-- get_user_data - self access is free
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('user_id', g.__user_id, 'first', g.__first_name, 'last', g.__last_name, 'settings', g.__settings)
     from auth.get_user_data(pg_temp.ctx_bigint('user_1'), 'test-perm-7', pg_temp.ctx_bigint('user_1')) g)
    , jsonb_build_object('user_id', pg_temp.ctx_bigint('user_1'), 'first', 'Jane', 'last', 'Smith'
                       , 'settings', '{"locale": "cs", "notifications": true}'::jsonb)
    , 'self-read without permissions');

-- ============================================================================
-- get_user_data - another user's data
-- ============================================================================
select pg_temp.expect_raises('select * from auth.get_user_data({nobody}, ''test-perm-8'', {user_2})'
    , '32001', 'caller without users.get_data is denied');

select pg_temp.expect_raises('select * from auth.get_user_data({writer}, ''test-perm-9'', {user_2})'
    , '32001', 'caller with only users.update_user_data (tenant 1) cannot read');

-- G-08: success path
select pg_temp.expect_eq(
    (select jsonb_build_object('user_id', g.__user_id, 'first', g.__first_name, 'settings', g.__settings
                             , 'preferences', g.__preferences, 'custom_data', g.__custom_data)
     from auth.get_user_data(pg_temp.ctx_bigint('reader'), 'test-perm-10', pg_temp.ctx_bigint('user_2')) g)
    , jsonb_build_object('user_id', pg_temp.ctx_bigint('user_2'), 'first', 'Bob', 'settings', '{"locale": "de"}'::jsonb
                       , 'preferences', '{"items_per_page": 50}'::jsonb
                       , 'custom_data', '{"cost_center": "CC-100", "admin_set": true}'::jsonb)
    , 'users.get_data in tenant 1 reads another user');

select pg_temp.expect_count('select * from auth.get_user_data({reader}, ''test-perm-11'', {nobody})'
    , 0, 'a user without a user_data row returns no row');

select pg_temp.expect_raises('select * from auth.get_user_data({reader_b}, ''test-perm-12'', {user_2})'
    , '32001', 'users.get_data only in tenant B is denied (default tenant)');

-- backlog B-03: get_user_data checks users.get_data in the caller's _tenant_id (020_functions_auth_user.sql:637),
-- so a tenant-B admin reads any user's data (user_2 is not even in B); D-20 says tenant 1
select pg_temp.known_issue('B-03', $q$
    select pg_temp.expect_raises('select * from auth.get_user_data({reader_b}, ''test-perm-13'', {user_2}, _tenant_id := {b})'
        , '32001', 'users.get_data only in tenant B is denied (_tenant_id := B)')
$q$, 'tenant-B reader passing _tenant_id := B');
