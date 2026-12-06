-- ============================================================================
-- auth.update_user_password: self is free, others need users.change_password in tenant 1
-- ============================================================================
select pg_temp.expect_raises('select * from auth.update_user_password(''t'', {nobody}, ''aud-pwd-n'', {user}, ''nobody_hash'', null)'
    , '32001', 'a user without permission cannot change another user''s password');

select pg_temp.expect_raises('select * from auth.update_user_password(''t'', {useradmin_b}, ''aud-pwd-b'', {user}, ''b_hash'', null, _tenant_id := {b})'
    , '32001', 'tenant-B admin cannot change a user''s password');

select pg_temp.expect_eq(
    (select ui.password_hash from auth.user_identity ui where ui.user_id = pg_temp.ctx_bigint('user') and ui.provider_code = 'email')
    , 'initial_hash', 'password unchanged after the denied calls');

select pg_temp.expect_eq(
    (select jsonb_build_object('user', p.__user_id, 'provider', p.__provider_code)
     from auth.update_user_password('audit_test', pg_temp.ctx_bigint('useradmin'), 'aud-pwd', pg_temp.ctx_bigint('user')
         , 'admin_hash', '{"ip": "127.0.0.1"}'::jsonb) p)
    , jsonb_build_object('user', pg_temp.ctx_bigint('user'), 'provider', 'email')
    , 'tenant-1 admin changes the password');

select pg_temp.expect_eq(
    (select ui.password_hash from auth.user_identity ui where ui.user_id = pg_temp.ctx_bigint('user') and ui.provider_code = 'email')
    , 'admin_hash', 'password_hash set by the admin');

select auth.update_user_password('audit_test', pg_temp.ctx_bigint('user'), 'aud-selfpwd', pg_temp.ctx_bigint('user'), 'self_hash', null::jsonb);

select pg_temp.expect_eq(
    (select ui.password_hash from auth.user_identity ui where ui.user_id = pg_temp.ctx_bigint('user') and ui.provider_code = 'email')
    , 'self_hash', 'self password update needs no permission');

-- ============================================================================
-- auth.update_user_preferences merges jsonb preferences
-- ============================================================================
select auth.update_user_preferences('audit_test', pg_temp.ctx_bigint('user'), 'aud-prefs'
    , pg_temp.ctx_bigint('user'), '{"theme": "dark", "lang": "en"}');
select auth.update_user_preferences('audit_test', pg_temp.ctx_bigint('user'), 'aud-prefs'
    , pg_temp.ctx_bigint('user'), '{"lang": "cs", "notifications": true}');

-- theme kept, lang overwritten, notifications added
select pg_temp.expect_eq(
    (select ui.user_preferences from auth.user_info ui where ui.user_id = pg_temp.ctx_bigint('user'))
    , '{"theme": "dark", "lang": "cs", "notifications": true}'::jsonb
    , 'self update merges the preferences');

select pg_temp.expect_raises('select * from auth.update_user_preferences(''t'', {nobody}, ''aud-prefs-n'', {user}, ''{"theme": "x"}'')'
    , '32001', 'a user without permission cannot update another user''s preferences');

select pg_temp.expect_raises('select * from auth.update_user_preferences(''t'', {useradmin_b}, ''aud-prefs-b'', {user}, ''{"theme": "x"}'', {b})'
    , '32001', 'tenant-B admin cannot update a user''s preferences');

select auth.update_user_preferences('audit_test', pg_temp.ctx_bigint('useradmin'), 'aud-prefs-a'
    , pg_temp.ctx_bigint('user'), '{"theme": "light"}');

select pg_temp.expect_eq(
    (select ui.user_preferences from auth.user_info ui where ui.user_id = pg_temp.ctx_bigint('user'))
    , '{"theme": "light", "lang": "cs", "notifications": true}'::jsonb
    , 'tenant-1 admin updates the preferences; the denied calls changed nothing');

-- ============================================================================
-- auth.get_user_preferences: self is free, others need users.get_data in _tenant_id
-- ============================================================================
select pg_temp.expect_eq(
    (select p.__value::jsonb from auth.get_user_preferences(pg_temp.ctx_bigint('user'), 'aud-getprefs', pg_temp.ctx_bigint('user')) p)
    , '{"theme": "light", "lang": "cs", "notifications": true}'::jsonb, 'a user reads its own preferences');

select pg_temp.expect_eq(
    (select p.__value::jsonb ->> 'theme' from auth.get_user_preferences(pg_temp.ctx_bigint('useradmin'), 'aud-getprefs-a', pg_temp.ctx_bigint('user')) p)
    , 'light', 'tenant-1 admin reads another user''s preferences');

select pg_temp.expect_raises('select * from auth.get_user_preferences({nobody}, ''aud-getprefs-n'', {user})'
    , '32001', 'a user without permission cannot read another user''s preferences');

-- backlog B-09: get_user_preferences checks users.get_data in _tenant_id and never scopes the target
-- user, so a tenant-B admin reads a non-member's preferences; expected: no row or 32001
select pg_temp.expect_eq(
    (select p.__value::jsonb ->> 'theme' from auth.get_user_preferences(pg_temp.ctx_bigint('useradmin_b'), 'aud-getprefs-b'
                                                                       , pg_temp.ctx_bigint('user'), pg_temp.ctx_int('b')) p)
    , 'light', 'tenant-B admin reads a tenant-A user''s preferences (current behaviour)');

-- ============================================================================
-- auth.update_user_last_selected_tenant: the target must be a member of the tenant
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('user', t.__used_id, 'tenant', t.__tenant_id)
     from auth.update_user_last_selected_tenant('audit_test', pg_temp.ctx_bigint('user'), 'aud-tenant'
         , pg_temp.ctx_bigint('user'), pg_temp.ctx_get('a_uuid')) t)
    , jsonb_build_object('user', pg_temp.ctx_bigint('user'), 'tenant', pg_temp.ctx_int('a'))
    , 'a user selects tenant A, where it is a member');

select pg_temp.expect_eq(
    (select ui.last_selected_tenant_id from auth.user_info ui where ui.user_id = pg_temp.ctx_bigint('user'))
    , pg_temp.ctx_int('a'), 'last_selected_tenant_id is tenant A');

select pg_temp.expect_raises('select * from auth.update_user_last_selected_tenant(''t'', {user}, ''aud-tenant-b'', {user}, ''{b_uuid}'')'
    , '34001', 'a user cannot select a tenant it is not a member of');

select pg_temp.expect_raises('select * from auth.update_user_last_selected_tenant(''t'', {nobody}, ''aud-tenant-n'', {user}, ''{a_uuid}'')'
    , '32001', 'a user without permission cannot set another user''s last selected tenant');

select pg_temp.expect_eq(
    (select ui.last_selected_tenant_id from auth.user_info ui where ui.user_id = pg_temp.ctx_bigint('user'))
    , pg_temp.ctx_int('a'), 'last_selected_tenant_id still tenant A after the refused calls');
