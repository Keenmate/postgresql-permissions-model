-- ============================================================================
-- auth.update_user_password changes password_hash on user_identity
-- ============================================================================
do $$
declare
    __new_hash text := 'updated_hash_' || gen_random_uuid()::text;
    __user_id  bigint;
begin
    -- user 1 updating the test user
    select p.__user_id into __user_id
    from auth.update_user_password('audit_test', 1, 'audit-test-pwd', pg_temp.ctx_bigint('user'), __new_hash
        , '{"ip": "127.0.0.1"}'::jsonb) p;

    perform pg_temp.assert_true(__user_id is not null, 'update_user_password returned a user (email identity found)');
    perform pg_temp.expect_eq(
        (select ui.password_hash from auth.user_identity ui
         where ui.user_id = pg_temp.ctx_bigint('user') and ui.provider_code = 'email')
        , __new_hash, 'password_hash updated successfully');
end $$;

-- ============================================================================
-- auth.update_user_password for self (same user_id = target_user_id)
-- ============================================================================
do $$
declare
    __self_hash text := 'self_hash_' || gen_random_uuid()::text;
begin
    perform auth.update_user_password('audit_test', pg_temp.ctx_bigint('user'), 'audit-test-selfpwd'
        , pg_temp.ctx_bigint('user'), __self_hash, null::jsonb);

    perform pg_temp.expect_eq(
        (select ui.password_hash from auth.user_identity ui
         where ui.user_id = pg_temp.ctx_bigint('user') and ui.provider_code = 'email')
        , __self_hash, 'Self password update succeeded without permission check');
end $$;

-- ============================================================================
-- auth.update_user_preferences merges jsonb preferences
-- ============================================================================
select auth.update_user_preferences('audit_test', pg_temp.ctx_bigint('user'), 'audit-test-prefs'
    , pg_temp.ctx_bigint('user'), '{"theme": "dark", "lang": "en"}');
select auth.update_user_preferences('audit_test', pg_temp.ctx_bigint('user'), 'audit-test-prefs'
    , pg_temp.ctx_bigint('user'), '{"lang": "cs", "notifications": true}');

-- theme kept, lang overwritten, notifications added
select pg_temp.expect_eq(
    (select jsonb_build_object('theme', ui.user_preferences -> 'theme', 'lang', ui.user_preferences -> 'lang'
         , 'notifications', ui.user_preferences -> 'notifications')
     from auth.user_info ui where ui.user_id = pg_temp.ctx_bigint('user'))
    , '{"theme": "dark", "lang": "cs", "notifications": true}'::jsonb
    , 'Preferences merged correctly');

-- ============================================================================
-- auth.get_user_preferences returns stored preferences
-- ============================================================================
select pg_temp.expect_eq(
    (select p.__value::jsonb ->> 'theme'
     from auth.get_user_preferences(pg_temp.ctx_bigint('user'), 'audit-test-getprefs', pg_temp.ctx_bigint('user')) p)
    , 'dark', 'get_user_preferences returned the stored preferences');

-- ============================================================================
-- auth.update_user_last_selected_tenant sets tenant on user_info
-- ============================================================================
do $$
declare
    __tenant_id integer;
begin
    -- self-service: the test user sets their own last selected tenant
    select t.__tenant_id into __tenant_id
    from auth.update_user_last_selected_tenant('audit_test', pg_temp.ctx_bigint('user'), 'audit-test-tenant'
        , pg_temp.ctx_bigint('user'), pg_temp.ctx_get('tenant_uuid')) t;

    perform pg_temp.assert_true(__tenant_id is not null
        , 'update_user_last_selected_tenant returned a tenant_id (user in a tenant 1 group)');
    perform pg_temp.expect_eq(
        (select ui.last_selected_tenant_id from auth.user_info ui where ui.user_id = pg_temp.ctx_bigint('user'))
        , __tenant_id, 'last_selected_tenant_id set on user_info');
end $$;
