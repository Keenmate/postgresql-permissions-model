-- ============================================================================
-- sysadmin holds the same permissions in tenant 1: every call works, also
-- when the app passes _tenant_id = B.
-- ============================================================================
select pg_temp.expect_ok('select * from auth.create_permission(''t'', {sysadmin_id}, ''c'', ''D07 perm'', null, true, _tenant_id := {b_id})'
    , 'tenant 1: create_permission');
select pg_temp.expect_ok('select * from auth.create_provider(''t'', {sysadmin_id}, ''c'', ''d07_idp'', ''D07 IdP'', _tenant_id := {b_id})'
    , 'tenant 1: create_provider');
select pg_temp.expect_ok('select * from auth.ensure_provider(''t'', {sysadmin_id}, ''c'', ''d07_idp'', ''D07 IdP'', _tenant_id := {b_id})'
    , 'tenant 1: ensure_provider (existing)');
select pg_temp.expect_ok('select * from auth.create_resource_type(''t'', {sysadmin_id}, ''c'', ''d07_type'', ''D07 type'', _tenant_id := {b_id})'
    , 'tenant 1: create_resource_type');
select pg_temp.expect_ok('select * from public.create_token_type(''t'', {sysadmin_id}, ''c'', ''d07_token'', 60, {b_id})'
    , 'tenant 1: create_token_type');
select pg_temp.expect_ok('select * from public.create_language(''t'', {sysadmin_id}, ''c'', ''d7'', ''D07 language'', _tenant_id := {b_id})'
    , 'tenant 1: create_language');
select pg_temp.expect_ok('select * from auth.update_sys_param({sysadmin_id}, ''auth'', ''perm_cache_timeout_in_s'', null, 300)'
    , 'tenant 1: update_sys_param');
select pg_temp.expect_ok('select * from public.create_event_category(''t'', {sysadmin_id}, ''c'', ''d07_cat'', ''D07'', 900000, 900099)'
    , 'tenant 1: create_event_category');

-- ============================================================================
-- Translations are global: a tenant 1 admin manages them whatever _tenant_id is
-- passed, rows always land in tenant 1, and every tenant reads the same rows.
-- ============================================================================
select pg_temp.expect_ok('select * from public.create_translation(''t'', {sysadmin_id}, ''c'', ''en'', ''d07_group'', ''D07'', ''d07_obj'', _tenant_id := {b_id})'
    , 'tenant 1: create_translation');

select pg_temp.expect_eq(
    (select tenant_id from public.translation where data_group = 'd07_group' and data_object_code = 'd07_obj')
    , 1, 'translation created from tenant B lands in tenant 1 (global)');

select pg_temp.expect_ok('select * from public.update_translation(''t'', {sysadmin_id}, ''c''
        , (select translation_id from public.translation where data_group = ''d07_group'' and data_object_code = ''d07_obj'')
        , ''D07 updated'', {b_id})'
    , 'tenant 1: update_translation');

select pg_temp.expect_true(
    exists(select from public.search_translations(pg_temp.ctx_bigint('admin_b_id'), 'c'
               , _language_code := 'en', _data_group := 'd07_group', _tenant_id := pg_temp.ctx_int('b_id')))
    , 'tenant B admin reads the global rows from tenant B');
