-- ============================================================================
-- admin_b holds every permission, but only in tenant B: every global
-- operation is rejected with 32001. 'nobody' is rejected where there was no
-- permission check at all (system parameters, event codes).
-- ============================================================================

-- permission tree
select pg_temp.expect_raises('select * from auth.create_permission(''t'', {admin_b_id}, ''c'', ''D07 perm'', null, true, _tenant_id := {b_id})'
    , '32001', 'create_permission');
select pg_temp.expect_raises('select * from auth.set_permission_as_assignable(''t'', {admin_b_id}, ''c'', null, ''users.lock_user'', false, {b_id})'
    , '32001', 'set_permission_as_assignable');

-- providers
select pg_temp.expect_raises('select * from auth.create_provider(''t'', {admin_b_id}, ''c'', ''d07_idp'', ''D07 IdP'', _tenant_id := {b_id})'
    , '32001', 'create_provider');
select pg_temp.expect_raises('select * from auth.ensure_provider(''t'', {admin_b_id}, ''c'', ''d07_idp'', ''D07 IdP'', _tenant_id := {b_id})'
    , '32001', 'ensure_provider');
select pg_temp.expect_raises('select * from auth.disable_provider(''t'', {admin_b_id}, ''c'', ''email'', {b_id})'
    , '32001', 'disable_provider');

-- resource types
select pg_temp.expect_raises('select * from auth.create_resource_type(''t'', {admin_b_id}, ''c'', ''d07_type'', ''D07 type'', _tenant_id := {b_id})'
    , '32001', 'create_resource_type');

-- token types
select pg_temp.expect_raises('select * from public.create_token_type(''t'', {admin_b_id}, ''c'', ''d07_token'', 60, {b_id})'
    , '32001', 'create_token_type');

-- languages
select pg_temp.expect_raises('select * from public.create_language(''t'', {admin_b_id}, ''c'', ''d7'', ''D07 language'', _tenant_id := {b_id})'
    , '32001', 'create_language');
select pg_temp.expect_raises('select * from public.delete_language(''t'', {admin_b_id}, ''c'', ''d7x'', {b_id})'
    , '32001', 'delete_language');

-- system parameters and event codes: no permission check existed
select pg_temp.expect_raises('select * from auth.update_sys_param({nobody_id}, ''auth'', ''perm_cache_timeout_in_s'', null, 1)'
    , '32001', 'update_sys_param (nobody)');
select pg_temp.expect_raises('select * from auth.update_sys_param({admin_b_id}, ''auth'', ''perm_cache_timeout_in_s'', null, 1)'
    , '32001', 'update_sys_param (tenant B admin)');
select pg_temp.expect_raises('select * from public.create_event_category(''t'', {nobody_id}, ''c'', ''d07_cat'', ''D07'', 900000, 900099)'
    , '32001', 'create_event_category (nobody)');
select pg_temp.expect_raises('select * from public.create_event_code(''t'', {nobody_id}, ''c'', 11999, ''d07_code'', ''tenant_event'', ''D07 code'')'
    , '32001', 'create_event_code (nobody)');

-- translations are global (v2.16): managed from tenant 1 only
select pg_temp.expect_raises('select * from public.create_translation(''t'', {admin_b_id}, ''c'', ''en'', ''d07_group'', ''D07'', ''d07_obj'', _tenant_id := {b_id})'
    , '32001', 'create_translation');
select pg_temp.expect_raises('select * from public.update_translation(''t'', {admin_b_id}, ''c'', {tr_id}, ''Hijacked'', {b_id})'
    , '32001', 'update_translation');
select pg_temp.expect_raises('select * from public.delete_translation(''t'', {admin_b_id}, ''c'', {tr_id}, {b_id})'
    , '32001', 'delete_translation');
select pg_temp.expect_raises('select * from public.copy_translations(''t'', {admin_b_id}, ''c'', ''en'', ''en'', true, null, {b_id}, 1, {b_id})'
    , '32001', 'copy_translations');

-- nothing changed
select pg_temp.expect_eq(
    jsonb_build_object(
        'provider', exists(select from auth.provider where code = 'd07_idp'),
        'token_type', exists(select from const.token_type where code = 'd07_token'),
        'language_d7', exists(select from const.language where code = 'd7'),
        'language_en', exists(select from const.language where code = 'en'),
        'resource_type', exists(select from const.resource_type where code = 'd07_type'))
    , jsonb_build_object('provider', false, 'token_type', false, 'language_d7', false, 'language_en', true, 'resource_type', false)
    , 'no global object created or deleted');

select pg_temp.expect_count('select from const.sys_param where group_code = ''auth'' and code = ''perm_cache_timeout_in_s'' and number_value = 1'
    , 0, 'perm_cache_timeout_in_s unchanged');

select pg_temp.expect_eq(
    (select value from public.translation where translation_id = pg_temp.ctx_int('tr_id'))
    , pg_temp.ctx_get('tr_value'), 'tenant 1 translation unchanged');
