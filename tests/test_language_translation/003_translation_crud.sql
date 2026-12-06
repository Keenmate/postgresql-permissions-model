-- every successful call runs as lt_admin (translations.* in tenant 1)

-- ============================================================================
-- Create translation - trigger fills search fields
-- ============================================================================
select pg_temp.ctx_set('greeting_en_id',
    (select t.__translation_id
     from public.create_translation('test', pg_temp.ctx_bigint('lt_admin'), 'fxlt-5', 'en', 'fxlt_labels', 'Hello World',
         _data_object_code := 'greeting') t));

select pg_temp.expect_eq(
    (select jsonb_build_object('lang', language_code, 'group', data_group, 'object', data_object_code, 'value', value
                             , 'tenant', tenant_id, 'nrm', nrm_search_data, 'has_ts', ts_search_data is not null)
     from public.translation
     where translation_id = pg_temp.ctx_bigint('greeting_en_id'))
    , '{"lang": "en", "group": "fxlt_labels", "object": "greeting", "value": "Hello World", "tenant": 1, "nrm": "hello world", "has_ts": true}'::jsonb
    , 'Translation created, nrm_search_data and ts_search_data set');

-- ============================================================================
-- Accent-insensitive search data via normalize_text
-- ============================================================================
select pg_temp.ctx_set('greeting_fr_id',
    (select t.__translation_id
     from public.create_translation('test', pg_temp.ctx_bigint('lt_admin'), 'fxlt-6', 'fr', 'fxlt_labels', 'Héllo Wörld',
         _data_object_code := 'greeting') t));

select pg_temp.expect_eq(
    (select nrm_search_data from public.translation where translation_id = pg_temp.ctx_bigint('greeting_fr_id'))
    , 'hello world', 'Accents removed in nrm_search_data');

-- ============================================================================
-- Update translation value
-- ============================================================================
select pg_temp.expect_eq(
    (select t.__value
     from public.update_translation('test', pg_temp.ctx_bigint('lt_admin'), 'fxlt-7', pg_temp.ctx_int('greeting_en_id'), 'Hello Universe') t)
    , 'Hello Universe', 'Translation updated to "Hello Universe"');

-- ============================================================================
-- Denials: translation writes need the permission in tenant 1
-- ============================================================================
select pg_temp.expect_raises('select public.create_translation(''test'', {lt_admin_b}, ''fxlt-d4'', ''en'', ''fxlt_labels'', ''Denied'', _data_object_code := ''denied'')'
    , '32001', 'tenant-b admin cannot create a translation (translations are global)');

select pg_temp.expect_eq((select count(*) from public.translation where data_group = 'fxlt_labels' and data_object_code = 'denied'), 0::bigint
    , 'the refused translation was not created');

select pg_temp.expect_raises('select public.update_translation(''test'', {lt_nobody}, ''fxlt-d5'', {greeting_en_id}, ''Hacked'')'
    , '32001', 'a user without permissions cannot update a translation');

select pg_temp.expect_raises('select public.update_translation(''test'', {lt_admin_b}, ''fxlt-d6'', {greeting_en_id}, ''Hacked'')'
    , '32001', 'tenant-b admin cannot update a translation');

select pg_temp.expect_eq((select value from public.translation where translation_id = pg_temp.ctx_bigint('greeting_en_id'))
    , 'Hello Universe', 'the refused updates left the translation unchanged');
