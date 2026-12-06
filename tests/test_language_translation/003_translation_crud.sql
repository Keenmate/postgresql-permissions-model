-- ============================================================================
-- Create translation - trigger fills search fields
-- ============================================================================
select pg_temp.ctx_set('greeting_en_id',
    (select t.__translation_id
     from public.create_translation('test', 1, 'test-corr-4', 'en', 'ui_labels', 'Hello World',
         _data_object_code := 'greeting') t));

select pg_temp.expect_true(
    (select nrm_search_data is not null and ts_search_data is not null
     from public.translation
     where translation_id = pg_temp.ctx_bigint('greeting_en_id'))
    , 'Translation created, nrm_search_data and ts_search_data set');

-- ============================================================================
-- Accent-insensitive search data via normalize_text
-- ============================================================================
select pg_temp.ctx_set('greeting_fr_id',
    (select t.__translation_id
     from public.create_translation('test', 1, 'test-corr-5', 'fr', 'ui_labels', 'Héllo Wörld',
         _data_object_code := 'greeting') t));

select pg_temp.expect_eq(
    (select nrm_search_data from public.translation where translation_id = pg_temp.ctx_bigint('greeting_fr_id'))
    , 'hello world', 'Accents removed in nrm_search_data');

-- ============================================================================
-- Update translation value
-- ============================================================================
select pg_temp.ctx_set('greeting_updated_value',
    (select t.__value
     from public.update_translation('test', 1, 'test-corr-6', pg_temp.ctx_int('greeting_en_id'), 'Hello Universe') t));

select pg_temp.expect_eq(pg_temp.ctx_get('greeting_updated_value'), 'Hello Universe', 'Translation updated to "Hello Universe"');
