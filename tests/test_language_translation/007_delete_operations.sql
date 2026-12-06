-- ============================================================================
-- Delete translation
-- ============================================================================
select pg_temp.ctx_set('ui_labels_before', (select count(*) from public.translation where data_group = 'ui_labels'));

select public.delete_translation('test', 1, 'test-corr-12',
    (select translation_id from public.translation
     where language_code = 'en' and data_group = 'ui_labels' and data_object_code = 'farewell'));

select pg_temp.expect_eq(
    (select count(*) from public.translation where data_group = 'ui_labels')
    , pg_temp.ctx_bigint('ui_labels_before') - 1, 'Translation deleted');

-- ============================================================================
-- Delete language cascades to translations
-- ============================================================================
select public.delete_language('test', 1, 'test-corr-13', 'fr');

select pg_temp.expect_eq(
    (select count(*) from public.translation where language_code = 'fr')
    , 0::bigint, 'French language deleted, translations cascaded');
