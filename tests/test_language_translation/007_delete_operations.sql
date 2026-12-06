-- ============================================================================
-- Denials: deletes need the permission in tenant 1
-- ============================================================================
select pg_temp.expect_raises('select public.delete_translation(''test'', {lt_admin_b}, ''fxlt-d10'', {farewell_en_id})'
    , '32001', 'tenant-b admin cannot delete a translation');

select pg_temp.expect_raises('select public.delete_language(''test'', {lt_nobody}, ''fxlt-d11'', ''fr'')'
    , '32001', 'a user without permissions cannot delete a language');

select pg_temp.expect_raises('select public.delete_language(''test'', {lt_admin_b}, ''fxlt-d12'', ''fr'')'
    , '32001', 'tenant-b admin cannot delete a language');

select pg_temp.expect_eq(
    jsonb_build_object('farewell', (select count(*) from public.translation where translation_id = pg_temp.ctx_bigint('farewell_en_id'))
                     , 'fr', (select count(*) from const.language where code = 'fr'))
    , '{"farewell": 1, "fr": 1}'::jsonb
    , 'the refused deletes removed nothing');

-- ============================================================================
-- Delete translation
-- ============================================================================
select public.delete_translation('test', pg_temp.ctx_bigint('lt_admin'), 'fxlt-15', pg_temp.ctx_int('farewell_en_id'));

select pg_temp.expect_eq(
    (select string_agg(data_object_code || ':' || language_code, ',' order by data_object_code, language_code)
     from public.translation where data_group = 'fxlt_labels')
    , 'farewell:de,greeting:de,greeting:en,greeting:fr', 'Translation deleted, the others kept');

-- ============================================================================
-- Delete language cascades to translations
-- ============================================================================
select public.delete_language('test', pg_temp.ctx_bigint('lt_admin'), 'fxlt-16', 'fr');

select pg_temp.expect_eq(
    jsonb_build_object('language', (select count(*) from const.language where code = 'fr')
                     , 'translations', (select count(*) from public.translation where language_code = 'fr'))
    , '{"language": 0, "translations": 0}'::jsonb, 'French language deleted, translations cascaded');
