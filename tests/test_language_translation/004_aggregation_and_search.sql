-- ============================================================================
-- get_group_translations returns jsonb aggregation
-- ============================================================================
-- another translation in the same group
select pg_temp.ctx_set('farewell_en_id',
    (select t.__translation_id
     from public.create_translation('test', pg_temp.ctx_bigint('lt_admin'), 'fxlt-8', 'en', 'fxlt_labels', 'Goodbye',
         _data_object_code := 'farewell') t));

select pg_temp.expect_eq(public.get_group_translations('en', 'fxlt_labels')
    , '{"greeting": "Hello Universe", "farewell": "Goodbye"}'::jsonb
    , 'get_group_translations returns exactly greeting and farewell with their values');

-- ============================================================================
-- search_translations: translations.read_translations in the caller's tenant, global rows
-- ============================================================================
select pg_temp.expect_eq(
    (select string_agg(s.__language_code || ':' || s.__value || ':' || s.__total_items, ',' order by s.__language_code)
     from public.search_translations(pg_temp.ctx_bigint('lt_admin'), 'fxlt-9', _search_text := 'hello', _data_group := 'fxlt_labels') s)
    , 'en:Hello Universe:2,fr:Héllo Wörld:2'
    , 'search "hello" finds the English and the accented French greeting');

select pg_temp.expect_eq(
    (select string_agg(s.__data_object_code || ':' || s.__language_code || ':' || s.__total_items, ','
                       order by s.__data_object_code, s.__language_code)
     from public.search_translations(pg_temp.ctx_bigint('lt_admin'), 'fxlt-10', _data_group := 'fxlt_labels') s)
    , 'farewell:en:3,greeting:en:3,greeting:fr:3'
    , 'search by group returns the three fxlt_labels translations');

select pg_temp.expect_eq(
    (select string_agg(s.__data_object_code || ':' || s.__language_code, ',' order by s.__data_object_code, s.__language_code)
     from public.search_translations(pg_temp.ctx_bigint('lt_admin_b'), 'fxlt-11', _data_group := 'fxlt_labels'
         , _tenant_id := pg_temp.ctx_int('lt_b')) s)
    , 'farewell:en,greeting:en,greeting:fr'
    , 'tenant-b reader with read_translations in b sees the same global translations');

select pg_temp.expect_raises('select * from public.search_translations({lt_nobody}, ''fxlt-d7'', _data_group := ''fxlt_labels'')'
    , '32001', 'a user without permissions cannot search translations');

select pg_temp.expect_raises('select * from public.search_translations({lt_admin_b}, ''fxlt-d8'', _data_group := ''fxlt_labels'')'
    , '32001', 'tenant-b admin cannot search with tenant 1 as its tenant');
