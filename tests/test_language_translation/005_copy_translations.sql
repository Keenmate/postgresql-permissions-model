-- each copy runs in its own statement, the result ({"inserted": n, "updated": n}) goes to ctx

-- ============================================================================
-- Copy translations from en to de (no overwrite), then again
-- ============================================================================
select pg_temp.ctx_set('copy_1',
    (select jsonb_object_agg(c.__operation, c.__count)
     from public.copy_translations('test', pg_temp.ctx_bigint('lt_admin'), 'fxlt-12', 'en', 'de', _data_group := 'fxlt_labels') c));

select pg_temp.expect_eq(pg_temp.ctx_jsonb('copy_1'), '{"inserted": 2, "updated": 0}'::jsonb
    , 'first copy inserts the two English translations into German');

select pg_temp.expect_eq(
    (select string_agg(data_object_code || ':' || value, ',' order by data_object_code)
     from public.translation where language_code = 'de' and data_group = 'fxlt_labels')
    , 'farewell:Goodbye,greeting:Hello Universe'
    , 'German now holds the copied values');

select pg_temp.ctx_set('copy_2',
    (select jsonb_object_agg(c.__operation, c.__count)
     from public.copy_translations('test', pg_temp.ctx_bigint('lt_admin'), 'fxlt-13', 'en', 'de', _data_group := 'fxlt_labels') c));

select pg_temp.expect_eq(pg_temp.ctx_jsonb('copy_2'), '{"inserted": 0, "updated": 0}'::jsonb
    , 'second copy without overwrite changes nothing');

-- ============================================================================
-- Copy translations with overwrite
-- ============================================================================
update public.translation set value = 'Hallo Welt'
where language_code = 'de' and data_group = 'fxlt_labels' and data_object_code = 'greeting';

select pg_temp.ctx_set('copy_3',
    (select jsonb_object_agg(c.__operation, c.__count)
     from public.copy_translations('test', pg_temp.ctx_bigint('lt_admin'), 'fxlt-14', 'en', 'de',
         _overwrite := true, _data_group := 'fxlt_labels') c));

select pg_temp.expect_eq(pg_temp.ctx_jsonb('copy_3'), '{"inserted": 0, "updated": 2}'::jsonb
    , 'copy with overwrite updates both German translations');

select pg_temp.expect_eq(
    (select value from public.translation
     where language_code = 'de' and data_group = 'fxlt_labels' and data_object_code = 'greeting')
    , 'Hello Universe', 'Translations overwritten, greeting="Hello Universe"');

-- ============================================================================
-- Denial
-- ============================================================================
select pg_temp.expect_raises('select * from public.copy_translations(''test'', {lt_admin_b}, ''fxlt-d9'', ''en'', ''fr'', _data_group := ''fxlt_labels'')'
    , '32001', 'tenant-b admin cannot copy translations');

select pg_temp.expect_eq(
    (select count(*) from public.translation where language_code = 'fr' and data_group = 'fxlt_labels'), 1::bigint
    , 'the refused copy added nothing to French');
