-- ============================================================================
-- Copy translations from en to de (no overwrite)
-- ============================================================================
select pg_temp.ctx_set('copy_inserted',
    (select c.__count from public.copy_translations('test', 1, 'test-corr-10', 'en', 'de',
        _data_group := 'ui_labels') c
     where c.__operation = 'inserted'));

select pg_temp.ctx_set('copy_updated',
    (select c.__count from public.copy_translations('test', 1, 'test-corr-10b', 'en', 'de',
        _data_group := 'ui_labels') c
     where c.__operation = 'updated'));

do $$
begin
    perform pg_temp.assert_true(pg_temp.ctx_bigint('copy_inserted') >= 2, 'at least 2 inserted');
    perform pg_temp.assert_true((select count(*) from public.translation
                                 where language_code = 'de' and data_group = 'ui_labels') >= 2
        , 'at least 2 de translations');
    perform pg_temp.expect_eq(pg_temp.ctx_bigint('copy_updated'), 0::bigint
        , 'Copied translations, 0 updated on the second run');
end $$;

-- ============================================================================
-- Copy translations with overwrite
-- ============================================================================
select pg_temp.ctx_set('copy_overwritten',
    (select c.__count from public.copy_translations('test', 1, 'test-corr-11', 'en', 'de',
        _overwrite := true, _data_group := 'ui_labels') c
     where c.__operation = 'updated'));

do $$
begin
    perform pg_temp.assert_true(pg_temp.ctx_bigint('copy_overwritten') >= 2, 'at least 2 overwritten');
    -- de value overwritten with the English one
    perform pg_temp.expect_eq(
        (select value from public.translation
         where language_code = 'de' and data_group = 'ui_labels' and data_object_code = 'greeting')
        , 'Hello Universe', 'Translations overwritten, greeting="Hello Universe"');
end $$;
