-- ============================================================================
-- get_group_translations returns jsonb aggregation
-- ============================================================================
-- another translation in the same group
select public.create_translation('test', 1, 'test-corr-7', 'en', 'ui_labels', 'Goodbye',
    _data_object_code := 'farewell');

select pg_temp.expect_eq(
    (select jsonb_build_object('greeting', r ? 'greeting', 'farewell', r ? 'farewell')
     from public.get_group_translations('en', 'ui_labels') r)
    , '{"greeting": true, "farewell": true}'::jsonb, 'jsonb contains both keys greeting and farewell');

-- ============================================================================
-- Search translations with text filter
-- ============================================================================
select pg_temp.expect_true(
    (select s.__total_items from public.search_translations(1, 'test-corr-8', 'en', 'hello') s limit 1) >= 1
    , 'Found at least 1 result for "hello"');

-- ============================================================================
-- Search translations with group filter
-- ============================================================================
select pg_temp.expect_true(
    (select s.__total_items from public.search_translations(1, 'test-corr-9', _data_group := 'ui_labels') s limit 1) >= 2
    , 'Found at least 2 results in ui_labels group');
