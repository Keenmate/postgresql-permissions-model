-- ============================================================================
-- Tables exist
-- ============================================================================
select pg_temp.expect_eq(
    (select count(*)::int
     from information_schema.tables
     where (table_schema = 'const' and table_name = 'language')
        or (table_schema = 'public' and table_name = 'translation'))
    , 2, 'Both tables exist');

-- ============================================================================
-- Default 'en' language was seeded
-- ============================================================================
select pg_temp.expect_eq(
    (select count(*)::int
     from const.language
     where code = 'en' and value = 'English'
       and is_default_frontend and is_default_backend and is_default_communication)
    , 1, 'English language exists with all defaults set');

-- ============================================================================
-- Event categories and codes exist
-- ============================================================================
select pg_temp.expect_eq(
    format('%s categories, %s events'
        , (select count(*) from const.event_category
           where category_code in ('language_event', 'translation_event', 'language_error'))
        , (select count(*) from const.event_code
           where category_code in ('language_event', 'translation_event', 'language_error')))
    , '3 categories, 9 events', '3 categories and 9 event codes exist');

-- ============================================================================
-- Error functions exist
-- ============================================================================
select pg_temp.expect_eq(
    (select count(*)::int
     from pg_proc p
              inner join pg_namespace n on p.pronamespace = n.oid
     where n.nspname = 'error'
       and p.proname in ('raise_37001', 'raise_37002'))
    , 2, 'Both error functions exist');
