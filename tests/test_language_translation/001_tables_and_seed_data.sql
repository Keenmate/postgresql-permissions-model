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
-- event_message.language_code references const.language (fk_event_message_language)
-- ============================================================================
select pg_temp.expect_raises('insert into const.event_message (created_by, updated_by, event_id, language_code, message_template)
    values (''fxlt'', ''fxlt'', 10001, ''xx_nolang'', ''no such language'')'
    , '23503', 'an event message in an unknown language is refused by the foreign key');
