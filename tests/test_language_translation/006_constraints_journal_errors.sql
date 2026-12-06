-- ============================================================================
-- event_message FK to const.language enforced
-- ============================================================================
select pg_temp.expect_true(
    exists(select
           from information_schema.table_constraints
           where constraint_name = 'fk_event_message_language'
             and table_schema = 'const'
             and table_name = 'event_message')
    , 'FK constraint fk_event_message_language exists');

-- ============================================================================
-- Journal entries created for language/translation operations
-- ============================================================================
select pg_temp.expect_true(
    (select count(*)
     from public.journal
     where correlation_id like 'test-corr-%'
       and event_id between 20001 and 21999) >= 5
    , 'At least 5 journal entries found');

-- ============================================================================
-- Error handling
-- ============================================================================
select pg_temp.expect_raises('select public.update_language(''test'', 1, ''test-corr-err1'', ''xx_nonexistent'')'
    , '37001', 'Language not found on update');

select pg_temp.expect_raises('select public.update_translation(''test'', 1, ''test-corr-err2'', 999999, ''nonexistent'')'
    , '37002', 'Translation not found on update');
