-- ============================================================================
-- Each language/translation write is journaled once under its correlation id, with the caller;
-- searches and refused calls leave no entry
-- ============================================================================
select pg_temp.expect_eq(
    (select string_agg(j.correlation_id || ':' || ec.code, ',' order by j.journal_id)
     from public.journal j
              inner join const.event_code ec on ec.event_id = j.event_id
     where j.correlation_id like 'fxlt-%'
       and j.user_id = pg_temp.ctx_bigint('lt_admin'))
    , 'fxlt-1:language_created,fxlt-2:language_created,fxlt-3:language_updated,fxlt-4:language_updated'
      || ',fxlt-5:translation_created,fxlt-6:translation_created,fxlt-7:translation_updated,fxlt-8:translation_created'
      || ',fxlt-12:translations_copied,fxlt-13:translations_copied,fxlt-14:translations_copied'
    , 'journal holds one entry per write, in order');

select pg_temp.expect_eq(
    (select j.data_payload
     from public.journal j
     where j.correlation_id = 'fxlt-14')
    , '{"from_language": "en", "to_language": "de", "overwrite": true, "data_group": "fxlt_labels", "updated_count": 2, "inserted_count": 0}'::jsonb
    , 'the overwrite copy is journaled with its counts');

-- ============================================================================
-- Error handling
-- ============================================================================
select pg_temp.expect_raises('select public.update_language(''test'', {lt_admin}, ''fxlt-err1'', ''xx_nonexistent'')'
    , '37001', 'Language not found on update');

select pg_temp.expect_raises('select public.update_translation(''test'', {lt_admin}, ''fxlt-err2'', 999999999, ''nonexistent'')'
    , '37002', 'Translation not found on update');
