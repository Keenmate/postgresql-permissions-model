-- ============================================================================
-- System events still intact after all tests
-- ============================================================================
select pg_temp.expect_eq(
    jsonb_build_object('has_codes', (select count(*) from const.event_code where is_system) > 0
                     , 'has_messages', (select count(*)
                                        from const.event_message em
                                                 inner join const.event_code ec on ec.event_id = em.event_id
                                        where ec.is_system) > 0)
    , jsonb_build_object('has_codes', true, 'has_messages', true)
    , 'System event codes and system messages intact');
