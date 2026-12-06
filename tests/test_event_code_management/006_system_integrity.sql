-- ============================================================================
-- System events unchanged after all tests (counts recorded in 000_setup)
-- ============================================================================
select pg_temp.expect_eq(
    jsonb_build_object('codes', (select count(*) from const.event_code where is_system)
                     , 'messages', (select count(*)
                                    from const.event_message em
                                             inner join const.event_code ec on ec.event_id = em.event_id
                                    where ec.is_system))
    , jsonb_build_object('codes', pg_temp.ctx_bigint('system_codes'), 'messages', pg_temp.ctx_bigint('system_messages'))
    , 'System event codes and system messages unchanged');
