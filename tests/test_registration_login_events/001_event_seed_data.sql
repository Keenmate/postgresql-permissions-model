-- ============================================================================
-- user_registered event code exists in seed data
-- ============================================================================
select pg_temp.expect_eq((select code from const.event_code where event_id = 10008)
    , 'user_registered', 'Event code 10008 "user_registered" exists');

-- ============================================================================
-- user_registered message template exists
-- ============================================================================
select pg_temp.expect_true(
    (select message_template from const.event_message where event_id = 10008 and language_code = 'en') like '%registered%'
    , 'Message template found for 10008/en');
