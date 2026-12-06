-- ============================================================================
-- Cannot delete a system event code
-- ============================================================================
select pg_temp.expect_raises('select public.delete_event_code(''test_ecm'', 1, ''test-corr'', 10001)' -- user_created is system
    , '31010', 'Correctly threw error for system event code');

-- ============================================================================
-- Cannot delete a non-existent event code
-- ============================================================================
select pg_temp.expect_raises('select public.delete_event_code(''test_ecm'', 1, ''test-corr'', 99999)'
    , '31011', 'Correctly threw error for non-existent event code');

-- ============================================================================
-- Cannot delete a system event message
-- ============================================================================
do $$
declare
    __system_message_id integer;
begin
    -- a system event message (user_created)
    select event_message_id
    from const.event_message
    where event_id = 10001 and language_code = 'en' and is_active = true
    limit 1
    into __system_message_id;

    perform pg_temp.assert_not_null(__system_message_id, 'System event message found for event_id 10001');
    perform pg_temp.expect_raises(format('select public.delete_event_message(''test_ecm'', 1, ''test-corr'', %s)', __system_message_id)
        , '31010', 'Correctly threw error for system event message');
end $$;

-- ============================================================================
-- Cannot delete category with system event codes
-- ============================================================================
select pg_temp.expect_raises('select public.delete_event_category(''test_ecm'', 1, ''test-corr'', ''user_event'')'
    , '31010', 'Correctly threw error for category with system events');

-- ============================================================================
-- Cannot delete non-empty category (even with non-system codes)
-- ============================================================================
select pg_temp.expect_raises('select public.delete_event_category(''test_ecm'', 1, ''test-corr'', ''test_app_event'')'
    , '31012', 'Correctly threw error for non-empty category');

-- ============================================================================
-- Cannot delete non-existent category
-- ============================================================================
select pg_temp.expect_raises('select public.delete_event_category(''test_ecm'', 1, ''test-corr'', ''nonexistent_category'')'
    , '31014', 'Correctly threw error for non-existent category');
