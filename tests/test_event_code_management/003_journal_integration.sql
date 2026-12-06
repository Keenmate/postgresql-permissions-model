-- ============================================================================
-- Custom event code works with create_journal_message
-- ============================================================================
do $$
declare
    __template text := public.get_event_message_template(90001);
begin
    perform pg_temp.assert_true(coalesce(__template, '') <> '', 'Event message template found for event_id 90001');
    perform pg_temp.expect_eq(
        (select j.__event_id
         from public.create_journal_message('test_ecm', 1, 'test-corr', 90001
             , jsonb_build_object('order', '12345'), jsonb_build_object('order_number', 'ORD-12345'), 1) j)
        , 90001, 'Journal entry created with custom event_id=90001');
end $$;

-- ============================================================================
-- Custom event code works with create_journal_message by code name
-- ============================================================================
select pg_temp.expect_eq(
    (select j.__event_id
     from public.create_journal_message_by_code('test_ecm', 1, 'test-corr', 'test_order_created'
         , jsonb_build_object('order', '12346'), jsonb_build_object('order_number', 'ORD-12346'), 1) j)
    , 90001, 'Journal entry created using event code name, event_id=90001');
