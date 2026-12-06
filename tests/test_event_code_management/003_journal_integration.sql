-- ============================================================================
-- The custom template is returned by get_event_message_template
-- ============================================================================
select pg_temp.expect_eq(public.get_event_message_template(90001)
    , 'Order "{order_number}" was created by {actor}', 'Event message template found for event_id 90001');

-- ============================================================================
-- Custom event code works with create_journal_message (journal writers check no permission)
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('event_id', j.__event_id, 'user_id', j.__user_id, 'order', j.__data_payload ->> 'order_number')
     from public.create_journal_message('test_ecm', pg_temp.ctx_bigint('ecm_admin'), 'test-corr-ecm-j1', 90001
         , jsonb_build_object('order', '12345'), jsonb_build_object('order_number', 'ORD-12345'), 1) j)
    , jsonb_build_object('event_id', 90001, 'user_id', pg_temp.ctx_bigint('ecm_admin'), 'order', 'ORD-12345')
    , 'Journal entry created with custom event_id=90001');

-- ============================================================================
-- Custom event code works with create_journal_message by code name
-- ============================================================================
select pg_temp.expect_eq(
    (select j.__event_id
     from public.create_journal_message_by_code('test_ecm', pg_temp.ctx_bigint('ecm_admin'), 'test-corr-ecm-j2', 'test_order_created'
         , jsonb_build_object('order', '12346'), jsonb_build_object('order_number', 'ORD-12346'), 1) j)
    , 90001, 'Journal entry created using event code name, event_id=90001');
