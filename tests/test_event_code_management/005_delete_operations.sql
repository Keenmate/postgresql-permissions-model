-- the deletes run in their own statement, the check follows in the next one

-- ============================================================================
-- Delete a custom event message
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('message_count_before'
        , (select count(*) from const.event_message where event_message_id = pg_temp.ctx_int('event_message_id')));
    perform public.delete_event_message('test_ecm', 1, 'test-corr', pg_temp.ctx_int('event_message_id'));
end $$;

select pg_temp.expect_eq(
    jsonb_build_object('before', pg_temp.ctx_int('message_count_before')
                     , 'after', (select count(*) from const.event_message where event_message_id = pg_temp.ctx_int('event_message_id')))
    , jsonb_build_object('before', 1, 'after', 0)
    , 'Deleted event message');

-- ============================================================================
-- Delete custom event code cascades to messages
-- ============================================================================
do $$
begin
    -- re-create a message for event 90002 so the cascade has something to delete
    insert into const.event_message (created_by, updated_by, event_id, language_code, message_template)
    values ('test_ecm', 'test_ecm', 90002, 'en', 'Order was viewed');

    perform pg_temp.ctx_set('msg_count_before', (select count(*) from const.event_message where event_id = 90002));
    perform public.delete_event_code('test_ecm', 1, 'test-corr', 90002);
end $$;

select pg_temp.expect_eq(
    jsonb_build_object('msg_before', pg_temp.ctx_int('msg_count_before') > 0
                     , 'code_after', (select count(*) from const.event_code where event_id = 90002)
                     , 'msg_after', (select count(*) from const.event_message where event_id = 90002))
    , jsonb_build_object('msg_before', true, 'code_after', 0, 'msg_after', 0)
    , 'Deleted event code 90002 and cascaded its message(s)');

-- ============================================================================
-- Delete remaining custom event code
-- ============================================================================
-- journal entries that reference this event code (created in 003)
delete from public.journal where event_id = 90001;

select public.delete_event_code('test_ecm', 1, 'test-corr', 90001);

select pg_temp.expect_eq((select count(*) from const.event_code where event_id = 90001), 0::bigint
    , 'Deleted event code 90001');

-- ============================================================================
-- Delete empty custom category
-- ============================================================================
select public.delete_event_category('test_ecm', 1, 'test-corr', 'test_app_event');

select pg_temp.expect_eq((select count(*) from const.event_category where category_code = 'test_app_event'), 0::bigint
    , 'Deleted empty category "test_app_event"');
