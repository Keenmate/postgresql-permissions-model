-- the deletes run in their own statement, the check follows in the next one

-- ============================================================================
-- Delete a custom event message
-- ============================================================================
select public.delete_event_message('test_ecm', pg_temp.ctx_bigint('ecm_admin'), 'test-corr', pg_temp.ctx_int('event_message_id'));

select pg_temp.expect_eq(
    (select count(*) from const.event_message where event_message_id = pg_temp.ctx_int('event_message_id'))
    , 0::bigint
    , 'Deleted event message');

-- ============================================================================
-- Delete custom event code cascades to messages
-- ============================================================================
-- a message for event 90002 so the cascade has something to delete
insert into const.event_message (created_by, updated_by, event_id, language_code, message_template)
values ('test_ecm', 'test_ecm', 90002, 'en', 'Order was viewed');

select public.delete_event_code('test_ecm', pg_temp.ctx_bigint('ecm_admin'), 'test-corr', 90002);

select pg_temp.expect_eq(
    jsonb_build_object('code_after', (select count(*) from const.event_code where event_id = 90002)
                     , 'msg_after', (select count(*) from const.event_message where event_id = 90002))
    , jsonb_build_object('code_after', 0, 'msg_after', 0)
    , 'Deleted event code 90002 and cascaded its message');

-- ============================================================================
-- Delete remaining custom event code (once its journal entries from 003 are gone, see 004)
-- ============================================================================
delete from public.journal where event_id = 90001;

select public.delete_event_code('test_ecm', pg_temp.ctx_bigint('ecm_admin'), 'test-corr', 90001);

select pg_temp.expect_eq((select count(*) from const.event_code where event_id = 90001), 0::bigint
    , 'Deleted event code 90001');

-- ============================================================================
-- Delete empty custom category
-- ============================================================================
select public.delete_event_category('test_ecm', pg_temp.ctx_bigint('ecm_admin'), 'test-corr', 'test_app_event');

select pg_temp.expect_eq((select count(*) from const.event_category where category_code = 'test_app_event'), 0::bigint
    , 'Deleted empty category "test_app_event"');
