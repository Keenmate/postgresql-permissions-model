-- ============================================================================
-- SETUP: callers for the event code functions (system.manage_event_codes is checked in tenant 1)
--
--   ecm_admin      system.manage_event_codes in tenant 1 (does every successful call)
--   ecm_admin_b    system.manage_event_codes in tenant ecm_b only (refused: global operation)
--   ecm_nobody     no permissions
--   system counts  number of system event codes and of their messages before the suite
--
-- context keys: ecm_b, ecm_admin, ecm_admin_ps, ecm_admin_b, ecm_admin_b_ps, ecm_nobody,
--               system_codes, system_messages
-- (later files add: category, order_created, order_viewed, message, event_message_id, system_message_id)
-- ============================================================================
do $$
declare
    __b int := pg_temp.new_tenant('ecm_b');
begin
    perform pg_temp.new_admin('ecm_admin', 1, array['system.manage_event_codes']);
    perform pg_temp.new_admin('ecm_admin_b', __b, array['system.manage_event_codes']);
    perform pg_temp.new_user('ecm_nobody');
    perform pg_temp.ctx_set('system_codes', (select count(*) from const.event_code where is_system));
    perform pg_temp.ctx_set('system_messages', (select count(*)
                                                from const.event_message em
                                                         inner join const.event_code ec on ec.event_id = em.event_id
                                                where ec.is_system));
end $$;
