-- ============================================================================
-- Cannot delete a system event code
-- ============================================================================
select pg_temp.expect_raises('select public.delete_event_code(''test_ecm'', {ecm_admin}, ''test-corr'', 10001)' -- user_created is system
    , '31010', 'Correctly threw error for system event code');

-- ============================================================================
-- Cannot delete a non-existent event code
-- ============================================================================
select pg_temp.expect_raises('select public.delete_event_code(''test_ecm'', {ecm_admin}, ''test-corr'', 99999)'
    , '31011', 'Correctly threw error for non-existent event code');

-- ============================================================================
-- Cannot delete a system event message (the English user_created message)
-- ============================================================================
select pg_temp.ctx_set('system_message_id'
    , (select em.event_message_id
       from const.event_message em
       where em.event_id = 10001 and em.language_code = 'en' and em.is_active = true
       order by em.event_message_id
       limit 1));

select pg_temp.expect_raises('select public.delete_event_message(''test_ecm'', {ecm_admin}, ''test-corr'', {system_message_id})'
    , '31010', 'Correctly threw error for system event message');

-- ============================================================================
-- Cannot delete category with system event codes
-- ============================================================================
select pg_temp.expect_raises('select public.delete_event_category(''test_ecm'', {ecm_admin}, ''test-corr'', ''user_event'')'
    , '31010', 'Correctly threw error for category with system events');

-- ============================================================================
-- Cannot delete non-empty category (even with non-system codes)
-- ============================================================================
select pg_temp.expect_raises('select public.delete_event_category(''test_ecm'', {ecm_admin}, ''test-corr'', ''test_app_event'')'
    , '31012', 'Correctly threw error for non-empty category');

-- ============================================================================
-- Cannot delete non-existent category
-- ============================================================================
select pg_temp.expect_raises('select public.delete_event_category(''test_ecm'', {ecm_admin}, ''test-corr'', ''nonexistent_category'')'
    , '31014', 'Correctly threw error for non-existent category');

-- ============================================================================
-- Cannot delete an event code still referenced by journal entries (003 wrote two)
-- backlog B-21 (to check): fails on the raw journal foreign key (23503) instead of a project
-- error code; no code is specified yet, so this pins the current behaviour
-- ============================================================================
select pg_temp.expect_raises('select public.delete_event_code(''test_ecm'', {ecm_admin}, ''test-corr'', 90001)'
    , '23503', 'event code used by the journal cannot be deleted (raw 23503, should be a 31xxx code)');

-- ============================================================================
-- Denials: the deletes need system.manage_event_codes in tenant 1
-- ============================================================================
select pg_temp.expect_raises('select public.delete_event_code(''test_ecm'', {ecm_nobody}, ''test-corr'', 90002)'
    , '32001', 'a user without permissions cannot delete an event code');

select pg_temp.expect_raises('select public.delete_event_code(''test_ecm'', {ecm_admin_b}, ''test-corr'', 90002)'
    , '32001', 'tenant-b admin cannot delete an event code');

select pg_temp.expect_raises('select public.delete_event_message(''test_ecm'', {ecm_admin_b}, ''test-corr'', {event_message_id})'
    , '32001', 'tenant-b admin cannot delete an event message');

select pg_temp.expect_raises('select public.delete_event_category(''test_ecm'', {ecm_admin_b}, ''test-corr'', ''test_app_event'')'
    , '32001', 'tenant-b admin cannot delete an event category');

select pg_temp.expect_eq(
    jsonb_build_object('codes', (select count(*) from const.event_code where event_id in (90001, 90002))
                     , 'message', (select count(*) from const.event_message where event_message_id = pg_temp.ctx_int('event_message_id'))
                     , 'category', (select count(*) from const.event_category where category_code = 'test_app_event'))
    , jsonb_build_object('codes', 2, 'message', 1, 'category', 1)
    , 'the refused deletes changed nothing');
