-- ============================================================================
-- First update auto-creates the user_data row
-- ============================================================================
select pg_temp.expect_false(exists(select from auth.user_data where user_id = pg_temp.ctx_bigint('user_1'))
    , 'no user_data row before the first update');

select pg_temp.ctx_set('r', (select to_jsonb(u)
                             from auth.update_user_data('test_ud', pg_temp.ctx_bigint('writer'), 'test-ud-1'
                                 , pg_temp.ctx_bigint('user_1'), _first_name := 'John') u));

select pg_temp.expect_eq(pg_temp.ctx_jsonb('r') - '__created_at' - '__updated_at'
    , jsonb_build_object('__user_data_id', (select user_data_id from auth.user_data where user_id = pg_temp.ctx_bigint('user_1'))
                       , '__user_id', pg_temp.ctx_bigint('user_1'), '__created_by', 'test_ud', '__updated_by', 'test_ud'
                       , '__first_name', 'John', '__middle_name', null, '__last_name', null
                       , '__settings', '{}'::jsonb, '__preferences', '{}'::jsonb, '__custom_data', '{}'::jsonb)
    , 'row auto-created and returned: first_name John, jsonb columns {}');

select pg_temp.expect_eq(
    (select jsonb_build_object('user_id', j.user_id, 'tenant_id', j.tenant_id, 'keys', j.keys, 'data', j.data_payload)
     from public.journal j
     where j.event_id = 10002
       and j.correlation_id = 'test-ud-1')
    , jsonb_build_object('user_id', pg_temp.ctx_bigint('writer'), 'tenant_id', 1
                       , 'keys', jsonb_build_object('user', pg_temp.ctx_bigint('user_1'))
                       , 'data', jsonb_build_object('first_name', 'John'))
    , 'update journaled as 10002 for the target user');

-- ============================================================================
-- Name fields use coalesce - null leaves unchanged
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('first', u.__first_name, 'middle', u.__middle_name, 'last', u.__last_name)
     from auth.update_user_data('test_ud', pg_temp.ctx_bigint('writer'), 'test-ud-2', pg_temp.ctx_bigint('user_1'), _last_name := 'Doe') u)
    , jsonb_build_object('first', 'John', 'middle', null, 'last', 'Doe'), 'first_name preserved, last_name updated');

-- ============================================================================
-- All three name fields in one call
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('first', u.__first_name, 'middle', u.__middle_name, 'last', u.__last_name)
     from auth.update_user_data('test_ud', pg_temp.ctx_bigint('writer'), 'test-ud-3', pg_temp.ctx_bigint('user_1')
         , _first_name := 'Jane', _middle_name := 'M', _last_name := 'Smith') u)
    , jsonb_build_object('first', 'Jane', 'middle', 'M', 'last', 'Smith'), 'all name fields updated');

select pg_temp.expect_eq(
    (select jsonb_build_object('first', first_name, 'middle', middle_name, 'last', last_name
                             , 'settings', settings, 'preferences', preferences, 'custom_data', custom_data)
     from auth.user_data
     where user_id = pg_temp.ctx_bigint('user_1'))
    , jsonb_build_object('first', 'Jane', 'middle', 'M', 'last', 'Smith'
                       , 'settings', '{}'::jsonb, 'preferences', '{}'::jsonb, 'custom_data', '{}'::jsonb)
    , 'stored row: names updated, jsonb columns still {}');
