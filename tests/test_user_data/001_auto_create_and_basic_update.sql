-- ============================================================================
-- First update auto-creates user_data row
-- ============================================================================
do $$
begin
    perform pg_temp.assert_false(exists(select from auth.user_data where user_id = pg_temp.ctx_bigint('user_1'))
        , 'user_data row should not exist before first update');
    perform pg_temp.ctx_set('r', (select to_jsonb(u) from auth.update_user_data('test', pg_temp.ctx_bigint('admin'), 'test-ud-1'
        , pg_temp.ctx_bigint('user_1'), _first_name := 'John') u));
end $$;

select pg_temp.expect_eq(jsonb_build_object('has_id', pg_temp.ctx_jsonb('r') ->> '__user_data_id' is not null
                                          , 'first_name', pg_temp.ctx_jsonb('r') ->> '__first_name')
    , jsonb_build_object('has_id', true, 'first_name', 'John'), 'Row auto-created with first_name=John');

-- ============================================================================
-- Name fields use coalesce - null leaves unchanged
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('first', u.__first_name, 'last', u.__last_name)
     from auth.update_user_data('test', pg_temp.ctx_bigint('admin'), 'test-ud-2', pg_temp.ctx_bigint('user_1'), _last_name := 'Doe') u)
    , jsonb_build_object('first', 'John', 'last', 'Doe'), 'first_name preserved, last_name updated');

-- ============================================================================
-- All three name fields in one call
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('first', u.__first_name, 'middle', u.__middle_name, 'last', u.__last_name)
     from auth.update_user_data('test', pg_temp.ctx_bigint('admin'), 'test-ud-3', pg_temp.ctx_bigint('user_1')
         , _first_name := 'Jane', _middle_name := 'M', _last_name := 'Smith') u)
    , jsonb_build_object('first', 'Jane', 'middle', 'M', 'last', 'Smith'), 'All name fields updated');

-- ============================================================================
-- Default jsonb values are empty objects
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('settings', settings, 'preferences', preferences, 'custom_data', custom_data)
     from auth.user_data
     where user_id = pg_temp.ctx_bigint('user_1'))
    , jsonb_build_object('settings', '{}'::jsonb, 'preferences', '{}'::jsonb, 'custom_data', '{}'::jsonb)
    , 'All jsonb columns default to {}');
