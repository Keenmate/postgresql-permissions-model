-- each update stores its returned row in ctx 'r' in its own statement, so a failing check
-- does not roll back the state the next cases build on

-- ============================================================================
-- Settings - initial merge into empty object
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('r', (select to_jsonb(u) from auth.update_user_data('test', pg_temp.ctx_bigint('admin'), 'test-merge-1'
        , pg_temp.ctx_bigint('user_1'), _settings := '{"locale": "en", "timezone": "UTC"}'::jsonb) u));
end $$;

select pg_temp.expect_eq(pg_temp.ctx_jsonb('r') -> '__settings', '{"locale": "en", "timezone": "UTC"}'::jsonb, 'Settings merged');

-- ============================================================================
-- Settings - partial update preserves existing keys
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('r', (select to_jsonb(u) from auth.update_user_data('test', pg_temp.ctx_bigint('admin'), 'test-merge-2'
        , pg_temp.ctx_bigint('user_1'), _settings := '{"locale": "cs"}'::jsonb) u));
end $$;

select pg_temp.expect_eq(
    jsonb_build_object('locale', pg_temp.ctx_jsonb('r') -> '__settings' ->> 'locale'
                     , 'timezone', pg_temp.ctx_jsonb('r') -> '__settings' ->> 'timezone')
    , jsonb_build_object('locale', 'cs', 'timezone', 'UTC'), 'locale changed, timezone preserved');

-- ============================================================================
-- Settings - add new key alongside existing
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('r', (select to_jsonb(u) from auth.update_user_data('test', pg_temp.ctx_bigint('admin'), 'test-merge-3'
        , pg_temp.ctx_bigint('user_1'), _settings := '{"notifications": true}'::jsonb) u));
end $$;

select pg_temp.expect_eq(
    jsonb_build_object('keys', (select count(*) from jsonb_object_keys(pg_temp.ctx_jsonb('r') -> '__settings'))
                     , 'notifications', (pg_temp.ctx_jsonb('r') -> '__settings' ->> 'notifications')::boolean)
    , jsonb_build_object('keys', 3, 'notifications', true), '3 keys total, notifications added');

-- ============================================================================
-- Remove key by passing null value
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('r', (select to_jsonb(u) from auth.update_user_data('test', pg_temp.ctx_bigint('admin'), 'test-merge-4'
        , pg_temp.ctx_bigint('user_1'), _settings := '{"timezone": null}'::jsonb) u));
end $$;

select pg_temp.expect_eq(
    jsonb_build_object('timezone', pg_temp.ctx_jsonb('r') -> '__settings' ? 'timezone'
                     , 'locale', pg_temp.ctx_jsonb('r') -> '__settings' ? 'locale'
                     , 'notifications', pg_temp.ctx_jsonb('r') -> '__settings' ? 'notifications')
    , jsonb_build_object('timezone', false, 'locale', true, 'notifications', true), 'timezone removed, others preserved');

-- ============================================================================
-- Preferences - independent from settings
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('r', (select to_jsonb(u) from auth.update_user_data('test', pg_temp.ctx_bigint('admin'), 'test-merge-5'
        , pg_temp.ctx_bigint('user_1'), _preferences := '{"theme": "dark", "sidebar_collapsed": true}'::jsonb) u));
end $$;

select pg_temp.expect_eq(
    jsonb_build_object('theme', pg_temp.ctx_jsonb('r') -> '__preferences' ->> 'theme'
                     , 'has_locale', pg_temp.ctx_jsonb('r') -> '__settings' ? 'locale')
    , jsonb_build_object('theme', 'dark', 'has_locale', true), 'Preferences set without affecting settings');

-- ============================================================================
-- Custom data - independent from both
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('r', (select to_jsonb(u) from auth.update_user_data('test', pg_temp.ctx_bigint('admin'), 'test-merge-6'
        , pg_temp.ctx_bigint('user_1'), _custom_data := '{"employee_number": "E-1234", "department": "engineering"}'::jsonb) u));
end $$;

select pg_temp.expect_eq(
    jsonb_build_object('employee_number', pg_temp.ctx_jsonb('r') -> '__custom_data' ->> 'employee_number'
                     , 'theme', pg_temp.ctx_jsonb('r') -> '__preferences' ->> 'theme'
                     , 'has_locale', pg_temp.ctx_jsonb('r') -> '__settings' ? 'locale')
    , jsonb_build_object('employee_number', 'E-1234', 'theme', 'dark', 'has_locale', true)
    , 'Custom data set, settings + preferences unchanged');

-- ============================================================================
-- All three jsonb columns + name in one call
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('r', (select to_jsonb(u) from auth.update_user_data('test', pg_temp.ctx_bigint('admin'), 'test-merge-7'
        , pg_temp.ctx_bigint('user_2'), _first_name := 'Alice', _settings := '{"locale": "de"}'::jsonb
        , _preferences := '{"items_per_page": 50}'::jsonb, _custom_data := '{"cost_center": "CC-100"}'::jsonb) u));
end $$;

select pg_temp.expect_eq(
    jsonb_build_object('first_name', pg_temp.ctx_jsonb('r') ->> '__first_name'
                     , 'locale', pg_temp.ctx_jsonb('r') -> '__settings' ->> 'locale'
                     , 'items_per_page', (pg_temp.ctx_jsonb('r') -> '__preferences' ->> 'items_per_page')::integer
                     , 'cost_center', pg_temp.ctx_jsonb('r') -> '__custom_data' ->> 'cost_center')
    , jsonb_build_object('first_name', 'Alice', 'locale', 'de', 'items_per_page', 50, 'cost_center', 'CC-100')
    , 'All fields updated in one call');

-- ============================================================================
-- Null jsonb parameter leaves column unchanged
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('first_name', u.__first_name
                             , 'locale', u.__settings ->> 'locale'
                             , 'items_per_page', (u.__preferences ->> 'items_per_page')::integer
                             , 'cost_center', u.__custom_data ->> 'cost_center')
     from auth.update_user_data('test', pg_temp.ctx_bigint('admin'), 'test-merge-8', pg_temp.ctx_bigint('user_2'), _first_name := 'Bob') u)
    , jsonb_build_object('first_name', 'Bob', 'locale', 'de', 'items_per_page', 50, 'cost_center', 'CC-100')
    , 'Name changed, all jsonb preserved');
