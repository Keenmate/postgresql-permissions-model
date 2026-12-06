-- each update stores its returned row in ctx 'r' in its own statement, so a failing check
-- does not roll back the state the next cases build on

-- ============================================================================
-- Settings - initial merge into empty object
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('r', (select to_jsonb(u) from auth.update_user_data('test_ud', pg_temp.ctx_bigint('writer'), 'test-merge-1'
        , pg_temp.ctx_bigint('user_1'), _settings := '{"locale": "en", "timezone": "UTC"}'::jsonb) u));
end $$;

select pg_temp.expect_eq(pg_temp.ctx_jsonb('r') -> '__settings', '{"locale": "en", "timezone": "UTC"}'::jsonb, 'Settings merged');

-- ============================================================================
-- Settings - partial update preserves existing keys
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('r', (select to_jsonb(u) from auth.update_user_data('test_ud', pg_temp.ctx_bigint('writer'), 'test-merge-2'
        , pg_temp.ctx_bigint('user_1'), _settings := '{"locale": "cs"}'::jsonb) u));
end $$;

select pg_temp.expect_eq(pg_temp.ctx_jsonb('r') -> '__settings', '{"locale": "cs", "timezone": "UTC"}'::jsonb
    , 'locale changed, timezone preserved');

-- ============================================================================
-- Settings - add new key alongside existing
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('r', (select to_jsonb(u) from auth.update_user_data('test_ud', pg_temp.ctx_bigint('writer'), 'test-merge-3'
        , pg_temp.ctx_bigint('user_1'), _settings := '{"notifications": true}'::jsonb) u));
end $$;

select pg_temp.expect_eq(pg_temp.ctx_jsonb('r') -> '__settings'
    , '{"locale": "cs", "timezone": "UTC", "notifications": true}'::jsonb, 'notifications added next to the other keys');

-- ============================================================================
-- Remove key by passing null value
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('r', (select to_jsonb(u) from auth.update_user_data('test_ud', pg_temp.ctx_bigint('writer'), 'test-merge-4'
        , pg_temp.ctx_bigint('user_1'), _settings := '{"timezone": null}'::jsonb) u));
end $$;

select pg_temp.expect_eq(pg_temp.ctx_jsonb('r') -> '__settings', '{"locale": "cs", "notifications": true}'::jsonb
    , 'timezone removed, others preserved');

-- ============================================================================
-- Preferences - independent from settings
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('r', (select to_jsonb(u) from auth.update_user_data('test_ud', pg_temp.ctx_bigint('writer'), 'test-merge-5'
        , pg_temp.ctx_bigint('user_1'), _preferences := '{"theme": "dark", "sidebar_collapsed": true}'::jsonb) u));
end $$;

select pg_temp.expect_eq(
    jsonb_build_object('preferences', pg_temp.ctx_jsonb('r') -> '__preferences', 'settings', pg_temp.ctx_jsonb('r') -> '__settings'
                     , 'custom_data', pg_temp.ctx_jsonb('r') -> '__custom_data')
    , jsonb_build_object('preferences', '{"theme": "dark", "sidebar_collapsed": true}'::jsonb
                       , 'settings', '{"locale": "cs", "notifications": true}'::jsonb, 'custom_data', '{}'::jsonb)
    , 'Preferences set without affecting settings');

-- ============================================================================
-- Custom data - independent from both
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('r', (select to_jsonb(u) from auth.update_user_data('test_ud', pg_temp.ctx_bigint('writer'), 'test-merge-6'
        , pg_temp.ctx_bigint('user_1'), _custom_data := '{"employee_number": "E-1234", "department": "engineering"}'::jsonb) u));
end $$;

select pg_temp.expect_eq(
    jsonb_build_object('preferences', pg_temp.ctx_jsonb('r') -> '__preferences', 'settings', pg_temp.ctx_jsonb('r') -> '__settings'
                     , 'custom_data', pg_temp.ctx_jsonb('r') -> '__custom_data')
    , jsonb_build_object('preferences', '{"theme": "dark", "sidebar_collapsed": true}'::jsonb
                       , 'settings', '{"locale": "cs", "notifications": true}'::jsonb
                       , 'custom_data', '{"employee_number": "E-1234", "department": "engineering"}'::jsonb)
    , 'Custom data set, settings + preferences unchanged');

-- ============================================================================
-- All three jsonb columns + name in one call
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('r', (select to_jsonb(u) from auth.update_user_data('test_ud', pg_temp.ctx_bigint('writer'), 'test-merge-7'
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
     from auth.update_user_data('test_ud', pg_temp.ctx_bigint('writer'), 'test-merge-8', pg_temp.ctx_bigint('user_2'), _first_name := 'Bob') u)
    , jsonb_build_object('first_name', 'Bob', 'locale', 'de', 'items_per_page', 50, 'cost_center', 'CC-100')
    , 'Name changed, all jsonb preserved');
