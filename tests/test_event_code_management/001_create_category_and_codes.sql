-- created rows are stored in ctx in their own statement, the check follows in the next one
-- every successful call runs as ecm_admin (system.manage_event_codes in tenant 1)

-- ============================================================================
-- Create a custom event category
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('category', (select to_jsonb(c)
        from public.create_event_category('test_ecm', pg_temp.ctx_bigint('ecm_admin'), 'test-corr'
            , 'test_app_event', 'Test Application Events', 90001, 90999, false) c));
end $$;

select pg_temp.expect_eq(
    (select jsonb_build_object('code', r ->> '__category_code', 'range_start', (r ->> '__range_start')::int
                             , 'range_end', (r ->> '__range_end')::int, 'is_error', (r ->> '__is_error')::boolean)
     from pg_temp.ctx_jsonb('category') r)
    , jsonb_build_object('code', 'test_app_event', 'range_start', 90001, 'range_end', 90999, 'is_error', false)
    , 'Created category "test_app_event", range 90001-90999, is_error=false');

-- ============================================================================
-- Create a custom event code within valid range
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('order_created', (select to_jsonb(c)
        from public.create_event_code('test_ecm', pg_temp.ctx_bigint('ecm_admin'), 'test-corr'
            , 90001, 'test_order_created', 'test_app_event', 'Order Created', 'A new order was created', false) c));
end $$;

select pg_temp.expect_eq(
    (select jsonb_build_object('event_id', (r ->> '__event_id')::int, 'code', r ->> '__code'
                             , 'category_code', r ->> '__category_code', 'is_system', (r ->> '__is_system')::boolean)
     from pg_temp.ctx_jsonb('order_created') r)
    , jsonb_build_object('event_id', 90001, 'code', 'test_order_created', 'category_code', 'test_app_event', 'is_system', false)
    , 'Created event code id=90001, code="test_order_created", is_system=false');

-- ============================================================================
-- Create event code with is_read_only flag
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('order_viewed', (select to_jsonb(c)
        from public.create_event_code('test_ecm', pg_temp.ctx_bigint('ecm_admin'), 'test-corr'
            , 90002, 'test_order_viewed', 'test_app_event', 'Order Viewed', 'An order was viewed', true) c));
end $$;

select pg_temp.expect_eq(
    (select jsonb_build_object('event_id', (r ->> '__event_id')::int, 'is_read_only', (r ->> '__is_read_only')::boolean
                             , 'is_system', (r ->> '__is_system')::boolean)
     from pg_temp.ctx_jsonb('order_viewed') r)
    , jsonb_build_object('event_id', 90002, 'is_read_only', true, 'is_system', false)
    , 'Created read-only event code id=90002, is_read_only=true, is_system=false');

-- ============================================================================
-- Validation errors
-- ============================================================================
select pg_temp.expect_raises('select public.create_event_code(''test_ecm'', {ecm_admin}, ''test-corr''
    , 99999, ''test_out_of_range'', ''test_app_event'', ''Out of Range'', ''This should fail'')'
    , '31013', 'Correctly threw error for out-of-range event ID');

-- an id inside the range, so only the category is wrong
select pg_temp.expect_raises('select public.create_event_code(''test_ecm'', {ecm_admin}, ''test-corr''
    , 90003, ''test_bad_category'', ''nonexistent_category'', ''Bad Category'', ''This should fail'')'
    , '31014', 'Correctly threw error for non-existent category');

-- ============================================================================
-- Denials: no permission, or system.manage_event_codes held in tenant b only
-- ============================================================================
select pg_temp.expect_raises('select public.create_event_category(''test_ecm'', {ecm_nobody}, ''test-corr''
    , ''test_denied_cat'', ''Denied'', 91001, 91999)'
    , '32001', 'a user without permissions cannot create an event category');

select pg_temp.expect_raises('select public.create_event_category(''test_ecm'', {ecm_admin_b}, ''test-corr''
    , ''test_denied_cat'', ''Denied'', 91001, 91999)'
    , '32001', 'tenant-b admin cannot create an event category (global operation)');

select pg_temp.expect_eq((select count(*) from const.event_category where category_code = 'test_denied_cat'), 0::bigint
    , 'the refused category was not created');

select pg_temp.expect_raises('select public.create_event_code(''test_ecm'', {ecm_nobody}, ''test-corr''
    , 90003, ''test_denied_code'', ''test_app_event'', ''Denied'', ''Denied'')'
    , '32001', 'a user without permissions cannot create an event code');

select pg_temp.expect_raises('select public.create_event_code(''test_ecm'', {ecm_admin_b}, ''test-corr''
    , 90003, ''test_denied_code'', ''test_app_event'', ''Denied'', ''Denied'')'
    , '32001', 'tenant-b admin cannot create an event code');

select pg_temp.expect_eq((select count(*) from const.event_code where event_id = 90003), 0::bigint
    , 'the refused event code was not created');
