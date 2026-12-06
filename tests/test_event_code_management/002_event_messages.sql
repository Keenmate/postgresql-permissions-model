-- ============================================================================
-- Create event message template
-- ============================================================================
do $$
declare
    __r jsonb;
begin
    select to_jsonb(m)
    from public.create_event_message('test_ecm', 1, 'test-corr', 90001, 'Order "{order_number}" was created by {actor}') m
    into __r;

    perform pg_temp.ctx_set('message', __r);
    perform pg_temp.ctx_set('event_message_id', __r ->> '__event_message_id');
end $$;

select pg_temp.expect_eq(
    (select jsonb_build_object('event_id', (r ->> '__event_id')::int, 'language_code', r ->> '__language_code'
                             , 'template', r ->> '__message_template')
     from pg_temp.ctx_jsonb('message') r)
    , jsonb_build_object('event_id', 90001, 'language_code', 'en', 'template', 'Order "{order_number}" was created by {actor}')
    , 'Created message template for event_id=90001, lang="en"');

-- ============================================================================
-- Create event message for non-existent event raises error
-- ============================================================================
select pg_temp.expect_raises('select public.create_event_message(''test_ecm'', 1, ''test-corr'', 99999, ''This should fail'')'
    , '31011', 'Correctly threw error for non-existent event code');
