-- ============================================================================
-- Correlation ID flows to auth.user_event via create_user_event
-- ============================================================================
do $$
declare
    __corr_id text := 'corr-test-event-' || gen_random_uuid()::text;
begin
    perform pg_temp.ctx_set('event_corr', __corr_id);
    perform unsecure.create_user_event('corr_test', 1, __corr_id, 'login', pg_temp.ctx_bigint('corr_user'));
end $$;

select pg_temp.expect_eq(
    (select ue.correlation_id from auth.user_event ue where ue.correlation_id = pg_temp.ctx_get('event_corr') limit 1)
    , pg_temp.ctx_get('event_corr'), 'Correlation ID found in user_event');
