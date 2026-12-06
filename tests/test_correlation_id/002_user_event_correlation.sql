-- ============================================================================
-- Correlation ID flows to auth.user_event via create_user_event
-- ============================================================================
select pg_temp.ctx_set('event_corr', 'corr-test-event-' || gen_random_uuid()::text);

select unsecure.create_user_event('corr_test', pg_temp.ctx_bigint('corr_user'), pg_temp.ctx_get('event_corr')
    , 'login', pg_temp.ctx_bigint('corr_user'));

select pg_temp.expect_eq(
    (select string_agg(ue.event_type_code || ':' || ue.target_user_id, ',')
     from auth.user_event ue
     where ue.correlation_id = pg_temp.ctx_get('event_corr'))
    , 'login:' || pg_temp.ctx_get('corr_user')
    , 'Correlation ID found on exactly one user_event, with type and target');
