-- ============================================================================
-- Correlation ID flows to public.journal via create_journal_message
-- (journal writers check no permission; corr_user is the actor)
-- ============================================================================
select pg_temp.ctx_set('journal_corr', 'corr-test-journal-' || gen_random_uuid()::text);

select public.create_journal_message_for_entity('corr_test', pg_temp.ctx_bigint('corr_user'), pg_temp.ctx_get('journal_corr')
    , 10001, 'user', pg_temp.ctx_bigint('corr_user'), jsonb_build_object('username', 'corr_test_user'));

select pg_temp.expect_eq(
    (select string_agg(j.event_id || ':' || j.user_id || ':' || j.tenant_id, ',')
     from public.journal j
     where j.correlation_id = pg_temp.ctx_get('journal_corr'))
    , '10001:' || pg_temp.ctx_get('corr_user') || ':1'
    , 'Correlation ID found on exactly one journal entry, with event, actor and tenant');

-- ============================================================================
-- Null correlation_id is valid (backwards compatibility)
-- ============================================================================
select pg_temp.ctx_set('null_marker', 'corr_null_' || gen_random_uuid()::text);

select public.create_journal_message_for_entity('corr_test', pg_temp.ctx_bigint('corr_user'), null, 10001, 'user'
    , pg_temp.ctx_bigint('corr_user'), jsonb_build_object('username', pg_temp.ctx_get('null_marker')));

select pg_temp.expect_eq(
    (select string_agg(coalesce(j.correlation_id, '<null>'), ',')
     from public.journal j
     where j.data_payload ->> 'username' = pg_temp.ctx_get('null_marker'))
    , '<null>'
    , 'Journal entry created with null correlation_id');
