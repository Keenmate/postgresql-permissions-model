-- ============================================================================
-- Correlation ID flows to public.journal via create_journal_message
-- ============================================================================
do $$
declare
    __corr_id text := 'corr-test-journal-' || gen_random_uuid()::text;
begin
    perform pg_temp.ctx_set('journal_corr', __corr_id);
    perform public.create_journal_message_for_entity('corr_test', 1, __corr_id, 10001, 'user', 1::bigint
        , jsonb_build_object('username', 'corr_test_user'));
end $$;

select pg_temp.expect_eq(
    (select j.correlation_id from public.journal j where j.correlation_id = pg_temp.ctx_get('journal_corr') limit 1)
    , pg_temp.ctx_get('journal_corr'), 'Correlation ID found in journal');

-- ============================================================================
-- Null correlation_id is valid (backwards compatibility)
-- ============================================================================
select public.create_journal_message_for_entity('corr_test', 1, null, 10001, 'user', 1::bigint
    , jsonb_build_object('username', 'corr_null_test'));

select pg_temp.expect_true(
    (select count(*)
     from public.journal j
     where j.created_by = 'corr_test'
       and j.correlation_id is null
       and j.data_payload ->> 'username' = 'corr_null_test') >= 1
    , 'Journal entry created with null correlation_id');
