-- ============================================================================
-- search_journal filters by correlation_id
-- ============================================================================
do $$
declare
    __corr_id text := 'corr-test-search-j-' || gen_random_uuid()::text;
begin
    perform pg_temp.ctx_set('search_j_corr', __corr_id);
    -- two journal entries: one with our correlation_id, one without
    perform public.create_journal_message_for_entity('corr_test', 1, __corr_id, 10001, 'user', 1::bigint
        , jsonb_build_object('username', 'corr_test_user'));
    perform public.create_journal_message_for_entity('corr_test', 1, null, 10002, 'user', 1::bigint
        , jsonb_build_object('username', 'corr_test_user'));
end $$;

select pg_temp.expect_eq(
    (select jsonb_build_object('found', sj.__total_items >= 1, 'correlation_id', sj.__correlation_id)
     from public.search_journal(1, pg_temp.ctx_get('search_j_corr')) sj
     limit 1)
    , jsonb_build_object('found', true, 'correlation_id', pg_temp.ctx_get('search_j_corr'))
    , 'search_journal returned results matching correlation_id');

-- ============================================================================
-- search_user_events filters by correlation_id
-- ============================================================================
do $$
declare
    __corr_id text := 'corr-test-search-ue-' || gen_random_uuid()::text;
begin
    perform pg_temp.ctx_set('search_ue_corr', __corr_id);
    perform unsecure.create_user_event('corr_test', 1, __corr_id, 'login', pg_temp.ctx_bigint('corr_user'));
end $$;

select pg_temp.expect_eq(
    (select jsonb_build_object('found', sue.__total_items >= 1, 'correlation_id', sue.__correlation_id)
     from auth.search_user_events(1, _search_criteria := jsonb_build_object('correlation_id', pg_temp.ctx_get('search_ue_corr'))) sue
     limit 1)
    , jsonb_build_object('found', true, 'correlation_id', pg_temp.ctx_get('search_ue_corr'))
    , 'search_user_events returned results matching correlation_id');
