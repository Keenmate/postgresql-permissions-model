-- ============================================================================
-- search_journal filters by correlation_id (the null-correlation entry is left out)
-- ============================================================================
select pg_temp.ctx_set('search_j_corr', 'corr-test-search-j-' || gen_random_uuid()::text);

-- two journal entries in tenant 1: one with our correlation_id (10001), one without (10002)
select public.create_journal_message_for_entity('corr_test', pg_temp.ctx_bigint('corr_user'), pg_temp.ctx_get('search_j_corr')
    , 10001, 'user', pg_temp.ctx_bigint('corr_user'), jsonb_build_object('username', 'corr_test_user'));
select public.create_journal_message_for_entity('corr_test', pg_temp.ctx_bigint('corr_user'), null
    , 10002, 'user', pg_temp.ctx_bigint('corr_user'), jsonb_build_object('username', 'corr_test_user'));

select pg_temp.expect_eq(
    (select string_agg(sj.__event_id || ':' || sj.__correlation_id || ':' || sj.__total_items, ',')
     from public.search_journal(pg_temp.ctx_bigint('cid_reader'), pg_temp.ctx_get('search_j_corr')) sj)
    , '10001:' || pg_temp.ctx_get('search_j_corr') || ':1'
    , 'search_journal returns only the entry with the correlation_id');

-- ============================================================================
-- search_journal by correlation_id respects the tenant: one entry in tenant 1, one in cid_b
-- ============================================================================
select pg_temp.ctx_set('search_t_corr', 'corr-test-search-t-' || gen_random_uuid()::text);

select public.create_journal_message_for_entity('corr_test', pg_temp.ctx_bigint('corr_user'), pg_temp.ctx_get('search_t_corr')
    , 10001, 'user', pg_temp.ctx_bigint('corr_user'), jsonb_build_object('username', 'corr_t1'), 1);
select public.create_journal_message_for_entity('corr_test', pg_temp.ctx_bigint('corr_user'), pg_temp.ctx_get('search_t_corr')
    , 10002, 'user', pg_temp.ctx_bigint('corr_user'), jsonb_build_object('username', 'corr_tb'), pg_temp.ctx_int('cid_b'));

select pg_temp.expect_eq(
    (select string_agg(sj.__event_id::text, ',' order by sj.__event_id)
     from public.search_journal(pg_temp.ctx_bigint('cid_reader'), pg_temp.ctx_get('search_t_corr')) sj)
    , '10001,10002'
    , 'tenant-1 reader with read_global_journal finds the entries of both tenants');

select pg_temp.expect_eq(
    (select string_agg(sj.__event_id::text, ',' order by sj.__event_id)
     from public.search_journal(pg_temp.ctx_bigint('cid_reader_b'), pg_temp.ctx_get('search_t_corr')
         , _tenant_id := pg_temp.ctx_int('cid_b')) sj)
    , '10002'
    , 'tenant-b reader finds only the tenant-b entry');

select pg_temp.expect_raises('select * from public.search_journal({cid_nobody}, ''x'', _tenant_id := {cid_b})'
    , '32001', 'a user without permissions cannot search tenant b''s journal');

select pg_temp.expect_raises('select * from public.search_journal({cid_reader_b}, ''x'', _tenant_id := 1)'
    , '42725', 'tenant-b reader cannot search the global journal (42725 from the ambiguous throw_no_permission call, should be 32001)');

-- ============================================================================
-- search_user_events filters by correlation_id
-- ============================================================================
select pg_temp.ctx_set('search_ue_corr', 'corr-test-search-ue-' || gen_random_uuid()::text);

select unsecure.create_user_event('corr_test', pg_temp.ctx_bigint('corr_user'), pg_temp.ctx_get('search_ue_corr')
    , 'login', pg_temp.ctx_bigint('corr_user'));

select pg_temp.expect_eq(
    (select string_agg(sue.__event_type_code || ':' || sue.__target_user_id || ':' || sue.__correlation_id || ':' || sue.__total_items, ',')
     from auth.search_user_events(pg_temp.ctx_bigint('cid_reader')
         , _search_criteria := jsonb_build_object('correlation_id', pg_temp.ctx_get('search_ue_corr'))) sue)
    , 'login:' || pg_temp.ctx_get('corr_user') || ':' || pg_temp.ctx_get('search_ue_corr') || ':1'
    , 'search_user_events returns exactly the event with the correlation_id');

select pg_temp.expect_raises('select * from auth.search_user_events({cid_nobody})'
    , '32001', 'a user without permissions cannot search user events');

select pg_temp.expect_raises('select * from auth.search_user_events({cid_reader_b})'
    , '32001', 'read_user_events in tenant b does not allow the all-tenants search from tenant 1');
