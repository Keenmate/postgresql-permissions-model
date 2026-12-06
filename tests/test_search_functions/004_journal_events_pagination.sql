-- ============================================================================
-- public.search_journal: journal.read_global_journal for tenant 1 (every tenant),
-- journal.read_journal in a tenant (its own entries)
-- ============================================================================
select pg_temp.expect_eq(
    (select string_agg((s.__keys ->> 'fxsrch') || ':' || s.__event_id || ':' || s.__total_items, ',' order by s.__keys ->> 'fxsrch')
     from public.search_journal(pg_temp.ctx_bigint('t1_reader'), _search_text := 'fxsrch_jmark') s)
    , 'a:10001:2,b:10001:2'
    , 'tenant-1 reader with read_global_journal sees the entries of both tenants');

select pg_temp.expect_eq(
    (select string_agg((s.__keys ->> 'fxsrch') || ':' || s.__user_id, ',')
     from public.search_journal(pg_temp.ctx_bigint('b_reader'), _search_text := 'fxsrch_jmark', _tenant_id := pg_temp.ctx_int('b')) s)
    , 'b:' || pg_temp.ctx_get('srch_ub')
    , 'tenant-b reader sees only b''s entry');

-- backlog B-18: the tenant-1 denial calls internal.throw_no_permission(_user_id, '<code>') with two
-- arguments, ambiguous between its (bigint, text) and (bigint, text, integer default 1) overloads,
-- so it raises 42725 instead of 32001
select pg_temp.known_issue('B-18', $q$
select pg_temp.expect_raises('select * from public.search_journal({nobody})'
    , '32001', 'a user without permissions cannot read the global journal')
$q$, 'a user without permissions cannot read the global journal');

select pg_temp.known_issue('B-18', $q$
select pg_temp.expect_raises('select * from public.search_journal({b_reader})'
    , '32001', 'read_journal in tenant b does not open the global journal')
$q$, 'read_journal in tenant b does not open the global journal');

select pg_temp.expect_raises('select * from public.search_journal({b_reader}, _tenant_id := {a})'
    , '32001', 'tenant-b reader cannot read tenant a''s journal');

-- ============================================================================
-- auth.search_user_events: read_all_user_events from tenant 1, read_user_events in a tenant
-- ============================================================================
select pg_temp.expect_eq(
    (select string_agg(s.__event_type_code || ':' || s.__target_user_id || ':' || s.__total_items, ',')
     from auth.search_user_events(pg_temp.ctx_bigint('t1_reader')
         , _search_criteria := jsonb_build_object('correlation_id', pg_temp.ctx_get('ue_corr'))) s)
    , 'user_logged_in:' || pg_temp.ctx_get('srch_ua') || ':1'
    , 'tenant-1 reader finds the event of a''s user');

-- backlog B-11: auth.user_event has no tenant, the computed effective tenant is never applied,
-- so a tenant-b reader sees the event of a tenant-a user (Q-02)
select pg_temp.known_issue('B-11', $q$
select pg_temp.expect_eq(
    (select count(*)
     from auth.search_user_events(pg_temp.ctx_bigint('b_reader')
         , _search_criteria := jsonb_build_object('correlation_id', pg_temp.ctx_get('ue_corr'))
         , _tenant_id := pg_temp.ctx_int('b')) s)
    , 0::bigint
    , 'tenant-b reader does not see the event of a tenant-a user')
$q$, 'tenant-b reader does not see the event of a tenant-a user');

select pg_temp.expect_raises('select * from auth.search_user_events({nobody})'
    , '32001', 'a user without permissions cannot search user events');

select pg_temp.expect_raises('select * from auth.search_user_events({b_reader}, _tenant_id := {b}, _target_tenant_id := {a})'
    , '34002', 'tenant-b reader cannot target tenant a''s user events');

-- ============================================================================
-- Pagination (search_permissions ordered by full_code, three fx_srch_pg* permissions)
-- ============================================================================
select pg_temp.expect_eq(
    (select string_agg(s.__full_code || ':' || s.__total_items, ',' order by s.__full_code)
     from auth.search_permissions(pg_temp.ctx_bigint('t1_reader'), _search_criteria := '{"search_text": "fx_srch_pg"}'::jsonb
         , _page := 1, _page_size := 2) s)
    , pg_temp.ctx_get('srch_pg1') || ':3,' || pg_temp.ctx_get('srch_pg2') || ':3'
    , 'page 1 of size 2 holds the first two permissions, total 3');

select pg_temp.expect_eq(
    (select string_agg(s.__full_code || ':' || s.__total_items, ',')
     from auth.search_permissions(pg_temp.ctx_bigint('t1_reader'), _search_criteria := '{"search_text": "fx_srch_pg"}'::jsonb
         , _page := 2, _page_size := 2) s)
    , pg_temp.ctx_get('srch_pg3') || ':3'
    , 'page 2 of size 2 holds the third permission, total 3');
