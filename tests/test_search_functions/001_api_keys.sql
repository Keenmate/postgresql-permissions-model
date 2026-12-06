-- ============================================================================
-- auth.search_api_keys: api_keys.search_all from tenant 1, api_keys.search in a tenant
-- (inbound and outbound keys alike; the search text matches the title)
-- ============================================================================

-- tenant 1 with search_all sees every tenant
select pg_temp.expect_eq(
    (select string_agg(s.__api_key || ':' || s.__total_items, ',' order by s.__api_key)
     from auth.search_api_keys(pg_temp.ctx_bigint('t1_reader'), _search_criteria := '{"search_text": "fxsrch"}'::jsonb) s)
    , 'fxsrch_a_in:4,fxsrch_a_out:4,fxsrch_b_in:4,fxsrch_b_out:4'
    , 'tenant-1 reader finds the keys of both tenants');

select pg_temp.expect_eq(
    (select string_agg(s.__api_key, ',' order by s.__api_key)
     from auth.search_api_keys(pg_temp.ctx_bigint('t1_target'), _search_criteria := '{"search_text": "fxsrch"}'::jsonb
         , _target_tenant_id := pg_temp.ctx_int('a')) s)
    , 'fxsrch_a_in,fxsrch_a_out'
    , 'tenant-1 reader with target tenant a sees only a''s keys');

-- a targeted read checks api_keys.search_all in tenant 1, where the caller is (B-15, v2.27)
select pg_temp.expect_eq(
    (select string_agg(s.__api_key, ',' order by s.__api_key)
     from auth.search_api_keys(pg_temp.ctx_bigint('t1_reader'), _search_criteria := '{"search_text": "fxsrch"}'::jsonb
         , _target_tenant_id := pg_temp.ctx_int('a')) s)
    , 'fxsrch_a_in,fxsrch_a_out'
    , 'tenant-1 reader with search_all in tenant 1 only narrows to tenant a');

-- backlog B-22: search_api_keys returns the outbound keys too (I-06-12: inbound only)
select pg_temp.known_issue('B-22', $q$
select pg_temp.expect_eq(
    (select count(*)
     from auth.search_api_keys(pg_temp.ctx_bigint('t1_reader'), _search_criteria := '{"search_text": "outbound"}'::jsonb) s
     where s.__api_key like 'fxsrch%')
    , 0::bigint
    , 'search_api_keys returns no outbound keys (I-06-12, inbound only)')
$q$, 'search_api_keys returns no outbound keys (I-06-12, inbound only)');

select pg_temp.expect_eq(
    (select string_agg(s.__api_key || ':' || (s.__tenant_id = pg_temp.ctx_int('b')), ',' order by s.__api_key)
     from auth.search_api_keys(pg_temp.ctx_bigint('b_reader'), _search_criteria := '{"search_text": "fxsrch"}'::jsonb
         , _tenant_id := pg_temp.ctx_int('b')) s)
    , 'fxsrch_b_in:true,fxsrch_b_out:true'
    , 'tenant-b reader sees only b''s keys');

-- the returned columns
select pg_temp.expect_eq(
    (select jsonb_build_object('title', s.__title, 'description', s.__description, 'tenant', s.__tenant_id
                , 'created_by', s.__created_by)
     from auth.search_api_keys(pg_temp.ctx_bigint('b_reader'), _search_criteria := '{"search_text": "fxsrch b inbound"}'::jsonb
         , _tenant_id := pg_temp.ctx_int('b')) s)
    , jsonb_build_object('title', 'Fxsrch B Inbound', 'description', 'inbound key of b', 'tenant', pg_temp.ctx_int('b')
        , 'created_by', 'test_search')
    , 'search_api_keys returns title, description, tenant and creator');

select pg_temp.expect_count('select * from auth.search_api_keys({t1_reader}, _search_criteria := ''{"search_text": "zzz_nonexistent_xyz_12345"}''::jsonb)'
    , 0, 'no results for non-matching text');

-- second page
select pg_temp.expect_eq(
    (select string_agg(s.__api_key || ':' || s.__total_items, ',')
     from auth.search_api_keys(pg_temp.ctx_bigint('t1_reader'), _search_criteria := '{"search_text": "fxsrch"}'::jsonb
         , _page := 2, _page_size := 3) s)
    , 'fxsrch_b_out:4'
    , 'page 2 of size 3 holds the fourth key (ordered by title), total 4');

-- denials
select pg_temp.expect_raises('select * from auth.search_api_keys({nobody})'
    , '32001', 'a user without permissions cannot search api keys');

select pg_temp.expect_raises('select * from auth.search_api_keys({t1_regular})'
    , '32001', 'api_keys.search in tenant 1 is not enough to search all tenants (search_all needed)');

select pg_temp.expect_raises('select * from auth.search_api_keys({b_reader}, _tenant_id := {a})'
    , '32001', 'tenant-b reader cannot search tenant a''s keys');

select pg_temp.expect_raises('select * from auth.search_api_keys({b_reader}, _tenant_id := {b}, _target_tenant_id := {a})'
    , '34002', 'tenant-b reader cannot target tenant a from tenant b');
