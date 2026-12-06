-- ============================================================================
-- auth.search_blacklist (the blacklist is app-wide)
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('id', r.__blacklist_id, 'provider', r.__provider_code, 'uid', r.__provider_uid
                                       , 'reason', r.__reason, 'notes', r.__notes, 'total', r.__total_items))
     from auth.search_blacklist(pg_temp.ctx_bigint('admin'), 'bl-search', '{"search_text": "blacklisted-aad-uid"}'::jsonb) r)
    , jsonb_build_array(jsonb_build_object('id', pg_temp.ctx_bigint('bl_provider_uid'), 'provider', 'fx_aad'
                                         , 'uid', 'blacklisted-aad-uid-001', 'reason', 'policy_violation'
                                         , 'notes', 'Violated access policy', 'total', 1))
    , 'search by provider uid text returns exactly that entry');

select pg_temp.expect_eq(
    (select string_agg(r.__blacklist_id::text, ',')
     from auth.search_blacklist(pg_temp.ctx_bigint('admin'), 'bl-search', '{"reason": "security_incident"}'::jsonb) r)
    , pg_temp.ctx_get('bl_provider_oid'), 'search by reason returns exactly the oid entry');

select pg_temp.expect_count('select * from auth.search_blacklist({admin}, ''bl-search'', ''{"reason": "nonexistent_reason"}''::jsonb)'
    , 0, 'search by a reason nobody has returns nothing');

select pg_temp.expect_count('select * from auth.search_blacklist({admin}, ''bl-search'', ''{"search_text": "zzz_nonexistent_zzz"}''::jsonb)'
    , 0, 'no matches returns nothing');

-- ============================================================================
-- pagination: "auto" matches the two auto-blacklist entries
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('rows', count(*), 'total', max(r.__total_items))
     from auth.search_blacklist(pg_temp.ctx_bigint('admin'), 'bl-search', '{"search_text": "auto"}'::jsonb, 1, 1) r)
    , '{"rows": 1, "total": 2}'::jsonb, 'page 1 of size 1 holds one of two entries');

select pg_temp.expect_eq(
    (select count(distinct r.__blacklist_id)
     from (select * from auth.search_blacklist(pg_temp.ctx_bigint('admin'), 'bl-search', '{"search_text": "auto"}'::jsonb, 1, 1)
           union all
           select * from auth.search_blacklist(pg_temp.ctx_bigint('admin'), 'bl-search', '{"search_text": "auto"}'::jsonb, 2, 1)) r
     where r.__original_user_id = pg_temp.ctx_bigint('auto_bl_user'))
    , 2::bigint, 'pages 1 and 2 hold the two different entries');

-- ============================================================================
-- permissions: users.search_blacklist
-- ============================================================================
select pg_temp.expect_raises('select * from auth.search_blacklist({nobody}, ''bl-search-n'')'
    , '32001', 'a user without permission cannot search the blacklist');

select pg_temp.expect_raises('select * from auth.search_blacklist({admin_b}, ''bl-search-b1'')'
    , '32001', 'tenant-B admin cannot search the blacklist in tenant 1');

-- backlog B-13: search_blacklist checks users.search_blacklist in _tenant_id, while the blacklist is app-wide
-- and create/delete need the permission in tenant 1; expected: 32001 for a tenant-B admin
select pg_temp.expect_eq(
    (select count(*) from auth.search_blacklist(pg_temp.ctx_bigint('admin_b'), 'bl-search-b2', '{"search_text": "blacklisted-aad-uid"}'::jsonb
                                              , _tenant_id := pg_temp.ctx_int('b')))
    , 1::bigint, 'tenant-B admin reads the app-wide blacklist from tenant B (current behaviour)');
