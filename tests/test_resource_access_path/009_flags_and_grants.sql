-- ============================================================================
-- 009: get_resource_access_flags + get_resource_grants for path resources
-- ============================================================================
-- multiple flags at ancestor
select from auth.assign_resource_access(_created_by := 'test', _user_id := pg_temp.ctx_bigint('actor'), _correlation_id := null
    , _resource_type := 'fsitem', _target_user_id := pg_temp.ctx_bigint('user2'), _access_flags := array ['read', 'write']
    , _resource_path := 'flags_test.root');

-- get_resource_access_flags on descendant returns inherited flags
select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('flag', f.__access_flag, 'source', f.__source) order by f.__access_flag)
     from auth.get_resource_access_flags(_user_id := pg_temp.ctx_bigint('user2'), _correlation_id := null
        , _resource_type := 'fsitem', _resource_path := 'flags_test.root.sub.leaf') f)
    , '[{"flag": "read", "source": "direct"}, {"flag": "write", "source": "direct"}]'::jsonb
    , 'get_resource_access_flags returns exactly the inherited read + write');

-- get_resource_grants on exact path returns 2 rows (read + write)
select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('user', g.__user_id, 'flag', g.__access_flag, 'deny', g.__is_deny
                                       , 'granted_by', g.__granted_by) order by g.__access_flag)
     from auth.get_resource_grants(_user_id := pg_temp.ctx_bigint('actor'), _correlation_id := null
        , _resource_type := 'fsitem', _resource_path := 'flags_test.root') g)
    , jsonb_build_array(
        jsonb_build_object('user', pg_temp.ctx_bigint('user2'), 'flag', 'read', 'deny', false, 'granted_by', pg_temp.ctx_bigint('actor')),
        jsonb_build_object('user', pg_temp.ctx_bigint('user2'), 'flag', 'write', 'deny', false, 'granted_by', pg_temp.ctx_bigint('actor')))
    , 'get_resource_grants returns exactly user2''s read + write on the exact path');

-- get_resource_grants on descendant path returns 0 (exact match only)
select pg_temp.expect_eq(
    (select count(*) from auth.get_resource_grants(_user_id := pg_temp.ctx_bigint('actor'), _correlation_id := null
        , _resource_type := 'fsitem', _resource_path := 'flags_test.root.sub')
     where __user_id = pg_temp.ctx_bigint('user2'))
    , 0::bigint, 'get_resource_grants uses exact-path match (no walk)');
