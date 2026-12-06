-- ============================================================================
-- 009: get_resource_access_flags + get_resource_grants for path resources
-- ============================================================================
-- multiple flags at ancestor
select from auth.assign_resource_access(_created_by := 'test', _user_id := pg_temp.ctx_bigint('actor'), _correlation_id := null
    , _resource_type := 'fsitem', _target_user_id := pg_temp.ctx_bigint('user2'), _access_flags := array ['read', 'write']
    , _resource_path := 'flags_test.root');

-- get_resource_access_flags on descendant returns inherited flags
select pg_temp.expect_true(
    (select count(*) from auth.get_resource_access_flags(_user_id := pg_temp.ctx_bigint('user2'), _correlation_id := null
        , _resource_type := 'fsitem', _resource_path := 'flags_test.root.sub.leaf')) >= 2
    , 'get_resource_access_flags returns inherited flags');

-- get_resource_grants on exact path returns 2 rows (read + write)
select pg_temp.expect_eq(
    (select count(*) from auth.get_resource_grants(_user_id := pg_temp.ctx_bigint('actor'), _correlation_id := null
        , _resource_type := 'fsitem', _resource_path := 'flags_test.root')
     where __user_id = pg_temp.ctx_bigint('user2'))
    , 2::bigint, 'get_resource_grants returns both flags on exact path');

-- get_resource_grants on descendant path returns 0 (exact match only)
select pg_temp.expect_eq(
    (select count(*) from auth.get_resource_grants(_user_id := pg_temp.ctx_bigint('actor'), _correlation_id := null
        , _resource_type := 'fsitem', _resource_path := 'flags_test.root.sub')
     where __user_id = pg_temp.ctx_bigint('user2'))
    , 0::bigint, 'get_resource_grants uses exact-path match (no walk)');
