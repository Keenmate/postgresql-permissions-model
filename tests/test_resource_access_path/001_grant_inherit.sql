-- ============================================================================
-- 001: Grant on ancestor path - descendants inherit
-- ============================================================================
select from auth.assign_resource_access(_created_by := 'test', _user_id := pg_temp.ctx_bigint('actor'), _correlation_id := null
    , _resource_type := 'fsitem', _target_user_id := pg_temp.ctx_bigint('user2'), _access_flags := array ['read']
    , _resource_path := 'srv.data.org_123');

-- grant read on ancestor path
select pg_temp.expect_eq(
    (select count(*) from auth.resource_access
     where user_id = pg_temp.ctx_bigint('user2') and resource_path = 'srv.data.org_123'::ext.ltree and access_flag = 'read')
    , 1::bigint, 'Path grant row created');

-- check on exact ancestor path
select pg_temp.expect_true(auth.has_resource_access(_user_id := pg_temp.ctx_bigint('user2'), _correlation_id := null
    , _resource_type := 'fsitem', _required_flag := 'read', _resource_path := 'srv.data.org_123', _throw_err := false)
    , 'Access granted on exact path');

-- check on descendant path
select pg_temp.expect_true(auth.has_resource_access(_user_id := pg_temp.ctx_bigint('user2'), _correlation_id := null
    , _resource_type := 'fsitem', _required_flag := 'read', _resource_path := 'srv.data.org_123.reports.q1.summary_pdf', _throw_err := false)
    , 'Access cascades to descendant path');

-- check on child resource_type with descendant path
select pg_temp.expect_true(auth.has_resource_access(_user_id := pg_temp.ctx_bigint('user2'), _correlation_id := null
    , _resource_type := 'fsitem.file', _required_flag := 'read', _resource_path := 'srv.data.org_123.reports.q1.summary_pdf', _throw_err := false)
    , 'Access cascades via both type hierarchy AND path hierarchy');

-- wrong flag returns false
select pg_temp.expect_false(auth.has_resource_access(_user_id := pg_temp.ctx_bigint('user2'), _correlation_id := null
    , _resource_type := 'fsitem', _required_flag := 'write', _resource_path := 'srv.data.org_123.reports', _throw_err := false)
    , 'Wrong flag correctly returns false');

-- unrelated path returns false
select pg_temp.expect_false(auth.has_resource_access(_user_id := pg_temp.ctx_bigint('user2'), _correlation_id := null
    , _resource_type := 'fsitem', _required_flag := 'read', _resource_path := 'srv.data.org_999', _throw_err := false)
    , 'Unrelated path returns false');
