-- ============================================================================
-- 001: Grant on ancestor path - descendants inherit
-- ============================================================================
select from auth.assign_resource_access(_created_by := 'test', _user_id := pg_temp.ctx_bigint('actor'), _correlation_id := null
    , _resource_type := 'fsitem', _target_user_id := pg_temp.ctx_bigint('user2'), _access_flags := array ['read']
    , _resource_path := 'srv.data.org_123');

-- grant read on ancestor path
select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('path', ra.resource_path::text, 'id', ra.resource_id, 'flag', ra.access_flag
                                       , 'deny', ra.is_deny, 'tenant', ra.tenant_id, 'granted_by', ra.granted_by))
     from auth.resource_access ra
     where ra.user_id = pg_temp.ctx_bigint('user2') and ra.resource_path <@ 'srv'::ext.ltree)
    , jsonb_build_array(jsonb_build_object('path', 'srv.data.org_123', 'id', '{}'::jsonb, 'flag', 'read', 'deny', false
                                         , 'tenant', 1, 'granted_by', pg_temp.ctx_bigint('actor')))
    , 'one path grant row: srv.data.org_123, empty id, read, tenant 1, granted by actor');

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
