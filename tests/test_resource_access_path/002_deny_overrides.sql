-- ============================================================================
-- 002: Deny on descendant path overrides ancestor grant
-- ============================================================================
select from auth.assign_resource_access(_created_by := 'test', _user_id := pg_temp.ctx_bigint('actor'), _correlation_id := null
    , _resource_type := 'fsitem', _target_user_id := pg_temp.ctx_bigint('user2'), _access_flags := array ['write']
    , _resource_path := 'srv.data.org_123');

-- write cascades to descendant
select pg_temp.expect_true(auth.has_resource_access(_user_id := pg_temp.ctx_bigint('user2'), _correlation_id := null
    , _resource_type := 'fsitem', _required_flag := 'write', _resource_path := 'srv.data.org_123.private.secret_txt', _throw_err := false)
    , 'Ancestor write cascades to private/secret.txt');

select from auth.deny_resource_access(_created_by := 'test', _user_id := pg_temp.ctx_bigint('actor'), _correlation_id := null
    , _resource_type := 'fsitem', _target_user_id := pg_temp.ctx_bigint('user2'), _access_flags := array ['write']
    , _resource_path := 'srv.data.org_123.private');

-- deny on deeper path blocks write
select pg_temp.expect_false(auth.has_resource_access(_user_id := pg_temp.ctx_bigint('user2'), _correlation_id := null
    , _resource_type := 'fsitem', _required_flag := 'write', _resource_path := 'srv.data.org_123.private.secret_txt', _throw_err := false)
    , 'Deny at srv.data.org_123.private blocks write on descendant');

-- deny does not leak to sibling subtree
select pg_temp.expect_true(auth.has_resource_access(_user_id := pg_temp.ctx_bigint('user2'), _correlation_id := null
    , _resource_type := 'fsitem', _required_flag := 'write', _resource_path := 'srv.data.org_123.public.notes_txt', _throw_err := false)
    , 'Sibling subtree still has write (deny scoped to private/)');

-- deny does not leak to ancestor itself
select pg_temp.expect_true(auth.has_resource_access(_user_id := pg_temp.ctx_bigint('user2'), _correlation_id := null
    , _resource_type := 'fsitem', _required_flag := 'write', _resource_path := 'srv.data.org_123', _throw_err := false)
    , 'Ancestor itself retains write (deny only scopes down)');
