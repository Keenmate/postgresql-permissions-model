-- ============================================================================
-- 005: Composite-key resources still work unchanged when path support is added
-- ============================================================================
-- composite-key grant (no path)
select from auth.assign_resource_access(_created_by := 'test', _user_id := pg_temp.ctx_bigint('actor'), _correlation_id := null
    , _resource_type := 'proj', _resource_id := '{"project_id": 42}'::jsonb, _target_user_id := pg_temp.ctx_bigint('user2')
    , _access_flags := array ['read']);

-- composite-key check still works
select pg_temp.expect_true(auth.has_resource_access(_user_id := pg_temp.ctx_bigint('user2'), _correlation_id := null
    , _resource_type := 'proj', _resource_id := '{"project_id": 42}'::jsonb, _required_flag := 'read', _throw_err := false)
    , 'Composite-key grant and check work');

-- different composite id returns false
select pg_temp.expect_false(auth.has_resource_access(_user_id := pg_temp.ctx_bigint('user2'), _correlation_id := null
    , _resource_type := 'proj', _resource_id := '{"project_id": 99}'::jsonb, _required_flag := 'read', _throw_err := false)
    , 'Different composite id returns false');

-- path grant and composite grant can coexist for same user on different types
select from auth.assign_resource_access(_created_by := 'test', _user_id := pg_temp.ctx_bigint('actor'), _correlation_id := null
    , _resource_type := 'fsitem', _target_user_id := pg_temp.ctx_bigint('user2'), _access_flags := array ['read']
    , _resource_path := 'coexist.root');

select pg_temp.expect_true(auth.has_resource_access(_user_id := pg_temp.ctx_bigint('user2'), _correlation_id := null
    , _resource_type := 'fsitem', _required_flag := 'read', _resource_path := 'coexist.root.child', _throw_err := false)
    , 'Path grant works alongside composite grant');

-- path-only check on composite type does not match composite grant
select pg_temp.expect_false(auth.has_resource_access(_user_id := pg_temp.ctx_bigint('user2'), _correlation_id := null
    , _resource_type := 'proj', _required_flag := 'read', _resource_path := 'some.arbitrary.path', _throw_err := false)
    , 'Path-only check on composite type correctly returns false');
