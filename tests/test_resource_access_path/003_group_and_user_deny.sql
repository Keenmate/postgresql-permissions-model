-- ============================================================================
-- 003: Group grant via path + user deny overrides group grant
-- ============================================================================
-- group (editors, user2 is a member) grant at ancestor path
select from auth.assign_resource_access(_created_by := 'test', _user_id := pg_temp.ctx_bigint('actor'), _correlation_id := null
    , _resource_type := 'fsitem', _user_group_id := pg_temp.ctx_int('editors'), _access_flags := array ['read']
    , _resource_path := 'shared.projects');

-- group member gets read via group grant on ancestor
select pg_temp.expect_true(auth.has_resource_access(_user_id := pg_temp.ctx_bigint('user2'), _correlation_id := null
    , _resource_type := 'fsitem', _required_flag := 'read', _resource_path := 'shared.projects.alpha.doc_md', _throw_err := false)
    , 'Group member inherits read on descendant via group grant');

-- user-level deny on a subtree
select from auth.deny_resource_access(_created_by := 'test', _user_id := pg_temp.ctx_bigint('actor'), _correlation_id := null
    , _resource_type := 'fsitem', _target_user_id := pg_temp.ctx_bigint('user2'), _access_flags := array ['read']
    , _resource_path := 'shared.projects.alpha');

-- user deny overrides group grant on matching subtree
select pg_temp.expect_false(auth.has_resource_access(_user_id := pg_temp.ctx_bigint('user2'), _correlation_id := null
    , _resource_type := 'fsitem', _required_flag := 'read', _resource_path := 'shared.projects.alpha.doc_md', _throw_err := false)
    , 'User deny beats group grant on subtree');

-- user deny doesn't leak to sibling
select pg_temp.expect_true(auth.has_resource_access(_user_id := pg_temp.ctx_bigint('user2'), _correlation_id := null
    , _resource_type := 'fsitem', _required_flag := 'read', _resource_path := 'shared.projects.beta.doc_md', _throw_err := false)
    , 'Sibling subtree retains group grant (deny scoped)');
