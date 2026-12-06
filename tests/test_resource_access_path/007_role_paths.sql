-- ============================================================================
-- 007: Role assignment on a path cascades via role -> flag mapping
-- ============================================================================
-- fsitem_editor role (read + write) on ancestor path
select from auth.assign_resource_role(_created_by := 'test', _user_id := pg_temp.ctx_bigint('actor'), _correlation_id := null
    , _resource_type := 'fsitem', _target_user_id := pg_temp.ctx_bigint('user2'), _role_codes := array ['fsitem_editor']
    , _resource_path := 'roles_test.root');

-- role-derived read on descendant
select pg_temp.expect_true(auth.has_resource_access(_user_id := pg_temp.ctx_bigint('user2'), _correlation_id := null
    , _resource_type := 'fsitem', _required_flag := 'read', _resource_path := 'roles_test.root.sub.leaf', _throw_err := false)
    , 'Role-derived read cascades to descendant');

-- role-derived write on descendant
select pg_temp.expect_true(auth.has_resource_access(_user_id := pg_temp.ctx_bigint('user2'), _correlation_id := null
    , _resource_type := 'fsitem', _required_flag := 'write', _resource_path := 'roles_test.root.sub.leaf', _throw_err := false)
    , 'Role-derived write cascades');

-- flag not in role -> false
select pg_temp.expect_false(auth.has_resource_access(_user_id := pg_temp.ctx_bigint('user2'), _correlation_id := null
    , _resource_type := 'fsitem', _required_flag := 'delete', _resource_path := 'roles_test.root.sub.leaf', _throw_err := false)
    , 'Flag not in role correctly returns false');

-- revoke the role
select from auth.revoke_resource_role(_deleted_by := 'test', _user_id := pg_temp.ctx_bigint('actor'), _correlation_id := null
    , _resource_type := 'fsitem', _target_user_id := pg_temp.ctx_bigint('user2'), _role_codes := array ['fsitem_editor']
    , _resource_path := 'roles_test.root');

select pg_temp.expect_false(auth.has_resource_access(_user_id := pg_temp.ctx_bigint('user2'), _correlation_id := null
    , _resource_type := 'fsitem', _required_flag := 'read', _resource_path := 'roles_test.root.sub.leaf', _throw_err := false)
    , 'Role revocation removes access');
