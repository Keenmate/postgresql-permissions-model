-- ============================================================================
-- 004: Tenant isolation - path grants are scoped per tenant
-- ============================================================================
select from auth.assign_resource_access(_created_by := 'test', _user_id := pg_temp.ctx_bigint('actor'), _correlation_id := null
    , _resource_type := 'fsitem', _target_user_id := pg_temp.ctx_bigint('user2'), _access_flags := array ['read']
    , _tenant_id := 1, _resource_path := 'shared.tenant1_only');

-- grant visible in tenant 1
select pg_temp.expect_true(auth.has_resource_access(_user_id := pg_temp.ctx_bigint('user2'), _correlation_id := null
    , _resource_type := 'fsitem', _required_flag := 'read', _tenant_id := 1, _resource_path := 'shared.tenant1_only.file_txt'
    , _throw_err := false)
    , 'Grant visible in tenant 1');

-- user2 also holds a path grant in tenant 2, so a false there comes from the
-- tenant scoping of the path, not from user2 having nothing in tenant 2
do $$
begin
    perform pg_temp.new_perm_set('t2_granter', pg_temp.ctx_int('tenant2'), array['resources.grant_access']);
    perform pg_temp.grant_user(pg_temp.ctx_bigint('actor'), pg_temp.ctx_int('tenant2'), 't2_granter');
    perform auth.assign_resource_access(_created_by := 'test', _user_id := pg_temp.ctx_bigint('actor'), _correlation_id := null
        , _resource_type := 'fsitem', _target_user_id := pg_temp.ctx_bigint('user2'), _access_flags := array ['read']
        , _tenant_id := pg_temp.ctx_int('tenant2'), _resource_path := 'shared.tenant2_only');
end $$;

select pg_temp.expect_true(auth.has_resource_access(_user_id := pg_temp.ctx_bigint('user2'), _correlation_id := null
    , _resource_type := 'fsitem', _required_flag := 'read', _tenant_id := pg_temp.ctx_int('tenant2')
    , _resource_path := 'shared.tenant2_only.file_txt', _throw_err := false)
    , 'Tenant 2 grant visible in tenant 2');

-- grant not visible in tenant 2 (no bleed-through)
select pg_temp.expect_false(auth.has_resource_access(_user_id := pg_temp.ctx_bigint('user2'), _correlation_id := null
    , _resource_type := 'fsitem', _required_flag := 'read', _tenant_id := pg_temp.ctx_int('tenant2')
    , _resource_path := 'shared.tenant1_only.file_txt', _throw_err := false)
    , 'Tenant 2 does not see tenant 1 grants');
