-- ============================================================================
-- 010: Bulk filter_accessible_resources with paths
-- ============================================================================
select from auth.assign_resource_access(_created_by := 'test', _user_id := pg_temp.ctx_bigint('actor'), _correlation_id := null
    , _resource_type := 'fsitem', _target_user_id := pg_temp.ctx_bigint('user2'), _access_flags := array ['read']
    , _resource_path := 'bulk_test.allowed');

-- filter a list of candidate paths
select pg_temp.expect_eq(
    (select jsonb_agg(r.__resource_id order by r.__resource_id ->> 'path')
     from auth.filter_accessible_resources(_user_id := pg_temp.ctx_bigint('user2'), _correlation_id := null
        , _resource_type := 'fsitem', _required_flag := 'read'
        , _resource_paths := array ['bulk_test.allowed.a', 'bulk_test.allowed.b.c', 'bulk_test.forbidden.x', 'bulk_test.forbidden.y']) r)
    , '[{"path": "bulk_test.allowed.a"}, {"path": "bulk_test.allowed.b.c"}]'::jsonb
    , 'filter_accessible_resources returns exactly the 2 covered paths');
