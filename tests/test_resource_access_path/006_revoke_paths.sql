-- ============================================================================
-- 006: Revoke specific path + revoke-all cascade
-- ============================================================================
-- grants at three paths
select
from unnest(array ['revoke_test.a', 'revoke_test.a.child', 'revoke_test.b']) p
   , lateral auth.assign_resource_access(_created_by := 'test', _user_id := pg_temp.ctx_bigint('actor'), _correlation_id := null
    , _resource_type := 'fsitem', _target_user_id := pg_temp.ctx_bigint('user2'), _access_flags := array ['read']
    , _resource_path := p);

-- revoke specific path (not descendants)
select pg_temp.expect_eq(auth.revoke_resource_access(_deleted_by := 'test', _user_id := pg_temp.ctx_bigint('actor'), _correlation_id := null
    , _resource_type := 'fsitem', _target_user_id := pg_temp.ctx_bigint('user2'), _access_flags := array ['read']
    , _resource_path := 'revoke_test.a')
    , 1::bigint, 'revoke_resource_access removed exactly 1 row');

-- 'revoke_test.a.child' still exists (not touched by the specific revoke)
select pg_temp.expect_eq(
    (select count(*) from auth.resource_access
     where user_id = pg_temp.ctx_bigint('user2') and resource_path = 'revoke_test.a.child'::ext.ltree)
    , 1::bigint, 'Specific revoke did not cascade to descendants');

-- a caller without resources.revoke_access is refused (user2 holds no permission)
select pg_temp.expect_raises('select auth.revoke_all_resource_access(_deleted_by := ''test'', _user_id := {user2}
    , _correlation_id := null, _resource_type := ''fsitem'', _resource_path := ''revoke_test'')'
    , '32001', 'a user without resources.revoke_access cannot revoke a path');

-- revoke_all_resource_access with path cascades (uses <@)
--   (revoke_test.a.child and revoke_test.b are left)
select pg_temp.expect_eq(auth.revoke_all_resource_access(_deleted_by := 'test', _user_id := pg_temp.ctx_bigint('actor')
    , _correlation_id := null, _resource_type := 'fsitem', _resource_path := 'revoke_test')
    , 2::bigint, 'revoke_all_resource_access cascades path (removed exactly 2 rows)');

-- no rows remain for revoke_test.*
select pg_temp.expect_eq((select count(*) from auth.resource_access where resource_path <@ 'revoke_test'::ext.ltree)
    , 0::bigint, 'All revoke_test.* rows removed');
