-- ============================================================================
-- Regular user (tenant 2) trying cross-tenant access gets error 34002
-- Any _target_tenant_id from a non-admin tenant must be rejected
-- ============================================================================

select pg_temp.expect_raises('select * from auth.search_users({user2}, ''test_ct'', _tenant_id := {tenant2}, _target_tenant_id := {tenant3})'
    , '34002', 'search_users raised error 34002 as expected');

select pg_temp.expect_raises('select * from auth.search_user_groups({user2}, ''test_ct'', _tenant_id := {tenant2}, _target_tenant_id := {tenant3})'
    , '34002', 'search_user_groups raised error 34002 as expected');

select pg_temp.expect_raises('select * from auth.search_tenants({user2}, ''test_ct'', _tenant_id := {tenant2}, _target_tenant_id := {tenant3})'
    , '34002', 'search_tenants raised error 34002 as expected');

select pg_temp.expect_raises('select * from auth.get_perm_sets(''test_ct'', {user2}, ''test_ct'', _tenant_id := {tenant2}, _target_tenant_id := {tenant3})'
    , '34002', 'get_perm_sets raised error 34002 as expected');

select pg_temp.expect_raises('select * from auth.search_user_group_mappings({user2}, ''test_ct'', _tenant_id := {tenant2}, _target_tenant_id := {tenant3})'
    , '34002', 'search_user_group_mappings raised error 34002 as expected');

-- even targeting own tenant with _target_tenant_id is denied for non-admin
select pg_temp.expect_raises('select * from auth.search_users({user2}, ''test_ct'', _tenant_id := {tenant2}, _target_tenant_id := {tenant2})'
    , '34002', 'even own tenant in _target_tenant_id is denied for non-admin tenant');
