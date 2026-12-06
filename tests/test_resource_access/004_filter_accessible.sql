-- candidates for every filter below: documents 1001-1005

-- ============================================================================
-- Filter accessible resources with mixed grants (read on 1001-1003)
-- ============================================================================
select
from (values ('a', '{"id": 1001}'::jsonb), ('b', '{"id": 1002}'::jsonb), ('c', '{"id": 1003}'::jsonb)) v(c, d)
   , lateral auth.assign_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-corr-filter-1' || v.c, 'document', v.d
        , _target_user_id := pg_temp.ctx_bigint('user_2'), _access_flags := array ['read']);

select pg_temp.expect_eq(
    (select array_agg(__resource_id order by (__resource_id ->> 'id')::int)
     from auth.filter_accessible_resources(pg_temp.ctx_bigint('user_2'), 'test-corr-filter-1d', 'document'
         , array ['{"id": 1001}'::jsonb, '{"id": 1002}'::jsonb, '{"id": 1003}'::jsonb, '{"id": 1004}'::jsonb, '{"id": 1005}'::jsonb]
         , 'read'))
    , array ['{"id": 1001}'::jsonb, '{"id": 1002}'::jsonb, '{"id": 1003}'::jsonb], 'Filtered to accessible resources');

-- ============================================================================
-- Filter with deny excludes denied resources (deny read on 1002)
-- ============================================================================
select from auth.deny_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-corr-filter-2a', 'document', '{"id": 1002}'::jsonb
    , pg_temp.ctx_bigint('user_2'), _access_flags := array ['read']);

select pg_temp.expect_eq(
    (select array_agg(__resource_id order by (__resource_id ->> 'id')::int)
     from auth.filter_accessible_resources(pg_temp.ctx_bigint('user_2'), 'test-corr-filter-2b', 'document'
         , array ['{"id": 1001}'::jsonb, '{"id": 1002}'::jsonb, '{"id": 1003}'::jsonb, '{"id": 1004}'::jsonb, '{"id": 1005}'::jsonb]
         , 'read'))
    , array ['{"id": 1001}'::jsonb, '{"id": 1003}'::jsonb], 'Denied resource excluded from filter');

-- ============================================================================
-- Filter includes resources from group grants (read on 1004 to editors)
-- ============================================================================
select from auth.assign_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-corr-filter-3a', 'document', '{"id": 1004}'::jsonb
    , _user_group_id := pg_temp.ctx_int('group_1'), _access_flags := array ['read']);

select pg_temp.expect_eq(
    (select array_agg(__resource_id order by (__resource_id ->> 'id')::int)
     from auth.filter_accessible_resources(pg_temp.ctx_bigint('user_2'), 'test-corr-filter-3b', 'document'
         , array ['{"id": 1001}'::jsonb, '{"id": 1002}'::jsonb, '{"id": 1003}'::jsonb, '{"id": 1004}'::jsonb, '{"id": 1005}'::jsonb]
         , 'read'))
    , array ['{"id": 1001}'::jsonb, '{"id": 1003}'::jsonb, '{"id": 1004}'::jsonb], 'Group grant included in filter');

-- ============================================================================
-- System user sees all resources in filter
--   user 1 on purpose: this case tests the user-1 shortcut
-- ============================================================================
select pg_temp.expect_eq(
    (select array_agg(__resource_id order by (__resource_id ->> 'id')::int)
     from auth.filter_accessible_resources(1, 'test-corr-filter-4', 'document'
         , array ['{"id": 1001}'::jsonb, '{"id": 1002}'::jsonb, '{"id": 1003}'::jsonb, '{"id": 1004}'::jsonb, '{"id": 1005}'::jsonb]
         , 'read'))
    , array ['{"id": 1001}'::jsonb, '{"id": 1002}'::jsonb, '{"id": 1003}'::jsonb, '{"id": 1004}'::jsonb, '{"id": 1005}'::jsonb]
    , 'System user sees all resources');
