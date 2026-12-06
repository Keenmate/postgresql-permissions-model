-- ============================================================================
-- get_resource_access_flags returns direct grants
-- ============================================================================
select from auth.assign_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-corr-flags-1a', 'document', '{"id": 2001}'::jsonb
    , _target_user_id := pg_temp.ctx_bigint('user_2'), _access_flags := array ['read', 'write']);

select pg_temp.expect_eq(
    (select array_agg(__access_flag order by __access_flag)
     from auth.get_resource_access_flags(pg_temp.ctx_bigint('user_2'), 'test-corr-flags-1b', 'document', '{"id": 2001}'::jsonb))
    , array ['read', 'write'], 'Effective flags: {read,write}');

-- ============================================================================
-- get_resource_access_flags excludes denied flags
-- (group: read+write+delete on document 2002, user_2 denied write)
-- ============================================================================
do $$
begin
    perform auth.assign_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-corr-flags-2a', 'document', '{"id": 2002}'::jsonb
        , _user_group_id := pg_temp.ctx_int('group_1'), _access_flags := array ['read', 'write', 'delete']);

    perform auth.deny_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-corr-flags-2b', 'document', '{"id": 2002}'::jsonb
        , pg_temp.ctx_bigint('user_2'), _access_flags := array ['write']);
end $$;

select pg_temp.expect_eq(
    (select array_agg(__access_flag order by __access_flag)
     from auth.get_resource_access_flags(pg_temp.ctx_bigint('user_2'), 'test-corr-flags-2c', 'document', '{"id": 2002}'::jsonb))
    , array ['delete', 'read'], 'Denied flag excluded, effective: {delete,read}');

-- ============================================================================
-- get_resource_access_flags returns source attribution
-- (direct read + group write on document 2003)
-- ============================================================================
do $$
begin
    perform auth.assign_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-corr-flags-3a', 'document', '{"id": 2003}'::jsonb
        , _target_user_id := pg_temp.ctx_bigint('user_2'), _access_flags := array ['read']);

    perform auth.assign_resource_access('test', pg_temp.ctx_bigint('user_1'), 'test-corr-flags-3b', 'document', '{"id": 2003}'::jsonb
        , _user_group_id := pg_temp.ctx_int('group_1'), _access_flags := array ['write']);
end $$;

select pg_temp.expect_eq(
    jsonb_build_object(
        'direct', (select count(*) from auth.get_resource_access_flags(pg_temp.ctx_bigint('user_2'), 'test-corr-flags-3c', 'document', '{"id": 2003}'::jsonb)
                   where __source = 'direct'),
        'group', (select count(*) from auth.get_resource_access_flags(pg_temp.ctx_bigint('user_2'), 'test-corr-flags-3d', 'document', '{"id": 2003}'::jsonb)
                  where __source = 'RA Test Group Editors'))
    , '{"direct": 1, "group": 1}'::jsonb, 'Source attribution correct');

-- ============================================================================
-- get_resource_grants lists all grants and denies
-- (document 2002: group grants read, write, delete + user deny write)
-- ============================================================================
select pg_temp.expect_eq(
    jsonb_build_object(
        'total', (select count(*) from auth.get_resource_grants(pg_temp.ctx_bigint('user_1'), 'test-corr-grants-4a', 'document', '{"id": 2002}'::jsonb)),
        'denies', (select count(*) from auth.get_resource_grants(pg_temp.ctx_bigint('user_1'), 'test-corr-grants-4b', 'document', '{"id": 2002}'::jsonb)
                   where __is_deny = true))
    , '{"total": 4, "denies": 1}'::jsonb, 'Total grants=4, denies=1');

-- ============================================================================
-- get_resource_grants includes display names
-- ============================================================================
select pg_temp.expect_eq(
    jsonb_build_object(
        'user_name', exists(select from auth.get_resource_grants(pg_temp.ctx_bigint('user_1'), 'test-corr-grants-5a', 'document', '{"id": 2002}'::jsonb)
                            where __user_display_name is not null),
        'group_name', exists(select from auth.get_resource_grants(pg_temp.ctx_bigint('user_1'), 'test-corr-grants-5b', 'document', '{"id": 2002}'::jsonb)
                             where __group_title is not null))
    , '{"user_name": true, "group_name": true}'::jsonb, 'Display names present for both users and groups');
