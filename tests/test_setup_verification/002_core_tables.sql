-- ============================================================================
-- core tables exist (got = the missing ones)
-- ============================================================================
select pg_temp.expect_eq(
    (select string_agg(t, ', ')
     from unnest(array [
         'user_info', 'user_identity', 'user_data', 'user_group', 'user_group_member',
         'user_group_mapping', 'user_event', 'user_permission_cache',
         'tenant', 'user_tenant_preference',
         'permission', 'perm_set', 'perm_set_perm', 'permission_assignment',
         'provider', 'token', 'api_key', 'owner',
         'user_mfa', 'mfa_policy'
         ]) as t
     where not exists(select
                      from information_schema.tables tbl
                      where tbl.table_schema = 'auth'
                        and tbl.table_name = t))
    , null::text, 'All auth tables exist');

select pg_temp.expect_eq(
    (select string_agg(t, ', ')
     from unnest(array ['event_category', 'event_code', 'sys_param', 'mfa_type']) as t
     where not exists(select
                      from information_schema.tables tbl
                      where tbl.table_schema = 'const'
                        and tbl.table_name = t))
    , null::text, 'All const tables exist');
