-- ============================================================================
-- The full sync runs, adds and removes; removal keeps the user
-- ============================================================================

-- staged in 001: abc = alice, bob; product owners: o1 = petr, olga; o2 = petr; o3 = (empty)
do $$
begin
    perform pg_temp.gs_stage('o1', array['petr', 'olga']);
    perform pg_temp.gs_stage('o2', array['petr']);
    perform auth.process_external_group_member_sync('gs', 6, 'gs');
end $$;

select pg_temp.expect_eq(pg_temp.gs_members('g'), 'alice,bob', 'full sync as svc_group_syncer adds ABC Azure users');
select pg_temp.expect_eq(pg_temp.gs_members('po'), 'olga,petr', 'product owners = union of O1, O2, O3');
select pg_temp.expect_eq((select count(*) from auth.user_info
                          where username in ('alice@gs.com', 'bob@gs.com', 'petr@gs.com', 'olga@gs.com'))
    , 4::bigint, 'users created by the sync');

-- bob leaves Azure ABC
do $$
begin
    perform pg_temp.gs_stage('abc', array['alice']);
    perform auth.process_external_group_member_sync('gs', 6, 'gs');
end $$;

select pg_temp.expect_eq(pg_temp.gs_members('g'), 'alice', 'bob removed from ABC Azure users');
select pg_temp.expect_eq((select count(*) from auth.user_info where username = 'bob@gs.com'), 1::bigint, 'bob''s user row stays');

-- petr leaves O1 but is still in O2: still a candidate; olga leaves O1: gone
do $$
begin
    perform pg_temp.gs_stage('o1', array[]::text[]);
    perform auth.process_external_group_member_sync('gs', 6, 'gs');
end $$;

select pg_temp.expect_eq(pg_temp.gs_members('po'), 'petr', 'petr still a candidate through O2, olga removed');

do $$
begin
    perform pg_temp.gs_stage('o2', array[]::text[]);
    perform auth.process_external_group_member_sync_by_mapping('gs', 6, 'gs', pg_temp.ctx_int('m_o2'));
end $$;

select pg_temp.expect_eq(pg_temp.gs_members('po'), '-', 'per-mapping sync removes too');

-- a group that is not synced cannot be synced
do $$
declare
    __plain int;
    __m     int;
begin
    insert into auth.user_group (created_by, updated_by, tenant_id, title, code, is_assignable, is_active, is_external, is_system)
    values ('gs', 'gs', pg_temp.ctx_int('abc'), 'GS Plain', 'gs_plain', true, true, true, false)
    returning user_group_id into __plain;
    insert into auth.user_group_mapping (created_by, user_group_id, provider_code, mapped_object_id)
    values ('gs', __plain, 'gs_aad', 'plain')
    returning user_group_mapping_id into __m;
    perform pg_temp.ctx_set('m_plain', __m);
end $$;

select pg_temp.expect_raises('select auth.process_external_group_member_sync_by_mapping(''gs'', 6, ''gs'', {m_plain})'
    , '33025', 'sync of a group that is not synced rejected (33025)');
