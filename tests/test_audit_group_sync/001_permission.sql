-- ============================================================================
-- Sync needs groups.sync_members in tenant 1
-- ============================================================================
do $$
declare
    __nobody bigint;
begin
    perform pg_temp.gs_stage('abc', array['alice', 'bob']);

    insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name, can_login)
    values ('gs', 'gs', 'normal', 'gs_nobody', 'gs_nobody', 'GS Nobody', true)
    returning user_id into __nobody;
    perform pg_temp.ctx_set('nobody', __nobody);
end $$;

select pg_temp.expect_raises('select auth.process_external_group_member_sync_by_mapping(''gs'', {nobody}, ''gs'', {m_abc})'
    , '32001', 'sync by mapping without groups.sync_members rejected (32001)');
select pg_temp.expect_raises('select auth.process_external_group_member_sync(''gs'', {nobody}, ''gs'')'
    , '32001', 'full sync without groups.sync_members rejected (32001)');

select pg_temp.expect_eq(pg_temp.gs_members('g') || '/'
    || (select count(*)::text from auth.user_info where username in ('alice@gs.com', 'bob@gs.com'))
    , '-/0', 'nothing synced, no users created');
