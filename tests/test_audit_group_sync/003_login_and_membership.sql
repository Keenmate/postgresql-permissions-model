-- ============================================================================
-- Login never adds or removes members of synced groups; picker members are
-- not tenant members; users created by the sync claim their account
-- ============================================================================

-- state from 002: ABC Azure users = alice; product owners = (none). Restage petr as owner.
do $$
begin
    perform pg_temp.gs_stage('o3', array['petr']);
    perform auth.process_external_group_member_sync('gs', 6, 'gs');
end $$;

-- alice (created by the sync) logs in for the first time, token without the abc group
select pg_temp.expect_eq(pg_temp.gs_login('alice', array[]::text[]), 'user_logged_in', 'alice claims the user the sync created');
select pg_temp.expect_eq(pg_temp.gs_members('g'), 'alice', 'login without the group keeps alice''s synced membership');

-- carol is in Azure ABC per her token but not synced yet
do $$
begin
    perform pg_temp.gs_login('carol', array['abc']);
end $$;

select pg_temp.expect_eq(pg_temp.gs_members('g'), 'alice', 'login with the group does not add carol to a synced group');

-- tenant membership: alice through a granting group; petr is only on a picker list
select pg_temp.expect_eq(pg_temp.gs_tenant_members(), 'alice', 'ABC members: alice only (picker list grants nothing)');
select pg_temp.expect_eq(pg_temp.gs_members('po'), 'petr', 'petr is still a candidate owner');
