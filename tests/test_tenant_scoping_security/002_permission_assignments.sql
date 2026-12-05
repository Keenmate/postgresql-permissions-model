-- ============================================================================
-- assign_permission refuses a group from another tenant (33011)
-- ============================================================================
select pg_temp.expect_raises('select * from auth.assign_permission(''tss_test'', {admin}, ''tss-3'', {group_b}, null, ''tenant_member'', null, 1)'
    , '33011', 'foreign-tenant group rejected with 33011');

-- ============================================================================
-- unassign_permission refuses an assignment of another tenant (32009)
-- ============================================================================
do $$
begin
    perform pg_temp.assert_raises(pg_temp.fill('select * from auth.unassign_permission(''tss_test'', {admin}, ''tss-4'', {assignment_b}, 1)')
        , '32009', 'foreign-tenant assignment rejected with 32009');
    perform pg_temp.expect_true(exists(select from auth.permission_assignment where assignment_id = pg_temp.ctx_bigint('assignment_b'))
        , 'foreign-tenant assignment rejected with 32009 and kept');
end $$;

-- ============================================================================
-- unassign_permission of an unknown id raises 32009
-- ============================================================================
select pg_temp.expect_raises('select * from auth.unassign_permission(''tss_test'', {admin}, ''tss-5'', -1, 1)'
    , '32009', 'unknown assignment rejected with 32009');

-- ============================================================================
-- Same-tenant assign + unassign still work
-- ============================================================================
do $$
declare
    __assignment_id bigint;
    __deleted_id    bigint;
begin
    select r.__assignment_id
    from auth.assign_permission('tss_test', pg_temp.ctx_bigint('admin'), 'tss-6', pg_temp.ctx_int('group_a'), null, 'tenant_member', null, 1) r
    into __assignment_id;
    perform pg_temp.assert_not_null(__assignment_id, 'assign_permission returned an assignment');

    select r.__assignment_id
    from auth.unassign_permission('tss_test', pg_temp.ctx_bigint('admin'), 'tss-6', __assignment_id, 1) r
    into __deleted_id;

    perform pg_temp.expect_eq(
        jsonb_build_object('deleted_id_matches', __deleted_id = __assignment_id,
                           'still_exists', exists(select from auth.permission_assignment where assignment_id = __assignment_id))
        , '{"deleted_id_matches": true, "still_exists": false}'::jsonb, 'same-tenant assign/unassign work');
end $$;
