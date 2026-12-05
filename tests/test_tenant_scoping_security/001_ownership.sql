-- ============================================================================
-- Owning one group does not make a user a tenant-wide owner
-- ============================================================================
select pg_temp.expect_eq(
    jsonb_build_object(
        'group', auth.is_owner(pg_temp.ctx_bigint('plain'), 'tss-1', pg_temp.ctx_int('group_a'), 1),
        'tenant', auth.is_owner(pg_temp.ctx_bigint('plain'), 'tss-1', null, 1))
    , '{"group": true, "tenant": false}'::jsonb, 'group owner is owner of the group only');

-- ============================================================================
-- A group-only owner does not pass unrelated permission checks
-- ============================================================================
select pg_temp.expect_false(
    auth.has_permission(pg_temp.ctx_bigint('plain'), 'tss-2', 'tenants.create_tenant', 1, _throw_err := false)
    , 'has_permission is false for a group-only owner');
