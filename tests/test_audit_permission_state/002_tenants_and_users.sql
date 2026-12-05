-- ============================================================================
-- nobody holds permissions in a soft-deleted tenant, owners included; restore
-- brings them back (before v2.7 the next check rebuilt full permissions; owners
-- always passed)
-- ============================================================================
do $$
begin
    perform unsecure.soft_delete_tenant('audit04', 1, 'audit04-t4', pg_temp.ctx_int('b_id'));
    perform pg_temp.assert_eq(pg_temp.can_all(), 'group false, direct false, mapped false, owner false'
        , 'soft-deleted tenant denies every path');

    perform unsecure.restore_tenant('audit04', 1, 'audit04-t4', pg_temp.ctx_int('b_id'));
    perform pg_temp.expect_eq(pg_temp.can_all(), 'group true, direct true, mapped true, owner true'
        , 'all denied while soft-deleted (owner too), all restored');
end $$;

-- ============================================================================
-- a disabled or locked user is denied even with a warm cache, and the silent
-- check returns false instead of raising
-- ============================================================================
do $$
begin
    perform pg_temp.assert_true(pg_temp.can('u_direct'), 'precondition: direct user granted (warms the cache)');

    -- direct update: no auth.disable_user, so nothing but the state check protects
    update auth.user_info set is_active = false where user_id = pg_temp.ctx_bigint('u_direct');
    perform pg_temp.assert_false(pg_temp.can('u_direct'), 'disabled user still has the permission');
    perform pg_temp.assert_raises(pg_temp.fill('select auth.has_permission({u_direct}, ''audit04'', ''{perm}'', {b_id})')
        , '33003', 'throwing check for a disabled user');

    update auth.user_info set is_active = true, is_locked = true where user_id = pg_temp.ctx_bigint('u_direct');
    perform pg_temp.assert_false(pg_temp.can('u_direct'), 'locked user still has the permission');
    update auth.user_info set is_locked = false where user_id = pg_temp.ctx_bigint('u_direct');

    perform pg_temp.expect_false(auth.has_permission(-42, 'audit04', 'audit04_perm', 1, false)
        , 'disabled and locked denied with a warm cache, silent check returns false, unknown user false');
end $$;

-- ============================================================================
-- a disabled or locked tenant owner no longer passes the owner shortcut
-- ============================================================================
do $$
begin
    update auth.user_info set is_active = false where user_id = pg_temp.ctx_bigint('owner_b');
    perform pg_temp.assert_false(pg_temp.can('owner_b'), 'disabled owner passes');
    update auth.user_info set is_active = true, is_locked = true where user_id = pg_temp.ctx_bigint('owner_b');
    perform pg_temp.assert_false(pg_temp.can('owner_b'), 'locked owner passes');
    update auth.user_info set is_locked = false where user_id = pg_temp.ctx_bigint('owner_b');
    perform pg_temp.expect_true(pg_temp.can('owner_b'), 'disabled and locked owners denied, active owner passes');
end $$;
