-- ============================================================================
-- nobody holds permissions in a soft-deleted tenant, owners included; restore
-- brings them back (before v2.7 the next check rebuilt full permissions; owners
-- always passed)
-- ============================================================================
select unsecure.soft_delete_tenant('audit04', 1, 'audit04-t4', pg_temp.ctx_int('b_id'));

select pg_temp.expect_eq(pg_temp.can_all(), 'group false, direct false, mapped false, owner false'
    , 'soft-deleted tenant denies every path, owner too');

select unsecure.restore_tenant('audit04', 1, 'audit04-t4', pg_temp.ctx_int('b_id'));

select pg_temp.expect_eq(pg_temp.can_all(), 'group true, direct true, mapped true, owner true'
    , 'restored tenant grants every path again');

-- ============================================================================
-- a disabled or locked user is denied even with a warm cache, and the silent
-- check returns false instead of raising
-- ============================================================================
select pg_temp.expect_true(pg_temp.can('u_direct'), 'direct user granted (warms the cache)');

-- direct update: no auth.disable_user, so nothing but the state check protects
update auth.user_info set is_active = false where user_id = pg_temp.ctx_bigint('u_direct');

select pg_temp.expect_false(pg_temp.can('u_direct'), 'disabled user has no permission despite the warm cache');

select pg_temp.expect_raises('select auth.has_permission({u_direct}, ''audit04'', ''{perm}'', {b_id})'
    , '33003', 'throwing check for a disabled user');

update auth.user_info set is_active = true, is_locked = true where user_id = pg_temp.ctx_bigint('u_direct');

select pg_temp.expect_false(pg_temp.can('u_direct'), 'locked user has no permission despite the warm cache');

update auth.user_info set is_locked = false where user_id = pg_temp.ctx_bigint('u_direct');

select pg_temp.expect_true(pg_temp.can('u_direct'), 'unlocked user is granted again');

-- an id no user has, checked in tenant B on the suite's permission
select pg_temp.expect_false(
    auth.has_permission((select max(user_id) + 1 from auth.user_info), 'audit04', pg_temp.ctx_get('perm')
        , pg_temp.ctx_int('b_id'), false)
    , 'unknown user in tenant B: silent check returns false');

-- ============================================================================
-- a disabled or locked tenant owner no longer passes the owner shortcut
-- ============================================================================
update auth.user_info set is_active = false where user_id = pg_temp.ctx_bigint('owner_b');

select pg_temp.expect_false(pg_temp.can('owner_b'), 'disabled owner is denied');

update auth.user_info set is_active = true, is_locked = true where user_id = pg_temp.ctx_bigint('owner_b');

select pg_temp.expect_false(pg_temp.can('owner_b'), 'locked owner is denied');

update auth.user_info set is_locked = false where user_id = pg_temp.ctx_bigint('owner_b');

select pg_temp.expect_true(pg_temp.can('owner_b'), 'active owner passes again');
