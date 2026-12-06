-- ============================================================================
-- delete_user_info - denials: the permission must be held in tenant 1
-- ============================================================================
select pg_temp.expect_raises('select * from auth.delete_user_info(''pchk_test'', {user2}, ''pchk-corr-009'', {delete_user}, 1, false)'
    , '32001', 'User without permission cannot delete a user');

select pg_temp.expect_raises('select * from auth.delete_user_info(''pchk_test'', {deleter_a}, ''pchk-corr-009'', {delete_user}, {a}, false)'
    , '32001', 'Tenant-A admin holding users.delete_user_info only in A cannot delete a user');

select pg_temp.expect_count('select from auth.user_info where user_id = {delete_user}'
    , 1, 'Denied deletes left the user in place');

-- ============================================================================
-- delete_user_info - delete user without blacklist (tenant-1 deleter)
-- ============================================================================
select pg_temp.expect_eq(
    (select format('%s|%s', d.__user_id = pg_temp.ctx_bigint('delete_user'), d.__username)
     from auth.delete_user_info('pchk_test', pg_temp.ctx_bigint('deleter'), 'pchk-corr-010', pg_temp.ctx_bigint('delete_user'), 1, false) d)
    , 't|fx_delete_user', 'delete_user_info returns the deleted user');

select pg_temp.expect_eq(
    format('exists=%s blacklisted=%s'
        , exists(select from auth.user_info where user_id = pg_temp.ctx_bigint('delete_user'))
        , exists(select from auth.user_blacklist where original_user_id = pg_temp.ctx_bigint('delete_user')))
    , 'exists=f blacklisted=f', 'User deleted, no blacklist');

-- ============================================================================
-- delete_user_info - delete user with blacklist
-- ============================================================================
select pg_temp.expect_eq(
    (select format('%s|%s', d.__user_id = pg_temp.ctx_bigint('delete_bl_user'), d.__username)
     from auth.delete_user_info('pchk_test', pg_temp.ctx_bigint('deleter'), 'pchk-corr-011', pg_temp.ctx_bigint('delete_bl_user'), 1, true) d)
    , 't|fx_delete_bl_user', 'delete_user_info with blacklist returns the deleted user');

select pg_temp.expect_eq(
    format('exists=%s blacklisted=%s'
        , exists(select from auth.user_info where user_id = pg_temp.ctx_bigint('delete_bl_user'))
        , exists(select from auth.user_blacklist
                 where username = 'fx_delete_bl_user' and original_user_id = pg_temp.ctx_bigint('delete_bl_user')))
    , 'exists=f blacklisted=t', 'User deleted with blacklist');

-- ============================================================================
-- delete_user_info - cannot delete the system user (id=1, is_system=true)
-- ============================================================================
select pg_temp.expect_raises('select * from auth.delete_user_info(''pchk_test'', {deleter}, ''pchk-corr-012'', 1, 1, false)'
    , '33002', 'System user deletion blocked');
