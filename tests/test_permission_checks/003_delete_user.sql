-- ============================================================================
-- delete_user_info — delete user without blacklist (as system user 1)
-- ============================================================================
do $$
declare
    __username text;
begin
    select d.__username into __username
    from auth.delete_user_info('pchk_test', 1, 'pchk-corr-010', pg_temp.ctx_bigint('delete_user'), 1, false) d;

    perform pg_temp.expect_eq(
        format('%s exists=%s', __username
            , exists(select 1 from auth.user_info where user_id = pg_temp.ctx_bigint('delete_user')))
        , 'pchk_del_user exists=f', 'User deleted, no blacklist');
end $$;

-- ============================================================================
-- delete_user_info — delete user with blacklist (as system user 1)
-- ============================================================================
do $$
declare
    __username text;
begin
    select d.__username into __username
    from auth.delete_user_info('pchk_test', 1, 'pchk-corr-011', pg_temp.ctx_bigint('delete_bl_user'), 1, true) d;

    perform pg_temp.expect_eq(
        format('%s exists=%s blacklisted=%s', __username
            , exists(select 1 from auth.user_info where user_id = pg_temp.ctx_bigint('delete_bl_user'))
            , exists(select 1 from auth.user_blacklist
                     where username = 'pchk_del_bl_user' and original_user_id = pg_temp.ctx_bigint('delete_bl_user')))
        , 'pchk_del_bl_user exists=f blacklisted=t', 'User deleted with blacklist');
end $$;

-- ============================================================================
-- delete_user_info — cannot delete system user (id=1, is_system=true)
-- ============================================================================
select pg_temp.expect_raises('select * from auth.delete_user_info(''pchk_test'', 1, ''pchk-corr-012'', 1, 1, false)'
    , '33002', 'System user deletion blocked');
