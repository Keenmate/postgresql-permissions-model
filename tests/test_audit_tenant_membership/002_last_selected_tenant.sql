-- ============================================================================
-- update_user_last_selected_tenant checks the TARGET user's membership.
-- ============================================================================
select pg_temp.expect_ok('select auth.update_user_last_selected_tenant(''d03'', {direct}, ''d03'', {direct}, ''{t_uuid}'')'
    , 'a member without groups selects T for themselves');
select pg_temp.expect_ok('select auth.update_user_last_selected_tenant(''d03'', {sysadmin}, ''d03'', {member}, ''{t_uuid}'', 1)'
    , 'sysadmin (not in T) sets T for a member of T');
select pg_temp.expect_raises('select auth.update_user_last_selected_tenant(''d03'', {sysadmin}, ''d03'', {outsider}, ''{t_uuid}'', 1)'
    , '34001', 'T rejected for a user who is not in T');
