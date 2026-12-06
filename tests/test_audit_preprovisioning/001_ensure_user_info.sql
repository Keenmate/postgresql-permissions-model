-- ============================================================================
-- ensure_user_info is a service-account operation: users.register_user in tenant 1
-- ============================================================================
do $$
declare
    __nobody bigint;
begin
    insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name, can_login)
    values ('p18', 'p18', 'normal', 'p18_nobody', 'p18_nobody', 'P18 Nobody', true)
    returning user_id into __nobody;
    perform pg_temp.ctx_set('nobody', __nobody);
    perform pg_temp.new_admin('abc_registrator', pg_temp.ctx_int('abc'), array['users.register_user']);
end $$;

-- zed does not exist yet: the refusals below are about the permission, not an existing user,
-- and the svc_registrator call at the end creates it
select pg_temp.expect_count('select from auth.user_info where username = ''zed@p18.com'''
    , 0, 'zed@p18.com does not exist before the calls');

select pg_temp.expect_raises('select auth.ensure_user_info(''p18'', {nobody}, ''p18'', ''zed@p18.com'', ''Zed'')'
    , '32001', 'ensure_user_info without users.register_user is rejected (32001)');

select pg_temp.expect_raises('select auth.ensure_user_info(''p18'', {abc_registrator}, ''p18'', ''zed@p18.com'', ''Zed'')'
    , '32001', 'users.register_user held in tenant ABC only is not enough (tenant 1 needed, 32001)');

select pg_temp.expect_eq((select u.__username from auth.ensure_user_info('p18', 2, 'p18', 'zed@p18.com', 'Zed') u)
    , 'zed@p18.com', 'svc_registrator pre-provisions a user');
