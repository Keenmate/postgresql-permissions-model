-- auth.create_service_user_info must pass _email/_display_name to
-- unsecure.create_service_user_info (_username, _display_name, _email) by name;
-- a positional mismatch swaps the two columns.

do $$
declare
    __new_user_id bigint;
begin
    -- acts as the system user (user_id = 1)
    select r.__user_id into __new_user_id
    from auth.create_service_user_info('svc_regr_test', 1, 'svc-regr-corr',
             _username := 'svc_regr_user', _email := 'svc.regr@example.com', _display_name := 'Service Regression') r;

    perform pg_temp.ctx_set('svc_user', __new_user_id);
end $$;

select pg_temp.expect_eq((select email from auth.user_info where user_id = pg_temp.ctx_bigint('svc_user'))
    , 'svc.regr@example.com', 'email stored in email column');

select pg_temp.expect_eq((select display_name from auth.user_info where user_id = pg_temp.ctx_bigint('svc_user'))
    , 'Service Regression', 'display_name stored in display_name column');
