-- admin with system_admin (all API key permissions)
do $$
declare
    __user_id bigint;
begin
    insert into auth.user_info (created_by, updated_by, display_name, code, username, original_username, email, can_login)
    values ('ak_test', 'ak_test', 'AK Test Admin', 'ak_test_admin', 'ak_test_admin@test.com', 'ak_test_admin@test.com', 'ak_test_admin@test.com', true)
    returning user_id into __user_id;

    perform unsecure.assign_permission_as_system(null::integer, __user_id, 'system_admin');

    perform pg_temp.ctx_set('admin', __user_id);
end $$;
