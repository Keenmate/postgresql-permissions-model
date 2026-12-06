-- admin with system_admin (all token permissions), target user the tokens are created for
do $$
declare
    __admin_id  bigint;
    __target_id bigint;
begin
    insert into auth.user_info (created_by, updated_by, display_name, code, username, original_username, email, can_login)
    values ('tok_test', 'tok_test', 'Token Admin', 'tok_test_admin', 'tok_test_admin', 'tok_test_admin', 'tok_test_admin@test.com', true)
    returning user_id into __admin_id;

    perform unsecure.assign_permission_as_system(null::integer, __admin_id, 'system_admin');

    insert into auth.user_info (created_by, updated_by, display_name, code, username, original_username, email, can_login)
    values ('tok_test', 'tok_test', 'Token Target', 'tok_test_target', 'tok_test_target', 'tok_test_target', 'tok_test_target@test.com', true)
    returning user_id into __target_id;

    perform pg_temp.ctx_set('admin', __admin_id);
    perform pg_temp.ctx_set('target', __target_id);
end $$;
