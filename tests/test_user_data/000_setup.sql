-- admin (system_admin perm set), two regular users without permissions
do $$
declare
    __admin_id  bigint;
    __user_id_1 bigint;
    __user_id_2 bigint;
begin
    insert into auth.user_info (created_by, updated_by, display_name, code, username, original_username, email, can_login)
    values ('test', 'test', 'UD Admin', 'ud_admin', 'ud_admin@test.com', 'ud_admin@test.com', 'ud_admin@test.com', true)
    returning user_id into __admin_id;

    insert into auth.user_info (created_by, updated_by, display_name, code, username, original_username, email, can_login)
    values ('test', 'test', 'UD User 1', 'ud_user_1', 'ud_user_1@test.com', 'ud_user_1@test.com', 'ud_user_1@test.com', true)
    returning user_id into __user_id_1;

    insert into auth.user_info (created_by, updated_by, display_name, code, username, original_username, email, can_login)
    values ('test', 'test', 'UD User 2', 'ud_user_2', 'ud_user_2@test.com', 'ud_user_2@test.com', 'ud_user_2@test.com', true)
    returning user_id into __user_id_2;

    perform unsecure.assign_permission_as_system(null::integer, __admin_id, 'system_admin');

    perform pg_temp.ctx_set('admin', __admin_id);
    perform pg_temp.ctx_set('user_1', __user_id_1);
    perform pg_temp.ctx_set('user_2', __user_id_2);
end $$;
