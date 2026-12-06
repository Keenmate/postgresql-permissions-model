-- callers hold exactly one permission each, in tenant 1 or only in tenant B (D-04/D-20: user data is
-- global, so the permission counts in tenant 1); user_1 / user_2 / nobody hold no permissions
do $$
declare
    __b int := pg_temp.new_tenant('b');
begin
    perform pg_temp.new_admin('writer', 1, array['users.update_user_data']);
    perform pg_temp.new_admin('reader', 1, array['users.get_data']);
    perform pg_temp.new_admin('writer_b', __b, array['users.update_user_data']);
    perform pg_temp.new_admin('reader_b', __b, array['users.get_data']);
    perform pg_temp.new_user('nobody');
    perform pg_temp.new_user('user_1');
    perform pg_temp.new_user('user_2');
end $$;
