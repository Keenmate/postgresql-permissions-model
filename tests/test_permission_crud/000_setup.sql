-- ============================================================================
-- SETUP: target user for permission assignment
--   the tests call as the system user (id 1)
--
-- context keys: target
-- ============================================================================
do $$
declare
    __target_id bigint;
begin
    insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name, email)
    values ('perm_crud_test', 'perm_crud_test', 'normal', 'perm_crud_target', 'perm_crud_target', 'Perm CRUD Target', 'perm_crud_target@test.com')
    on conflict (username) do update set display_name = 'Perm CRUD Target'
    returning user_id into __target_id;

    perform pg_temp.ctx_set('target', __target_id);
end $$;
