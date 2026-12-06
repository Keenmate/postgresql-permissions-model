-- ============================================================================
-- setup: target user for group membership, a test permission and a provider
-- with group mapping; every call in this suite runs as system user 1
-- ============================================================================
do $$
declare
    __target_id bigint;
begin
    insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name, email)
    values ('grp_crud_test', 'grp_crud_test', 'normal', 'grp_crud_target', 'grp_crud_target', 'Group CRUD Target', 'grp_crud_target@test.com')
    on conflict (username) do update set display_name = 'Group CRUD Target'
    returning user_id into __target_id;

    insert into auth.permission (created_by, updated_by, code, full_code, node_path, is_assignable)
    values ('grp_crud_test', 'grp_crud_test', 'grp_crud_test_perm', 'grp_crud_test_perm'::ltree, '998'::ltree, true)
    on conflict do nothing;

    insert into auth.provider (created_by, updated_by, code, is_active, allows_group_mapping)
    values ('grp_crud_test', 'grp_crud_test', 'grp_crud_prov', true, true)
    on conflict do nothing;

    perform pg_temp.ctx_set('target_id', __target_id);
end $$;
