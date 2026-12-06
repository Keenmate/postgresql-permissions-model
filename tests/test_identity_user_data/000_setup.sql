-- ============================================================================
-- SETUP
--   iud_prov : test provider
--   admin    : full_admin perm set, NOT user 1 (user 1 bypasses every check)
--
-- context keys: admin
-- ============================================================================
do $$
declare
    __admin_id bigint;
begin
    insert into auth.provider (created_by, updated_by, code, is_active, allows_group_mapping)
    values ('iud_test', 'iud_test', 'iud_prov', true, false);

    insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name, email, can_login)
    values ('iud_test', 'iud_test', 'normal', 'iud_admin', 'iud_admin', 'IUD Admin', 'iud_admin@test.com', true)
    returning user_id into __admin_id;

    perform unsecure.assign_permission_as_system(null::integer, __admin_id, 'full_admin');

    perform pg_temp.ctx_set('admin', __admin_id);
end $$;
