-- ============================================================================
-- SETUP
--   iud_prov : test provider
--   admin    : holds only users.get_user_identity in tenant 1 (NOT user 1, which
--              bypasses every check); ensure_user_from_provider checks no permission
--   nobody   : a user without any permission
--   b        : a second tenant; admin_b holds users.get_user_identity there only
--
-- context keys: admin, nobody, b, admin_b, user1 (001), user2 (001)
-- ============================================================================
insert into auth.provider (created_by, updated_by, code, is_active, allows_group_mapping)
values ('iud_test', 'iud_test', 'iud_prov', true, false);

do $$
declare
    __b integer := pg_temp.new_tenant('b');
begin
    perform pg_temp.new_admin('admin', 1, array['users.get_user_identity']);
    perform pg_temp.new_admin('admin_b', __b, array['users.get_user_identity']);
    perform pg_temp.new_user('nobody');
end $$;
