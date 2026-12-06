-- ============================================================================
-- SETUP: callers, users, groups, a second tenant, resource types
--   user_1     - acting user: resources.grant_access / deny_access / revoke_access
--                / get_grants in tenant 1, nothing else (not user 1)
--   type_admin - resources.create_resource_type in tenant 1 (global type and flag setup, 011)
--   granter    - resources.grant_access only, in tenant 1 (012)
--   admin_b    - every resources.* permission, but only in tenant_2 (012)
--   user_2 is in the editors group (group_1), user_3 in the viewers group (group_2);
--   neither holds a permission, so they are also the "caller without the permission"
-- user 1 itself is called only where a case tests the user-1 shortcut
--
-- context keys: user_1, type_admin, granter, admin_b, user_2, user_3, group_1, group_2, tenant_2
-- ============================================================================
do $$
declare
    __tenant_2 integer := pg_temp.new_tenant('tenant_2');
    __user_2   bigint  := pg_temp.new_user('user_2');
    __user_3   bigint  := pg_temp.new_user('user_3');
    __group_1  integer := pg_temp.new_group('group_1', 1);
    __group_2  integer := pg_temp.new_group('group_2', 1);
begin
    perform pg_temp.new_admin('user_1', 1
        , array ['resources.grant_access', 'resources.deny_access', 'resources.revoke_access', 'resources.get_grants']);
    perform pg_temp.new_admin('type_admin', 1, array ['resources.create_resource_type']);
    perform pg_temp.new_admin('granter', 1, array ['resources.grant_access']);
    perform pg_temp.new_admin('admin_b', __tenant_2
        , array ['resources.grant_access', 'resources.deny_access', 'resources.revoke_access', 'resources.get_grants'
               , 'resources.create_resource_type']);

    perform pg_temp.add_member(__group_1, __user_2, 1);
    perform pg_temp.add_member(__group_2, __user_3, 1);

    -- resource types; key_schema defines the expected jsonb structure for resource_id
    insert into const.resource_type (code, source, path, key_schema)
    values ('document', 'test', 'document'::ext.ltree, '{"id": "bigint"}'::jsonb);

    insert into const.resource_type (code, source, path, key_schema)
    values ('folder', 'test', 'folder'::ext.ltree, '{"id": "bigint"}'::jsonb);

    -- 'document' allows: read, write, delete, share, export
    insert into const.resource_type_flag (resource_type_code, access_flag_code)
    values ('document', 'read'), ('document', 'write'), ('document', 'delete'), ('document', 'share'), ('document', 'export');

    -- 'folder' allows: read, write, delete, share
    insert into const.resource_type_flag (resource_type_code, access_flag_code)
    values ('folder', 'read'), ('folder', 'write'), ('folder', 'delete'), ('folder', 'share');

    perform unsecure.ensure_resource_access_partition('document');
    perform unsecure.ensure_resource_access_partition('folder');
end $$;
