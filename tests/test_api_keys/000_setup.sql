-- ============================================================================
-- SETUP: keys live in tenant a; nobody here is user 1.
--
-- context keys:
--   a, b      tenants
--   admin     tenant a: api_keys.create_api_key, update_api_key, update_api_secret, delete_api_key,
--             update_permissions, search, validate_api_key, plus users.read_users / users.read_all_users
--             (what it hands out to keys, D-19)
--   ak_none   tenant a: api_keys.search only
--   admin_b   tenant b: the same api_keys.* permissions, in b
--   ak_readers  perm set in tenant a with users.read_users
--   (later files) key1, key1_id, key1_key, key1_secret, del_id, del_key, new_secret, key2_id
-- ============================================================================
do $$
declare
    __a int := pg_temp.new_tenant('a');
    __b int := pg_temp.new_tenant('b');
begin
    perform pg_temp.new_admin('admin', __a, array['api_keys.create_api_key', 'api_keys.update_api_key', 'api_keys.update_api_secret'
        , 'api_keys.delete_api_key', 'api_keys.update_permissions', 'api_keys.search', 'api_keys.validate_api_key'
        , 'users.read_users', 'users.read_all_users']);
    perform pg_temp.new_admin('ak_none', __a, array['api_keys.search']);
    perform pg_temp.new_admin('admin_b', __b, array['api_keys.create_api_key', 'api_keys.update_api_key', 'api_keys.update_api_secret'
        , 'api_keys.delete_api_key', 'api_keys.update_permissions', 'api_keys.search', 'api_keys.validate_api_key']);
    perform pg_temp.new_perm_set('ak_readers', __a, array['users.read_users']);
end $$;
