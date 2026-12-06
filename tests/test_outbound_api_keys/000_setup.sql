-- ============================================================================
-- SETUP: outbound keys live in tenant a (and one in b); nobody here is user 1.
--
-- context keys:
--   a, b          tenants
--   oak_admin     tenant a: api_keys.create_api_key, update_api_key, update_api_secret, delete_api_key,
--                 search, read_outbound_secret
--   oak_reader    tenant a: api_keys.search only
--   admin_b       tenant b: the same permissions as oak_admin, in b
--   root          tenant 1: api_keys.search_all (cross-tenant reads from the admin tenant)
--   root_regular  tenant 1: api_keys.search only (no search_all)
--   root_secret   tenant 1: api_keys.search_all + read_outbound_secret
--   (later files) key1, key2, inbound, key3, key4, key5, key_b, key_upper
-- ============================================================================
do $$
declare
    __a int := pg_temp.new_tenant('a');
    __b int := pg_temp.new_tenant('b');
begin
    perform pg_temp.new_admin('oak_admin', __a, array['api_keys.create_api_key', 'api_keys.update_api_key', 'api_keys.update_api_secret'
        , 'api_keys.delete_api_key', 'api_keys.search', 'api_keys.read_outbound_secret']);
    perform pg_temp.new_admin('oak_reader', __a, array['api_keys.search']);
    perform pg_temp.new_admin('admin_b', __b, array['api_keys.create_api_key', 'api_keys.update_api_key', 'api_keys.update_api_secret'
        , 'api_keys.delete_api_key', 'api_keys.search', 'api_keys.read_outbound_secret']);
    perform pg_temp.new_admin('root', 1, array['api_keys.search_all']);
    perform pg_temp.new_admin('root_regular', 1, array['api_keys.search']);
    perform pg_temp.new_admin('root_secret', 1, array['api_keys.search_all', 'api_keys.read_outbound_secret']);
end $$;
