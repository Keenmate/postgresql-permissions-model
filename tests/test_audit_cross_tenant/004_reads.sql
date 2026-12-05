-- ============================================================================
-- Reads with their own scoping rules
--   get_invitations from tenant 1 with _target_tenant_id needs get_all_invitations
--   in tenant 1, not in the target tenant.
--   get_api_key_permissions checks api_keys.search in _tenant_id itself and
--   only shows keys of _tenant_id.
-- ============================================================================

-- admin_b holds invitations.get_all_invitations in B, not in tenant 1
select pg_temp.expect_raises('select * from auth.get_invitations(''t'', {admin_b_id}, ''c'', 1, {b_id})'
    , '32001', 'get_invitations from tenant 1 with permission only in the target tenant');

select pg_temp.expect_raises('select * from auth.get_api_key_permissions({admin_b_id}, ''c'', {key_a_id}, {b_id})'
    , '30007', 'get_api_key_permissions of A''s key from B');

do $$
declare
    __admin_b_id bigint := pg_temp.ctx_bigint('admin_b_id');
    __b_id       int    := pg_temp.ctx_int('b_id');
    __key_b_id   int    := pg_temp.ctx_int('key_b_id');
begin
    perform auth.assign_api_key_permissions('t', __admin_b_id, 'c', __key_b_id, null, array['api_keys.search'], __b_id);

    perform pg_temp.expect_eq(
        (select string_agg(p.__permission_full_code, ',') from auth.get_api_key_permissions(__admin_b_id, 'c', __key_b_id, __b_id) p)
        , 'api_keys.search', 'own tenant: get_api_key_permissions returns the key''s permission');
end $$;
