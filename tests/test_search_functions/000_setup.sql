-- ============================================================================
-- SETUP: two tenants with one of everything each, and the callers
--
--   tenants a, b                 titles 'Fxsrch Tenant A' / 'Fxsrch Tenant B'
--   api keys                     fxsrch_a_in, fxsrch_a_out (outbound, service fxsrch_svc) in a,
--                                fxsrch_b_in, fxsrch_b_out in b
--   users srch_ua / srch_ub      members of a / b (direct permission)
--   groups srch_ga / srch_gb     in a / b; srch_ua is a member of srch_ga
--   perm sets srch_psa / srch_psb in a / b
--   permissions srch_perm, srch_pg1..3 (global)
--   journal                      one entry per tenant, keys {"fxsrch": "a"|"b"}, payload marker fxsrch_jmark
--   user event                   user_logged_in for srch_ua, correlation id in ctx 'ue_corr'
--
-- Callers (never user 1):
--   t1_reader   tenant 1: every read_all_* / search_all plus read_permissions, read_global_journal
--   b_reader    tenant b: the own-tenant read permissions
--   t1_regular  tenant 1: only the own-tenant api_keys.search (not search_all)
--   t1_target   api_keys.search_all + users.read_all_users in tenant 1 and in a (targeted reads)
--   nobody      no permissions
--
-- context keys: a, b, t1_reader, b_reader, t1_regular, t1_target, t1_target_in_a, nobody, srch_ua, srch_ub, srch_ga, srch_gb,
--               srch_psa, srch_psb, srch_perm, srch_pg1, srch_pg2, srch_pg3, ue_corr
-- ============================================================================
do $$
declare
    __a int := pg_temp.new_tenant('a', 'Fxsrch Tenant A');
    __b int := pg_temp.new_tenant('b', 'Fxsrch Tenant B');
    __ua bigint := pg_temp.new_user('srch_ua');
    __ub bigint := pg_temp.new_user('srch_ub');
    __ga int := pg_temp.new_group('srch_ga', __a);
    __gb int := pg_temp.new_group('srch_gb', __b);
    __ue_corr text := 'fxsrch-ue-' || gen_random_uuid()::text;
begin
    perform pg_temp.new_admin('t1_reader', 1, array[
        'api_keys.search_all', 'users.read_all_users', 'groups.get_all_groups', 'permissions.read_permissions',
        'permissions.read_all_perm_sets', 'tenants.read_all_tenants', 'journal.read_global_journal',
        'authentication.read_all_user_events']);
    perform pg_temp.new_admin('b_reader', __b, array[
        'api_keys.search', 'users.read_users', 'groups.get_group', 'permissions.read_permissions',
        'permissions.read_perm_sets', 'tenants.read_tenants', 'journal.read_journal',
        'authentication.read_user_events']);
    perform pg_temp.new_admin('t1_regular', 1, array['api_keys.search']);
    -- a targeted read checks the read_all_* permission in the target tenant (spec Q1 / Q-03),
    -- so t1_target holds it in tenant 1 and in a
    perform pg_temp.new_admin('t1_target', 1, array['api_keys.search_all', 'users.read_all_users']);
    perform pg_temp.new_perm_set('t1_target_in_a', __a, array['api_keys.search_all', 'users.read_all_users']);
    perform pg_temp.grant_user(pg_temp.ctx_bigint('t1_target'), __a, 't1_target_in_a');
    perform pg_temp.new_user('nobody');
    perform pg_temp.grant_user(__ua, __a, null, 'users.read_users');
    perform pg_temp.grant_user(__ub, __b, null, 'users.read_users');
    perform pg_temp.add_member(__ga, __ua, __a);

    perform pg_temp.new_perm_set('srch_psa', __a, array['users.read_users', 'groups.get_group']);
    perform pg_temp.new_perm_set('srch_psb', __b, array['users.read_users']);

    perform pg_temp.new_permission('srch_perm');
    perform pg_temp.new_permission('srch_pg1');
    perform pg_temp.new_permission('srch_pg2');
    perform pg_temp.new_permission('srch_pg3');

    insert into auth.api_key (created_by, updated_by, tenant_id, title, description, api_key, secret_hash, key_type)
    values ('test_search', 'test_search', __a, 'Fxsrch A Inbound', 'inbound key of a', 'fxsrch_a_in', '\x1234', 'inbound')
         , ('test_search', 'test_search', __b, 'Fxsrch B Inbound', 'inbound key of b', 'fxsrch_b_in', '\x1234', 'inbound');

    insert into auth.api_key (created_by, updated_by, tenant_id, title, description, api_key, key_type, encrypted_secret, service_code, service_url)
    values ('test_search', 'test_search', __a, 'Fxsrch A Outbound', 'outbound key of a', 'fxsrch_a_out', 'outbound', '\x5678', 'fxsrch_svc', 'https://a.example.com')
         , ('test_search', 'test_search', __b, 'Fxsrch B Outbound', 'outbound key of b', 'fxsrch_b_out', 'outbound', '\x5678', 'fxsrch_svc', 'https://b.example.com');

    insert into public.journal (created_by, correlation_id, tenant_id, event_id, user_id, keys, data_payload)
    values ('test_search', 'fxsrch-j', __a, 10001, __ua, '{"fxsrch": "a"}', '{"marker": "fxsrch_jmark"}')
         , ('test_search', 'fxsrch-j', __b, 10001, __ub, '{"fxsrch": "b"}', '{"marker": "fxsrch_jmark"}');

    insert into auth.user_event (created_by, correlation_id, event_type_code, requester_user_id, target_user_id)
    values ('test_search', __ue_corr, 'user_logged_in', __ua, __ua);
    perform pg_temp.ctx_set('ue_corr', __ue_corr);
end $$;
