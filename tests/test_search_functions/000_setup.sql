-- ============================================================================
-- SETUP: test data for search (user, inbound + outbound API key, journal entry, user event)
-- ============================================================================
do $$
declare
    __test_user_id bigint;
begin
    insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name, email)
    values ('test_search', 'test_search', 'normal', 'search_test_user', 'search_test_user', 'Search Test User', 'search_test@test.com')
    on conflict (username) do update set display_name = 'Search Test User'
    returning user_id into __test_user_id;

    insert into auth.api_key (created_by, updated_by, tenant_id, title, description, api_key, secret_hash, key_type)
    values ('test_search', 'test_search', 1, 'Search Test API Key', 'API key for search tests', 'search_test_key_001', '\x1234', 'inbound')
    on conflict (api_key) do nothing;

    insert into auth.api_key (created_by, updated_by, tenant_id, title, description, api_key, key_type, encrypted_secret, service_code, service_url)
    values ('test_search', 'test_search', 1, 'Search Test Outbound Key', 'Outbound key for search tests', 'search_test_outbound_001', 'outbound', '\x5678', 'test_service', 'https://test.example.com')
    on conflict (api_key) do nothing;

    insert into public.journal (created_by, correlation_id, tenant_id, event_id, user_id, data_payload)
    select 'test_search', 'search-test-corr', 1, ec.event_id, 1, '{"test": true}'::jsonb
    from const.event_code ec
    limit 1;

    insert into auth.user_event (created_by, correlation_id, event_type_code, requester_user_id, target_user_id)
    values ('test_search', 'search-test-corr', 'user_logged_in', 1, __test_user_id);
end $$;
