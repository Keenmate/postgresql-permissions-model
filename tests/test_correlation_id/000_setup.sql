-- ============================================================================
-- SETUP: Create test data
-- ============================================================================
do $$
declare
    __test_user_id bigint;
begin
    insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name, email, is_active)
    values ('corr_test', 'corr_test', 'normal', 'corr_test_user', 'corr_test_user', 'Correlation Test User', 'corr_test@test.com', true)
    on conflict (username) do update set display_name = 'Correlation Test User'
    returning user_id into __test_user_id;

    perform pg_temp.ctx_set('corr_user', __test_user_id);
end $$;
