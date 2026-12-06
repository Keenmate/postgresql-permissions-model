-- ============================================================================
-- SETUP
--   fx_aad : the provider for the provider registration tests
--   svc    : the calling service user (NOT user 1, which bypasses every check),
--            holding in tenant 1 exactly what the calls need:
--            users.register_user, authentication.get_data,
--            authentication.create_user_login_attempt
--            (ensure_user_from_provider checks no permission)
--   nobody : a user without any permission
--
-- context keys: aad, svc, nobody, reg_user1, reg_corr (002), aad_user, aad_corr, aad_corr2 (005),
--               null_meta_corr (007), norm_user, norm_corr (008)
-- ============================================================================
do $$
begin
    perform pg_temp.new_provider('aad', false);
    perform pg_temp.new_admin('svc', 1, array['users.register_user', 'authentication.get_data'
        , 'authentication.create_user_login_attempt']);
    perform pg_temp.new_user('nobody');
end $$;
