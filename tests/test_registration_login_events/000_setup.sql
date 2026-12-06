-- ============================================================================
-- SETUP: the aad provider for the provider registration tests
--   (every call in this suite runs as user 1)
--
-- context keys: reg_user1, reg_corr (002), aad_user, aad_corr (005), norm_user, norm_corr (008)
-- ============================================================================
insert into auth.provider (created_by, updated_by, code, is_active, allows_group_mapping)
values ('reg_test', 'reg_test', 'aad', true, false)
on conflict do nothing;
