-- the suite calls the ensure functions as the system user (1), which bypasses all permission checks;
-- a provider that allows group mapping is needed for the mapping tests
insert into auth.provider (created_by, updated_by, code, is_active, allows_group_mapping)
values ('test_ef', 'test_ef', 'test_ef_prov', true, true)
on conflict do nothing;
