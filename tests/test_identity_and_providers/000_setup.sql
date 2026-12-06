-- ============================================================================
-- SETUP: test provider and a user created through it
-- ============================================================================
insert into auth.provider (created_by, updated_by, code, is_active, allows_group_mapping)
values ('idp_test', 'idp_test', 'test_idp', true, true)
on conflict do nothing;

do $$
declare
    __user_id bigint;
begin
    select r.__user_id
    from auth.ensure_user_from_provider('idp_test', 1, 'idp-setup', 'test_idp'
        , 'idp_test_uid_1', 'idp_test_oid_1', 'idp_test_user1', 'IDP Test User 1', 'idp_test_user1@test.com') r
    into __user_id;

    perform pg_temp.assert_not_null(__user_id, 'ensure_user_from_provider returned a user_id');
    perform pg_temp.ctx_set('user', __user_id);
end $$;
