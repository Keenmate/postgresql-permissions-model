-- ============================================================================
-- Auto-blacklist on delete (unsecure.delete_user_by_id with _blacklist := true)
-- ============================================================================
do $$
declare
    __user_id bigint;
begin
    select user_id into __user_id
    from unsecure.create_user_info('test_bl', 1, 'bl-auto', 'autoblacklist_user@test.com', 'autoblacklist@test.com', 'Auto Blacklist User', 'fx_aad');

    perform unsecure.create_user_identity('test_bl', 1, 'bl-auto', __user_id, 'fx_aad', 'auto-bl-aad-uid', 'auto-bl-aad-oid', _is_active := true);

    perform pg_temp.ctx_set('auto_bl_user', __user_id);
    perform pg_temp.ctx_set('auto_bl_deleted',
        (select d.__user_id from unsecure.delete_user_by_id('test_bl', 1, 'bl-auto', __user_id, true) d));
end $$;

select pg_temp.expect_eq(pg_temp.ctx_bigint('auto_bl_deleted'), pg_temp.ctx_bigint('auto_bl_user'), 'user deleted');

-- 1 username + 1 identity
select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('username', bl.username, 'provider', bl.provider_code, 'uid', bl.provider_uid
                                       , 'oid', bl.provider_oid)
                      order by bl.provider_code nulls first)
     from auth.user_blacklist bl where bl.original_user_id = pg_temp.ctx_bigint('auto_bl_user'))
    , '[{"username": "autoblacklist_user@test.com", "provider": null, "uid": null, "oid": null},
        {"username": null, "provider": "fx_aad", "uid": "auto-bl-aad-uid", "oid": "auto-bl-aad-oid"}]'::jsonb
    , 'two blacklist entries created (username + provider identity)');

-- ============================================================================
-- Re-creation of the auto-blacklisted user fails
-- ============================================================================
select pg_temp.expect_raises('select * from unsecure.create_user_info(''test_bl'', 1, ''bl-auto'', ''autoblacklist_user@test.com'', ''autoblacklist@test.com'', ''Recreated User'', null)'
    , '33018', 're-creation of the username blocked');

select pg_temp.expect_raises('select * from auth.ensure_user_from_provider(''test_bl'', {nobody}, ''bl-auto'', ''fx_aad'', ''auto-bl-aad-uid'', ''auto-bl-aad-oid'', ''completely_new_email@test.com'', ''New Display Name'')'
    , '33019', 're-authentication via the provider blocked');
