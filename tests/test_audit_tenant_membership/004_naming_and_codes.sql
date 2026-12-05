-- ============================================================================
-- v2.17: the membership view is auth.tenant_memberships (the group keeps the
-- name tenant_members); tenant error codes 34004-34007 are registered.
-- ============================================================================
select pg_temp.expect_eq(
    jsonb_build_object('tenant_memberships', to_regclass('auth.tenant_memberships') is not null,
                       'tenant_members', to_regclass('auth.tenant_members') is not null)
    , '{"tenant_memberships": true, "tenant_members": false}'::jsonb, 'membership view is auth.tenant_memberships');

select pg_temp.expect_eq(
    format('%s codes, %s messages',
           (select count(*) from const.event_code where event_id between 34004 and 34007),
           (select count(*) from const.event_message where event_id between 34004 and 34007 and language_code = 'en'))
    , '4 codes, 4 messages', 'error codes 34004-34007 registered with messages');
