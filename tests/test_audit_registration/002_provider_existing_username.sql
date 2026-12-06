-- ============================================================================
-- a first login from another provider whose username claim equals an existing
-- user's username must return 33024 and must not link
-- (since v2.6 a taken username is an outcome, not an exception)
-- ============================================================================
do $$
declare
    __r record;
begin
    select * from auth.ensure_user_from_provider('audit01', pg_temp.ctx_bigint('registrator'), 'audit01-t3', 'audit01_idp_b'
        , 'uid-b-mallory', 'oid-b-mallory', 'jane.audit01@corp.com', 'Mallory', 'jane.audit01@corp.com')
    into __r;

    perform pg_temp.expect_eq(
        jsonb_build_object(
            'event_id', __r.__event_id,
            'user_id', __r.__user_id,
            'victim_identities', (select count(*) from auth.user_identity where user_id = pg_temp.ctx_bigint('jane')),
            'attacker_identity', exists(select from auth.user_identity where provider_code = 'audit01_idp_b' and uid = 'uid-b-mallory'))
        , '{"event_id": 33024, "user_id": null, "victim_identities": 1, "attacker_identity": false}'::jsonb
        , '33024, no identity created');
end $$;

-- ============================================================================
-- regression: returning login and new-user login still work
-- ============================================================================
do $$
declare
    __login_id bigint;
    __new_id   bigint;
begin
    select u.__user_id
    from auth.ensure_user_from_provider('audit01', pg_temp.ctx_bigint('registrator'), 'audit01-t4', 'audit01_idp_a'
        , 'uid-a-jane', 'oid-a-jane', 'Jane.Audit01@Corp.com', 'Jane Doe', 'jane.audit01@corp.com') u
    into __login_id;

    select u.__user_id
    from auth.ensure_user_from_provider('audit01', pg_temp.ctx_bigint('registrator'), 'audit01-t4', 'audit01_idp_b'
        , 'uid-b-fresh', 'oid-b-fresh', 'fresh.audit01@corp.com', 'Fresh User', 'fresh.audit01@corp.com') u
    into __new_id;

    perform pg_temp.expect_eq(
        jsonb_build_object('returning_login', __login_id, 'new_user', __new_id is not null and __new_id <> pg_temp.ctx_bigint('jane'))
        , jsonb_build_object('returning_login', pg_temp.ctx_bigint('jane'), 'new_user', true)
        , 'returning login resolves to jane, new username creates a user');
end $$;
