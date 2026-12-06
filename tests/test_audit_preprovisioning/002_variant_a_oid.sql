-- ============================================================================
-- Variant A: identity pre-created by object id, the first login fills the uid
-- ============================================================================

-- invitation service: Dan and Ivy from the directory, Dan becomes CDE admin
do $$
declare
    __id bigint;
begin
    select u.__user_id from auth.ensure_user_info('p18', 2, 'p18', 'dan@p18.com', 'Dan', 'p18_aad', 'dan@p18.com'
        , _provider_oid := 'oid-dan') u into __id;
    perform pg_temp.ctx_set('dan', __id);
    select u.__user_id from auth.ensure_user_info('p18', 2, 'p18', 'ivy@p18.com', 'Ivy', 'p18_aad', 'ivy@p18.com'
        , _provider_oid := 'oid-ivy') u into __id;
    perform pg_temp.ctx_set('ivy', __id);

    perform auth.create_user_group_member('p18', 1, 'p18', pg_temp.ctx_int('cde_admins'), pg_temp.ctx_bigint('dan')
        , pg_temp.ctx_int('cde'));
end $$;

select pg_temp.expect_eq(
    (select count(*) from auth.user_identity
     where user_id in (pg_temp.ctx_bigint('dan'), pg_temp.ctx_bigint('ivy')) and provider_code = 'p18_aad' and uid is null)
    , 2::bigint, 'two identities of one provider pre-created without uid');

-- the same object id cannot be pre-provisioned for someone else
select pg_temp.expect_raises('select auth.ensure_user_info(''p18'', 2, ''p18'', ''mallory@p18.com'', ''Mallory'', ''p18_aad'', null, _provider_oid := ''oid-dan'')'
    , '33007', 'object id of another user rejected (33007)');

-- someone with Dan's username but another object id: Dan has an identity, no claim
select pg_temp.expect_eq((select l.__outcome_code from pg_temp.p18_login('dan', null, _uid := 'uid-fake', _oid := 'oid-fake') l)
    , 'err_username_already_exists', 'same username, other object id: 33024');

select pg_temp.expect_eq(
    (select jsonb_build_object(
        'dan_users', (select count(*) from auth.user_info where username = 'dan@p18.com')
        , 'fake_identities', (select count(*) from auth.user_identity
                              where provider_code = 'p18_aad' and (uid = 'uid-fake' or provider_oid = 'oid-fake'))
        , 'dan_identity', (select jsonb_agg(jsonb_build_object('uid', uid, 'oid', provider_oid))
                           from auth.user_identity where user_id = pg_temp.ctx_bigint('dan'))))
    , '{"dan_users": 1, "fake_identities": 0, "dan_identity": [{"uid": null, "oid": "oid-dan"}]}'::jsonb
    , 'the rejected login created no user or identity and left Dan''s identity alone');

-- Dan's first login
do $$
declare
    __r record;
begin
    select * from pg_temp.p18_login('dan', array[]::text[]) into __r;
    perform pg_temp.ctx_set('dan_login', __r.__outcome_code || ':' || (__r.__user_id = pg_temp.ctx_bigint('dan')));
end $$;

select pg_temp.expect_eq(pg_temp.ctx_get('dan_login'), 'user_logged_in:true', 'Dan logs in as the pre-provisioned user');
select pg_temp.expect_eq(
    (select uid || ':' || is_verified from auth.user_identity where user_id = pg_temp.ctx_bigint('dan') and provider_code = 'p18_aad')
    , 'uid-dan:true', 'uid filled in and verified');
select pg_temp.expect_eq(pg_temp.p18_tenants('dan'), 'p18_cde / admin: p18_cde', 'Dan: CDE in the combobox, admin of CDE');

-- second login is an ordinary one
select pg_temp.expect_eq(
    (select l.__outcome_code || ':' || (l.__user_id = pg_temp.ctx_bigint('dan')) from pg_temp.p18_login('dan', array[]::text[]) l)
    , 'user_logged_in:true', 'Dan logs in again');

-- Ivy's first login: claimed by her object id, uid filled in
do $$
begin
    perform pg_temp.ctx_set('ivy_login'
        , (select l.__outcome_code || ':' || (l.__user_id = pg_temp.ctx_bigint('ivy')) from pg_temp.p18_login('ivy', array[]::text[]) l));
end $$;

select pg_temp.expect_eq(pg_temp.ctx_get('ivy_login'), 'user_logged_in:true', 'Ivy logs in as the pre-provisioned user');
select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('uid', uid, 'oid', provider_oid, 'verified', is_verified))
     from auth.user_identity where user_id = pg_temp.ctx_bigint('ivy'))
    , '[{"uid": "uid-ivy", "oid": "oid-ivy", "verified": true}]'::jsonb
    , 'Ivy''s identity: uid filled in and verified, still one identity');
