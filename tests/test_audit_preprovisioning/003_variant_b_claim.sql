-- ============================================================================
-- Variant B: a user pre-provisioned for a provider, without identities, is
-- claimed by the first login of that provider with the same username
-- ============================================================================

-- Eve: pre-provisioned for p18_aad (email only), individual admin of CDE and FGH
do $$
declare
    __eve bigint;
    __r   record;
begin
    select u.__user_id from auth.ensure_user_info('p18', 2, 'p18', 'eve@p18.com', 'Eve', 'p18_aad', 'eve@p18.com') u into __eve;
    perform auth.create_user_group_member('p18', 1, 'p18', pg_temp.ctx_int('cde_admins'), __eve, pg_temp.ctx_int('cde'));
    perform auth.create_user_group_member('p18', 1, 'p18', pg_temp.ctx_int('fgh_admins'), __eve, pg_temp.ctx_int('fgh'));

    select * from pg_temp.p18_login('eve', array['abc']) into __r;
    perform pg_temp.ctx_set('eve_login', __r.__outcome_code || ':' || (__r.__user_id = __eve));
end $$;

select pg_temp.expect_eq(pg_temp.ctx_get('eve_login'), 'user_logged_in:true', 'Eve claims her pre-provisioned user');
select pg_temp.expect_eq(pg_temp.p18_tenants('eve'), 'p18_abc,p18_cde,p18_fgh / admin: p18_cde,p18_fgh'
    , 'Eve: ABC (Azure), CDE and FGH (individual admin)');

-- Frank: pre-provisioned for p18_aad, someone arrives through p18_google
do $$
begin
    perform pg_temp.ctx_set('frank'
        , (select u.__user_id from auth.ensure_user_info('p18', 2, 'p18', 'frank@p18.com', 'Frank', 'p18_aad', 'frank@p18.com') u));
    perform pg_temp.ctx_set('frank_login'
        , (select l.__outcome_code from pg_temp.p18_login('frank', null, _provider := 'p18_google') l));
end $$;

select pg_temp.expect_eq(pg_temp.ctx_get('frank_login'), 'err_username_already_exists', 'another provider cannot claim (33024)');
select pg_temp.expect_eq((select count(*) from auth.user_identity where user_id = pg_temp.ctx_bigint('frank')), 0::bigint
    , 'Frank still has no identity');

-- Gina: pre-provisioned without a provider
do $$
begin
    perform pg_temp.ctx_set('gina', (select u.__user_id from auth.ensure_user_info('p18', 2, 'p18', 'gina@p18.com', 'Gina') u));
end $$;

select pg_temp.expect_eq((select l.__outcome_code from pg_temp.p18_login('gina', array[]::text[]) l)
    , 'err_username_already_exists', 'pre-provisioned without a provider: no claim (33024)');

select pg_temp.expect_eq(
    (select jsonb_build_object(
        'gina_users', (select count(*) from auth.user_info where username = 'gina@p18.com')
        , 'gina_identities', (select count(*) from auth.user_identity where user_id = pg_temp.ctx_bigint('gina'))
        , 'uid_identities', (select count(*) from auth.user_identity where provider_code = 'p18_aad' and uid = 'uid-gina')))
    , '{"gina_users": 1, "gina_identities": 0, "uid_identities": 0}'::jsonb
    , 'the rejected login created no user or identity for Gina');

-- Hank: has logged in before; a second account with his username cannot take over
do $$
begin
    perform pg_temp.ctx_set('hank', (select l.__user_id from pg_temp.p18_login('hank', array[]::text[]) l));
    perform pg_temp.ctx_set('hank_login'
        , (select l.__outcome_code from pg_temp.p18_login('hank', array[]::text[], _uid := 'uid-other', _oid := 'oid-other') l));
end $$;

select pg_temp.expect_eq(pg_temp.ctx_get('hank_login'), 'err_username_already_exists', 'user with an identity: no claim (33024)');
select pg_temp.expect_eq((select count(*) from auth.user_identity where user_id = pg_temp.ctx_bigint('hank')), 1::bigint
    , 'Hank keeps one identity');
