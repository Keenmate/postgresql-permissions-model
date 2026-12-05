-- ============================================================================
-- Every read answers "who is in T" the same way.
-- ============================================================================
select pg_temp.expect_eq(
    array(select s.__username from auth.search_users(pg_temp.ctx_bigint('admin'), 'd03', null, 1, 1000, pg_temp.ctx_int('t')) s
          where s.__username like 'd03\_%' order by 1)
    , '{d03_admin,d03_direct,d03_member,d03_owner,d03_res,d03_role}'::text[], 'search_users lists exactly the members of T');
select pg_temp.expect_eq(
    array(select s.__username from auth.get_tenant_users('d03', pg_temp.ctx_bigint('admin'), 'd03', pg_temp.ctx_int('t')) s
          where s.__username like 'd03\_%' order by 1)
    , '{d03_admin,d03_direct,d03_member,d03_owner,d03_res,d03_role}'::text[], 'get_tenant_users lists exactly the members of T');
select pg_temp.expect_eq(
    array(select ui.username from auth.get_tenant_members('d03', pg_temp.ctx_bigint('admin'), 'd03', pg_temp.ctx_int('t')) s
                                      inner join auth.user_info ui on ui.user_id = s.__user_id
          where ui.username like 'd03\_%' order by 1)
    , '{d03_admin,d03_direct,d03_member,d03_owner,d03_res,d03_role}'::text[], 'get_tenant_members lists exactly the members of T');
select pg_temp.expect_eq(
    array(select ui.username from auth.notify_tenant_users n
                                      inner join auth.user_info ui on ui.user_id = n.user_id
          where n.tenant_id = pg_temp.ctx_int('t') and ui.username like 'd03\_%' order by 1)
    , '{d03_admin,d03_direct,d03_member,d03_owner,d03_res,d03_role}'::text[], 'notify_tenant_users lists exactly the members of T');

select pg_temp.expect_eq(
    (select s.__user_groups from auth.get_tenant_users('d03', pg_temp.ctx_bigint('admin'), 'd03', pg_temp.ctx_int('t')) s
     where s.__username = 'd03_direct')
    , '{}'::text[], 'get_tenant_users shows a member without groups with an empty group list');

select pg_temp.expect_true(to_regclass('auth.tenant_user') is null, 'auth.tenant_user is gone');

-- ============================================================================
-- Every user sees the tenants they belong to (self-call needs no permission).
-- ============================================================================
-- T and U among the tenants available to the user stored under _key, in order
create or replace function pg_temp.d03_available(_key text) returns int[]
    language sql
as
$$
select array(select a.__tenant_id
             from auth.get_user_available_tenants(pg_temp.ctx_bigint(_key), 'd03', pg_temp.ctx_bigint(_key)) a
             where a.__tenant_id in (pg_temp.ctx_int('t'), pg_temp.ctx_int('u'))
             order by 1);
$$;

select pg_temp.expect_eq(pg_temp.d03_available('admin'), array[pg_temp.ctx_int('t')], 'available tenants of d03_admin = T');
select pg_temp.expect_eq(pg_temp.d03_available('denied'), '{}'::int[], 'available tenants of d03_denied = none');
select pg_temp.expect_eq(pg_temp.d03_available('direct'), array[pg_temp.ctx_int('t')], 'available tenants of d03_direct = T');
select pg_temp.expect_eq(pg_temp.d03_available('inactive'), '{}'::int[], 'available tenants of d03_inactive = none');
select pg_temp.expect_eq(pg_temp.d03_available('member'), array[pg_temp.ctx_int('t')], 'available tenants of d03_member = T');
select pg_temp.expect_eq(pg_temp.d03_available('outsider'), array[pg_temp.ctx_int('u')], 'available tenants of d03_outsider = U');
select pg_temp.expect_eq(pg_temp.d03_available('owner'), array[pg_temp.ctx_int('t')], 'available tenants of d03_owner = T');
select pg_temp.expect_eq(pg_temp.d03_available('picker'), '{}'::int[], 'available tenants of d03_picker = none');
select pg_temp.expect_eq(pg_temp.d03_available('res'), array[pg_temp.ctx_int('t')], 'available tenants of d03_res = T');
select pg_temp.expect_eq(pg_temp.d03_available('role'), array[pg_temp.ctx_int('t')], 'available tenants of d03_role = T');
