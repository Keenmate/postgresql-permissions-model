-- ============================================================================
-- Membership follows the provider groups (several logins in one transaction)
-- ============================================================================
do $$
begin
    perform pg_temp.p18_login('alice', array['abc']);
    perform pg_temp.p18_login('bob',   array['fgh']);
    perform pg_temp.p18_login('carol', array['fghadmins']);
    perform pg_temp.p18_login('nora',  array[]::text[]);
end $$;

select pg_temp.expect_eq(pg_temp.p18_tenants('alice'), 'p18_abc,p18_fgh / admin: -', 'Alice (Azure ABC): ABC and FGH');
select pg_temp.expect_eq(pg_temp.p18_tenants('bob'),   'p18_fgh / admin: -',         'Bob (Azure FGH): FGH');
select pg_temp.expect_eq(pg_temp.p18_tenants('carol'), 'p18_fgh / admin: p18_fgh',   'Carol (Azure FGHAdmins): FGH admin');
select pg_temp.expect_eq(pg_temp.p18_tenants('nora'),  '- / admin: -',               'Nora (no Azure groups): no tenants');
select pg_temp.expect_eq(
    (select count(*) from auth.tenant_memberships tm
                              inner join auth.user_info ui on ui.user_id = tm.user_id
     where tm.tenant_id = 1 and ui.username like '%@p18.com')
    , 0::bigint, 'none of them is in tenant 1');

-- Alice leaves Azure ABC
select from pg_temp.p18_login('alice', array[]::text[]);

select pg_temp.expect_eq(pg_temp.p18_tenants('alice'), '- / admin: -', 'Alice after leaving Azure ABC: no tenants');
