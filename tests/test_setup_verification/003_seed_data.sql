-- ============================================================================
-- seed data: service accounts, primary tenant, email provider, event codes, permissions
-- ============================================================================
select pg_temp.expect_eq(
    (select string_agg(u::text, ', ')
     from unnest(array [1, 2, 3, 4, 5, 6, 800]) as u
     where not exists(select from auth.user_info ui where ui.user_id = u))
    , null::text, 'All service accounts exist (user_ids 1-6, 800)');

select pg_temp.expect_count('select from auth.tenant where tenant_id = 1', 1, 'Primary tenant exists');

select pg_temp.expect_count('select from auth.provider where code = ''email''', 1, 'Email provider exists');

select pg_temp.expect_true(c.__count >= 50, format('Event codes populated (%s codes)', c.__count))
from (select count(*) as __count from const.event_code) c;

select pg_temp.expect_true(c.__count >= 100, format('Permissions populated (%s permissions)', c.__count))
from (select count(*) as __count from auth.permission) c;
