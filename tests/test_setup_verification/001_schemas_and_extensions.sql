-- ============================================================================
-- required schemas and extensions exist (got = the missing ones)
-- ============================================================================
select pg_temp.expect_eq(
    (select string_agg(s, ', ')
     from unnest(array ['public', 'auth', 'const', 'ext', 'helpers', 'internal', 'unsecure', 'error', 'stage', 'triggers']) as s
     where not exists(select from information_schema.schemata sch where sch.schema_name = s))
    , null::text, 'All required schemas exist');

select pg_temp.expect_eq(
    (select string_agg(e, ', ')
     from unnest(array ['uuid-ossp', 'ltree', 'unaccent', 'pgcrypto', 'pg_trgm']) as e
     where not exists(select from pg_extension where extname = e))
    , null::text, 'All required extensions exist');
