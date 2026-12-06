-- ============================================================================
-- Seeded permissions carry their pinned short codes (root NN, child NN.NN)
-- ============================================================================
select pg_temp.expect_eq(
    (select string_agg(full_code::text || '=' || short_code, ',' order by full_code)
     from auth.permission
     where full_code::text in ('users', 'tenants', 'users.read_users'))
    , 'tenants=10,users=09,users.read_users=09.18', 'Seeded permissions have their short codes');

-- ============================================================================
-- Short codes follow hierarchical format (NN.NN...)
-- Seed invariant over the core permissions; custom short codes (non-core) are excluded
-- ============================================================================
select pg_temp.expect_eq(
    (select count(*)
     from auth.permission
     where (short_code is null or short_code !~ '^[0-9]{2}(\.[0-9]{2})*$')
       and (source is null or source = 'core'))
    , 0::bigint, 'All core short_codes are set and match NN.NN... format');

-- ============================================================================
-- Root permissions have single-segment short_code (e.g., 01)
-- ============================================================================
select pg_temp.expect_eq(
    (select count(*)
     from auth.permission
     where nlevel(node_path) = 1
       and short_code like '%.%'
       and (source is null or source = 'core'))
    , 0::bigint, 'All core root permissions have single-segment short_code');

-- ============================================================================
-- Child permissions have depth-matching short_code segments
-- (number of dot-separated segments equals nlevel(node_path))
-- ============================================================================
select pg_temp.expect_eq(
    (select count(*)
     from auth.permission
     where array_length(string_to_array(short_code, '.'), 1) <> nlevel(node_path)
       and (source is null or source = 'core'))
    , 0::bigint, 'All core short_code depths match tree depths');
