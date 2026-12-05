-- ============================================================================
-- Existing seeded permissions have auto-computed short_code
-- ============================================================================
select pg_temp.expect_true(
    (select count(*) > 0 and count(*) = count(short_code) from auth.permission)
    , 'All permissions have short_code populated');

-- ============================================================================
-- Short codes follow hierarchical format (NN.NN...)
-- Permissions with explicit custom short_codes (non-core source) are excluded
-- ============================================================================
select pg_temp.expect_eq(
    (select count(*)
     from auth.permission
     where short_code !~ '^[0-9]{2}(\.[0-9]{2})*$'
       and (source is null or source = 'core'))
    , 0::bigint, 'All short_codes match NN.NN... format');

-- ============================================================================
-- Root permissions have single-segment short_code (e.g., 01)
-- ============================================================================
select pg_temp.expect_eq(
    (select count(*)
     from auth.permission
     where nlevel(node_path) = 1
       and short_code like '%.%'
       and (source is null or source = 'core'))
    , 0::bigint, 'All root permissions have single-segment short_code');

-- ============================================================================
-- Child permissions have depth-matching short_code segments
-- (number of dot-separated segments equals nlevel(node_path))
-- ============================================================================
select pg_temp.expect_eq(
    (select count(*)
     from auth.permission
     where array_length(string_to_array(short_code, '.'), 1) <> nlevel(node_path)
       and (source is null or source = 'core'))
    , 0::bigint, 'All short_code depths match tree depths');
