-- ============================================================================
-- temp table operations, current database and user
-- ============================================================================
select pg_temp.expect_count('select from _test_connectivity', 1, 'temporary table created and populated');

select pg_temp.expect_true(current_database() is not null, 'connected to database ' || current_database());

select pg_temp.expect_true(current_user is not null, 'authenticated as ' || current_user);
