-- ============================================================================
-- Project test helpers on top of debee's pg_temp helpers (assert_*, pass, ctx_*)
--
-- debee's assert_* print nothing when they hold; the expect_* wrappers below
-- assert and then print one "PASS: <msg>" line, so every case shows up in the
-- output and the summary count. A failing expect_* raises "FAIL: ..." and, with
-- continue_on_failure, only that statement is rolled back.
--
-- SQL passed as text may use {key} placeholders, filled from pg_temp.ctx_set
-- values: 'select * from auth.assign_permission(''t'', {admin}, ...)'.
-- An unknown key fails the case ("context key ... is not set").
-- ============================================================================

-- fills {key} placeholders from the debee context
create or replace function pg_temp.fill(_sql text) returns text
    language plpgsql
as
$$
declare
    __sql text := _sql;
    __key text;
begin
    for __key in select distinct m[1] from regexp_matches(_sql, '\{([a-z_][a-z0-9_]*)\}', 'g') m
    loop
        __sql := replace(__sql, '{' || __key || '}', pg_temp.ctx_get(__key));
    end loop;
    return __sql;
end;
$$;

create or replace function pg_temp.expect_raises(_sql text, _sqlstate text, _msg text) returns void
    language plpgsql
as
$$
begin
    perform pg_temp.assert_raises(pg_temp.fill(_sql), _sqlstate, _msg);
    perform pg_temp.pass(_msg || ' - ' || coalesce(_sqlstate, 'error'));
end;
$$;

create or replace function pg_temp.expect_ok(_sql text, _msg text) returns void
    language plpgsql
as
$$
begin
    perform pg_temp.assert_not_raises(pg_temp.fill(_sql), _msg);
    perform pg_temp.pass(_msg);
end;
$$;

create or replace function pg_temp.expect_eq(_actual anycompatible, _expected anycompatible, _msg text) returns void
    language plpgsql
as
$$
begin
    perform pg_temp.assert_eq(_actual, _expected, _msg);
    perform pg_temp.pass(_msg);
end;
$$;

create or replace function pg_temp.expect_true(_condition boolean, _msg text) returns void
    language plpgsql
as
$$
begin
    perform pg_temp.assert_true(_condition, _msg);
    perform pg_temp.pass(_msg);
end;
$$;

create or replace function pg_temp.expect_false(_condition boolean, _msg text) returns void
    language plpgsql
as
$$
begin
    perform pg_temp.assert_false(_condition, _msg);
    perform pg_temp.pass(_msg);
end;
$$;

create or replace function pg_temp.expect_count(_sql text, _expected bigint, _msg text) returns void
    language plpgsql
as
$$
begin
    perform pg_temp.assert_count(pg_temp.fill(_sql), _expected, _msg);
    perform pg_temp.pass(_msg);
end;
$$;
