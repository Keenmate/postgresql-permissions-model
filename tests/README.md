# Tests

Run with debee from the project root (see `debee/docs/testing.md` for everything debee offers):

```bash
./debee.sh -o runTests                                   # everything
./debee.sh -o runTests --test-filter @permissions        # one area (groups in tests.json)
./debee.sh -o runTests --test-filter @tenants,@groups    # several areas
./debee.sh -o runTests --test-filter test_audit_escalation/002   # one file (setup and cleanup still run)
./debee.sh -o runTests --test-filter '!@platform'        # everything but one area
./debee.sh -e local -o runTests ...                      # against debee.local.env (localhost)
```

Groups: `@smoke`, `@users`, `@authentication`, `@tenants`, `@groups`, `@permissions`, `@resources`,
`@api_keys`, `@workflows`, `@platform` (every suite is in exactly one), plus `@audit` (all `test_audit_*`)
and `@security` (tenants + permissions + resources). A new suite goes into one domain group.

## Defaults (`tests.json`)

Every suite runs in **transaction isolation**: shared setup, `000_*` and the tests run in one
`begin ... rollback` session, so nothing is left behind. `search_path` is set, debee's `pg_temp`
helpers and `shared/assert.sql` are loaded. A failing statement is rolled back alone and the next one
still runs (`continue_on_failure`).

So a suite file needs **no** `set search_path`, **no** start/finish banners and **no** `9xx_cleanup.sql`
that deletes test data (the rollback does that). `test.json` holds only `name` and `description`, plus
keys that differ from the defaults.

## Writing a case

One case = one `PASS:` line. Use the `expect_*` helpers from `shared/assert.sql`; each asserts with
debee's helper and prints `PASS: <msg>`, or raises `FAIL: <msg> (expected X, got Y)`.

| Helper | Use |
|---|---|
| `pg_temp.expect_eq(actual, expected, msg)` | a value (null-safe); prefer it over `expect_true(a = b)`, the failure shows both |
| `pg_temp.expect_true(cond, msg)` / `expect_false` | a condition |
| `pg_temp.expect_count(sql, n, msg)` | rows returned by a query |
| `pg_temp.expect_raises(sql, sqlstate, msg)` | the call fails with that sqlstate (`null` = any error) |
| `pg_temp.expect_ok(sql, msg)` | the call succeeds |
| `pg_temp.pass(msg)` / `pg_temp.skip(msg)` | report directly |

`expect_raises` / `expect_ok` / `expect_count` take SQL **text**. `{key}` placeholders in it are filled
from the context (below); an unknown key fails the case.

```sql
select pg_temp.expect_raises('select * from auth.assign_permission(''esc'', {helper}, ''esc'', null, {target}, ''tenant_admin'', null, {esc})'
    , '32010', 'helper assigns the tenant_admin perm set to a user');

select pg_temp.expect_eq(
    (select string_agg(ps.code, ',' order by ps.code)
     from auth.permission_assignment pa
              inner join auth.perm_set ps on ps.perm_set_id = pa.perm_set_id
     where pa.user_id = pg_temp.ctx_bigint('target2'))
    , 'tenant_admin', 'target2 still has tenant_admin');
```

Inside a `do` block use `perform pg_temp.expect_*(...)`. A failing assertion ends the block **and rolls
it back**, including what the block created. So when later cases need an object, create it in its own
statement and check it in the next one; otherwise one failure takes every dependent case down with it.

## Context between files

```sql
perform pg_temp.ctx_set('helper', __user_id);      -- store (any type)
pg_temp.ctx_bigint('helper')                       -- read: ctx_get (text), ctx_int, ctx_bigint, ctx_bool, ctx_date, ctx_jsonb
'... {helper} ...'                                 -- placeholder in SQL text
```

Not `set_config('test_xx.key', ...)` / `current_setting(...)` and not temp tables for ids.

## Fixtures

`shared/fixtures.sql` (loaded by default) builds the usual setup as the system. Each builder takes a
context key, stores the new id under it and returns it; names and codes are `fx_<key>`.

```sql
do $$
declare
    __a int := pg_temp.new_tenant('a');                                   -- default template groups
    __b int := pg_temp.new_tenant('b');
    __g int := pg_temp.new_group('g', __a);
begin
    perform pg_temp.new_admin('admin', __a, array['groups.create_member']); -- user + perm set 'admin_ps'
    perform pg_temp.new_perm_set('readers', __a, array['users.read_users']); -- code = key
    perform pg_temp.grant_group(__g, __a, 'readers');                   -- or grant_user(__u, __a, null, 'users.read_users')
    perform pg_temp.add_member(__g, pg_temp.new_user('member'), __a);
    perform pg_temp.make_owner(pg_temp.new_user('owner'), __b);         -- _user_group_id := ... for a group owner
    perform pg_temp.new_permission('perm');                             -- ctx holds the full code
    perform pg_temp.new_provider('aad');                                -- ctx holds 'fx_aad'
end $$;
```

`new_admin` is the way to get a caller that is not user 1: it holds exactly the listed permissions in
one tenant.

## Known bugs

A case that fails because of a bug in `audit/backlog.md` asserts the **correct** behaviour and is wrapped
in debee's `pg_temp.known_issue` (debee 1.6+). It prints `KNOWN ISSUE: ...`, counted on its own summary
line, and doesn't fail the run; once the bug is fixed the case fails until the wrapper is removed.

```sql
-- backlog B-11: search_user_events doesn't filter by tenant
select pg_temp.known_issue('B-11', $q$
    select pg_temp.expect_count('select * from auth.search_user_events(''t'', {auditor_b}, null, {b})', 0
        , 'tenant-B auditor sees no tenant-A events')
$q$, 'tenant-B auditor sees no tenant-A events');
```

`known_issue` doesn't fill `{key}` placeholders; the `expect_*` inside it does. Open decisions (not bugs
yet) keep asserting today's behaviour with a `-- backlog B-NN (decision pending)` comment.

## Rules

- Don't call security-relevant functions as user 1: it passes every permission check straight away. Use
  a dedicated user with an explicit perm set and a second tenant for any function that takes an id
  (see CLAUDE.md).
- Assert the returned values, not just that something came back.
- Lowercase SQL, `__` prefix for locals.
