# Testing

Debee includes a test runner (`runTests` operation) for executing SQL-based database tests. Tests can be organized as flat files or structured suites with isolation modes, project-wide defaults, shared fixtures, and a built-in assertion library.

## Running Tests

```bash
# Run all tests
./debee.sh -o runTests
python debee.py -o runTests
.\debee.ps1 -Operations runTests

# Filter tests by name
./debee.sh -o runTests --test-filter connectivity
python debee.py -o runTests --test-filter connectivity
.\debee.ps1 -Operations runTests -TestFilter connectivity
```

`runTests` exits with code 1 when any test fails or errors (all three implementations), so it can gate CI.

## Test Organization

Tests live in a `tests/` directory (override with the `DBTESTSDIR` environment variable) and come in two forms:

### Flat Test Files

Single SQL files named `test_*.sql`:

```
tests/
├── test_connection.sql
├── test_permissions.sql
└── test_data_integrity.sql
```

Each flat file runs in its own psql session, with the helper library and the default `search_path` (see [Project Defaults](#project-defaults-testsjson)) loaded first.

### Suite Directories

Directories named `test_*/` containing numbered SQL files:

```
tests/
└── test_user_permissions/
    ├── test.json                  # Optional manifest
    ├── 000_setup.sql              # Setup phase
    ├── 001_grant_permissions.sql  # Tests
    ├── 002_verify_access.sql      # Tests
    └── 900_cleanup.sql            # Cleanup phase
```

Both forms are discovered automatically and can coexist in the same `tests/` directory. Folders that do not start with `test_` (such as `tests/shared/`) are ignored by discovery.

## Suite File Phases

Files within a suite are organized by their numeric prefix (`NNN_*.sql`):

| Prefix | Phase | Behavior |
|--------|-------|----------|
| **000** | Setup | In `"transaction"` isolation: runs with shared setup, stops at the first error; a failure is reported as `SETUP FAILED` and the tests do not run. In other modes: runs like a test file. |
| **001–899** | Tests | Run in order. With `continue_on_failure` (default) every test runs even after a failure. |
| **900–999** | Cleanup | Runs after the tests (after the rollback in transaction mode) if `always_cleanup` is true or nothing failed. Failures are logged as warnings. |

## Suite Manifest (`test.json`)

An optional `test.json` file in a suite directory controls suite behavior. Every setting except `name`, `description` and `inherit_setup` can also be set project-wide in `tests/tests.json` → `defaults`.

```json
{
  "name": "User Permissions",
  "description": "Verify role-based access controls",
  "isolation": "transaction",
  "always_cleanup": true,
  "continue_on_failure": true,
  "search_path": "public, auth, helpers",
  "setup": ["shared/seed_data.sql"],
  "inherit_setup": true,
  "helpers": true
}
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `name` | string | Folder name humanized | Display name (e.g., `test_user_permissions` → `User Permissions`) |
| `description` | string | — | Shown in verbose output |
| `isolation` | string | `"none"` | `"none"`, `"transaction"`, or `"database"` |
| `always_cleanup` | boolean | `true` | Run the cleanup phase (900–999) even when something failed |
| `continue_on_failure` | boolean | `true` | Keep running tests after a failure. `false` stops at the first failing statement (transaction) or file (none / database). |
| `search_path` | string | — | `SET search_path = <value>` before the suite's files. Letters, digits, `_`, `$`, `"`, `,` and spaces only. |
| `setup` | string[] | `[]` | Shared setup scripts, paths relative to `tests/`. Appended to the `defaults` setup list. |
| `inherit_setup` | boolean | `true` | `false` drops the `setup` list inherited from `tests.json` defaults |
| `helpers` | boolean | `true` | Load the [helper library](#helper-library) |

Unknown keys produce a warning (`Unknown key(s) in ...`), which catches typos such as `isolaton`.

## Project Defaults (`tests.json`)

`tests/tests.json` holds the global order and the project-wide defaults:

```json
{
  "defaults": {
    "isolation": "transaction",
    "always_cleanup": true,
    "search_path": "public, const, ext, stage, helpers, internal, unsecure, auth, triggers",
    "setup": ["shared/documents.sql"]
  },
  "order": [
    "test_connection.sql",
    "test_connectivity"
  ]
}
```

Resolution order: built-in defaults → `tests.json` `defaults` → suite `test.json`. Flat test files use the defaults' `search_path` and `helpers` (they never get shared setup, since they do not run in a transaction).

### Global Test Ordering

- Items listed in `order` run first, in the specified order
- Unlisted items follow alphabetically after ordered items
- If `tests.json` is absent, all tests run alphabetically
- Ordering is applied before `--test-filter` filtering

## Isolation Modes

### `"none"` (default)

No isolation. Each SQL file runs in its own psql session against the target database. Changes persist.

### `"transaction"`

Wraps shared setup, `000_*` and test files in a single `BEGIN`/`ROLLBACK` psql session:

- All changes are rolled back automatically after the suite
- The setup phase runs with `ON_ERROR_STOP on`: a setup error stops the suite (`SETUP FAILED`)
- The test phase runs with `ON_ERROR_STOP off` + `ON_ERROR_ROLLBACK on` (when `continue_on_failure` is true): psql wraps every statement in an implicit savepoint, so a failing `DO` block is rolled back on its own and the next one still runs. Every failure is counted, not just the first.
- Session state (`set_config`, `pg_temp` objects) is shared by all files of the suite
- Per-file output attribution via `>>>DEBEE_FILE: ...<<<` markers
- Cleanup files (900–999) still run individually after the rollback
- The wrapper SQL file is created in the system temp directory and removed afterwards

Best for: tests that should leave no trace in the database.

### `"database"`

Recreates (and optionally restores) the database before the suite:

- Calls `recreateDatabase` before suite execution
- Calls `restoreDatabase` if `DBBACKUPFILE` is configured
- Switches back to `DBDESTDB` for test execution
- Then runs shared setup + suite files individually (same as `"none"`)

Best for: tests that need a clean database state and may make irreversible changes.

## Shared Setup Scripts

The `setup` lists (from `tests.json` defaults and `test.json`) name SQL files that run before the suite's own files. Paths are relative to the `tests/` directory; `tests/shared/` is the convention:

```
tests/
├── tests.json          # "defaults": { "setup": ["shared/documents.sql"] }
├── shared/
│   └── documents.sql   # e.g. create function pg_temp.create_test_document(...)
└── test_.../
```

- `"transaction"` — setup files are part of the `BEGIN`/`ROLLBACK` wrapper (setup phase), so `pg_temp` functions and `set_config` values they create are visible to every test file
- `"none"` / `"database"` — setup files run individually (own sessions; their results are not counted)

`pg_temp` functions are the recommended way to share fixtures: they live only for the session and leave nothing behind.

## Helper Library

Before every suite and flat file, debee creates a small assertion library in `pg_temp` (PostgreSQL 13+; on older servers it prints `debee: test helpers need PostgreSQL 13+, not loaded` and continues). Nothing is written to the database. Turn it off with `"helpers": false`.

Functions in `pg_temp` are never found through `search_path`, so always call them schema-qualified.

| Function | Fails when |
|----------|------------|
| `pg_temp.assert_eq(actual, expected, msg)` | `actual IS DISTINCT FROM expected` (null-safe; `int` vs `bigint` etc. are compatible) |
| `pg_temp.assert_ne(actual, unexpected, msg)` | values are equal |
| `pg_temp.assert_true(condition, msg)` / `assert_false` | condition is not true / not false (null fails both) |
| `pg_temp.assert_null(value, msg)` / `assert_not_null` | value is not null / is null |
| `pg_temp.assert_count(sql, expected, msg)` | `select count(*) from (<sql>)` differs |
| `pg_temp.assert_raises(sql, sqlstate, msg)` | `sql` raises nothing, or a different sqlstate (`null` = any error) |
| `pg_temp.assert_not_raises(sql, msg)` | `sql` raises |
| `pg_temp.fail(msg)` | always |
| `pg_temp.pass(msg)` / `pg_temp.skip(msg)` | — prints `  PASS: msg` / `  SKIP: msg` |
| `pg_temp.ctx_set(key, value)` | — stores a value for later files (session setting `debee_ctx.<key>`) |
| `pg_temp.ctx_get(key)` → text, `ctx_int`, `ctx_bigint`, `ctx_bool`, `ctx_date`, `ctx_jsonb` | the key was never set (also when a `suite/file` filter skipped the file that sets it) |
| `pg_temp.known_issue(issue, sql, msg)` | `sql` **passes**: the bug is fixed, remove the wrapper ([Known issues](#known-issues)) |

Failures raise `  FAIL: <msg> (expected …, got …)`. Example:

```sql
-- 000_setup.sql
select pg_temp.ctx_set('user_id', 1);

-- 001_update.sql
DO $$
DECLARE
	__r record;
BEGIN
	select * into __r from public.update_popup('test', pg_temp.ctx_bigint('user_id'), 42, _title := 'New');
	PERFORM pg_temp.assert_eq(__r.__title, 'New', 'title updated');
	PERFORM pg_temp.assert_raises(
		format('select public.update_popup(%L, %s, -1, _title := %L)', 'test', pg_temp.ctx_bigint('user_id'), 'x'),
		'90001', 'unknown popup');
	PERFORM pg_temp.pass('partial update');
END $$;
```

`assert_raises` raises its FAIL outside the error handler, so the test's own failure can never be mistaken for the expected error (the classic trap: `RAISE EXCEPTION 'FAIL…'` is `P0001`, the same sqlstate as many trigger errors). Since the SQL is passed as text, use `format()` with `%L` for values; the inline `BEGIN … EXCEPTION WHEN sqlstate … END` idiom still works where it reads better.

## Known Issues

A test that fails because of a known bug that is not fixed yet should neither fail every run nor be
turned into a `skip` (which hides it the same way a missing feature does). Wrap the check:

```sql
select pg_temp.known_issue('DH-412', $sql$
	select pg_temp.assert_eq((select total from public.get_summary(...)), 4, 'manager sees the team')
$sql$, 'manager default-scope total');

-- a whole DO block works too
select pg_temp.known_issue('DH-413', $sql$ do $d$ begin ... end $d$ $sql$, 'deputy total');
```

- The check fails (an assertion or any error): `  KNOWN ISSUE: manager default-scope total (DH-412: manager sees the team (expected 4, got NULL))`.
  It is counted on its own summary line, `KNOWN ISSUES: n`, and does not fail the run.
- The check passes: `  FAIL: … (known issue DH-412 passes now: remove its pg_temp.known_issue wrapper)` — a
  fixed bug can't stay marked.
- Whatever the check changed is rolled back (it runs in a subtransaction).

## Result Detection

The runner reads psql's output line by line. Each line counts at most once:

| Result | Line contains |
|--------|---------------|
| **KNOWN ISSUE** | `KNOWN ISSUE:` (from `pg_temp.known_issue`) |
| **FAIL** | the word `FAIL` |
| **ERROR** | `ERROR:` without `FAIL` — an SQL error that is not an assertion (typo, unexpected exception) |
| **SKIP** | the word `SKIP` |
| **PASS** | the word `PASS` |

- Whole words only: `PASSWORD`, `BYPASS`, `FAILED` do not count.
- The `psql:file:line:` prefix is ignored, and so are lines that echo SQL source on errors (`CONTEXT:`, `QUERY:`, `LINE n:`, `SQL statement "…"`, `PL/pgSQL function …`), so a message argument containing `PASS` is not miscounted.
- A test item passes when it has no FAIL and no ERROR line and psql exited 0 (or, in transaction mode, the setup phase completed).
- `SELECT`-style tests work too: a result row containing `PASS: …` counts as a pass.

Output is colorized: PASS green, FAIL / ERROR red, SKIP and KNOWN ISSUE yellow.

## Output Modes

By default, tests run in **silent mode** — only the summary and any failures are printed. This reduces noise when running from CI or AI tools.

Use `--test-verbose` to see all output including PASS lines.

```bash
# Verbose mode — full output with all PASS/FAIL lines
./debee.sh -o runTests --test-verbose
python debee.py -o runTests --test-verbose
.\debee.ps1 -Operations runTests -TestVerbose
```

**Silent mode output (all pass):**
```
=== Test Summary ===
PASSED: 4
FAILED: 0
Total:  4
Suites: 1 passed, 0 failed
Files:  1 passed, 0 failed
```

**Silent mode output (failures, a skip and an error):**
```
--- test_connection.sql --- FAILED
  psql:tests/test_connection.sql:3: ERROR:    FAIL: database connection failed

=== Test Summary ===
PASSED: 3
FAILED: 1
SKIPPED: 1
ERRORS: 1
Total:  4
Suites: 0 passed, 1 failed
Files:  0 passed, 1 failed
```

`SKIPPED`, `KNOWN ISSUES` and `ERRORS` are only printed when non-zero.

## Test Filtering

Use `--test-filter` (`-TestFilter` in PowerShell) to run a subset of tests. The filter is a comma-separated list of terms, matched against flat file names (`test_x.sql`) and suite folder names (`test_x`):

| Term | Selects |
|------|---------|
| `popup` | every test whose name contains `popup` |
| `test_popup_*` | glob (`*`, `?`, `[...]`), matched against the whole name, case-sensitive |
| `test_personal_document` | a term equal to a test's name selects only that test (not `test_personal_document_access`) |
| `@popups` | a group from `tests.json` |
| `test_popup_children/003` | only the matching file(s) of that suite; the suite's setup (shared setup + `000_*`) and cleanup (`900+`) still run. Both sides accept substrings and globs. |
| `!personal` | excludes matching tests (with only exclusions, everything else runs) |
| `all` | everything (the default) |

```bash
./debee.sh -o runTests --test-filter popup,api_keys
python debee.py -o runTests --test-filter "@documents,!personal"
.\debee.ps1 -Operations runTests -TestFilter test_popup_children/003
```

Groups are defined in `tests/tests.json`. Their entries are terms too, so they can use globs, other groups and exclusions:

```json
{
  "groups": {
    "popups": ["test_popup_*"],
    "documents": ["test_document_*", "test_delete_category", "test_recheck_document_states"],
    "everything_but_popups": ["all", "!@popups"]
  }
}
```

- The selected tests run in the normal order (`tests.json` `order`, then alphabetical), not in filter order.
- A term that matches nothing prints `Test filter term matched nothing: <term>`.
- If the whole filter matches nothing, or names an unknown group or a group that includes itself, `runTests` fails with exit code 1, so a stale filter in a Makefile or CI job does not pass silently.
- Excluding a single suite file (`!suite/file`) is not supported and is ignored with a warning.
