# Changelog - PostgreSQL Tools

All notable changes to the PostgreSQL database migration tools will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.6.0] - 2026-12-06

### Added
- **`pg_temp.known_issue(issue, sql, msg)`** test helper for a check that fails because of a known, unfixed bug. The check runs in a subtransaction; when it fails, the line `KNOWN ISSUE: msg (issue: failure)` is printed and counted on a new summary line `KNOWN ISSUES: n`, and the run does not fail. Once the check passes, it is a `FAIL` ("passes now: remove its pg_temp.known_issue wrapper"), so a fixed bug can't stay marked. Use it instead of `skip()`, which hid such bugs like a missing feature. Scenario `runtests-known-issue`.
- **psql variables in every SQL file debee runs**: the recreate script, a plain-SQL restore, migrations, pre/post-update scripts, `execSql` and the tests get `DBDESTDB`, `DBENVIRONMENT` (the `-e` name, empty without one) and the settings named in the new **`DBPSQLVARS`** (`DBAPPROLE;DBOWNER`). One recreate or permissions script now serves every environment (`create database :"DBDESTDB"`) instead of a copy per database or role. Names with `PASSWORD` are never passed; names not set in the env files are skipped with a warning. Scenario `psql-variables`.
- **`DBOPERATIONS`**: the operations a run without `-o` / `-Operations` performs (default `fullService`; `debee.ps1` still shows its help when neither is given). An environment names its steps (`recreateDatabase,restoreDatabase,postUpdateScripts`) instead of disabling migrations with an impossible `DBUPDATESTARTNUMBER`. Scenario `default-operations`.

- **`DEBEEBASEENV`**: an env file names the env file it builds on and keeps only its differences (`DEBEEBASEENV=debee.env` in `debee.gcp-test.env`). Bases chain to any depth and load root first, then the chosen file, then the chosen environment's local file; the local files of the bases are never read, so `.debee.env`'s password can't reach another environment. Any setting can be overridden, an empty value clears one; a loop or a missing base stops the run. Opt-in: a file without it stays complete on its own. Scenario `env-base`.
- **`--print-env` / `-PrintEnv`** lists the settings the env files give, sorted, with the file each came from (passwords masked); **`--export-env` / `-ExportEnv`** prints them as `KEY=value` lines for other scripts (migration toolkits, CI steps) so they stop copying debee's env loading. Both run nothing else and need no database.

### Changed
- `pg_temp.ctx_get` on a key that was never set adds "(a suite/file filter skips the files that set it?)" to its `FAIL`: running one file of a suite skips the earlier files that set the context.

### Fixed
- **Documentation of the env file loading order** (`docs/configuration.md`, `ai/configuration.txt`): with `-e NAME` debee reads `debee.NAME.env` and `.debee.NAME.env` only, not `debee.env` first; the docs said it layered all three. The scripts and `--llm` were right.
- **`debee.py` no longer crashes on output its console code page can't show.** With output redirected on Windows (a pipe, a file, an AI agent) Python writes cp1252, and a test failure or psql message with `č` / `Č` ended `runTests` with `UnicodeEncodeError` before the summary. Such characters are now printed as `?`. Scenario `runtests-unicode`.

## [1.5.1] - 2026-12-05

### Changed
- **The daily update check runs only when stderr is a terminal.** Scripts, `docker build`, pipelines, redirected output and AI agents no longer make the request: a fresh container checked on every build, and a blocked network could delay the run. `DEBEEUPDATECHECK=true` checks without a terminal too; `false`, `-q` and `CI` still turn it off.

## [1.5.0] - 2026-12-05

### Added
- **`updateDebee` operation**: updates debee itself in the project folder from its GitHub releases, the latest or `--to-version X` (`-ToVersion`). It downloads the zip, checks its SHA-256 and every file against the release manifest, lists the files it adds / updates / removes and asks first (`-y` skips). A file changed locally since the last update stops it unless `--force` (`-Force`); line endings don't count (CRLF is read as LF). Copies of replaced and removed files go to `.debee/backup/<installed version>-<timestamp>/`; when swapping the files in fails, the old ones are put back. Runs on its own, without other operations; `DBPRODENVIRONMENT` does not apply. `debee.sh` runs the same Python program as `debee.py`, `debee.ps1` has a native implementation. See `docs/updating.md`.
- **`DEBEESCRIPTS`** (`ps1;sh;py`): the orchestrators `updateDebee` keeps in the folder; default the ones already there. A script left out is removed when unchanged.
- **`DEBEEFEATURES`** (`AI:on;VERSIONTABLE:off;DOCS:on`, default all on): the optional parts `updateDebee` installs. `VERSIONTABLE:off` also makes `prepareVersionTable` fail with an error.
- **Daily update check**: a run prints `debee X is available (you have Y), update with: ...` on stderr when a newer release exists. At most once a day (`.debee/update-check.json`), 2-second network timeout, silent when offline, never installs. Off with `DEBEEUPDATECHECK=false`, `-q`, or `CI` set. `DEBEEUPDATEURL` points the check and `updateDebee` to another source (URL or local folder).

### Fixed
- `prepareVersionTable` shows the extractor's warnings from every format it generates, each once; until now only the first format's were shown, so a warning only the HTML output gives was lost. Only the extractor's stderr is read for them.
- `extract-db-objects.py`: routine arguments are compared the way Postgres names their types, so `drop function f(integer[])` drops `f(int[])` (arrays), and `timestamp`, `time`, `float`, `char` / `bpchar` and `timetz` match their long names. Before, such a function stayed "in effect" after its DROP.
- `extract-db-objects.py`: a `-- debee:` directive naming a procedure counts its OUT arguments (`-- debee:continues app.load(out int)`), as Postgres does for procedures; it found no such object before.
- `extract-db-objects.py`: a directive at the end of a DO block, with no statement after it, gives the "has no statement after it" warning instead of being dropped silently.
- `extract-db-objects.py --diff OBJECT --to P` without `--from` compares P with the definition before it in its line (same overload, a DROP skipped), like the default `--diff`; it took the revision before P in the list, which could be another overload or the DROP. A `--diff` with nothing before the definition in its line now says so instead of comparing an unrelated revision.
- `extract-db-objects.py` finds migrations named `*.SQL` on Linux too, as the orchestrators run them.

### Packaging
- **The release zip has the layout of a project folder**: the scripts and `extract-db-objects.py` in its root, everything else in `debee/` (`manifest.json`, `version_table_template.html`, `ai/`, `docs/`, `README.md`, `CHANGELOG.md`, `release-notes/`, `examples/tests/`). Until 1.4.0, `ai/`, `README.md` and `release-notes/` were in the zip root, so unpacking it into a project could overwrite the project's own files, and the scripts were in `postgresql/`.
- `.github/scripts/package-release.py` builds the zip, its `.sha256` and `debee.json` (the release description `updateDebee` reads); the release workflow publishes all three.

## [1.4.0] - 2026-12-04

### Added
- **Compare an object over time** with `extract-db-objects.py`: `--list OBJECT` prints every revision (change) of a schema / table / view / index / function / procedure / trigger with its version, file, line range, operation and (routines) argument types; `--show OBJECT [--at P]` prints the SQL at one point; `--diff OBJECT [--from P] [--to P]` compares two points in the tool from the new `DBDIFFTOOL` setting (environment, `.debee.env` or `debee.env`; placeholders `{left}` `{right}` `{left_title}` `{right_title}`; WinMerge, VS Code, Meld, Beyond Compare, KDiff3 examples in the docs) or prints a unified diff, and says "No change" when both points are the same revision. Points are `N` / `-N` (revision), `@NNN` (as of migration NNN) or `vX` / `vX:component` (as of the end of version X). A table revision that is an ALTER is shown with the statements back to its CREATE, so it reads as the table at that point. The default `--diff` compares the definition in effect with the revision before it of the same overload. The index stores only pointers (file, start and end line); the SQL is cut from the files when shown.
- **Versions from `start_version_update` / `stop_version_update`**: the calls are read (positional or named arguments, `_component`), a version may span several files, and one without a stop ends at the next start of its component. Every revision in a migration is tagged with its version (`version` and `component` per update in the JSON report). `--versions` lists them with their file range, change count and title; `--changes vX` (or `@NNN`) lists the object changes of one version or migration.
- **History across renames and drop-and-create**: `ALTER ... RENAME TO` / `SET SCHEMA` (tables, views, materialized views, indexes, functions, procedures, triggers) and `ALTER SCHEMA ... RENAME TO` are read, so the new name continues the old one (its revisions, points and the table rebuilt back to its CREATE); triggers follow their table, indexes follow it to another schema. Directives in a comment describe a drop and a create: `-- debee:continues OBJ` / `continued-by` (the same object: histories merge, also a function's new overload), `replaces` / `replaced-by` (another object took over: linked), `ignore` (leave a statement out). `--list` and the JSON report show the links; mistakes are warnings, which `prepareVersionTable` now prints. `@NNN` / `vX` points follow the overload of the definition in effect, and the default `--diff` skips a DROP before a re-create.
- **Parse cache** `.debee/objects-cache.json`: files are parsed again only when their SHA-256 changes (the folder ignores itself via its own `.gitignore`); `--no-cache` to bypass.
- **Report fields**: `last_update_end_line`, `last_update_operation`, per update `end_line` and (routines) `signature`, `table_name` for triggers. New object type `materialized view`.

### Changed
- **`extract-db-objects.py` rewritten** around a statement tokenizer (and laid out by the new BlissFramework Python guidelines: constants, models, helpers, providers, management, I/O). It now understands comments, string literals, quoted identifiers, dollar-quoted bodies and psql backslash commands instead of matching single lines:
  - code inside function and procedure bodies is no longer reported (a `create temp table` or `drop table` in a function body runs when the function is called, not during the migration); `DO` blocks are read, because they run during the migration;
  - temporary tables and views are no longer reported;
  - unqualified names go to the first schema of the file's `set search_path`;
  - indexes are reported in their table's schema (were `public`), triggers with their table (same-named triggers on different tables were merged), a schema object in its own schema (was `public`);
  - unquoted names are lower-cased (`Auth.User_Info` and `auth.user_info` were two objects).
- **Run order**: `9N_*.sql` post-update scripts come after all `NNN_*.sql` migrations (were sorted between `090` and `099`).
- **Ad-hoc files are reported by their path** relative to the project folder (were the bare file name).
- **Markdown / HTML update lists are chronological** (oldest first, latest at the bottom), as the code comments always said; they were newest first.
- **stdout carries only the report**; progress and summary go to stderr, so `extract-db-objects.py --format json > out.json` gives valid JSON. Unreadable files and unknown objects end with exit code 1.

### Fixed
- `alter table if exists x` / `alter table only x` reported tables named `if` / `only`.
- A `create function` with the name on the next line, a file saved with a UTF-8 BOM (first statement), `create table "Quoted"` and the second name of `drop table a, b` were missed.
- SQL inside `/* ... */` comments was reported as objects.
- `--format csv` without `--output` crashed (`sys` was not imported).
- `extract-db-objects.py` used `:=` and so needed Python 3.8, while the docs said 3.7; it runs on 3.7 again.

## [1.3.0] - 2026-12-04

### Added
- **Test filter syntax** for `--test-filter` / `-TestFilter`: comma-separated terms, each a name substring, a glob (`test_popup_*`, whole name, case-sensitive), an exact name (selects only that test, so `test_personal_document` no longer also picks `test_personal_document_access`), `@group`, `suite/file` (only the matching test files of a suite; its shared setup, `000_*` setup and `900+` cleanup still run), or `!term` to exclude. Only exclusions = everything else.
- **Test groups** in `tests/tests.json`: `"groups": { "popups": ["test_popup_*"], ... }`. Entries are terms themselves, so groups can nest (`@other`), use globs and exclusions (`["all", "!@popups"]`). Unknown groups and groups that include themselves are errors.

### Changed
- **A filter that matches nothing fails `runTests`** (error, exit code 1) instead of a warning, so stale filters in Makefiles or CI jobs are noticed. A single term that matches nothing while others do prints `Test filter term matched nothing: <term>`.
- **debee.ps1 no longer treats the filter as a regular expression** (it did until 1.1.x, unlike debee.py / debee.sh); use comma lists, globs or groups instead of `a|b`.

### Packaging
- **GitHub releases**: pushing a `vX.Y.Z` tag runs `.github/workflows/release.yml`, which checks versions / CHANGELOG / release notes (`.github/scripts/check-release.sh`), builds `debee-X.Y.Z.zip` with a `.sha256` and publishes the release with `release-notes/X.Y.Z.md` as its text.
- **Release notes**: `release-notes/<version>.md` is the per-release upgrade guide (template: `.github/release-notes-template.md`). `1.3.0.md` covers everything since 1.0.5, the last tagged version.

### Docs
- Requirements corrected: `debee.sh` needs Bash 4.3+ (name references, since 1.2.0), `debee.py` Python 3.7+ (`dataclasses`).

## [1.2.0] - 2026-12-03

### Added
- **Test helper library**: Before every suite and flat test file, `runTests` creates an assertion library in `pg_temp` (nothing is written to the database; PostgreSQL 13+, skipped with a notice on older servers): `assert_eq` / `assert_ne` (null-safe, `anycompatible`), `assert_true` / `assert_false`, `assert_null` / `assert_not_null`, `assert_count`, `assert_raises` / `assert_not_raises`, `fail`, `pass`, `skip`, and `ctx_set` / `ctx_get` / `ctx_int` / `ctx_bigint` / `ctx_bool` / `ctx_date` / `ctx_jsonb` for passing values between `DO` blocks and files. `assert_raises` raises its FAIL outside the error handler, so a test's own `P0001` failure can no longer be swallowed by an expected-error handler. The SQL is embedded byte-identical in all three orchestrators. Opt out with `"helpers": false`.
- **Project defaults in `tests/tests.json`**: a `defaults` object (`isolation`, `always_cleanup`, `continue_on_failure`, `search_path`, `setup`, `helpers`) applies to every suite; a suite's `test.json` overrides it. `setup` lists are appended (suite after defaults); `"inherit_setup": false` drops the inherited list. Flat files use the defaults' `search_path` and helpers.
- **`search_path` setting**: `SET search_path = <value>` before the suite's files (validated: letters, digits, `_`, `$`, `"`, `,`, spaces).
- **`continue_on_failure`** (default `true`): in `"transaction"` isolation the test phase runs with psql `ON_ERROR_STOP off` + `ON_ERROR_ROLLBACK on`, so every statement gets an implicit savepoint and a failing `DO` block no longer aborts the rest of the suite; in `"none"` / `"database"` the remaining files still run. Set `false` for the old stop-at-first-failure behavior.
- **Setup phase in transaction suites**: shared setup and `000_*` files run with `ON_ERROR_STOP on`; a failure is reported as `SETUP FAILED` and the tests are not run (instead of a cascade of follow-up failures).
- **`SKIPPED` and `ERRORS` in the test summary** (printed only when non-zero). `ERRORS` counts SQL errors that are not `FAIL` assertions.
- **`DBTESTSDIR`**: folder with the tests (default `tests`).
- **Unknown keys** in `test.json` / `tests.json` defaults produce a warning.

### Changed
- **Result detection is per line and whole-word**: each output line counts at most once (FAIL > ERROR > SKIP > PASS); `PASSWORD`, `BYPASS`, `FAILED` no longer count; the `psql:file:line:` prefix and error-context lines that echo SQL source (`CONTEXT:`, `QUERY:`, `LINE n:`, `SQL statement "…"`, `PL/pgSQL function …`) are ignored. Previously debee.py / debee.ps1 counted substring occurrences and debee.sh counted lines, so the three implementations reported different totals for the same tests.
- **A flat test file with an SQL error now fails** (previously psql exited 0 and the file passed if it printed no `FAIL`).
- **Test wrapper files** are written to the system temp directory instead of the suite folder, and run with `psql -X`.

### Fixed
- **Migration SQL errors were ignored** (all three): `updateDatabase`, `preUpdateScripts`, `postUpdateScripts`, `recreateDatabase`, `restoreDatabase` (file) and `execSql` with a file ran psql without `ON_ERROR_STOP`, so a failing statement ended with exit 0 and later statements and migrations still ran. psql now runs with `-v ON_ERROR_STOP=1`; debee stops at the failing file and exits 1.
- **`updateDatabase` ran non-`.sql` files** (debee.py, debee.sh): any `NNN_*` file was executed, e.g. `063_README.md`. Now only `^\d{3}_.*\.sql$` (extension case-insensitive), like debee.ps1; other files are reported as skipped.
- **Production confirmation bypassed in debee.ps1**: with no interactive input `Read-Host` returned `$null`, `.Trim()` threw a non-terminating error and the operation ran without confirmation on a `DBPRODENVIRONMENT=true` database. A null answer now aborts.
- **debee.ps1 exited 0 when an operation failed** (e.g. `runTests` with failing tests); it now exits 1 like debee.py and debee.sh.
- **debee.ps1 `Suites:` / `Files:` summary counts were wrong** (stray function output leaked into the results list).
- **Sample suite `tests/test_connectivity` was silently broken**: with `"isolation": "none"` its temp table from `000_setup.sql` was gone in `001` (separate session); the SQL error went unnoticed because it printed no `FAIL`. Switched to `"transaction"`; the new error detection reports such cases.

### Testing
- New sibling test project `debee-database`: scenario folders run against all three orchestrators with a harness (`check.py`) that compares exit codes, summaries, output and database state, and checks helper SQL / `--llm` parity.

## [1.1.2] - 2026-10-27

### Fixed
- **`extract-db-objects.py` reported an overload drop as a routine's latest version**: Objects are keyed by schema + name + type, so a `DROP FUNCTION f(text, text)` that removed only one overload became the function's "last update", pointing the version table at the drop instead of the surviving definition (seen with `public.check_version` in postgresql-permissions-model: 049's drop of the old 002 overload masked the real definition in 018). Functions and procedures now track live overloads by normalized argument types (names, defaults, typmods, and function `OUT` args ignored; common aliases like `int`/`bool` unified). A signature-specific DROP points the last update at the most recent surviving overload, or at the DROP when none remain. A DROP without an argument list still counts as dropping everything. The full update history is unchanged.

## [1.1.1] - 2026-09-23

### Fixed
- **`--llm` reference listed wrong `DBBACKUPTYPE` values**: The self-contained `--llm` reference document claimed `DBBACKUPTYPE` accepts `custom / plain / dir / tar`, but all three orchestrators only handle `custom` (default, `pg_restore -Fc`), `dir` (`pg_restore -Fd`), and `file` (`psql -f`) — any other value aborts with `Unknown backup type`. Corrected the two occurrences (operation summary and environment-variable list) to `custom / dir / file` in `debee.ps1`, `debee.sh`, and `debee.py`, keeping the `--llm` text byte-for-byte identical across all three. Version bumped to 1.1.1 in lockstep so the corrected reference is verifiable from `--version`.

### Docs
- **Documented flags and env vars added in 1.0.2–1.1.0**: The human-facing docs (`README.md`, `docs/configuration.md`, `docs/operations.md`, `docs/cross-platform.md`, `docs/version-table.md`) and the `ai/` context files had drifted behind the code. Added the `-q`/`--silent`, `-y`/`--yes`, `-V`/`--version`, `--test-verbose`, `-h`/`--help`, and `--llm` flags to every CLI reference; documented the `DBPRODENVIRONMENT` production-confirmation gate, silent mode, and the `DBCREATEONRESTORE`, `DBRESTOREJOBCOUNT`, `DBVERSIONTABLEFILENAME`, `DBVERSIONTABLEOUTPUTFOLDER`, and `PGDATABASE` environment variables. Corrected the `debee.ps1 -Operations` documentation (it has no default and shows help when omitted; only `debee.sh`/`debee.py` default to `fullService`). No behavioral change beyond the `--llm` text fix above.

## [1.1.0] - 2026-08-03

### Added
- **`--llm` reference flag**: New `--llm` flag (bash, Python) and `-Llm` switch (PowerShell) prints a single self-contained CLI reference document — concept, invocation for all three implementations, every operation, the `NNN_*.sql` naming convention, all options, the `.env` file resolution order, every environment variable, and the production-confirmation gate — designed to be pasted into an LLM/AI assistant as full context. Modeled on the `--llm` flag in the sibling `pure-admin-cli` project. The reference text is ASCII-only (no em-dashes or arrows) so it prints cleanly on Windows consoles regardless of code page, and is byte-for-byte identical across `debee.ps1`, `debee.sh`, and `debee.py`. Advertised in each script's short help. Version bumped to 1.1.0 across all three orchestrators.

## [1.0.5] - 2026-07-30

### Fixed
- **`restoreDatabase` broken in `debee.py` for custom/dir archives**: The pg_restore format flag was built as a single string `"-F c"` (or `"-F d"`) and passed as one element of the `subprocess.run` argv list. Because the list form bypasses the shell, no whitespace tokenization happens — pg_restore received a single argument `-F c` and parsed the format as `" c"`, aborting with `unrecognized archive format " c"; please specify "c", "d", or "t"`. Changed to the attached form `-Fc` / `-Fd` (a single valid token). Only `debee.py` was affected: `debee.sh` and `debee.ps1` already pass `-F` and the format letter as separate argv tokens. Version bumped in lockstep across all three orchestrators; no behavioral change to `debee.sh` / `debee.ps1`.

## [1.0.4] - 2026-06-19

### Fixed
- **Migration range resolution in production confirmation**: When `DBPRODENVIRONMENT=true` was set, the confirmation banner displayed `Migration range: -1 -> -1` even if `DBUPDATESTARTNUMBER` / `DBUPDATEENDNUMBER` were set in the env file. The fallback from CLI args to env vars was only resolved inside the file-gatherer, which ran *after* the confirmation. Resolution is now performed once right after env files load, so `Confirm-Production` and the file-gatherer share the same values. CLI args still take precedence over env vars. Fixed in `debee.ps1`, `debee.sh`, and `debee.py`.

### Changed
- **Friendlier range display**: Migration range output in the production confirmation banner and the "Scripts to run" warning now reads as `all` (both unset), `78 onwards` (only start set), `up to 100` (only end set), or `78 -> 100` (both set), instead of leaking the internal `-1` sentinels. Applies to all three orchestrators.

## [1.0.3] - 2026-05-31

### Fixed
- **PowerShell UTF-8 encoding**: `debee.ps1` now starts with a UTF-8 BOM (`EF BB BF`) so Windows PowerShell 5.1 decodes the script as UTF-8 instead of Windows-1252. Without the BOM, any non-ASCII content in the script (em-dashes, accented characters in help text or messages) was mangled at parse time, which surfaced as garbled console output and could break string comparisons. PowerShell 7+ already defaults to UTF-8 and is unaffected. `debee.sh` and `debee.py` versions bumped in lockstep — no behavioral change to those orchestrators.

## [1.0.2] - 2026-05-27

### Added
- **Silent mode**: New `-q`/`--silent` flag (bash, Python) and `-Silent`/`-q` switch (PowerShell) suppresses orchestration scaffolding output — env-file load messages, "Processing: <op>" / "Performing <op>..." banners, execSql banners, migration progress lines, and the final "All operations completed successfully!" line. Warnings, errors, and psql/pg_restore output remain visible, so piping `execSql --sql "..."` results no longer requires `2>/dev/null` tricks. Test runner output is unaffected (still controlled by `--test-verbose`).
- **Version flag**: New `-V`/`--version` flag (bash, Python) and `-Version`/`-V` switch (PowerShell) prints the orchestrator version and exits. Version constants (`DEBEE_VERSION` in bash, `__version__` in Python, `$DebeeVersion` in PowerShell) are now hard-coded at the top of each script so the CHANGELOG number is verifiable from the binary.

- **Production confirmation**: New env variable `DBPRODENVIRONMENT=true` marks an env file as production. When set, debee prints a summary (host, port, user, target DB, operations, SQL or migration range when applicable) and requires the user to type `yes` (full word, case-insensitive) before any operation runs. New `-y`/`--yes` flag (bash, Python) and `-Yes`/`-y` switch (PowerShell) bypasses the prompt for automation/CI use. The confirmation banner prints regardless of `--silent` — it is not orchestration chatter, it is a safety gate.

### Changed
- **PowerShell help screen**: `.\debee.ps1` (no args) previously triggered an interactive prompt for the mandatory `-Operations` parameter; it now prints a styled help screen listing operations, options, and examples. The `-Operations` parameter is no longer mandatory and has no default — running fullService is now an explicit choice (`-Operations fullService`) rather than the silent default of an empty invocation. New `-Help`/`-h`/`-?` switch shows the same screen explicitly.

### Docs
- **Windows UTF-8 setup**: New section in `docs/cross-platform.md` explaining how to mitigate `invalid byte sequence for encoding "UTF8"` errors when passing non-ASCII text via `--sql` on Windows. Covers per-shell configuration for PowerShell (`$PROFILE`), Git Bash (`~/.bashrc` + mintty), and Python (`PYTHONUTF8=1`), plus a `PGCLIENTENCODING=WIN1250` per-invocation fallback and the Windows system-wide UTF-8 locale toggle. No script changes — the fix lives in the shell environment, since debee passes `--sql` strings straight through to psql.

## [1.0.1] - 2026-03-05

### Fixed
- **Test Runner (transaction mode)**: SQL error messages (e.g., `ERROR: column does not exist`) are now shown in silent mode. Previously, only sections containing `FAIL` strings were displayed — psql errors without `FAIL` were silently swallowed, forcing users to rerun with `--test-verbose` or manual wrappers to diagnose failures. Fixed in all three orchestrators (`debee.ps1`, `debee.sh`, `debee.py`).

## [1.0.0] - 2024-01-25

### Added

#### Core Orchestrator (`debee.ps1`)
- **Migration Orchestration Engine**: PowerShell-based orchestrator for PostgreSQL operations
- **Environment Configuration System**: Support for `.env` files with environment-specific overrides
- **Operation Modes**:
  - `recreateDatabase`: Drop and recreate database from script
  - `restoreDatabase`: Restore from backup (file/directory/custom formats)
  - `updateDatabase`: Apply numbered migration files
  - `preUpdateScripts`: Execute pre-migration scripts
  - `postUpdateScripts`: Execute post-migration scripts
  - `fullService`: Run all operations in sequence
- **Migration File Processing**:
  - Numeric prefix pattern support (`XXX_description.sql`)
  - Range-based execution (`UpdateStartNumber`/`UpdateEndNumber`)
  - Automatic ordering of migration files
  - Special pattern support for `9X_` files and `999-examples.sql`
- **Backup Support**:
  - Multiple backup formats (file, directory, custom archive)
  - Configurable restore job count for parallel processing
  - Optional database creation during restore
- **Environment Variables**:
  - PostgreSQL connection settings (PGHOST, PGPORT, PGUSER, PGPASSWORD)
  - Database names configuration (DBCONNECTDB, DBDESTDB)
  - Tool paths configuration (DBPSQLFILE, DBPGRESTOREFILE)
  - Script paths for custom operations
- **Error Handling**:
  - Validation of operation parameters
  - File existence checks
  - Type safety for user prompts
  - Error stop mode for SQL execution (`-b` flag)

#### Database Object Extractor (`extract-db-objects.py`)
- **Object Detection** for PostgreSQL database objects:
  - Tables (including UNLOGGED and TEMPORARY)
  - Functions and Procedures
  - Indexes (including UNIQUE and CONCURRENT operations)
  - Views
  - Triggers
  - Schemas
- **Operation Tracking**:
  - CREATE operations
  - CREATE OR REPLACE operations
  - ALTER operations
  - DROP operations (with IF EXISTS support)
- **Change History**: Complete tracking of all modifications to each object
- **Multiple Output Formats**:
  - JSON with full object details and history
  - CSV for spreadsheet analysis
  - Markdown for documentation
- **Schema Support**: Full support for schema-qualified object names
- **File Pattern Recognition**:
  - Three-digit prefix pattern (`001_`, `002_`, etc.)
  - Special 90s pattern (`91_`, `92_`, etc.)
  - Examples file support (`999-examples.sql`)
- **Encoding Support**: Automatic fallback from UTF-8 to Latin-1
- **Summary Statistics**: Object counts by type and schema

#### Documentation
- **DEBEE_ORCHESTRATOR.md**: Comprehensive guide explaining orchestration architecture
- **README.md**: Main documentation with examples and configuration reference
- **CHANGELOG.md**: This file, tracking version history

### Architecture Decisions
- **Pure Orchestration Model**: No embedded SQL in orchestrator - all database logic in external files
- **Configuration-Driven**: All behavior controlled through environment variables
- **Stateless Execution**: Each run is independent, no state tracking between executions
- **Tool Agnostic**: Works with any PostgreSQL installation via psql/pg_restore
- **Cross-Platform**: PowerShell Core compatible for Windows/Linux/macOS

### Dependencies
- PowerShell 5.1+ (Windows) or PowerShell Core 6.0+ (Cross-platform)
- PostgreSQL client tools (psql, pg_restore)
- Python 3.6+ (for extract-db-objects.py)
- No external Python packages required (standard library only)

## [2.0.0] - 2024-01-25

### Added

#### Cross-Platform Orchestrators
- **debee.sh**: Complete Bash implementation of the orchestrator
  - Full feature parity with PowerShell version
  - Native Linux/macOS support
  - Color-coded output for better readability
  - Command-line argument parsing with getopt-style options
  - POSIX-compliant for maximum compatibility

- **debee.py**: Complete Python implementation of the orchestrator
  - Object-oriented architecture with `DebeeOrchestrator` class
  - Type hints for better code maintainability
  - Enum-based operation definitions
  - Enhanced error handling and subprocess management
  - Cross-platform compatibility (Windows/Linux/macOS)
  - Optional colored output with automatic TTY detection
  - `--no-color` flag for CI/CD environments

#### Common Features (Both New Orchestrators)
- **Consistent Interface**: Same command-line options across all implementations
- **Environment File Loading**: Support for main and local override files
- **Operation Modes**: All six operations from v1.0.0
- **Migration Range Selection**: Start/end number filtering
- **Error Propagation**: Proper exit codes for scripting
- **Verbose Logging**: Detailed operation progress reporting

### Changed
- **Project Structure**: Scripts now organized by database type (postgresql/)
- **Documentation**: Separated orchestrator documentation from main README

### Improved
- **Error Handling**: Better error messages and validation across all orchestrators
- **Platform Support**: Native implementations for each major platform
- **Code Maintainability**: Three independent implementations allow choosing based on environment

### Technical Details

#### debee.sh Implementation
- Uses bash built-in features for performance
- Array handling for file lists and operations
- Proper quote handling for paths with spaces
- Signal-safe script execution with `set -e`

#### debee.py Implementation
- Subprocess module for external command execution
- Path objects for file system operations
- Configurable output formatting
- Class-based design for extensibility

### Compatibility
| Orchestrator | Platform | Required Runtime |
|-------------|----------|------------------|
| debee.ps1   | Windows, Linux*, macOS* | PowerShell 5.1+ or PowerShell Core 6.0+ |
| debee.sh    | Linux, macOS, WSL | Bash 4.0+ |
| debee.py    | Windows, Linux, macOS | Python 3.6+ |

*With PowerShell Core installed

### Migration from v1.0.0
No breaking changes. All v1.0.0 configurations and scripts work with v2.0.0 orchestrators.
Choose the orchestrator that best fits your environment:
- Windows environments: Use `debee.ps1` (native) or `debee.py`
- Linux/macOS environments: Use `debee.sh` (native) or `debee.py`
- Mixed environments: Use `debee.py` for consistency

## [2.1.0] - 2025-01-25

### Added

#### Version Table Generation (`prepareVersionTable` operation)
- **New Operation**: `prepareVersionTable` available in all orchestrators (debee.ps1, debee.sh, debee.py)
- **Automated Documentation**: Generates comprehensive database object tracking tables
- **Dual Format Output**:
  - `db-objects.json`: Machine-readable format for further processing
  - `db-objects.md`: Human-readable markdown table for documentation
- **Complete Integration**: Leverages existing `extract-db-objects.py` script
- **Cross-Platform**: Consistent functionality across PowerShell, Bash, and Python implementations

#### Features
- **Object Extraction**: Automatically scans all migration files to identify database objects
- **Change Tracking**: Shows complete history of modifications for each object
- **Summary Statistics**: Provides counts by object type and schema
- **Markdown Table**: Generates formatted table matching postgresql-permissions-model format:
  - Schema and object name columns
  - Object type identification
  - Last update file and line number
  - Total update count
  - Complete update history with file references

#### Usage Examples
```bash
# Generate version table documentation
./debee.sh -o prepareVersionTable
./debee.ps1 -Operations prepareVersionTable
python debee.py -o prepareVersionTable
```

#### Output Files
- `db-objects.json`: Structured data with complete object history
- `db-objects.md`: Formatted markdown table for documentation

### Technical Implementation
- **Error Handling**: Validates Python availability and script existence
- **Python Detection**: Automatically detects `python3` or `python` commands
- **File Validation**: Ensures successful generation of both output formats
- **Consistent Interface**: Same operation name and behavior across all orchestrators

## [2.2.0] - 2025-01-25

### Added

#### Ad-hoc Scripts Support
- **New Configuration Variable**: `DBADHOCDIRECTORY` environment variable
  - Specifies directory containing emergency/hotfix scripts
  - Supports any SQL files for immediate database fixes
  - Scanned recursively for comprehensive coverage

#### Enhanced Object Extraction
- **Ad-hoc Integration**: `extract-db-objects.py` now scans ad-hoc scripts directory
- **Source Column**: Separate "Source" column distinguishes migration vs ad-hoc files for easy sorting
- **Clean Output**: No prefixes - clean file paths with dedicated column for source type
- **Comprehensive Tracking**: Objects modified by ad-hoc scripts tracked alongside migration changes
- **Update Classification**: Summary shows separate counts for migration vs ad-hoc updates

#### Configuration Integration
- **Environment Support**: All orchestrators recognize `DBADHOCDIRECTORY` configuration
- **Documentation**: Comprehensive examples and best practices for ad-hoc script management
- **Project Structure**: Updated recommended directory layout including ad-hoc scripts

### Use Cases
- **Emergency Fixes**: Quickly apply critical database patches
- **Hotfix Deployment**: Track emergency changes separate from planned migrations
- **Production Repairs**: Document urgent fixes that bypass normal migration process
- **Data Corrections**: Apply immediate data fixes while maintaining change history

### Features
- **Automatic Discovery**: Recursively scans configured directory for SQL files
- **Change Tracking**: Full history of what changed, when, and in which file
- **Source Classification**: Dedicated "Source" column shows "Migration" or "Ad-hoc"
- **Clean File Paths**: No prefixes clutter file names - source type in separate column
- **Sortable Output**: Easy to filter and sort by source type in all formats
- **Flexible Structure**: No naming conventions required - any SQL file is processed
- **Version Control**: Ad-hoc changes tracked in documentation like regular migrations

### Example Usage
```bash
# Set ad-hoc directory and generate documentation
DBADHOCDIRECTORY=hotfix-scripts/ python extract-db-objects.py --format markdown

# Shows output like:
# | auth | fix_user_permissions | function | hotfix-scripts/user_fix.sql | 15 | 1 | Ad-hoc | hotfix-scripts/user_fix.sql:15 |
```

### Migration from v2.1.0
Simply add `DBADHOCDIRECTORY=your-adhoc-directory/` to your environment configuration to enable the feature.

## [2.2.1] - 2025-01-25

### Fixed

#### Environment Variable Inheritance Issue
- **debee.py**: Fixed subprocess calls in `prepare_version_table()` operation to properly pass environment variables
  - Added `env=os.environ` parameter to both `extract-db-objects.py` subprocess calls
  - Ensures `DBADHOCDIRECTORY` and other environment variables are available to the Python subprocess
  - Resolves issue where ad-hoc scripts were not being detected when using Python orchestrator

#### Impact
- **debee.sh**: No changes needed - inherits environment variables automatically from parent shell
- **debee.ps1**: No changes needed - PowerShell handles environment variable inheritance correctly
- **debee.py**: Fixed to match behavior of other orchestrators

### Technical Details
The Python `subprocess.run()` calls were missing the `env` parameter, causing child processes to not receive environment variables set by the orchestrator. This specifically affected:
- Ad-hoc script detection via `DBADHOCDIRECTORY` environment variable
- Any other custom environment variables used by `extract-db-objects.py`

### Migration from v2.2.0
No configuration changes required. Existing setups will automatically benefit from the fix.

## [3.0.0] - 2025-01-27

### Added

#### HTML Interactive Dashboard
- **Complete HTML-based Version Table**: Interactive dashboard replacing markdown output
- **Professional UI Design**: Clean, Audi-inspired design with sophisticated styling
- **Real-time Filtering System**: 8 independent filter controls for comprehensive data exploration
  - Schema filter with text search
  - Object Name filter with text search
  - Object Type dropdown with all detected types
  - Operation filter for database operations (CREATE, ALTER, DROP, etc.)
  - Last File filter for finding specific migration files
  - Migration Updates filter for tracking specific migration scripts
  - Ad-hoc Updates filter for emergency script tracking
  - Minimum Update Count filter for finding frequently modified objects
- **Enhanced Data Display**: Rich information display with operation tracking
  - File:Line:Operation format showing exact change location and type
  - Complete migration and ad-hoc update history per object
  - Color-coded object type badges for quick identification
- **Advanced Interactions**: Clickable elements for intuitive filtering
  - Click any schema, object name, file name to instantly filter
  - Smart filename extraction from complex file:line:operation strings
  - Cross-column filtering for complex data exploration

#### Responsive Design System
- **Mobile-First Architecture**: Complete responsive design for all screen sizes
- **Card-Based Mobile Layout**: Touch-friendly card interface for mobile devices
  - Compact object cards showing all essential information
  - Optimized typography and spacing for mobile viewing
  - Natural page scrolling instead of constrained containers
- **Breakpoint System**: Professional responsive behavior
  - Desktop (1200px+): Full table with 4-column filter grid
  - Laptop (992px-1199px): Table with 3-column filter grid
  - Tablet (768px-991px): Table with 2-column filter grid
  - Mobile (<768px): Card layout with single-column filters
- **Adaptive Interface Elements**:
  - Header reorganization: Statistics hidden on mobile for space optimization
  - Icon-based controls using UTF-8 symbols for universal compatibility
  - Filter toggle: Show/hide filters on mobile to maximize content space
  - Layout toggle: Full-width mode removes all padding on mobile

#### Professional UI Components
- **Icon Button System**: Square 32x32px buttons with UTF-8 icons
  - Layout toggle: ◧ (contained) / ◨ (full width)
  - Filter toggle: ▲ (hide) / ▼ (show)
  - Hover states and tooltips for accessibility
- **Smart Statistics Display**: Dynamic positioning and visibility
  - Desktop: Column layout on right side of header
  - Mobile: Completely hidden to maximize content space
  - Real-time updates showing filtered vs total counts
- **Conditional Ad-hoc Support**: Intelligent feature detection
  - Automatically hides ad-hoc columns and filters when no ad-hoc data present
  - Dynamic column count and layout adjustment
  - Clean interface for projects not using ad-hoc scripts

#### Advanced Features
- **Local Storage Preferences**: Persistent user settings
  - Layout preference (contained/full-width) saved globally across all debee files
  - Automatic preference loading on page startup
  - Cross-session consistency for better user experience
- **Dynamic Height Management**: Optimized viewport utilization
  - Desktop filters visible: 55vh table height
  - Desktop filters hidden: 72vh table height for maximum data viewing
  - Mobile: Natural scrolling without height constraints
- **Enhanced Operation Tracking**: Complete database change history
  - Shows exact operation type (CREATE, CREATE_OR_REPLACE, ALTER, DROP)
  - File, line number, and operation in unified display format
  - Operation-based filtering for analyzing change patterns

### Enhanced

#### Extract DB Objects (`extract-db-objects.py`)
- **Operation Data Enhancement**: Added `last_update_operation` field to object tracking
- **HTML Template Integration**: Automatic template-based HTML generation
- **Ad-hoc Detection**: Smart detection of ad-hoc updates for conditional UI features
- **JavaScript Data Injection**: Dynamic data loading with operation information

#### Version Table Template (`version_table_template.html`)
- **Template-Based Generation**: Reusable template for consistent HTML output
- **Data Placeholder System**: Automatic data injection during generation
- **Cross-Platform Compatibility**: Works with all debee orchestrators

### Changed

#### User Interface Paradigm
- **From Static to Interactive**: Complete migration from markdown tables to interactive dashboard
- **Mobile-First Approach**: Responsive design prioritizing mobile user experience
- **Professional Aesthetics**: Modern, clean design suitable for enterprise environments

#### Data Presentation
- **Enhanced Information Density**: More data visible with better organization
- **Operation Visibility**: Database operations now prominently displayed
- **Smart Filtering**: Intuitive click-to-filter interaction model

### Technical Improvements

#### Performance Optimizations
- **Client-Side Processing**: All filtering and sorting happens in browser
- **Efficient Data Structure**: Optimized JavaScript data format
- **Minimal HTTP Requests**: Single-file solution with embedded assets

#### Code Organization
- **Modular JavaScript**: Well-structured code with clear separation of concerns
- **CSS Grid Layout**: Modern CSS for responsive design
- **Progressive Enhancement**: Works without JavaScript (basic table display)

### Accessibility Features
- **Keyboard Navigation**: Full keyboard support for all interactive elements
- **Screen Reader Support**: Proper ARIA labels and semantic HTML
- **High Contrast**: Professional color scheme with good contrast ratios
- **Touch-Friendly**: Appropriate touch targets for mobile devices

### Browser Compatibility
- **Modern Browsers**: Chrome, Firefox, Safari, Edge (latest versions)
- **Mobile Browsers**: iOS Safari, Chrome Mobile, Samsung Internet
- **Responsive Images**: Scales properly on high-DPI displays

### Migration from v2.2.1
- **Automatic HTML Generation**: Add `html` to `DBVERSIONTABLEFORMATS` environment variable
- **Template Inclusion**: Ensure `debee/version_table_template.html` is present in project
- **No Breaking Changes**: All existing markdown and JSON outputs continue to work
- **Enhanced Workflow**: HTML dashboard provides superior data exploration capabilities

### Example Usage
```bash
# Generate interactive HTML dashboard
DBVERSIONTABLEFORMATS="html;json;md" python extract-db-objects.py --format html --output db-objects.html

# Using orchestrators
./debee.sh -o prepareVersionTable  # Generates all configured formats including HTML
```

## [3.0.1] - 2025-11-26

### Fixed

#### File Filtering in Migration Processing
- **debee.ps1**: Fixed `Get-FilesByNumericPrefix` function to properly filter migration files
  - Added explicit validation for file pattern `^\d{3}_.*\.sql$`
  - Files must now start with exactly 3 digits, followed by underscore, and end with `.sql` extension
  - Prevents non-SQL files (like `ALL_TASKS_COMPLETE.md`) from being incorrectly processed
  - Adds informative skip message when files don't match expected pattern

#### Root Cause
The original filter `???_*` matched ANY 3 characters + underscore, not just digits. Files like `ALL_TASKS_COMPLETE.md` would pass the initial filter, then fail silently during numeric prefix extraction.

#### Impact
- Only affects `debee.ps1` orchestrator
- No configuration changes required
- Existing valid migration files (e.g., `060_create_table.sql`) continue to work normally

## [3.1.0] - 2026-02-28

### Added

#### Folder-Based Test Suite Framework (`runTests` operation)
- **Suite Directories**: Test suites can now be organized as `test_*/` directories alongside flat `test_*.sql` files
- **Optional Manifest**: `test.json` file in suite directories for metadata
  - `name`: Display name (default: folder name humanized, e.g. `test_user_permissions` → `User Permissions`)
  - `description`: Optional description shown in output header
  - `always_cleanup`: Controls whether cleanup phase runs on failure (default: `true`)
- **Phase Convention**: Files within suites are organized by numeric prefix
  - **000–899**: Main phase (setup + execution + verification), runs in order, stops on first error or FAIL
  - **900–999**: Cleanup phase, always runs if `always_cleanup` is true, failures logged as warnings
- **Suite Discovery**: Automatically discovers both flat `test_*.sql` files and `test_*/` directories in `tests/`
- **Enhanced Summary**: Per-suite and per-file result counts alongside PASS/FAIL totals
- **Sample Test Suite**: `test_connectivity/` suite with setup, verification, and cleanup phases

### Improved

#### Error Detection in Test Runner
- **psql Exit Code Handling**: Nonzero psql exit codes now count as automatic FAIL across all orchestrators
- Previously psql errors could be silently ignored if no FAIL string appeared in output

### Technical Details

#### New Helper Functions
| Orchestrator | Functions Added |
|-------------|----------------|
| debee.py | `_read_test_manifest()`, `_invoke_test_sql_file()`, `_invoke_flat_test()`, `_invoke_suite_test()` |
| debee.ps1 | `Read-TestManifest`, `Invoke-TestSqlFile`, `Invoke-FlatTest`, `Invoke-SuiteTest` |
| debee.sh | `read_test_manifest`, `invoke_test_sql_file`, `invoke_flat_test`, `invoke_suite_test` |

#### New Data Structures (debee.py)
- `TestManifest` dataclass: Holds suite manifest data with defaults
- `TestResult` dataclass: Structured test result with pass/fail counts and error flag

#### JSON Parsing (debee.sh)
- Uses `python3 -c` one-liner for JSON manifest parsing (Python already required by project)

### Migration from v3.0.1
- No breaking changes — existing flat `test_*.sql` files continue to work unchanged
- To use suites, create a `test_*/` directory inside `tests/` with numbered SQL files
- Optional `test.json` manifest for custom suite name/description

### Example Usage
```bash
# Run all tests (flat files + suites)
./debee.sh -o runTests
python debee.py -o runTests
.\debee.ps1 -Operations runTests

# Filter to run only suite tests
./debee.sh -o runTests --test-filter connectivity

# Filter to run only flat file tests
./debee.sh -o runTests --test-filter connection
```

## [3.2.0] - 2026-02-28

### Added

#### Test Suite Isolation Modes
- **Transaction Isolation** (`"isolation": "transaction"`): Wraps all setup + main files in a single `BEGIN`/`ROLLBACK` psql session
  - True transaction isolation — all changes are rolled back automatically
  - Uses `\set ON_ERROR_STOP on` to stop on SQL errors
  - Per-file output attribution via `>>>DEBEE_FILE: ...<<<` markers
  - Cleanup files (900-999) still run individually after the rollback
  - Temporary wrapper SQL file created and cleaned up in finally block
- **Database Isolation** (`"isolation": "database"`): Recreates and optionally restores the database before the suite
  - Calls existing `recreate_database()` before suite execution
  - Calls `restore_database()` if backup is configured (`DBBACKUPFILE`)
  - Switches back to `DBDESTDB` for test execution
  - Then runs shared setup + main files individually (same as `"none"`)
- **None Isolation** (`"isolation": "none"`): Current behavior, unchanged (default)
- Configured via `isolation` field in suite `test.json` manifest
- Unknown isolation values produce a warning and fall back to `"none"`

#### Shared Setup Scripts
- **`setup` field** in suite `test.json`: Array of paths relative to `tests/` directory
- Shared SQL files run before suite's own main files
- Enables reuse of common SQL (schema creation, seed data) across suites
- Works with all isolation modes:
  - `"none"`: Setup files run individually
  - `"transaction"`: Setup files included in the BEGIN/ROLLBACK wrapper
  - `"database"`: Setup files run individually after database recreation
- `tests/shared/` directory created as convention placeholder

#### Global Test Ordering
- **`tests/tests.json`**: Optional manifest for controlling test execution order
- `order` array specifies items to run first (in given order)
- Unlisted items follow alphabetically after ordered items
- If file is absent, current alphabetical behavior is preserved
- Works with `--test-filter` (ordering applied before filtering)

### Example Configuration

#### Suite `test.json` with isolation and shared setup:
```json
{
  "name": "Permissions Test",
  "description": "Test user permissions",
  "always_cleanup": true,
  "isolation": "transaction",
  "setup": ["shared/create_schema.sql", "shared/seed_data.sql"]
}
```

#### Global `tests/tests.json` with ordering:
```json
{
  "order": [
    "test_connection.sql",
    "test_connectivity"
  ]
}
```

### Technical Details

#### New Functions
| Orchestrator | Functions Added |
|-------------|----------------|
| debee.py | `_invoke_suite_transaction()` |
| debee.ps1 | `Invoke-SuiteTransaction` |
| debee.sh | `invoke_suite_transaction` |

#### Updated Data Structures
- `TestManifest` dataclass (debee.py): Added `isolation: str` and `setup: List[str]` fields
- Manifest hashtable (debee.ps1): Added `Isolation` and `Setup` keys
- Manifest globals (debee.sh): Added `_MANIFEST_ISOLATION` and `_MANIFEST_SETUP` variables

### Migration from v3.1.0
- No breaking changes — all existing test configurations work unchanged
- Add `"isolation": "transaction"` or `"isolation": "database"` to suite `test.json` to enable isolation
- Add `"setup": [...]` to suite `test.json` to enable shared setup scripts
- Create `tests/tests.json` with `"order": [...]` to control execution order

## [3.2.1] - 2026-02-28

### Added

#### Silent-by-Default Test Runner
- **`--test-verbose` flag**: All three orchestrators now default to **silent mode** when running tests
  - Silent mode only prints the summary block and any failures — PASS lines are suppressed
  - On failure, the relevant test/suite header and FAIL/ERROR lines are printed for context
  - Use `--test-verbose` (Bash, Python) or `-TestVerbose` (PowerShell) to restore full output
- **Token-efficient for AI tools**: Reduces output noise when tests pass, ideal for CI and AI-assisted workflows

#### Usage
```bash
# Silent mode (default) — only summary + failures
./debee.sh -o runTests
python debee.py -o runTests
.\debee.ps1 -Operations runTests

# Verbose mode — all PASS/FAIL lines shown (previous behavior)
./debee.sh -o runTests --test-verbose
python debee.py -o runTests --test-verbose
.\debee.ps1 -Operations runTests -TestVerbose
```

### Fixed

#### PowerShell Measure-Object Bug
- **debee.ps1**: Fixed `Measure-Object -Property PassCount -Sum` failing on hashtable results in test summary
  - Changed to `ForEach-Object { $_.PassCount } | Measure-Object -Sum` pattern
  - Same fix applied for `FailCount`
  - Root cause: `Measure-Object -Property` does not work on hashtable values, only on object properties

### Migration from v3.2.0
- No breaking changes — tests now produce less output by default
- Add `--test-verbose` or `-TestVerbose` to restore previous verbose behavior

## [Unreleased]

### Planned Features
- Migration history tracking table
- Dry-run mode for operations
- Rollback support for migrations
- Parallel migration execution
- Migration dependencies declaration
- Automatic backup before operations
- Migration validation and linting
- Support for stored procedure migrations
- Database comparison tools
- Migration generation from database changes

### Under Consideration
- Support for other databases (MySQL, SQL Server, Oracle)
- Web-based UI for migration management
- Integration with CI/CD pipelines
- Docker container support
- Cloud database support (RDS, Azure Database, Cloud SQL)
- Migration performance analytics
- Automated testing framework for migrations

---

## Version History Notes

### Versioning Strategy
- Major version (1.x.x): Breaking changes to configuration or command interface
- Minor version (x.1.x): New features that are backward compatible
- Patch version (x.x.1): Bug fixes and minor improvements

### Compatibility Matrix
| Tool Version | PostgreSQL | PowerShell | Python |
|--------------|------------|------------|---------|
| 1.0.0        | 9.6+       | 5.1+       | 3.6+    |

### Migration Path
Version 1.0.0 is the initial release. Future versions will include migration instructions if breaking changes are introduced.

### Support Policy
- Latest version: Full support
- Previous minor version: Security fixes only
- Older versions: Community support

---

*For bug reports and feature requests, please create an issue in the project repository.*