# Configuration

Debee is entirely configuration-driven. All behavior is controlled through environment variables loaded from `.env` files.

## Environment File Loading

Debee loads two files, the second overriding the first:

| Run | Files |
|---|---|
| without `-e` | **`debee.env`** (committed), then **`.debee.env`** (local overrides, gitignored) |
| with `-e <name>` | **`debee.<name>.env`** (committed), then **`.debee.<name>.env`** (local overrides, gitignored) |

The first file must exist; the local one is optional. An environment file is complete on its own:
with `-e staging`, `debee.env` is **not** read.

```bash
./debee.sh -o updateDatabase              # debee.env + .debee.env
./debee.sh -e staging -o updateDatabase   # debee.staging.env + .debee.staging.env
```

Settings that decide *what runs* (scripts, operations, ranges) belong in the committed file, so every
developer and the CI do the same thing; the local file is for credentials and machine paths.

### Building on Another Env File (`DEBEEBASEENV`)

An environment that differs from another in a few settings names that file and keeps only the
differences:

```bash
# debee.gcp-test.env
DEBEEBASEENV=debee.env

DBDESTDB=dhub_test
DBCREATEONRESTORE=false
DBPOSTUPDATESCRIPTS=./99_fix_permissions.sql
```

`./debee.sh -e gcp-test` loads `debee.env`, then `debee.gcp-test.env`, then `.debee.gcp-test.env`;
later files win.

- **Any depth**: a base can name its own base (`debee.env` → `debee.test.env` → `debee.gcp-test.env`);
  the chain loads root first. One base per file.
- **Any setting** can be overridden (`PG*`, `DB*`, `DEBEE*`, your own); an empty value clears one
  (`DBPOSTUPDATESCRIPTS=`).
- **Only the chosen environment's local file** is read. `.debee.env` (your local password and host for
  the base) never reaches `-e gcp-test`.
- A **loop** (`a` → `b` → `a`) or a **missing base** stops the run before anything runs.
- Opt-in: without `DEBEEBASEENV` an env file stays complete on its own, so a prod file can't inherit a
  dev backup or recreate script by accident.

### Seeing the Result (`--print-env`, `--export-env`)

```
$ ./debee.sh -e gcp-test --print-env
Environment files: debee.env -> debee.gcp-test.env -> .debee.gcp-test.env
DBCONNECTDB=postgres  (debee.env)
DBDESTDB=dhub_test  (debee.gcp-test.env)
PGHOST=10.20.0.15  (.debee.gcp-test.env)
PGPASSWORD=********  (.debee.gcp-test.env)
```

`--print-env` (`-PrintEnv`) lists every setting the env files give, sorted, with the file it came from;
names containing `PASSWORD` are masked. `--export-env` (`-ExportEnv`) prints only `KEY=value` lines,
passwords included, for scripts that need the same connection (a migration toolkit, a CI step):

```bash
while IFS='=' read -r key value; do export "$key=$value"; done < <(./debee.sh -e gcp-test --export-env)
```

```powershell
.\debee.ps1 -Environment gcp-test -ExportEnv | ForEach-Object { $k, $v = $_ -split '=', 2; Set-Item "Env:$k" $v }
```

Both run nothing else and need no database.

## Environment Variables Reference

### Connection Settings

| Variable | Purpose | Example |
|----------|---------|---------|
| `PGHOST` | PostgreSQL host | `localhost` |
| `PGPORT` | PostgreSQL port | `5432` |
| `PGUSER` | PostgreSQL user | `postgres` |
| `PGPASSWORD` | PostgreSQL password | `secret` |
| `PGDATABASE` | Default libpq database (optional; standard libpq variable) | `postgres` |
| `DBCONNECTDB` | Admin database for connections (used for recreate/restore) | `postgres` |
| `DBDESTDB` | Target database name | `myapp_db` |

### Tool Paths

| Variable | Purpose | Example |
|----------|---------|---------|
| `DBPSQLFILE` | Path to psql executable | `psql` |
| `DBPGRESTOREFILE` | Path to pg_restore executable | `pg_restore` |

### Operations and psql Variables

| Variable | Purpose | Example |
|----------|---------|---------|
| `DBOPERATIONS` | Operations a run without `-o` / `-Operations` performs (default `fullService`; `debee.ps1` shows its help instead) | `recreateDatabase,restoreDatabase,postUpdateScripts` |
| `DBPSQLVARS` | Settings passed to every SQL file as psql variables, next to `DBDESTDB` and `DBENVIRONMENT` ([below](#psql-variables)) | `DBAPPROLE;DBOWNER` |
| `DEBEEBASEENV` | Env file this one builds on, loaded first ([above](#building-on-another-env-file-debeebaseenv)) | `debee.env` |

### Script Paths

| Variable | Purpose | Example |
|----------|---------|---------|
| `DBRECREATESCRIPT` | Path to your database recreation SQL | `scripts/recreate.sql` |
| `DBBACKUPFILE` | Path to your database backup | `backups/prod.dump` |
| `DBBACKUPTYPE` | Backup format: `custom` (default), `dir`, or `file` | `custom` |
| `DBPREUPDATESCRIPTS` | Pre-update scripts (semicolon-separated) | `hooks/pre1.sql;hooks/pre2.sql` |
| `DBPOSTUPDATESCRIPTS` | Post-update scripts (semicolon-separated) | `hooks/post.sql` |
| `DBADHOCDIRECTORY` | Directory containing ad-hoc/hotfix scripts | `ad-hoc-scripts/` |

### Restore Options

Used by `restoreDatabase` (and `fullService`).

| Variable | Purpose | Example |
|----------|---------|---------|
| `DBRESTOREJOBCOUNT` | Parallel `pg_restore` jobs (`-j`); defaults to 1 | `4` |
| `DBCREATEONRESTORE` | When `true`, create the database first (`pg_restore -C`) via `DBCONNECTDB` | `true` |

### Migration Range

| Variable | Purpose | Example |
|----------|---------|---------|
| `DBUPDATESTARTNUMBER` | First migration number to run | `1` |
| `DBUPDATEENDNUMBER` | Last migration number to run | `100` |

### Version Table

| Variable | Purpose | Example |
|----------|---------|---------|
| `DBVERSIONTABLEFORMATS` | Output formats (semicolon-separated); defaults to `json;md` | `html;json;md;csv` |
| `DBVERSIONTABLEOUTPUTFOLDER` | Output directory; defaults to `.` | `docs/` |
| `DBVERSIONTABLEFILENAME` | Base output filename (no extension); defaults to `db-objects` | `db-objects` |
| `DBDIFFTOOL` | Diff tool for `extract-db-objects.py --diff`; placeholders `{left}` `{right}` `{left_title}` `{right_title}`. Unset: unified diff on stdout. Best in `.debee.env` ([Version Table](version-table.md#diff-tool)) | `code --diff {left} {right}` |

### Safety

| Variable | Purpose | Example |
|----------|---------|---------|
| `DBPRODENVIRONMENT` | When `true`, marks the env file as production: debee prints a summary and requires you to type `yes` before any operation runs. Bypass with `-y`/`--yes` (or `-Yes` in PowerShell) for CI/automation. | `true` |

See [Operations → Production Confirmation](operations.md#production-confirmation) for details.

### Tests

| Variable | Purpose | Example |
|----------|---------|---------|
| `DBTESTSDIR` | Folder with the `runTests` tests (default `tests`) | `db/tests` |

See [Testing](testing.md).

### Self-Update

| Variable | Purpose | Example |
|----------|---------|---------|
| `DEBEESCRIPTS` | Orchestrators `updateDebee` keeps in the folder (default: the ones already there) | `ps1;py` |
| `DEBEEFEATURES` | Optional parts, `NAME:on` / `NAME:off` (default all on): `AI`, `VERSIONTABLE` (off also stops `prepareVersionTable`), `DOCS` | `AI:on;VERSIONTABLE:off` |
| `DEBEEUPDATECHECK` | The daily "debee X is available" line: unset = on a terminal only, `true` = also without one, `false` = never | `false` |
| `DEBEEUPDATEURL` | Release source: a URL with GitHub's release paths or a local folder (default `https://github.com/KeenMate/debee/releases`) | `\\fileserver\debee-releases` |

See [Updating](updating.md).

## psql Variables

Every SQL file debee runs — the recreate script, a plain-SQL restore, migrations, pre/post-update
scripts, `execSql` and the tests — gets these psql variables:

| Variable | Value |
|---|---|
| `DBDESTDB` | the target database |
| `DBENVIRONMENT` | the `-e` name (empty without one) |
| each name in `DBPSQLVARS` | that setting from the env files |

So one script serves every environment instead of a copy per database or role:

```sql
-- 00_recreate_database.sql
drop database if exists :"DBDESTDB";
create database :"DBDESTDB";

-- 99_fix_permissions.sql (DBPSQLVARS=DBAPPROLE, DBAPPROLE=myapp_app in each env file)
grant usage on schema app to :"DBAPPROLE";
```

`:"name"` quotes an identifier, `:'name'` a literal. psql does not expand variables inside quoted
literals or dollar-quoted bodies (`DO` blocks, functions): pass the value
in with `select set_config('myapp.role', :'DBAPPROLE', false);` and read `current_setting('myapp.role')` there. A name with `PASSWORD` in it is never passed (the
command line of a process is visible to other users of the machine); a name not set in the env files
is skipped with a warning.

## Local Overrides Pattern

Use `.debee.env` for settings that vary per developer (credentials, local paths):

```bash
# .debee.env (gitignored)
PGPASSWORD=my_local_password
PGHOST=localhost
DBBACKUPFILE=/home/me/backups/latest.dump
```

This keeps secrets out of version control while sharing the base configuration with the team.

## Example debee.env

```bash
# debee.env — base configuration

# Connection
PGHOST=localhost
PGPORT=5432
PGUSER=postgres
DBCONNECTDB=postgres
DBDESTDB=myapp_db

# Scripts
DBRECREATESCRIPT=scripts/recreate_database.sql
DBBACKUPFILE=backups/production.dump
DBBACKUPTYPE=custom
DBRESTOREJOBCOUNT=4
DBCREATEONRESTORE=false
DBPREUPDATESCRIPTS=hooks/pre_update.sql
DBPOSTUPDATESCRIPTS=hooks/post_update.sql
DBADHOCDIRECTORY=ad-hoc-scripts/

# Migration range
DBUPDATESTARTNUMBER=1
DBUPDATEENDNUMBER=999

# Version table output
DBVERSIONTABLEFORMATS=html;json;md
DBVERSIONTABLEOUTPUTFOLDER=.
DBVERSIONTABLEFILENAME=db-objects

# Tool paths (defaults work if tools are on PATH)
DBPSQLFILE=psql
DBPGRESTOREFILE=pg_restore
```

> **Production safety:** Add `DBPRODENVIRONMENT=true` (typically in a `debee.prod.env`) to require an
> interactive `yes` confirmation before any operation runs. See [Operations](operations.md#production-confirmation).

## Example Project Structure

```
project/
├── debee.ps1                    # The orchestrator
├── debee.env                    # Shared configuration
├── .debee.env                   # Local overrides (gitignored)
├── debee.staging.env            # Staging environment config
├── debee/                       # debee's own files (manifest, dashboard template, docs), see Updating
├── .debee/                      # Caches and update backups (ignores itself in git)
│
├── scripts/
│   └── recreate_database.sql    # Your recreation logic
│
├── backups/
│   └── production.dump          # Your database backup
│
├── 001_initial_schema.sql       # Your migrations, next to the scripts
├── 002_add_users.sql
├── 003_add_indexes.sql
│
├── hooks/
│   ├── pre_update.sql           # Your pre-update logic
│   └── post_update.sql          # Your post-update logic
│
└── ad-hoc-scripts/
    └── hotfix_permissions.sql   # Emergency fixes
```
