# Version Table

The `prepareVersionTable` operation generates documentation of all database objects found across your migration and ad-hoc scripts. The same index lets you list, show and compare the revisions of one object — a function as it was in version 9 against version 23, a table's CREATE plus its ALTERs — in your own diff tool, also across renames.

## Overview

Debee splits your SQL files into statements, records every CREATE / ALTER / DROP of a schema, table, view, materialized view, index, function, procedure or trigger with its file and line range, and produces a report with every object's complete change history.

```bash
# Generate version table
./debee.sh -o prepareVersionTable
python debee.py -o prepareVersionTable
.\debee.ps1 -Operations prepareVersionTable
```

## Output Formats

Configure which formats to generate via the `DBVERSIONTABLEFORMATS` environment variable (semicolon-separated). When unset, debee generates `json;md`:

```bash
DBVERSIONTABLEFORMATS=html;json;md;csv
```

| Format | Output File | Description |
|--------|-------------|-------------|
| `json` | `db-objects.json` | Machine-readable, full object details and history (with line ranges and routine signatures) |
| `md` | `db-objects.md` | Markdown table for documentation |
| `csv` | `db-objects.csv` | Spreadsheet-compatible format |
| `html` | `db-objects.html` | Interactive dashboard with filtering |

## Configuration

| Variable | Purpose | Example |
|----------|---------|---------|
| `DBVERSIONTABLEFORMATS` | Output formats to generate (default `json;md`) | `html;json;md` |
| `DBVERSIONTABLEOUTPUTFOLDER` | Directory for output files (default `.`) | `docs/` |
| `DBVERSIONTABLEFILENAME` | Base output filename without extension (default `db-objects`) | `db-objects` |
| `DBADHOCDIRECTORY` | Ad-hoc scripts to include in tracking | `ad-hoc-scripts/` |
| `DBDIFFTOOL` | Diff tool for `--diff` (see [Comparing an object over time](#comparing-an-object-over-time)) | `code --diff {left} {right}` |

## What Gets Tracked

### Files, in run order
1. Migrations `NNN_*.sql` (by number)
2. Post-update scripts `9N_*.sql` (e.g. `99_fix_permissions.sql`) — they run after every migration
3. `999-examples.sql` (the example file of a project template; it runs after the migrations)
4. Every `.sql` file under `DBADHOCDIRECTORY`, recursively, by path

### Object types
Schemas, tables, views, materialized views, indexes, functions, procedures, triggers.

### Operations
CREATE, CREATE OR REPLACE, ALTER (tables, views, materialized views, indexes), DROP (including `IF EXISTS` and lists: `drop table a, b`), and renames: `RENAME TO` / `SET SCHEMA` of tables, views, materialized views, indexes, functions, procedures and triggers, `ALTER SCHEMA ... RENAME TO` (see [Renames and directives](#renames-and-directives)).

### How statements are read
- Comments (`--`, nested `/* */`), string literals, quoted identifiers and psql backslash commands are understood, so commented-out SQL and text inside strings never count.
- **Function and procedure bodies are not read**: a `create temp table` or `drop table` inside a function runs when the function is called, not during the migration.
- **`DO` blocks are read**, because they run during the migration: DDL that starts a PL/pgSQL statement (`if ... then create table ...`) is recorded. DDL built as a string for `execute` can't be known without running it.
- Temporary tables and views are skipped (they don't outlive the session).
- Unqualified names go to the first schema of the file's `set search_path` (default `public`); every file starts fresh, because debee runs each file in its own psql session. Unquoted names are lower-cased, quoted names (`"Quoted Name"`) keep their case.
- An index lives in its table's schema; a trigger is identified by its table and name.
- Files saved with a UTF-8 BOM are read correctly; other files fall back to Latin-1.

### Per-object information
- Schema, object name, type (and the table, for triggers)
- The definition in effect: file, start and end line, operation, source (migration / ad-hoc)
- Every revision (change): file, start and end line, operation, source, its [version](#versions), and for routines the argument types
- The objects it continues or replaces, and the ones that continue or replace it

**Functions and procedures are tracked per overload.** Their argument types are normalized (names, defaults, typmods and function `OUT` arguments ignored; `int` / `int4` / `integer`, `int[]` / `integer[]`, `timestamp` / `timestamp without time zone` and similar aliases unified), so dropping one overload doesn't hide the others: the definition in effect is the newest overload that still exists.

### Not tracked
Types, domains, sequences, extensions, grants, `alter function` other than a rename, column renames (an ordinary ALTER of the table). Indexes and triggers dropped together with their table stay listed.

## Comparing an Object Over Time

The index points into your files instead of copying the SQL: a revision is shown or compared by cutting its line range out of the file at that moment. Use `extract-db-objects.py` directly from the project folder:

```bash
python extract-db-objects.py --list auth.get_user          # every revision, with version, file:lines and signature
python extract-db-objects.py --show auth.get_user          # SQL of the latest revision (--at -1)
python extract-db-objects.py --show auth.user_info --at v9 # the table as of the end of version 9
python extract-db-objects.py --diff auth.get_user          # the definition in effect vs the revision before it
python extract-db-objects.py --diff auth.get_user --from v9 --to v23
python extract-db-objects.py --diff auth.user_info --from @040 --to -1
python extract-db-objects.py --versions                    # every version: files, change count, title
python extract-db-objects.py --changes v23                 # what version 23 changed (or @077: one migration)
```

```
auth.get_user (function), 5 revisions:
    1  v1  CREATE_OR_REPLACE 002_functions.sql:10-11  (integer)
    2  v1  CREATE_OR_REPLACE 002_functions.sql:13-21  (integer)
    3  v2  CREATE_OR_REPLACE 002_functions.sql:23-24  (integer, character varying)
    4  v3  DROP              003_alter.sql:3-3  (integer)
 *  5      CREATE_OR_REPLACE adhoc/hotfix/fix_user.sql:1-2  (ad-hoc)  (integer, text)
  * = definition in effect
```

A **revision** is one change of one object; a **version** is a release of your database, see [Versions](#versions).

**Objects** are named `schema.name`, or just `name` when it is unique; triggers `schema.table.trigger`. When a name is ambiguous (an index and a function called the same), add `--type index`.

**Points** (`--at`, `--from`, `--to`):

| Form | Means |
|------|-------|
| `3` | revision 3 |
| `-1` | the latest revision (`-2` the one before it, ...) |
| `@040` | the last revision as of migration `040` (all files numbered `040`) |
| `v9` | the last revision as of the end of version 9 |
| `v1.1:keen_auth_permissions` | the same, for a version that exists in several components |

Without `--from` / `--to`, `--diff` compares the definition in effect with the definition before it — for a function, the one before it **of the same overload**, across renames; a DROP before a re-create is skipped. `--to` alone compares that point with the definition before it in the same way. When both points are the same revision (nothing changed between `v9` and `v12`), `--diff` says so instead of opening the tool.

`@NNN` and `vX` follow the line of the definition in effect: for a function its overload (and the overloads it [continues](#renames-and-directives)), so a change to another overload doesn't count. When that line has nothing yet at the point, the latest revision of any overload is used, with a note.

**Tables:** a revision that is an ALTER is shown together with the statements it builds on, back to the last CREATE, so `--show auth.user_info --at @040` reads as the table's definition at that point and a diff shows the ALTERs added in between.

### Versions

Versions come from the version-management calls in your numbered migrations:

```sql
select * from public.start_version_update('23', 'Performance fix', _component := 'main');
-- ... the changes of version 23, in this file or the next ones ...
select * from public.stop_version_update('23');
```

- Arguments may be positional (`_version, _title, _description, _component` / `_version, _component`) or named (`:=`, `=>`); only literal values are read.
- A version may span several files (`063_update_script_v9_part1.sql` … `part3.sql`).
- A version without a stop ends where the next version of the same component starts; one that never ends lasts to the last migration. `--versions` marks both.
- Components (`_component`, default `main`) are tracked separately; a revision belongs to the version started last. Write `v1.1:keen_auth_permissions` when the same version number exists in several components.
- Post-update (`9N_*.sql`) and ad-hoc scripts run outside versions.

```
$ python extract-db-objects.py --versions
  v9    16 changes   063_update_script_v9_part1.sql:24 .. 063_update_script_v9_part3.sql:210  "Move status badges to version level"
  v22   16 changes   076_update_script_v22.sql:7 .. 077_update_script_v23.sql:18 (ended by the next start, no stop)  "Per-tenant branded email templates"
  v23   1 change     077_update_script_v23.sql:18-223  "Performance fix for stage.process_imported_ad_objects"
```

### Renames and directives

An object keeps its history when it is renamed. These are read from the SQL, no marker needed:

- `alter table|view|materialized view|index ... rename to new` and `... set schema s`
- `alter function|procedure name(args) rename to new` / `set schema s`
- `alter trigger t on table rename to new`
- `alter schema s rename to s2`: every object of the schema moves
- triggers follow their table when it is renamed or moved; indexes follow it to another schema

The new name continues the old one: `--list` shows the revisions made under the old name (`as app.item`), points like `v3` reach back across the rename, and a table is shown back to its CREATE under the old name. The old name ends with `continued as ...`. A name used again later (the old table renamed to `item_old`, a new `item` created) is the same object, as with any drop and create.

When the change is a drop and a create, say how they relate with a **directive**: a `-- debee:` comment directly above the statement, or after it on its last line.

```sql
-- the same object under a new name or signature: the histories merge
drop function app.create_document(text);  -- debee:continued-by app.create_personal_document
create function app.create_personal_document(_title text, _owner_id uuid) ...

-- debee:continues app.get_item(integer)
create function app.get_item(_id integer, _name text) ...      -- a new overload carries on the old one

-- a different object took over: linked, the histories stay apart
-- debee:replaces app.document_tag, app.document_category
create table app.document_label (...);

drop function app.create_document(text);  -- debee:replaced-by app.create_entity

-- debee:ignore scratch table for the data copy
create table app.scratch (...);
```

| Directive | On | Means |
|-----------|----|-------|
| `continues <object>[, ...]` | CREATE | This object carries on `<object>`: its revisions are part of this one's history. |
| `continued-by <object>` | DROP | The same, written on the drop. The object may exist already or be created later. |
| `replaces <object>[, ...]` | CREATE | This object took over from `<object>` (one or several merged into it). Linked, not merged. |
| `replaced-by <object>[, ...]` | DROP | The same from the old side (also one object split into several). |
| `ignore` | any statement | Leave the statement out (text after it is a comment for the reader). Also works on a version call. |

- Objects are written as in SQL: `schema.name`, `name` (the file's current schema), `schema.table.trigger`; a routine may add its argument types, `app.get_item(integer)` — without them, its only (or latest) overload.
- One side is enough: `continues` on the CREATE or `continued-by` on the DROP.
- `--list` shows the links (`continues app.create_document(text) (v3, 004_v3.sql:2)`, `replaced by app.document_label (...)`), the JSON report has `continues`, `replaces`, `continued_by`, `replaced_by` per object and per update `name` (the name it was made under) and `renamed_to`.
- `--show` of an object at a point before the object it `replaces` was taken over says which object to look at instead.
- Mistakes are warnings, never guesses: an unknown directive, one on the wrong statement, an object that doesn't exist. `prepareVersionTable` prints them (`Warning: 005_v4.sql:10: unknown directive debee:renamed-from`); the other commands print their count.

### Diff tool

`--diff` writes the two revisions to temp files named after the object, revision, version and lines (`auth.get_user r3 (v2) - 002_functions.sql_23-24.sql`) and starts `DBDIFFTOOL` without waiting for it. Without `DBDIFFTOOL` it prints a unified diff. The variable is read from the environment, `.debee.env` or `debee.env` (put it in `.debee.env`: it's per machine), and can use `{left}`, `{right}`, `{left_title}` and `{right_title}`; without `{left}` the two files are appended.

| Tool | `DBDIFFTOOL` |
|------|--------------|
| WinMerge | `"C:\Program Files\WinMerge\WinMergeU.exe" /e /u /dl {left_title} /dr {right_title} {left} {right}` |
| VS Code | `code --diff {left} {right}` |
| Meld | `meld {left} {right}` |
| Beyond Compare | `bcompare {left} {right} /lefttitle={left_title} /righttitle={right_title}` |
| KDiff3 | `kdiff3 {left} {right} --L1 {left_title} --L2 {right_title}` |

`--tool "..."` overrides the variable for one run. Temp files live in `<temp>/debee-diff/` and are removed after a day.

### Cache

Parsed files are cached in `.debee/objects-cache.json` by content hash: a run parses only new or changed files, and `prepareVersionTable` fills the cache the compare commands use. The folder contains a `.gitignore` that ignores it, so there is nothing to add to yours. `--no-cache` parses everything; a new debee version with parser changes invalidates the cache by itself.

## extract-db-objects.py

The orchestrators call this script during `prepareVersionTable` (`--format <f> --output <file>`); it can also be run directly. Python 3.7+, standard library only.

```bash
python extract-db-objects.py --format markdown                       # report to stdout
python extract-db-objects.py --format json --output db-objects.json
DBADHOCDIRECTORY=hotfix-scripts/ python extract-db-objects.py --format html --output db-objects.html
```

| Option | Purpose |
|--------|---------|
| `--format json\|csv\|markdown\|html` | Report format (default `json`) |
| `--output FILE` | Report file (default stdout; messages always go to stderr) |
| `--list OBJECT` / `--show OBJECT` / `--diff OBJECT` | Revision commands (see above) |
| `--at`, `--from`, `--to` | Points for `--show` / `--diff` |
| `--versions` / `--changes POINT` | The versions; the changes of one version or migration |
| `--type TYPE` | Object type when a name is ambiguous |
| `--tool CMD` | Diff tool for this run |
| `--no-cache` | Parse every file |

Exit code 1 with an `Error: ...` message on stderr when an object, revision or version doesn't exist or a file can't be read.

## HTML Interactive Dashboard

The HTML output provides a full interactive dashboard for exploring database objects:

- **Real-time filtering** — 8 independent filter controls (schema, name, type, operation, file, migrations, ad-hoc, update count)
- **Click-to-filter** — click any schema, object name, or file to instantly filter
- **Responsive design** — desktop table view, mobile card layout
- **Local storage** — layout preferences persist across sessions
- **Conditional ad-hoc columns** — automatically hidden when no ad-hoc data exists

The dashboard is a single self-contained HTML file with embedded CSS and JavaScript — no external dependencies.

### Template

The HTML output is generated from `debee/version_table_template.html` (relative to the project folder); without it, a plain HTML table is written.

## Ad-Hoc Script Tracking

When `DBADHOCDIRECTORY` is configured, objects modified by ad-hoc scripts are tracked alongside migration changes:

- JSON (`last_update_source`) and CSV (`LastUpdateSource`, and `(migration)` / `(ad-hoc)` on every update) give the source of each change; Markdown and the dashboard list migration and ad-hoc updates in separate columns
- Ad-hoc files are reported by their path relative to the project folder (`ad-hoc-scripts/2026/fix.sql`)
- All formats support source classification
- No naming convention required for ad-hoc files — any `.sql` file is processed

```
# Example output row
| auth | fix\_permissions | function | ad-hoc-scripts/hotfix.sql | 15 | 1 | - | ad-hoc-scripts/hotfix.sql:15 |
```
