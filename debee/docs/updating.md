# Updating debee

`updateDebee` updates debee itself in the project folder from its [GitHub releases](https://github.com/KeenMate/debee/releases).
Run it from the folder with your `debee.env`, the one the scripts sit in:

```powershell
.\debee.ps1 -Operations updateDebee                     # the latest release
.\debee.ps1 -Operations updateDebee -ToVersion 1.5.0    # a specific one, from 1.5.0 on (also an older one)
```
```bash
./debee.sh -o updateDebee
python debee.py -o updateDebee --to-version 1.5.0
```

It downloads `debee-X.Y.Z.zip`, checks its SHA-256, lists what it will change and asks before it changes anything:

```
debee 1.5.0 -> 1.6.0
  update  debee.ps1
  add     debee/release-notes/1.6.0.md
  update  extract-db-objects.py
Type "yes" to update (anything else aborts): yes
Updated debee to 1.6.0 (3 files)
Copies of the replaced files: .debee/backup/1.5.0-20261204153012
Release notes: debee/release-notes/1.6.0.md
```

`-y` / `--yes` (`-Yes`) skips the question. The version may have a `v` (`v1.6.0`). `updateDebee` runs on its own,
not together with other operations, and the production confirmation (`DBPRODENVIRONMENT`) doesn't apply to it;
`--to-version` / `--force` given to another operation only print a warning. `debee.sh` needs Python 3 for it.

The new files are written next to the old ones first (`*.debee-new`) and then swapped in. When a swap fails, the
files already swapped are put back from the backup copies, so the folder stays on the old version.

## What a release contains

The zip has the layout of a project folder, so unpacking it by hand gives the same result:

```
debee.ps1  debee.sh  debee.py      the orchestrators, next to your migrations
extract-db-objects.py              prepareVersionTable
debee/
  manifest.json                    every file of the release with its SHA-256
  version_table_template.html      the HTML dashboard template
  ai/                              context files for AI assistants
  README.md  CHANGELOG.md  docs/  release-notes/X.Y.Z.md
  examples/tests/                  example runTests tests
```

Everything except the scripts is in `debee/`, so it never overwrites a `README.md`, `ai/` or `tests/` of your own.

## Choosing what to install

| Variable | Values | Default |
|----------|--------|---------|
| `DEBEESCRIPTS` | `ps1;sh;py`, the orchestrators to keep in the folder | the ones already in the folder |
| `DEBEEFEATURES` | `NAME:on` / `NAME:off` items separated by `;` | everything on |

Features:

| Feature | Files | Off also |
|---------|-------|----------|
| `AI` | `debee/ai/` | |
| `VERSIONTABLE` | `extract-db-objects.py`, `debee/version_table_template.html` | `prepareVersionTable` stops with an error |
| `DOCS` | `debee/README.md`, `debee/CHANGELOG.md`, `debee/docs/`, `debee/release-notes/`, `debee/examples/` | |

```bash
# debee.env: only the PowerShell script, no AI files, no version table
DEBEESCRIPTS=ps1
DEBEEFEATURES=AI:off;VERSIONTABLE:off
```

Names are not case-sensitive; `on` / `true` / `1` / `yes` and `off` / `false` / `0` / `no` are accepted. An
unknown script or feature stops `updateDebee` with an error. The settings come from the env file the run loads
(`debee.env`, or `debee.<name>.env` with `-e` / `-Environment`, plus its local override). When the running
script is one of the files to remove (`debee.sh -o updateDebee` with `DEBEESCRIPTS=ps1`), it says so in a warning
and removes itself.

## Files you changed

`debee/manifest.json` records what the last update installed. A file that differs from it was changed in the
project, for example a customised `version_table_template.html`:

- **Update:** `updateDebee` stops and lists the changed files. Run it again with `--force` (`-Force`) to
  overwrite them. Copies of everything an update replaces or removes go to
  `.debee/backup/<installed version>-<yyyyMMddHHmmss>/`, a new folder for every update.
- **Line endings** don't count as a change: files are compared with CRLF read as LF, so a checkout with
  `core.autocrlf` matches the release. Files are installed with LF line endings.
- **Removal** (a script dropped from `DEBEESCRIPTS`, a feature turned off, a file the new release no longer has):
  only files that are unchanged are removed. A changed one is left in place and listed.
- Files the manifest doesn't know (your own, or a debee older than 1.5.0 without a manifest) are never removed.
  On the first update from such a version the debee files are replaced, with copies in `.debee/backup/`.

`.debee/` ignores itself in git (it also holds the extractor's parse cache).

## Update check

When you run debee in a terminal, at most once a day, it prints one line when a newer release exists:

```
debee 1.6.0 is available (you have 1.5.0), update with: .\debee.ps1 -Operations updateDebee
```

The check only runs when stderr is a terminal: scripts, `docker build`, pipelines, captured or redirected output
and AI agents never make the request. The line goes to stderr, so it doesn't end up in captured output. The check
never installs anything, has a 2-second network timeout and stays silent when it can't reach the source. The time
of the last check is in `.debee/update-check.json`, shared by every run in the folder.

| `DEBEEUPDATECHECK` | Check |
|---|---|
| unset | on a terminal only |
| `true` | also without a terminal |
| `false` | never |

It is always skipped with `-q` / `--silent` and when the `CI` environment variable is set (to any value).

## Release source

`DEBEEUPDATEURL` points to another source: a URL with GitHub's release paths, or a local folder (a mirror, an
offline network). Either needs exactly this tree:

```
latest/download/debee.json           the latest release: {"version", "zip", "sha256"}
download/v1.6.0/debee.json           one per release
download/v1.6.0/debee-1.6.0.zip
```

A mirror copies these assets from the GitHub releases (`debee.json` and `debee-X.Y.Z.zip` of each version, plus
the latest `debee.json`); `.github/scripts/package-release.py` in the debee repository builds the same tree.

The SHA-256 in `debee.json` shows that the zip arrived complete and is the one the source describes. It is not
a signature: it comes from the same source as the zip, so use a source you trust.

## Upgrading from 1.4.x or older

Those versions have no `updateDebee`. Once, by hand:

1. Unpack the whole 1.5.0 zip into the project folder (or copy its scripts, `extract-db-objects.py` and the
   `debee/` folder). It brings `debee/manifest.json`, so from then on `updateDebee` knows what it installed.
2. Set `DEBEESCRIPTS` / `DEBEEFEATURES` in `debee.env` if you don't want everything; the next `updateDebee`
   removes what they leave out.
3. A customised `debee/version_table_template.html`: keep a copy before unpacking, the zip contains the
   template and overwrites it. From then on `updateDebee` notices local changes and stops instead.
4. Windows, zip downloaded with a browser: the unpacked files carry its "downloaded from the internet" mark, and
   PowerShell refuses `debee.ps1` with *is not digitally signed*. Run `Get-ChildItem -Recurse | Unblock-File` in
   the project folder once (or tick **Unblock** in the zip's Properties before unpacking). `updateDebee` doesn't
   set the mark.

If you unpacked an older zip into the project, its `ai/`, `postgresql/`, `release-notes/` and root `README.md` are
not used by debee and can be deleted (check first that they are not your own).
