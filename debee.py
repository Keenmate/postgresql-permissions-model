#!/usr/bin/env python3
"""
Debee - PostgreSQL Migration Orchestrator (Python Version)
Pure orchestration script - all database logic lives in external SQL files
"""

__version__ = "1.6.0"

import os
import sys
import argparse
import subprocess
import re
import json
import tempfile
import fnmatch
from pathlib import Path
from typing import List, Dict, Optional, Tuple
from dataclasses import dataclass, field
from enum import Enum

# Color output support
class Colors:
    RED = '\033[0;31m'
    GREEN = '\033[0;32m'
    YELLOW = '\033[1;33m'
    NC = '\033[0m'  # No Color

    @classmethod
    def disable(cls):
        cls.RED = ''
        cls.GREEN = ''
        cls.YELLOW = ''
        cls.NC = ''

# Check if output supports colors
if not sys.stdout.isatty():
    Colors.disable()

class Operation(Enum):
    RECREATE_DATABASE = "recreateDatabase"
    RESTORE_DATABASE = "restoreDatabase"
    UPDATE_DATABASE = "updateDatabase"
    PRE_UPDATE_SCRIPTS = "preUpdateScripts"
    POST_UPDATE_SCRIPTS = "postUpdateScripts"
    PREPARE_VERSION_TABLE = "prepareVersionTable"
    EXEC_SQL = "execSql"
    RUN_TESTS = "runTests"
    FULL_SERVICE = "fullService"
    UPDATE_DEBEE = "updateDebee"

@dataclass
class TestManifest:
    """Manifest for a test suite directory (also the tests.json defaults for flat files)"""
    name: str = ""
    description: str = ""
    always_cleanup: bool = True
    isolation: str = "none"
    setup: List[str] = field(default_factory=list)
    continue_on_failure: bool = True
    search_path: str = ""
    helpers: bool = True

@dataclass
class TestResult:
    """Result of running a single test SQL file or suite"""
    name: str = ""
    passed: bool = True
    pass_count: int = 0
    fail_count: int = 0
    skip_count: int = 0
    known_count: int = 0
    error_count: int = 0
    error: bool = False
    setup_failed: bool = False
    is_suite: bool = False


# Keys accepted in tests.json "defaults" and in a suite test.json
TEST_DEFAULT_KEYS = {"isolation", "always_cleanup", "continue_on_failure", "search_path", "setup", "helpers"}
TEST_MANIFEST_KEYS = TEST_DEFAULT_KEYS | {"name", "description", "inherit_setup"}
SEARCH_PATH_VALID = re.compile(r'^[A-Za-z0-9_$", ]+$')
SUITE_FILE_PATTERN = re.compile(r'^(\d{3})_.*\.sql$', re.IGNORECASE)

# runTests result detection: one result per line, whole words only (PASSWORD is not a PASS).
# The psql:file:line: prefix is ignored, as are lines that echo SQL source on errors
# (CONTEXT / QUERY / LINE n / SQL statement "..." / PL/pgSQL function ...).
TEST_PSQL_PREFIX = re.compile(r'^psql:.*?:\d+: ')
TEST_CONTEXT_LINE = re.compile(r'^\s*(CONTEXT:|QUERY:|STATEMENT:|HINT:|LINE \d+:|SQL statement "|SQL function "|PL/pgSQL function |\^)')
TEST_FAIL_TOKEN = re.compile(r'(^|[^A-Za-z])FAIL([^A-Za-z]|$)')
TEST_KNOWN_TOKEN = re.compile(r'(^|[^A-Za-z])KNOWN ISSUE:')
TEST_SKIP_TOKEN = re.compile(r'(^|[^A-Za-z])SKIP([^A-Za-z]|$)')
TEST_PASS_TOKEN = re.compile(r'(^|[^A-Za-z])PASS([^A-Za-z]|$)')


def classify_test_line(line: str) -> Optional[str]:
    """PASS / FAIL / SKIP / KNOWN / ERROR (an error that is not a FAIL assertion) or None"""
    text = TEST_PSQL_PREFIX.sub('', line)
    if TEST_CONTEXT_LINE.match(text):
        return None
    if TEST_KNOWN_TOKEN.search(text):
        return "KNOWN"
    if TEST_FAIL_TOKEN.search(text):
        return "FAIL"
    if "ERROR:" in text:
        return "ERROR"
    if TEST_SKIP_TOKEN.search(text):
        return "SKIP"
    if TEST_PASS_TOKEN.search(text):
        return "PASS"
    return None


# Test helper library, created in pg_temp before every test file / suite (PostgreSQL 13+).
# Keep byte-identical with DEBEE_TEST_HELPERS_SQL in debee.sh and debee.ps1.
DEBEE_TEST_HELPERS_SQL = r"""
-- debee test helpers (pg_temp, PostgreSQL 13+)
create function pg_temp.fail(_msg text) returns void language plpgsql as $debee$
begin
	raise exception '  FAIL: %', _msg;
end $debee$;

create function pg_temp.pass(_msg text) returns void language plpgsql as $debee$
begin
	raise notice '  PASS: %', _msg;
end $debee$;

create function pg_temp.skip(_msg text) returns void language plpgsql as $debee$
begin
	raise notice '  SKIP: %', _msg;
end $debee$;

create function pg_temp.assert_eq(_actual anycompatible, _expected anycompatible, _msg text) returns void language plpgsql as $debee$
begin
	if _actual is distinct from _expected then
		raise exception '  FAIL: % (expected %, got %)', _msg, coalesce(_expected::text, 'NULL'), coalesce(_actual::text, 'NULL');
	end if;
end $debee$;

create function pg_temp.assert_ne(_actual anycompatible, _unexpected anycompatible, _msg text) returns void language plpgsql as $debee$
begin
	if _actual is not distinct from _unexpected then
		raise exception '  FAIL: % (got %)', _msg, coalesce(_actual::text, 'NULL');
	end if;
end $debee$;

create function pg_temp.assert_true(_condition boolean, _msg text) returns void language plpgsql as $debee$
begin
	if _condition is not true then
		raise exception '  FAIL: % (got %)', _msg, coalesce(_condition::text, 'NULL');
	end if;
end $debee$;

create function pg_temp.assert_false(_condition boolean, _msg text) returns void language plpgsql as $debee$
begin
	if _condition is not false then
		raise exception '  FAIL: % (got %)', _msg, coalesce(_condition::text, 'NULL');
	end if;
end $debee$;

create function pg_temp.assert_null(_value anycompatible, _msg text) returns void language plpgsql as $debee$
begin
	if _value is not null then
		raise exception '  FAIL: % (expected NULL, got %)', _msg, _value::text;
	end if;
end $debee$;

create function pg_temp.assert_not_null(_value anycompatible, _msg text) returns void language plpgsql as $debee$
begin
	if _value is null then
		raise exception '  FAIL: % (got NULL)', _msg;
	end if;
end $debee$;

create function pg_temp.assert_count(_sql text, _expected bigint, _msg text) returns void language plpgsql as $debee$
declare
	__count bigint;
begin
	execute format('select count(*) from (%s) __debee_count', _sql) into __count;
	if __count is distinct from _expected then
		raise exception '  FAIL: % (expected % rows, got %)', _msg, _expected, __count;
	end if;
end $debee$;

-- _sqlstate null = any error. The FAIL is raised outside the inner block, so the expected-error
-- handler can never swallow it.
create function pg_temp.assert_raises(_sql text, _sqlstate text, _msg text) returns void language plpgsql as $debee$
declare
	__state   text;
	__message text;
begin
	begin
		execute _sql;
	exception
		when others then
			get stacked diagnostics __state = returned_sqlstate, __message = message_text;
	end;
	if __state is null then
		raise exception '  FAIL: % (expected sqlstate %, nothing raised)', _msg, coalesce(_sqlstate, 'any');
	elsif _sqlstate is not null and __state <> _sqlstate then
		raise exception '  FAIL: % (expected sqlstate %, got %: %)', _msg, _sqlstate, __state, __message;
	end if;
end $debee$;

create function pg_temp.assert_not_raises(_sql text, _msg text) returns void language plpgsql as $debee$
declare
	__state   text;
	__message text;
begin
	begin
		execute _sql;
	exception
		when others then
			get stacked diagnostics __state = returned_sqlstate, __message = message_text;
	end;
	if __state is not null then
		raise exception '  FAIL: % (raised %: %)', _msg, __state, __message;
	end if;
end $debee$;

-- A check that fails because of a known bug that is not fixed yet: _sql (an assertion, a DO block) runs and
-- its failure is reported as KNOWN ISSUE, which does not fail the run. Once it passes, the bug is fixed and
-- it is a FAIL until the known_issue wrapper is removed.
create function pg_temp.known_issue(_issue text, _sql text, _msg text) returns void language plpgsql as $debee$
declare
	__failed  boolean := false;
	__message text;
begin
	begin
		execute _sql;
	exception
		when others then
			get stacked diagnostics __message = message_text;
			__failed := true;
	end;
	if not __failed then
		raise exception '  FAIL: % (known issue % passes now: remove its pg_temp.known_issue wrapper)', _msg, _issue;
	end if;
	raise notice '  KNOWN ISSUE: % (%: %)', _msg, _issue, regexp_replace(__message, '^\s*FAIL:\s*', '');
end $debee$;

-- Context between DO blocks: session settings debee_ctx.<key>, rolled back with the transaction
create function pg_temp.ctx_set(_key text, _value anycompatible) returns void language plpgsql as $debee$
begin
	perform set_config('debee_ctx.' || _key, _value::text, false);
end $debee$;

create function pg_temp.ctx_get(_key text) returns text language plpgsql as $debee$
declare
	__value text := current_setting('debee_ctx.' || _key, true);
begin
	if __value is null then
		raise exception '  FAIL: context key "%" is not set (a suite/file filter skips the files that set it?)', _key;
	end if;
	return __value;
end $debee$;

create function pg_temp.ctx_int(_key text) returns int language sql as $debee$ select nullif(pg_temp.ctx_get(_key), '')::int $debee$;
create function pg_temp.ctx_bigint(_key text) returns bigint language sql as $debee$ select nullif(pg_temp.ctx_get(_key), '')::bigint $debee$;
create function pg_temp.ctx_bool(_key text) returns boolean language sql as $debee$ select nullif(pg_temp.ctx_get(_key), '')::boolean $debee$;
create function pg_temp.ctx_date(_key text) returns date language sql as $debee$ select nullif(pg_temp.ctx_get(_key), '')::date $debee$;
create function pg_temp.ctx_jsonb(_key text) returns jsonb language sql as $debee$ select nullif(pg_temp.ctx_get(_key), '')::jsonb $debee$;
"""


# updateDebee and the daily update check, run in-process by run_updater().
# Keep byte-identical with DEBEE_UPDATER_PY in debee.sh; debee.ps1 has the same steps natively.
DEBEE_UPDATER_PY = r'''
# debee updater: updateDebee and the update check (Python 3.7+, standard library only)
# Keep byte-identical with DEBEE_UPDATER_PY in debee.py and debee.sh; debee.ps1 has the same steps.
#   check  --current VERSION --command HINT
#   update --current VERSION --running sh|py [--to-version X] [--yes] [--force] [--end-run [--silent]]
# update exits 0 done, 1 failed, 3 aborted by the user (the caller adds no error line). With --end-run
# it ends the debee run itself (closing line, exit 0 or 1): debee.sh execs into it.
import argparse
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
import time
import urllib.request
import zipfile
from collections import namedtuple
from pathlib import Path

DEFAULT_URL = "https://github.com/KeenMate/debee/releases"
SCRIPT_FILES = {"ps1": "debee.ps1", "sh": "debee.sh", "py": "debee.py"}
FEATURES = ("AI", "VERSIONTABLE", "DOCS")
ON_VALUES = ("on", "true", "1", "yes")
OFF_VALUES = ("off", "false", "0", "no")
MANIFEST = "debee/manifest.json"
STATE_DIR = Path(".debee")
CHECK_FILE = STATE_DIR / "update-check.json"
CHECK_INTERVAL = 24 * 60 * 60
CHECK_TIMEOUT = 2
DOWNLOAD_TIMEOUT = 60
FIRST_RELEASE = "1.5.0"
VERSION_PATTERN = re.compile(r"^[0-9A-Za-z._-]+$")
ZIP_PATTERN = re.compile(r"^debee-[0-9A-Za-z._-]+\.zip$")
SHA256_PATTERN = re.compile(r"^[0-9a-fA-F]{64}$")
EXIT_ABORTED = 3
COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")

UpdateAction = namedtuple("UpdateAction", "verb path")  # verb: add, update, remove
KeptFile = namedtuple("KeptFile", "path reason")  # not removed, and why
UpdatePlan = namedtuple("UpdatePlan", "actions conflicts kept")


def format_colored(color, text):
    return "\033[" + color + "m" + text + "\033[0m" if COLOR else text


def print_error(message):
    sys.stdout.flush()
    print(format_colored("0;31", "Error: " + message), file=sys.stderr)


def print_warning(message):
    print(format_colored("1;33", "Warning: " + message))


def print_kept_files(kept):
    for kept_file in kept:
        print("Left in place, " + kept_file.reason + ": " + kept_file.path)


def get_release_source_url():
    return os.environ.get("DEBEEUPDATEURL", "").strip() or DEFAULT_URL


def get_version_key(version):
    """Comparable key: 1.5 == 1.5.0, 1.5.0-rc1 < 1.5.0, anything unparsable is older than any version"""
    core, _, suffix = version.partition("-")
    try:
        parts = [int(part) for part in core.split(".")]
    except ValueError:
        return (-1,)
    parts += [0] * (3 - len(parts))
    return tuple(parts) + (0 if suffix else 1,)


def is_safe_path(path):
    """A plain relative path inside the project folder"""
    return (isinstance(path, str) and path != "" and not path.startswith(("/", "\\")) and ":" not in path
            and ".." not in path.replace("\\", "/").split("/"))


def fetch_release_file(base_url, path, timeout):
    """A file of the release source: GitHub (or another http server) or a local folder"""
    if base_url.lower().startswith(("http://", "https://")):
        request = urllib.request.Request(base_url.rstrip("/") + "/" + path, headers={"User-Agent": "debee"})
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.read()
    return (Path(base_url) / path).read_bytes()


def fetch_release(base_url, version, timeout):
    """The release description debee.json ({version, zip, sha256}) of a version, or of the latest release"""
    path = "download/v" + version + "/debee.json" if version else "latest/download/debee.json"
    release = json.loads(fetch_release_file(base_url, path, timeout).decode("utf-8"))
    if (not isinstance(release, dict)
            or not all(isinstance(release.get(key), str) for key in ("version", "zip", "sha256"))
            or not VERSION_PATTERN.match(release["version"]) or not ZIP_PATTERN.match(release["zip"])
            or not SHA256_PATTERN.match(release["sha256"])):
        raise ValueError(path + " is not a debee release description")
    return release


def parse_setting_list(value):
    """'a; b,c' -> ['a', 'b', 'c']"""
    return [item.strip() for item in value.replace(",", ";").split(";") if item.strip()]


def get_selected_scripts(running):
    """DEBEESCRIPTS as groups (ps1, sh, py); default the scripts in the folder, else the running one"""
    value = os.environ.get("DEBEESCRIPTS", "").strip()
    if not value:
        present = {group for group, name in SCRIPT_FILES.items() if Path(name).is_file()}
        return present or {running}
    scripts = set()
    for item in parse_setting_list(value):
        group = item.lower().lstrip(".")
        if group not in SCRIPT_FILES:
            raise ValueError("DEBEESCRIPTS: unknown script '" + item + "' (use ps1, sh, py)")
        scripts.add(group)
    return scripts


def get_enabled_features():
    """DEBEEFEATURES (NAME:on|off;...) as the set of features that are on; a mistake raises"""
    features = set(FEATURES)
    for item in parse_setting_list(os.environ.get("DEBEEFEATURES", "")):
        written, _, state = item.partition(":")
        name, state = written.strip().upper(), state.strip().lower()
        if name not in FEATURES:
            raise ValueError("DEBEEFEATURES: unknown feature '" + written.strip() + "' (use AI, VERSIONTABLE, DOCS)")
        if state in ON_VALUES:
            features.add(name)
        elif state in OFF_VALUES:
            features.discard(name)
        else:
            raise ValueError("DEBEEFEATURES: '" + item + "' must be NAME:on or NAME:off")
    return features


def get_sha256(path):
    """SHA-256 with CRLF read as LF, so a checkout with Windows line endings matches the release"""
    return hashlib.sha256(Path(path).read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def get_installed_manifest(path):
    """(version, files) of the installed debee/manifest.json; entries with unsafe paths are ignored"""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        version, files = data.get("version", ""), data.get("files", {})
        if not isinstance(version, str) or not isinstance(files, dict):
            return "", {}
        return version, {file_path: entry for file_path, entry in files.items()
                         if is_safe_path(file_path) and isinstance(entry, dict)}
    except (OSError, ValueError, AttributeError):
        return "", {}


def get_release_manifest(source_root):
    """files of the release's debee/manifest.json, each checked against the extracted zip"""
    manifest_path = source_root / MANIFEST
    if not manifest_path.is_file():
        raise ValueError("no " + MANIFEST)
    try:
        files = json.loads(manifest_path.read_text(encoding="utf-8")).get("files")
    except (ValueError, AttributeError):
        files = None
    if not isinstance(files, dict) or not files:
        raise ValueError("no files in " + MANIFEST)
    for path, entry in files.items():
        if not is_safe_path(path) or path == MANIFEST:
            raise ValueError("unsafe path in " + MANIFEST + ": " + path)
        source = source_root / path
        if not isinstance(entry, dict) or not source.is_file() or get_sha256(source) != entry.get("sha256"):
            raise ValueError(path + " does not match the release manifest")
    return files


def save_manifest(source_root):
    Path(MANIFEST).parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(str(source_root / MANIFEST), MANIFEST)


def ensure_state_dir():
    STATE_DIR.mkdir(exist_ok=True)
    ignore = STATE_DIR / ".gitignore"
    if not ignore.exists():
        ignore.write_text("*\n", encoding="utf-8")  # the folder ignores itself


def run_update_check(current, command):
    """At most once a day: one line on stderr when a newer release exists. Never fails the run."""
    if os.environ.get("DEBEEUPDATECHECK", "").strip().lower() in OFF_VALUES or os.environ.get("CI"):
        return 0
    base_url = get_release_source_url()
    try:
        state = json.loads(CHECK_FILE.read_text(encoding="utf-8"))
        is_fresh = state.get("url") == base_url and 0 <= time.time() - float(state.get("checked", 0)) < CHECK_INTERVAL
        latest = state.get("latest") or ""
    except (OSError, ValueError, TypeError, AttributeError):
        is_fresh, latest = False, ""
    if not is_fresh:
        try:
            latest = fetch_release(base_url, None, CHECK_TIMEOUT)["version"]
        except Exception:  # offline, blocked, a bad answer: the check stays silent
            latest = ""
        try:
            ensure_state_dir()
            state = {"url": base_url, "checked": int(time.time()), "latest": latest}
            CHECK_FILE.write_text(json.dumps(state, separators=(",", ":")), encoding="utf-8")  # as debee.ps1 writes it
        except OSError:
            pass
    if isinstance(latest, str) and latest and get_version_key(latest) > get_version_key(current):
        sys.stdout.flush()
        print(format_colored("1;33", "debee " + latest + " is available (you have " + current + "), update with: "
                             + command), file=sys.stderr)
    return 0


def extract_release(archive_bytes, folder):
    archive_path = Path(folder) / "release.zip"
    archive_path.write_bytes(archive_bytes)
    root = Path(folder) / "release"
    with zipfile.ZipFile(str(archive_path)) as archive:
        for name in archive.namelist():
            if not is_safe_path(name):
                raise ValueError("unsafe path in the release zip: " + name)
        archive.extractall(str(root))
    return root


def get_update_plan(new_files, old_files, wanted):
    """What to add, update and remove; local changes in the way (conflicts); files left alone and why"""
    actions, conflicts, kept = [], [], []
    for path in sorted(wanted):
        target = Path(path)
        if not target.is_file():
            actions.append(UpdateAction("add", path))
            continue
        current = get_sha256(target)
        if current == new_files[path]["sha256"]:
            continue
        installed = old_files.get(path, {}).get("sha256")
        if installed and current != installed:
            conflicts.append(path)
        actions.append(UpdateAction("update", path))
    for path in sorted((set(old_files) | set(new_files)) - wanted):
        target = Path(path)
        if not target.is_file():
            continue
        installed = old_files.get(path, {}).get("sha256")
        if not installed:
            kept.append(KeptFile(path, "not installed by updateDebee"))
        elif get_sha256(target) in (installed, new_files.get(path, {}).get("sha256")):
            actions.append(UpdateAction("remove", path))
        else:
            kept.append(KeptFile(path, "changed locally"))
    return UpdatePlan(actions, conflicts, kept)


def delete_empty_folders(path):
    folder = Path(path).parent
    while folder.parts and folder.parts[0] == "debee" and folder.is_dir() and not any(folder.iterdir()):
        folder.rmdir()
        folder = folder.parent


def get_staged_path(path):
    return Path(path).with_name(Path(path).name + ".debee-new")


def delete_staged_files(steps):
    for step in steps:
        if step.verb != "remove" and get_staged_path(step.path).exists():
            get_staged_path(step.path).unlink()


def process_update_actions(actions, source_root, backup_dir):
    """Stage every new file and back up every replaced one, then swap them in; on an error undo what was done"""
    steps = actions + [UpdateAction("update" if Path(MANIFEST).is_file() else "add", MANIFEST)]
    try:
        for step in steps:
            target = Path(step.path)
            if step.verb != "add" and target.is_file():
                copy = backup_dir / step.path
                copy.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(str(target), str(copy))
            if step.verb != "remove":
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(str(source_root / step.path), str(get_staged_path(step.path)))
                if step.path.endswith(".sh"):
                    os.chmod(str(get_staged_path(step.path)), 0o755)
    except OSError:
        delete_staged_files(steps)
        raise
    done = []
    try:
        for step in steps:
            if step.verb == "remove":
                Path(step.path).unlink()
                delete_empty_folders(step.path)
            else:
                os.replace(str(get_staged_path(step.path)), step.path)  # a running debee.sh keeps reading the old file
            done.append(step)
    except OSError as error:
        try:
            for step in reversed(done):
                if step.verb == "add":
                    Path(step.path).unlink()
                    delete_empty_folders(step.path)
                else:
                    Path(step.path).parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(str(backup_dir / step.path), step.path)
            delete_staged_files(steps)
        except OSError as undo_error:
            raise OSError(str(error) + "; undoing it failed too (" + str(undo_error) + "), copies of the replaced files"
                          + " are in " + backup_dir.as_posix())
        raise OSError(str(error) + "; nothing was changed")


def confirm_update():
    try:
        answer = input('Type "yes" to update (anything else aborts): ')
    except EOFError:
        answer = ""
    return answer.strip().lower() == "yes"


def update_debee(current, running, to_version, assume_yes, force):
    """updateDebee: install a release in the current folder"""
    base_url = get_release_source_url()
    to_version = to_version.strip()
    if to_version[:1] in ("v", "V"):
        to_version = to_version[1:]
    try:
        scripts = get_selected_scripts(running)
        features = get_enabled_features()
    except ValueError as error:
        print_error(str(error))
        return 1
    try:
        release = fetch_release(base_url, to_version or None, DOWNLOAD_TIMEOUT)
    except Exception as error:  # any download or format problem ends the update with its message
        if to_version:
            print_error("cannot read the release " + to_version + " from " + base_url + ": " + str(error)
                        + " (updateDebee installs releases from " + FIRST_RELEASE + " on)")
        else:
            print_error("cannot read the release from " + base_url + ": " + str(error))
        return 1
    version = release["version"]
    if not to_version and get_version_key(version) < get_version_key(current):
        print("debee " + current + " is newer than the latest release " + version + ", nothing to update")
        return 0

    with tempfile.TemporaryDirectory(prefix="debee-update-") as folder:
        try:
            archive = fetch_release_file(base_url, "download/v" + version + "/" + release["zip"], DOWNLOAD_TIMEOUT)
        except Exception as error:
            print_error("cannot download " + release["zip"] + ": " + str(error))
            return 1
        if hashlib.sha256(archive).hexdigest() != release["sha256"].lower():
            print_error(release["zip"] + ": SHA-256 does not match the release, nothing was changed")
            return 1
        try:
            source_root = extract_release(archive, folder)
            new_files = get_release_manifest(source_root)
        except Exception as error:  # a broken zip raises zipfile, OS and value errors alike
            print_error(release["zip"] + ": " + str(error))
            return 1

        installed_version, old_files = get_installed_manifest(MANIFEST)
        installed_version = installed_version if VERSION_PATTERN.match(installed_version) else current
        wanted = {path for path, entry in new_files.items() if entry.get("group") in scripts | features}
        try:
            plan = get_update_plan(new_files, old_files, wanted)
        except OSError as error:
            print_error("cannot compare the files in this folder: " + str(error))
            return 1

        if not plan.actions:
            if installed_version != version:
                try:
                    save_manifest(source_root)
                except OSError as error:
                    print_error("cannot write " + MANIFEST + ": " + str(error))
                    return 1
            print("debee " + version + " is installed, nothing to update")
            print_kept_files(plan.kept)
            return 0

        if installed_version != version:
            print("debee " + installed_version + " -> " + version)
        else:
            print("debee " + version)
        for action in plan.actions:
            print("  " + action.verb.ljust(7) + " " + action.path)
        print_kept_files(plan.kept)
        if UpdateAction("remove", SCRIPT_FILES[running]) in plan.actions:
            print_warning(SCRIPT_FILES[running] + " removes itself (" + running + " is not in DEBEESCRIPTS)")
        backup_dir = STATE_DIR / "backup" / (installed_version + "-" + time.strftime("%Y%m%d%H%M%S"))
        if plan.conflicts and not force:
            print_error("changed locally since the last update: " + ", ".join(plan.conflicts)
                        + ". Run again with --force to overwrite them (copies go to "
                        + backup_dir.as_posix() + ")")
            return 1

        if not assume_yes and not confirm_update():
            print_error("Update aborted by user.")
            return EXIT_ABORTED

        try:
            ensure_state_dir()
            process_update_actions(plan.actions, source_root, backup_dir)
        except OSError as error:
            print_error("update failed: " + str(error))
            return 1

    count = str(len(plan.actions)) + (" file" if len(plan.actions) == 1 else " files")
    print(format_colored("0;32", "Updated debee to " + version + " (" + count + ")"))
    if any(action.verb != "add" for action in plan.actions):
        print("Copies of the replaced files: " + backup_dir.as_posix())
    notes = Path("debee/release-notes/" + version + ".md")
    if notes.is_file():
        print("Release notes: " + notes.as_posix())
    return 0


def end_run_with_update(exit_code, silent):
    """The end of a debee run whose only operation was updateDebee: its closing line and exit code"""
    if exit_code == 0:
        if not silent:
            print(format_colored("0;32", "All operations completed successfully!"))
        return 0
    if exit_code != EXIT_ABORTED:
        print_error("Operation failed: updateDebee")
    return 1


def parse_arguments(argv):
    parser = argparse.ArgumentParser(prog="debee-updater")
    modes = parser.add_subparsers(dest="mode")
    modes.required = True
    check = modes.add_parser("check")
    check.add_argument("--current", required=True)
    check.add_argument("--command", required=True)
    update = modes.add_parser("update")
    update.add_argument("--current", required=True)
    update.add_argument("--running", required=True, choices=sorted(SCRIPT_FILES))
    update.add_argument("--to-version", default="")
    update.add_argument("--yes", action="store_true")
    update.add_argument("--force", action="store_true")
    update.add_argument("--end-run", action="store_true")
    update.add_argument("--silent", action="store_true")
    return parser.parse_args(argv)


def main(argv):
    arguments = parse_arguments(argv)
    if arguments.mode == "check":
        return run_update_check(arguments.current, arguments.command)
    exit_code = update_debee(arguments.current, arguments.running, arguments.to_version, arguments.yes,
                             arguments.force)
    return end_run_with_update(exit_code, arguments.silent) if arguments.end_run else exit_code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
'''
UPDATE_COMMAND_HINT = "python debee.py -o updateDebee"
_updater_namespace: Optional[dict] = None


def load_updater() -> dict:
    """DEBEE_UPDATER_PY compiled once: its functions and constants (run as a script by debee.sh)"""
    global _updater_namespace
    if _updater_namespace is None:
        _updater_namespace = {"__name__": "debee_updater"}
        exec(compile(DEBEE_UPDATER_PY, "debee-updater", "exec"), _updater_namespace)
    return _updater_namespace


class DebeeOrchestrator:
    """PostgreSQL migration orchestrator"""

    def __init__(self, environment: Optional[str] = None, silent: bool = False,
                 assume_yes: bool = False):
        self.environment = environment
        self.silent = silent
        self.assume_yes = assume_yes
        self.env_vars: Dict[str, str] = {}
        self.update_start_number = -1
        self.update_end_number = -1
        self.aborted = False
        self.psql_variables: List[str] = []
        self.env_sources: Dict[str, str] = {}   # key -> env file that set it last
        self.env_files: List[str] = []

    def print_error(self, message: str) -> None:
        """Print error message in red"""
        print(f"{Colors.RED}Error: {message}{Colors.NC}", file=sys.stderr)

    def print_warning(self, message: str) -> None:
        """Print warning message in yellow"""
        print(f"{Colors.YELLOW}Warning: {message}{Colors.NC}")

    def print_success(self, message: str) -> None:
        """Print success message in green"""
        if self.silent:
            return
        print(f"{Colors.GREEN}{message}{Colors.NC}")

    def print_info(self, message: str) -> None:
        """Print info message"""
        if self.silent:
            return
        print(message)

    def set_env_var(self, key: str, value: str, source: str = "") -> None:
        """Set environment variable"""
        os.environ[key] = value
        self.env_vars[key] = value
        if source:
            self.env_sources[key] = source

    def prepare_environment(self, env_file_path: str) -> bool:
        """Load environment variables from .env file"""
        if not Path(env_file_path).exists():
            self.print_error(f"File not found: {env_file_path}")
            return False

        self.print_info(f"Loading environment from {env_file_path}")

        try:
            with open(env_file_path, 'r', encoding='utf-8') as f:
                for line_num, line in enumerate(f, 1):
                    line = line.strip()

                    # Skip empty lines and comments
                    if not line or line.startswith('#'):
                        continue

                    # Check if line contains =
                    if '=' not in line:
                        self.print_warning(f"Skipping invalid line {line_num}: {line}")
                        continue

                    # Split key and value
                    key, value = line.split('=', 1)
                    key = key.strip()
                    value = value.strip()

                    # Remove quotes if present
                    if (value.startswith('"') and value.endswith('"')) or \
                       (value.startswith("'") and value.endswith("'")):
                        value = value[1:-1]

                    # Set environment variable
                    self.set_env_var(key, value, env_file_path)

            self.print_success(f"Environment variables set successfully from {env_file_path}")
            self.env_files.append(env_file_path)
            return True

        except Exception as e:
            self.print_error(f"Failed to read environment file: {e}")
            return False

    @staticmethod
    def read_base_env(env_file_path: str) -> str:
        """DEBEEBASEENV of an env file (the last one wins), quotes removed; empty when not set"""
        base = ""
        with open(env_file_path, 'r', encoding='utf-8') as f:
            for line in f:
                match = re.match(r'^\s*DEBEEBASEENV\s*=(.*)$', line.rstrip("\r\n"))
                if match:
                    base = match.group(1).strip()
                    if len(base) >= 2 and base[0] == base[-1] and base[0] in "\"'":
                        base = base[1:-1]
        return base

    def get_env_file_chain(self, env_file: str) -> Optional[List[str]]:
        """The env file and its DEBEEBASEENV parents, root first. None (error printed) on a loop or missing parent."""
        chain = [env_file]
        while True:
            base = self.read_base_env(chain[-1])
            if not base:
                return list(reversed(chain))
            if base in chain:
                self.print_error(f"DEBEEBASEENV loop: {' -> '.join(chain + [base])}")
                return None
            if not Path(base).is_file():
                self.print_error(f"DEBEEBASEENV in {chain[-1]}: {base} not found")
                return None
            chain.append(base)

    def load_environment(self) -> bool:
        """debee.env (or debee.<name>.env with -e) with its DEBEEBASEENV chain, root first, then its local
        .debee file. Only the chosen environment's local file is read, not the local files of its bases."""
        if self.environment:
            env_file = f"debee.{self.environment}.env"
            local_env_file = f".debee.{self.environment}.env"
        else:
            env_file = "debee.env"
            local_env_file = ".debee.env"

        if not Path(env_file).exists():
            self.print_error(f"Could not find {env_file}")
            return False
        chain = self.get_env_file_chain(env_file)
        if chain is None:
            return False
        for path in chain:
            if not self.prepare_environment(path):
                return False
        if Path(local_env_file).exists():
            self.prepare_environment(local_env_file)
        return True

    def print_env(self, export: bool) -> None:
        """--print-env: the merged settings with the file each came from, passwords masked.
        --export-env: KEY=value lines in env file format, nothing else (for other scripts)."""
        if not export:
            print("Environment files: " + " -> ".join(self.env_files))
        for key in sorted(self.env_vars):
            value = self.env_vars[key]
            if export:
                print(f"{key}={value}")
            else:
                shown = "********" if "PASSWORD" in key.upper() and value else value
                print(f"{key}={shown}  ({self.env_sources.get(key, '')})")

    @staticmethod
    def is_feature_enabled(name: str) -> bool:
        """DEBEEFEATURES: NAME:on|off items; the last one for a name wins. Mistakes are left to updateDebee,
        which reports them; here anything but an off value keeps the feature on."""
        updater = load_updater()
        enabled = True
        for item in updater["parse_setting_list"](os.environ.get("DEBEEFEATURES", "")):
            item_name, _, state = item.partition(":")
            if item_name.strip().upper() == name:
                enabled = state.strip().lower() not in updater["OFF_VALUES"]
        return enabled

    @staticmethod
    def run_updater(*args: str) -> int:
        """Run DEBEE_UPDATER_PY with these arguments, in this process"""
        return load_updater()["main"](list(args))

    def check_for_update(self) -> None:
        """At most once a day: one line when a newer release exists. Only on a terminal (scripts, containers and
        agents don't ask), unless DEBEEUPDATECHECK=true; DEBEEUPDATECHECK=false turns it off."""
        setting = os.environ.get("DEBEEUPDATECHECK", "").strip().lower()
        if setting not in ("on", "true", "1", "yes") and not sys.stderr.isatty():
            return
        try:
            self.run_updater("check", "--current", __version__, "--command", UPDATE_COMMAND_HINT)
        except Exception:  # the check must never stop a run; the updater already swallows network errors
            pass

    def update_debee(self) -> bool:
        """updateDebee: install a release in the current folder"""
        arguments = ["update", "--current", __version__, "--running", "py"]
        if self.to_version:
            arguments.append("--to-version=" + self.to_version)
        if self.assume_yes:
            arguments.append("--yes")
        if self.force:
            arguments.append("--force")
        exit_code = self.run_updater(*arguments)
        self.aborted = exit_code == load_updater()["EXIT_ABORTED"]
        return exit_code == 0

    def prepare_psql_variables(self) -> None:
        """psql variables for every SQL file debee runs: DBDESTDB, DBENVIRONMENT (the -e name, empty without)
        and the settings named in DBPSQLVARS, so one script can serve every environment (:"DBDESTDB")"""
        variables = {"DBDESTDB": self.env_vars.get("DBDESTDB", ""), "DBENVIRONMENT": self.environment or ""}
        for name in self.env_vars.get("DBPSQLVARS", "").split(";"):
            name = name.strip()
            if not name:
                continue
            if not re.match(r'^[A-Za-z_][A-Za-z0-9_]*$', name):
                self.print_warning(f"DBPSQLVARS: invalid name '{name}', skipped")
            elif "PASSWORD" in name.upper():
                self.print_warning(f"DBPSQLVARS: {name} not passed, passwords stay out of the psql command line")
            elif name not in self.env_vars:
                self.print_warning(f"DBPSQLVARS: {name} is not set in the environment files, skipped")
            else:
                variables[name] = self.env_vars[name]
        self.psql_variables = []
        for name, value in variables.items():
            self.psql_variables += ["-v", f"{name}={value}"]

    def set_current_database(self, database_name: str) -> None:
        """Set current database for PostgreSQL operations"""
        self.set_env_var("PGDATABASE", database_name)

    def get_files_by_numeric_prefix(self, start_number: int, end_number: int) -> List[Path]:
        """Get migration files within numeric range"""
        if start_number == -1 and end_number == -1:
            range_text = "all"
        elif end_number == -1:
            range_text = f"{start_number} onwards"
        elif start_number == -1:
            range_text = f"up to {end_number}"
        else:
            range_text = f"{start_number} -> {end_number}"
        self.print_warning(f"Scripts to run: {range_text}")

        # Validate range
        if start_number > end_number and end_number != -1:
            self.print_error(f"StartNumber ({start_number}) cannot be greater than EndNumber ({end_number}).")
            return []

        # Find matching files
        matching_files = []
        pattern = re.compile(r'^(\d{3})_.*\.sql$', re.IGNORECASE)

        for file_path in sorted(Path('.').glob('[0-9][0-9][0-9]_*')):
            if not file_path.is_file():
                continue

            match = pattern.match(file_path.name)
            if not match:
                self.print_info(f"Skipping file (not matching pattern XXX_*.sql): {file_path.name}")
            else:
                prefix = int(match.group(1))

                # Check if within range
                if (prefix >= start_number or start_number == -1) and \
                   (prefix <= end_number or end_number == -1):
                    self.print_info(f"File: {file_path.name} is within the update range.")
                    matching_files.append(file_path)

        self.print_info(f"Number of matching files: {len(matching_files)}")
        return sorted(matching_files)

    def run_psql(self, sql_file: str) -> bool:
        """Execute SQL file using psql"""
        psql_cmd = self.env_vars.get("DBPSQLFILE", "psql")

        try:
            result = subprocess.run(
                [psql_cmd, "-q", "-b", "-n", "--csv", "-v", "ON_ERROR_STOP=1", *self.psql_variables, "-f", sql_file],
                capture_output=True,
                text=True,
                env=os.environ
            )

            if result.returncode != 0:
                self.print_error(f"psql failed with exit code {result.returncode}")
                if result.stderr:
                    self.print_error(result.stderr)
                return False

            return True

        except FileNotFoundError:
            self.print_error(f"psql command not found: {psql_cmd}")
            return False
        except Exception as e:
            self.print_error(f"Failed to execute SQL file: {e}")
            return False

    def recreate_database(self) -> bool:
        """Recreate database from script"""
        connect_db = self.env_vars.get("DBCONNECTDB")
        if not connect_db:
            self.print_error("DBCONNECTDB not defined in environment")
            return False

        self.set_current_database(connect_db)

        recreate_script = self.env_vars.get("DBRECREATESCRIPT")
        if not recreate_script or not Path(recreate_script).exists():
            self.print_error(f"Recreation script not found: {recreate_script}")
            return False

        pghost = self.env_vars.get("PGHOST", "localhost")
        pgdb = self.env_vars.get("PGDATABASE", "")
        self.print_info(f"Recreating database on host: {pghost}, connected to: {pgdb}")

        return self.run_psql(recreate_script)

    def restore_database(self, backup_filepath: Optional[str] = None,
                        backup_type: Optional[str] = None) -> bool:
        """Restore database from backup"""
        self.print_info("Calculating backup type and path")

        if not backup_filepath:
            backup_filepath = self.env_vars.get("DBBACKUPFILE")

        if not backup_filepath:
            self.print_warning("No restore file defined, skipping")
            return True

        if not backup_type:
            backup_type = self.env_vars.get("DBBACKUPTYPE", "custom")

        job_count = 1
        if self.env_vars.get("DBRESTOREJOBCOUNT"):
            try:
                job_count = int(self.env_vars["DBRESTOREJOBCOUNT"])
            except ValueError:
                pass

        self.print_warning(f"Restoring database with {job_count} jobs")

        dest_db = self.env_vars.get("DBDESTDB")
        if not dest_db:
            self.print_error("DBDESTDB not defined in environment")
            return False

        pg_restore = self.env_vars.get("DBPGRESTOREFILE", "pg_restore")
        psql_cmd = self.env_vars.get("DBPSQLFILE", "psql")

        try:
            if backup_type == "file":
                self.print_info(f"Restoring from file: {backup_filepath}")
                self.set_current_database(dest_db)
                return self.run_psql(backup_filepath)

            elif backup_type in ["dir", "custom"]:
                format_flag = "-Fd" if backup_type == "dir" else "-Fc"
                self.print_info(f"Restoring from {backup_type}: {backup_filepath}")
                self.set_current_database(dest_db)

                create_on_restore = self.env_vars.get("DBCREATEONRESTORE", "false").lower() == "true"

                if create_on_restore:
                    connect_db = self.env_vars.get("DBCONNECTDB", "postgres")
                    cmd = [pg_restore, "-v", format_flag, "-C", "-d", connect_db, backup_filepath]
                else:
                    cmd = [pg_restore, "-v", format_flag, "-d", dest_db, backup_filepath]

                if job_count > 1:
                    cmd.extend(["-j", str(job_count)])

                result = subprocess.run(cmd, capture_output=True, text=True, env=os.environ)

                if result.returncode != 0:
                    self.print_error(f"pg_restore failed with exit code {result.returncode}")
                    if result.stderr:
                        self.print_error(result.stderr)
                    return False

                return True

            else:
                self.print_error(f"Unknown backup type: {backup_type}")
                return False

        except FileNotFoundError as e:
            self.print_error(f"Command not found: {e}")
            return False
        except Exception as e:
            self.print_error(f"Failed to restore database: {e}")
            return False

    def update_database_with_files(self, files: List[Path]) -> bool:
        """Update database with SQL files"""
        self.print_info("Updating database...")

        dest_db = self.env_vars.get("DBDESTDB")
        if not dest_db:
            self.print_error("DBDESTDB not defined in environment")
            return False

        self.set_current_database(dest_db)

        for file_path in files:
            if file_path.exists() and file_path.stat().st_size > 0:
                self.print_info(f".. with file: {file_path.name}")
                if not self.run_psql(str(file_path)):
                    return False

        return True

    def update_database(self) -> bool:
        """Apply numbered migration files"""
        files = self.get_files_by_numeric_prefix(self.update_start_number, self.update_end_number)
        self.print_info(f"Number of returned files: {len(files)}")

        if files:
            return self.update_database_with_files(files)

        return True

    def run_pre_update_scripts(self) -> bool:
        """Run pre-update scripts"""
        scripts_str = self.env_vars.get("DBPREUPDATESCRIPTS", "")

        if not scripts_str:
            self.print_info("No pre-update scripts, skipping the step")
            return True

        scripts_to_run = []
        for script in scripts_str.split(';'):
            script = script.strip()
            if not script:
                continue

            script_path = Path(script)
            if script_path.exists():
                scripts_to_run.append(script_path)
                self.print_info(f"Pre-update script file: {script} to be run.")
            else:
                self.print_warning(f"File does not exist: {script}")

        if scripts_to_run:
            return self.update_database_with_files(scripts_to_run)

        return True

    def run_post_update_scripts(self) -> bool:
        """Run post-update scripts"""
        scripts_str = self.env_vars.get("DBPOSTUPDATESCRIPTS", "")

        if not scripts_str:
            self.print_info("No post-update scripts, skipping the step")
            return True

        scripts_to_run = []
        for script in scripts_str.split(';'):
            script = script.strip()
            if not script:
                self.print_warning("Post-update script path empty, skipping")
                continue

            script_path = Path(script)
            if script_path.exists():
                scripts_to_run.append(script_path)
                self.print_info(f"Post-update script file: {script} to be run.")
            else:
                self.print_warning(f"File does not exist: {script}")

        if scripts_to_run:
            return self.update_database_with_files(scripts_to_run)

        return True

    def prepare_version_table(self) -> bool:
        """Prepare version table by extracting database objects and generating specified formats"""
        if not self.is_feature_enabled("VERSIONTABLE"):
            self.print_error("prepareVersionTable is turned off (DEBEEFEATURES=VERSIONTABLE:off)")
            return False

        self.print_info("Preparing version table - extracting database objects")

        # Get configuration values
        formats_str = self.env_vars.get("DBVERSIONTABLEFORMATS", "json;md")
        output_folder = self.env_vars.get("DBVERSIONTABLEOUTPUTFOLDER", ".")
        base_filename = self.env_vars.get("DBVERSIONTABLEFILENAME", "db-objects")

        # Remove comments from formats string (anything after #)
        if '#' in formats_str:
            formats_str = formats_str.split('#')[0].strip()

        # Parse formats
        formats = [fmt.strip().lower() for fmt in formats_str.split(';') if fmt.strip()]

        if not formats:
            self.print_warning("No version table formats specified, using default: json, md")
            formats = ["json", "md"]

        # Validate formats
        valid_formats = {"json", "md", "markdown", "csv", "html"}
        invalid_formats = [fmt for fmt in formats if fmt not in valid_formats]
        if invalid_formats:
            self.print_error(f"Invalid formats: {', '.join(invalid_formats)}. Valid formats: json, md, csv, html")
            return False

        # Normalize markdown format
        formats = ["markdown" if fmt == "md" else fmt for fmt in formats]

        self.print_info(f"Version table configuration:")
        self.print_info(f"  Formats: {', '.join(formats)}")
        self.print_info(f"  Output folder: {output_folder}")
        self.print_info(f"  Base filename: {base_filename}")

        # Check if extract-db-objects.py exists
        extract_script = Path("extract-db-objects.py")
        if not extract_script.exists():
            self.print_error("extract-db-objects.py not found in current directory")
            return False

        # Create output folder if it doesn't exist
        output_path = Path(output_folder)
        if not output_path.exists():
            try:
                output_path.mkdir(parents=True, exist_ok=True)
                self.print_info(f"Created output folder: {output_folder}")
            except Exception as e:
                self.print_error(f"Failed to create output folder: {e}")
                return False

        # Determine Python command
        python_cmd = None
        for cmd in ["python3", "python"]:
            try:
                result = subprocess.run([cmd, "--version"], capture_output=True, text=True)
                if result.returncode == 0:
                    python_cmd = cmd
                    break
            except FileNotFoundError:
                continue

        if not python_cmd:
            self.print_error("Python not found. Please install Python 3.7+")
            return False

        generated_files = []
        warnings_shown = set()

        try:
            # Generate each requested format
            for fmt in formats:
                # Determine extension
                if fmt == "markdown":
                    extension = "md"
                else:
                    extension = fmt

                output_file = output_path / f"{base_filename}.{extension}"

                self.print_info(f"Generating {fmt.upper()} format: {output_file}")

                result = subprocess.run(
                    [python_cmd, str(extract_script), "--format", fmt, "--output", str(output_file)],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    cwd=Path.cwd(),
                    env=os.environ
                )

                if result.returncode != 0:
                    self.print_error(f"Failed to generate {fmt}: {result.stderr}")
                    return False

                # Renames and directives the extractor could not follow (mostly the same for every format)
                for line in result.stderr.splitlines():
                    if line.startswith("Warning: ") and line not in warnings_shown:
                        warnings_shown.add(line)
                        self.print_warning(line[len("Warning: "):])

                if output_file.exists():
                    self.print_success(f"Successfully generated {output_file}")
                    generated_files.append(str(output_file))
                else:
                    self.print_error(f"{output_file} was not created")
                    return False

            if generated_files:
                self.print_success("Version table preparation completed successfully")
                self.print_info(f"Generated files: {', '.join(generated_files)}")
            else:
                self.print_warning("No files were generated")

            return True

        except Exception as e:
            self.print_error(f"Failed to prepare version table: {e}")
            return False

    def exec_sql(self, sql_file: Optional[str] = None, sql_command: Optional[str] = None) -> bool:
        """Execute ad-hoc SQL against the configured database"""
        dest_db = self.env_vars.get("DBDESTDB")
        if not dest_db:
            self.print_error("DBDESTDB not defined in environment")
            return False

        self.set_current_database(dest_db)
        psql_cmd = self.env_vars.get("DBPSQLFILE", "psql")

        try:
            if sql_file:
                self.print_info(f"Executing SQL file: {sql_file}")
                result = subprocess.run(
                    [psql_cmd, "-v", "ON_ERROR_STOP=1", *self.psql_variables, "-f", sql_file],
                    env=os.environ
                )
            elif sql_command:
                self.print_info("Executing SQL command")
                result = subprocess.run(
                    [psql_cmd, *self.psql_variables, "-c", sql_command],
                    env=os.environ
                )
            else:
                self.print_info(f"Opening interactive psql session against {dest_db} ...")
                result = subprocess.run(
                    [psql_cmd, *self.psql_variables],
                    env=os.environ
                )

            return result.returncode == 0

        except FileNotFoundError:
            self.print_error(f"psql command not found: {psql_cmd}")
            return False
        except Exception as e:
            self.print_error(f"Failed to execute SQL: {e}")
            return False

    def _tests_dir(self) -> Path:
        """Folder with the tests: DBTESTSDIR, default tests"""
        return Path(self.env_vars.get("DBTESTSDIR") or "tests")

    def _apply_test_settings(self, manifest: TestManifest, data: dict, source: str) -> None:
        """Apply runner settings from tests.json "defaults" or a suite test.json onto a manifest"""
        if "always_cleanup" in data:
            manifest.always_cleanup = bool(data["always_cleanup"])
        if "continue_on_failure" in data:
            manifest.continue_on_failure = bool(data["continue_on_failure"])
        if "helpers" in data:
            manifest.helpers = bool(data["helpers"])
        if "isolation" in data:
            if data["isolation"] in ("none", "transaction", "database"):
                manifest.isolation = data["isolation"]
            else:
                self.print_warning(f"Unknown isolation mode '{data['isolation']}' in {source}, using '{manifest.isolation}'")
        if "search_path" in data:
            value = str(data["search_path"] or "").strip()
            if value and not SEARCH_PATH_VALID.match(value):
                self.print_warning(f"Invalid search_path in {source}, ignoring: {value}")
            else:
                manifest.search_path = value
        if "setup" in data:
            if isinstance(data["setup"], list):
                manifest.setup = manifest.setup + [str(s) for s in data["setup"]]
            else:
                self.print_warning(f"'setup' in {source} must be a list, ignoring")
        unknown = set(data) - TEST_MANIFEST_KEYS
        if unknown:
            self.print_warning(f"Unknown key(s) in {source}: {', '.join(sorted(unknown))}")

    def _read_tests_config(self, tests_dir: Path) -> Tuple[List[str], dict, dict]:
        """Read tests.json: (order, defaults, groups)"""
        tests_json = tests_dir / "tests.json"
        if not tests_json.is_file():
            return [], {}, {}
        try:
            with open(tests_json, "r", encoding="utf-8") as f:
                config = json.load(f)
        except (json.JSONDecodeError, OSError) as e:
            self.print_warning(f"Failed to read {tests_json}: {e}")
            return [], {}, {}
        defaults = config.get("defaults", {})
        if not isinstance(defaults, dict):
            self.print_warning(f"'defaults' in {tests_json} must be an object, ignoring")
            defaults = {}
        groups = config.get("groups", {})
        if not isinstance(groups, dict) or \
                not all(isinstance(v, list) and all(isinstance(t, str) for t in v) for v in groups.values()):
            self.print_warning(f"'groups' in {tests_json} must map names to lists of strings, ignoring")
            groups = {}
        return config.get("order", []), defaults, groups

    def _expand_test_filter(self, terms: List[str], groups: dict, stack: List[str]) -> Optional[List[Tuple[bool, str, str]]]:
        """Flatten filter terms: @group references expand inline (recursively), a leading ! negates.
        Returns [(negated, term, origin)] or None for an unknown or recursive group."""
        expanded = []
        for raw in terms:
            term = raw.strip()
            if not term:
                continue
            negated = term.startswith("!")
            if negated:
                term = term[1:].strip()
            if term.startswith("@"):
                name = term[1:]
                if name not in groups:
                    self.print_error(f"Unknown test group: @{name}")
                    return None
                if name in stack:
                    self.print_error(f"Test group @{name} includes itself: {' -> '.join('@' + g for g in stack + [name])}")
                    return None
                inner = self._expand_test_filter(groups[name], groups, stack + [name])
                if inner is None:
                    return None
                # an outer ! flips the group's own entries
                expanded += [(neg != negated, t, f"@{name}") for neg, t, _ in inner]
            else:
                expanded.append((negated, term, term))
        return expanded

    @staticmethod
    def _test_name_matches(name: str, pattern: str) -> bool:
        """Glob (*, ?, [...]) against the whole name, otherwise substring"""
        if any(c in pattern for c in "*?["):
            return fnmatch.fnmatchcase(name, pattern)
        return pattern in name

    def _match_test_items(self, test_items: list, pattern: str, kind: Optional[str] = None) -> List[Path]:
        """Items whose name matches; a pattern equal to a name selects only that item"""
        candidates = [p for k, p in test_items if kind is None or k == kind]
        exact = [p for p in candidates if p.name == pattern]
        return exact or [p for p in candidates if self._test_name_matches(p.name, pattern)]

    @staticmethod
    def _suite_test_files(suite_dir: Path) -> List[str]:
        """Names of the 001-899 test files of a suite"""
        names = []
        for f in sorted(suite_dir.iterdir()):
            match = SUITE_FILE_PATTERN.match(f.name)
            if f.is_file() and match and 0 < int(match.group(1)) < 900:
                names.append(f.name)
        return names

    def _select_test_items(self, test_items: list, test_filter: str, groups: dict):
        """Apply --test-filter. Comma-separated terms; each is a substring or glob of a test name,
        @group (tests.json "groups"), suite/file to run single files of a suite, or !term to exclude.
        Returns (items, {suite name: [file patterns]}) or None when nothing / an unknown group matched."""
        terms = self._expand_test_filter(test_filter.split(","), groups, [])
        if terms is None:
            return None
        positives = [(t, o) for neg, t, o in terms if not neg]
        negatives = [(t, o) for neg, t, o in terms if neg]

        whole = set()      # item names selected as a whole
        file_patterns: Dict[str, List[str]] = {}
        unmatched = []
        if not positives or any(t == "all" for t, _ in positives):
            whole = {p.name for _, p in test_items}
        for term, origin in positives:
            if term == "all":
                continue
            matched = False
            if "/" in term:
                suite_pattern, file_pattern = term.split("/", 1)
                for path in self._match_test_items(test_items, suite_pattern, kind="suite"):
                    if any(self._test_name_matches(f, file_pattern) for f in self._suite_test_files(path)):
                        file_patterns.setdefault(path.name, []).append(file_pattern)
                        matched = True
            else:
                for path in self._match_test_items(test_items, term):
                    whole.add(path.name)
                    matched = True
            if not matched:
                unmatched.append(term if origin == term else f"{term} (from {origin})")

        excluded = set()
        for term, origin in negatives:
            if "/" in term:
                self.print_warning(f"Excluding single suite files is not supported, ignoring: !{term}")
                continue
            hits = {p.name for p in self._match_test_items(test_items, term)}
            if not hits:
                unmatched.append(f"!{term}" if origin == term else f"!{term} (from {origin})")
            excluded |= hits

        for term in unmatched:
            self.print_warning(f"Test filter term matched nothing: {term}")

        selected = [(k, p) for k, p in test_items
                    if (p.name in whole or p.name in file_patterns) and p.name not in excluded]
        if not selected:
            self.print_error(f"No test items found matching filter: {test_filter}")
            return None
        # a suite selected as a whole runs all of its files
        return selected, {name: pats for name, pats in file_patterns.items() if name not in whole}

    def _default_manifest(self, defaults: dict) -> TestManifest:
        """Manifest with the tests.json defaults applied (used as-is for flat test files)"""
        manifest = TestManifest()
        self._apply_test_settings(manifest, {k: v for k, v in defaults.items() if k in TEST_DEFAULT_KEYS},
                                  "tests.json defaults")
        return manifest

    def _read_test_manifest(self, suite_dir: Path, defaults: dict) -> TestManifest:
        """Suite manifest: built-in defaults -> tests.json defaults -> suite test.json"""
        manifest = self._default_manifest(defaults)
        folder_name = suite_dir.name
        if folder_name.startswith("test_"):
            folder_name = folder_name[5:]
        manifest.name = folder_name.replace("_", " ").title()

        manifest_file = suite_dir / "test.json"
        if manifest_file.is_file():
            try:
                with open(manifest_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if "name" in data:
                    manifest.name = data["name"]
                if "description" in data:
                    manifest.description = data["description"]
                if data.get("inherit_setup", True) is False:
                    manifest.setup = []
                self._apply_test_settings(manifest, data, str(manifest_file))
            except (json.JSONDecodeError, OSError) as e:
                self.print_warning(f"Failed to read {manifest_file}: {e}")

        return manifest

    def _test_preamble(self, manifest: TestManifest) -> List[str]:
        """psql lines loading the helper library and setting search_path"""
        lines = ["\\set QUIET on"]
        if manifest.helpers:
            lines += [
                "SELECT current_setting('server_version_num')::int >= 130000 AS debee_helpers_supported \\gset",
                "\\if :debee_helpers_supported",
                DEBEE_TEST_HELPERS_SQL.strip("\n"),
                "\\else",
                "\\echo 'debee: test helpers need PostgreSQL 13+, not loaded'",
                "\\endif",
            ]
        if manifest.search_path:
            lines.append(f"SET search_path = {manifest.search_path};")
        lines.append("\\set QUIET off")
        return lines

    @staticmethod
    def _psql_include(path: Path) -> str:
        return "\\i '" + path.as_posix().replace("'", "\\'") + "'"

    def _run_test_wrapper(self, lines: List[str]) -> Tuple[Optional[int], str]:
        """Write lines to a temp file, run it with psql, return (exit code, output); None = psql missing"""
        psql_cmd = self.env_vars.get("DBPSQLFILE", "psql")
        tmp_fd, tmp_path = tempfile.mkstemp(prefix="debee-test-", suffix=".sql")
        try:
            with os.fdopen(tmp_fd, "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")
            try:
                proc = subprocess.run([psql_cmd, "-X", *self.psql_variables, "-f", tmp_path], stdout=subprocess.PIPE,
                                      stderr=subprocess.STDOUT, text=True, encoding="utf-8",
                                      errors="replace", env=os.environ)
            except FileNotFoundError:
                self.print_error(f"psql command not found: {psql_cmd}")
                return None, ""
            return proc.returncode, proc.stdout or ""
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)

    @staticmethod
    def _count_test_lines(lines: List[str], result: TestResult) -> None:
        for line in lines:
            kind = classify_test_line(line)
            if kind == "PASS":
                result.pass_count += 1
            elif kind == "FAIL":
                result.fail_count += 1
            elif kind == "SKIP":
                result.skip_count += 1
            elif kind == "KNOWN":
                result.known_count += 1
            elif kind == "ERROR":
                result.error_count += 1

    @staticmethod
    def _print_test_lines(lines: List[str], verbose: bool) -> None:
        """Verbose: every line, coloured. Otherwise only FAIL / ERROR lines."""
        for line in lines:
            kind = classify_test_line(line)
            if kind in ("FAIL", "ERROR"):
                print(f"  {Colors.RED}{line}{Colors.NC}")
            elif not verbose:
                continue
            elif kind == "PASS":
                print(f"  {Colors.GREEN}{line}{Colors.NC}")
            elif kind in ("SKIP", "KNOWN"):
                print(f"  {Colors.YELLOW}{line}{Colors.NC}")
            else:
                print(f"  {line}")

    def _invoke_test_sql_file(self, file_path: Path, manifest: TestManifest, verbose: bool = False) -> TestResult:
        """Run one SQL test file in its own psql session (helpers + search_path first)"""
        result = TestResult(name=file_path.name)
        code, output = self._run_test_wrapper(self._test_preamble(manifest) + [self._psql_include(file_path)])
        if code is None:
            result.passed = False
            result.error = True
            return result

        lines = output.splitlines()
        self._count_test_lines(lines, result)
        result.error = code != 0
        result.passed = result.fail_count == 0 and result.error_count == 0 and not result.error
        if verbose or not result.passed:
            self._print_test_lines(lines, verbose)
        return result

    def _invoke_suite_transaction(self, manifest: TestManifest, setup_files: List[Path],
                                  main_files: List[Path], verbose: bool = False) -> TestResult:
        """Transaction isolation: shared setup + 000_* + test files in one BEGIN ... ROLLBACK.
        The setup phase stops at the first error; with continue_on_failure the test phase runs every
        statement in its own savepoint (ON_ERROR_ROLLBACK), so one failure does not hide the rest."""
        result = TestResult(name=manifest.name, is_suite=True)

        lines = ["\\set ON_ERROR_STOP on", "BEGIN;"] + self._test_preamble(manifest)
        for f in setup_files:
            lines.append(f"\\echo '>>>DEBEE_FILE: {f.name}<<<'")
            lines.append(self._psql_include(f))
        lines.append("\\echo '>>>DEBEE_PHASE: tests<<<'")
        if manifest.continue_on_failure:
            lines += ["\\set ON_ERROR_STOP off", "\\set ON_ERROR_ROLLBACK on"]
        for f in main_files:
            lines.append(f"\\echo '>>>DEBEE_FILE: {f.name}<<<'")
            lines.append(self._psql_include(f))
        lines.append("ROLLBACK;")

        code, output = self._run_test_wrapper(lines)
        if code is None:
            result.passed = False
            result.error = True
            return result

        # Split the output into sections by file marker
        current = "(preamble)"
        sections: Dict[str, List[str]] = {current: []}
        tests_started = False
        for line in output.splitlines():
            if line == ">>>DEBEE_PHASE: tests<<<":
                tests_started = True
                continue
            marker = re.match(r'^>>>DEBEE_FILE: (.+)<<<$', line)
            if marker:
                current = marker.group(1)
                sections.setdefault(current, [])
            else:
                sections[current].append(line)

        result.error = code != 0
        result.setup_failed = result.error and not tests_started
        for section_name, section_lines in sections.items():
            section = TestResult()
            self._count_test_lines(section_lines, section)
            result.pass_count += section.pass_count
            result.fail_count += section.fail_count
            result.skip_count += section.skip_count
            result.known_count += section.known_count
            result.error_count += section.error_count
            if verbose or section.fail_count or section.error_count:
                if section_name != "(preamble)" and (verbose or section_lines):
                    print()
                    self.print_info(f"  -- {section_name} --")
                self._print_test_lines(section_lines, verbose)

        if result.setup_failed:
            print()
            print(f"  {Colors.RED}SETUP FAILED - tests not run{Colors.NC}")
        result.passed = result.fail_count == 0 and result.error_count == 0 and not result.error
        return result

    def _run_suite_files(self, files: List[Path], manifest: TestManifest, result: TestResult,
                         verbose: bool, count: bool = True, stop_on_failure: bool = True) -> bool:
        """Run files one by one (isolation none / database). Returns True if one failed."""
        failed = False
        for f in files:
            if verbose:
                print()
                self.print_info(f"  -- {f.name} --")
            file_result = self._invoke_test_sql_file(f, manifest, verbose=verbose)
            if count:
                result.pass_count += file_result.pass_count
                result.fail_count += file_result.fail_count
                result.skip_count += file_result.skip_count
                result.known_count += file_result.known_count
                result.error_count += file_result.error_count
            if not file_result.passed:
                if not verbose:
                    print()
                    self.print_info(f"  -- {f.name} --")
                failed = True
                if stop_on_failure:
                    break
        return failed

    def _run_cleanup_files(self, files: List[Path], manifest: TestManifest, verbose: bool) -> None:
        for f in files:
            if verbose:
                print()
                self.print_info(f"  -- {f.name} (cleanup) --")
            cleanup_result = self._invoke_test_sql_file(f, manifest, verbose=verbose)
            if not cleanup_result.passed:
                if not verbose:
                    print()
                    self.print_info(f"  -- {f.name} (cleanup) --")
                self.print_warning(f"Cleanup file {f.name} had issues (non-fatal)")

    def _invoke_suite_test(self, suite_dir: Path, defaults: dict,
                           file_patterns: Optional[List[str]] = None) -> TestResult:
        """Run a folder-based test suite (file_patterns: run only matching 001-899 files, from suite/file filters)"""
        verbose = getattr(self, 'test_verbose', False)
        manifest = self._read_test_manifest(suite_dir, defaults)
        tests_dir = self._tests_dir()

        if verbose:
            print()
            self.print_info(f"=== Suite: {manifest.name} ===")
            if manifest.description:
                self.print_info(manifest.description)

        # Shared setup files (tests.json defaults + test.json), relative to the tests folder
        shared_setup = []
        for setup_path in manifest.setup:
            resolved = tests_dir / setup_path
            if resolved.is_file():
                shared_setup.append(resolved)
            else:
                self.print_warning(f"Shared setup file not found: {setup_path}")

        # Suite files NNN_*.sql: 000 = setup, 001-899 = tests, 900-999 = cleanup
        setup_files, main_files, cleanup_files = [], [], []
        for f in sorted(suite_dir.iterdir()):
            if not f.is_file():
                continue
            match = SUITE_FILE_PATTERN.match(f.name)
            if match:
                prefix = int(match.group(1))
                if prefix >= 900:
                    cleanup_files.append(f)
                elif prefix == 0:
                    setup_files.append(f)
                else:
                    main_files.append(f)
            elif f.name != "test.json":
                self.print_warning(f"Skipping non-matching file in suite: {f.name}")

        # suite/file filter: setup (000) and cleanup (900+) still run, tests only when they match
        if file_patterns:
            main_files = [f for f in main_files if any(self._test_name_matches(f.name, p) for p in file_patterns)]
            self.print_info(f"  {suite_dir.name}: running only {', '.join(f.name for f in main_files)}")

        if manifest.isolation == "transaction":
            result = self._invoke_suite_transaction(manifest, shared_setup + setup_files, main_files, verbose)
            main_failed = not result.passed
        else:
            result = TestResult(name=manifest.name, is_suite=True)
            if manifest.isolation == "database":
                self.print_info("  [database isolation] Recreating database...")
                self.recreate_database()
                if self.env_vars.get("DBBACKUPFILE"):
                    self.print_info("  [database isolation] Restoring database...")
                    self.restore_database()
                dest_db = self.env_vars.get("DBDESTDB")
                if dest_db:
                    self.set_current_database(dest_db)
            # Shared setup runs file by file and is not counted; 000_* files count like tests
            self._run_suite_files(shared_setup, manifest, result, verbose, count=False, stop_on_failure=False)
            main_failed = self._run_suite_files(setup_files + main_files, manifest, result, verbose,
                                                stop_on_failure=not manifest.continue_on_failure)
            result.passed = not main_failed and result.fail_count == 0 and result.error_count == 0

        # Cleanup always runs individually, after the rollback in transaction mode
        if cleanup_files and (manifest.always_cleanup or not main_failed):
            self._run_cleanup_files(cleanup_files, manifest, verbose)

        result.name = manifest.name
        result.is_suite = True
        if result.passed:
            if verbose:
                print()
                self.print_success(f"Suite {manifest.name}: PASSED")
        else:
            print()
            self.print_error(f"Suite {manifest.name}: FAILED")
        return result

    def _invoke_flat_test(self, test_file: Path, manifest: TestManifest) -> TestResult:
        """Run a flat test_*.sql file"""
        verbose = getattr(self, 'test_verbose', False)
        if verbose:
            print()
            self.print_info(f"--- {test_file.name} ---")
        result = self._invoke_test_sql_file(test_file, manifest, verbose=verbose)
        if not verbose and not result.passed:
            print()
            print(f"--- {test_file.name} --- {Colors.RED}FAILED{Colors.NC}")
        result.is_suite = False
        return result

    def run_tests(self, test_filter: str = "all") -> bool:
        """Run SQL test files and test suites from the tests folder (DBTESTSDIR, default tests)"""
        tests_dir = self._tests_dir()

        if not tests_dir.is_dir():
            self.print_warning(f"Tests directory not found: {tests_dir}")
            return False

        dest_db = self.env_vars.get("DBDESTDB")
        if not dest_db:
            self.print_error("DBDESTDB not defined in environment")
            return False

        self.set_current_database(dest_db)

        # Discover test items: flat test_*.sql files + test_*/ directories
        test_items = []
        for item in sorted(tests_dir.iterdir()):
            if item.is_file() and item.name.startswith("test_") and item.name.endswith(".sql"):
                test_items.append(("file", item))
            elif item.is_dir() and item.name.startswith("test_"):
                test_items.append(("suite", item))

        # Global ordering and defaults from tests.json
        order_list, defaults, groups = self._read_tests_config(tests_dir)
        if order_list:
            ordered = []
            remaining = list(test_items)
            for name in order_list:
                for item in remaining:
                    if item[1].name == name:
                        ordered.append(item)
                        remaining.remove(item)
                        break
            test_items = ordered + remaining

        # Apply filter (terms, globs, @groups, suite/file, !exclusions)
        if not test_items:
            self.print_warning(f"No test items found in {tests_dir}")
            return False
        selection = self._select_test_items(test_items, test_filter, groups)
        if selection is None:
            return False
        test_items, file_patterns = selection

        file_count = sum(1 for t, _ in test_items if t == "file")
        suite_count = sum(1 for t, _ in test_items if t == "suite")
        verbose = getattr(self, 'test_verbose', False)
        if verbose:
            self.print_info(f"Running {len(test_items)} test item(s) ({file_count} file(s), {suite_count} suite(s))...")

        flat_manifest = self._default_manifest(defaults)
        results: List[TestResult] = []
        for item_type, item_path in test_items:
            if item_type == "file":
                results.append(self._invoke_flat_test(item_path, flat_manifest))
            else:
                results.append(self._invoke_suite_test(item_path, defaults, file_patterns.get(item_path.name)))

        # Summary
        total_pass = sum(r.pass_count for r in results)
        total_fail = sum(r.fail_count for r in results)
        total_skip = sum(r.skip_count for r in results)
        total_known = sum(r.known_count for r in results)
        # psql errors that are not FAIL assertions, plus runs that died without any counted line
        total_errors = sum(r.error_count for r in results) + \
            sum(1 for r in results if r.error and r.error_count == 0 and r.fail_count == 0)

        suite_passed = sum(1 for r in results if r.is_suite and r.passed)
        suite_failed = sum(1 for r in results if r.is_suite and not r.passed)
        file_passed = sum(1 for r in results if not r.is_suite and r.passed)
        file_failed = sum(1 for r in results if not r.is_suite and not r.passed)

        print()
        self.print_info("=== Test Summary ===")
        self.print_success(f"PASSED: {total_pass}")
        if total_fail > 0 or total_errors > 0:
            self.print_error(f"FAILED: {total_fail}")
        else:
            self.print_info(f"FAILED: {total_fail}")
        if total_skip > 0 and not self.silent:
            print(f"{Colors.YELLOW}SKIPPED: {total_skip}{Colors.NC}")
        if total_known > 0 and not self.silent:
            print(f"{Colors.YELLOW}KNOWN ISSUES: {total_known}{Colors.NC}")
        if total_errors > 0:
            self.print_error(f"ERRORS: {total_errors}")
        self.print_info(f"Total:  {total_pass + total_fail}")
        if suite_count > 0:
            self.print_info(f"Suites: {suite_passed} passed, {suite_failed} failed")
        if file_count > 0:
            self.print_info(f"Files:  {file_passed} passed, {file_failed} failed")

        return all(r.passed for r in results)

    def confirm_production(self, operations: List[Operation]) -> bool:
        """If DBPRODENVIRONMENT is true, require typed 'yes' confirmation.
        Returns True if execution should proceed, False if user aborted.
        Bypassed by self.assume_yes. Output always visible regardless of silent."""
        prod_flag = self.env_vars.get("DBPRODENVIRONMENT", "").strip().lower()
        if prod_flag not in ("true", "1"):
            return True
        if self.assume_yes:
            return True

        ops_csv = ",".join(op.value for op in operations)
        op_values = {op.value for op in operations}

        sys.stdout.flush()
        sep = "=" * 50
        print(f"\n{Colors.RED}{sep}{Colors.NC}", file=sys.stderr)
        print(f"{Colors.RED}  PRODUCTION ENVIRONMENT - CONFIRMATION REQUIRED{Colors.NC}", file=sys.stderr)
        print(f"{Colors.RED}{sep}{Colors.NC}\n", file=sys.stderr)
        if self.environment:
            print(f"  Environment:  {self.environment}", file=sys.stderr)
        print(f"  Host:         {self.env_vars.get('PGHOST', 'localhost')}:{self.env_vars.get('PGPORT', '5432')}", file=sys.stderr)
        print(f"  User:         {self.env_vars.get('PGUSER', '<unset>')}", file=sys.stderr)
        print(f"  Target DB:    {self.env_vars.get('DBDESTDB', '<unset>')}", file=sys.stderr)
        print(f"  Operations:   {ops_csv}", file=sys.stderr)
        if "execSql" in op_values:
            if self.sql_file:
                print(f"  SQL file:     {self.sql_file}", file=sys.stderr)
            elif self.sql_command:
                print(f"  SQL command:  {self.sql_command}", file=sys.stderr)
            else:
                print(f"  SQL:          (interactive psql session)", file=sys.stderr)
        if "updateDatabase" in op_values:
            start, end = self.update_start_number, self.update_end_number
            if start == -1 and end == -1:
                range_text = "all"
            elif end == -1:
                range_text = f"{start} onwards"
            elif start == -1:
                range_text = f"up to {end}"
            else:
                range_text = f"{start} -> {end}"
            print(f"  Migration range: {range_text}", file=sys.stderr)
        print("", file=sys.stderr)

        try:
            response = input('  Type "yes" to proceed (anything else aborts): ')
        except EOFError:
            response = ""
        print("", file=sys.stderr)

        if response.strip().lower() != "yes":
            self.print_error("Production run aborted by user.")
            return False
        return True

    def execute_operation(self, operation: Operation) -> bool:
        """Execute a single operation"""
        self.print_info(f"Processing: {operation.value}")

        if operation == Operation.RECREATE_DATABASE:
            self.print_info("Performing recreate operation...")
            return self.recreate_database()

        elif operation == Operation.RESTORE_DATABASE:
            self.print_info("Performing restore operation...")
            return self.restore_database()

        elif operation == Operation.UPDATE_DATABASE:
            self.print_info("Performing update operation...")
            return self.update_database()

        elif operation == Operation.PRE_UPDATE_SCRIPTS:
            self.print_info("Performing pre-update operation...")
            return self.run_pre_update_scripts()

        elif operation == Operation.POST_UPDATE_SCRIPTS:
            self.print_info("Performing post-update operation...")
            return self.run_post_update_scripts()

        elif operation == Operation.PREPARE_VERSION_TABLE:
            self.print_info("Performing prepare version table operation...")
            return self.prepare_version_table()

        elif operation == Operation.EXEC_SQL:
            self.print_info("Performing exec SQL operation...")
            return self.exec_sql(self.sql_file, self.sql_command)

        elif operation == Operation.RUN_TESTS:
            self.print_info("Performing run tests operation...")
            return self.run_tests(self.test_filter)

        elif operation == Operation.UPDATE_DEBEE:
            self.print_info("Performing update debee operation...")
            return self.update_debee()

        elif operation == Operation.FULL_SERVICE:
            self.print_info("Performing full service operation...")
            operations = [
                self.recreate_database(),
                self.restore_database(),
                self.run_pre_update_scripts(),
                self.update_database(),
                self.run_post_update_scripts()
            ]
            return all(operations)

        else:
            self.print_error(f"Invalid operation: {operation.value}")
            return False

    def run(self, operations: Optional[List[Operation]],
            start_number: int = -1,
            end_number: int = -1,
            sql_file: Optional[str] = None,
            sql_command: Optional[str] = None,
            test_filter: str = "all",
            test_verbose: bool = False,
            to_version: Optional[str] = None,
            force: bool = False,
            show_env: Optional[str] = None) -> bool:
        """Run orchestration with specified operations (None: DBOPERATIONS from the env file, else fullService)"""
        self.to_version = to_version
        self.force = force
        self.show_env = show_env  # "print" / "export": show the loaded settings and stop
        self.update_start_number = start_number
        self.update_end_number = end_number
        self.sql_file = sql_file
        self.sql_command = sql_command
        self.test_filter = test_filter
        self.test_verbose = test_verbose

        # Load environment files (with their DEBEEBASEENV chain)
        if not self.load_environment():
            return False
        if self.show_env is not None:
            self.print_env(export=self.show_env == "export")
            return True

        # Operations: -o wins, then DBOPERATIONS, then fullService
        if operations is None:
            configured = self.env_vars.get("DBOPERATIONS", "").strip()
            try:
                operations = parse_operations(configured or "fullService")
            except ValueError as e:
                self.print_error(f"DBOPERATIONS: {e}")
                return False
            if configured:
                self.print_info(f"Operations from DBOPERATIONS: {configured}")
        if Operation.UPDATE_DEBEE in operations and len(operations) > 1:
            self.print_error("updateDebee runs on its own, without other operations")
            return False
        if Operation.UPDATE_DEBEE not in operations:
            for flag, value in (("--to-version", to_version), ("--force", force)):
                if value:
                    self.print_warning(f"{flag} only applies to updateDebee, ignored")

        # Resolve migration range: CLI args win; otherwise fall back to env vars loaded above.
        if self.update_start_number == -1 and self.env_vars.get("DBUPDATESTARTNUMBER"):
            try:
                self.update_start_number = int(self.env_vars["DBUPDATESTARTNUMBER"])
            except ValueError:
                pass
        if self.update_end_number == -1 and self.env_vars.get("DBUPDATEENDNUMBER"):
            try:
                self.update_end_number = int(self.env_vars["DBUPDATEENDNUMBER"])
            except ValueError:
                pass

        # Set default tool paths if not defined
        if "DBPSQLFILE" not in self.env_vars:
            self.set_env_var("DBPSQLFILE", "psql")
        if "DBPGRESTOREFILE" not in self.env_vars:
            self.set_env_var("DBPGRESTOREFILE", "pg_restore")
        self.prepare_psql_variables()

        if Operation.UPDATE_DEBEE not in operations:
            if not self.silent:
                self.check_for_update()

            # Production confirmation (updateDebee asks on its own)
            if not self.confirm_production(operations):
                return False

        # Execute operations
        for operation in operations:
            if not self.execute_operation(operation):
                if not self.aborted:
                    self.print_error(f"Operation failed: {operation.value}")
                return False

        self.print_success("All operations completed successfully!")
        return True


def parse_operations(operations_str: str) -> List[Operation]:
    """Parse comma-separated operations string"""
    operations = []
    operation_map = {op.value: op for op in Operation}

    for op_str in operations_str.split(','):
        op_str = op_str.strip()
        if op_str in operation_map:
            operations.append(operation_map[op_str])
        else:
            raise ValueError(f"Invalid operation: {op_str}")

    return operations


LLM_REFERENCE_BODY = r"""
Cross-platform database migration runner for PostgreSQL. Three interchangeable implementations:
  debee.ps1 (PowerShell, Windows-primary) | debee.sh (Bash, Linux/macOS) | debee.py (Python, cross-platform)

CONCEPT

debee is a pure orchestration layer: all database logic lives in external .sql files. It reads
connection + behavior settings from .env files, then runs a sequence of operations (recreate /
restore / migrate / test / document) against a target PostgreSQL database using the system `psql`
and `pg_restore` binaries. It performs no DB logic of its own beyond invoking those SQL files.

INVOCATION

  PowerShell:  .\debee.ps1 -Operations <op>[,<op>...] [options]
  Bash:        ./debee.sh   -o <op>[,<op>...] [options]
  Python:      python debee.py -o <op>[,<op>...] [options]

Run from the directory that holds your .env file, migration files (NNN_*.sql), and (as needed) the
recreate script, backup file, tests/ folder, and extract-db-objects.py. Migration files and tests
are discovered relative to the current working directory.

OPERATIONS  (comma-separated; default: DBOPERATIONS from the env file, else fullService)

  recreateDatabase     Drop and recreate the target DB by running the SQL script in DBRECREATESCRIPT,
                       connected to DBCONNECTDB. Destructive.
  restoreDatabase      Restore the target DB from DBBACKUPFILE using pg_restore (or psql for plain
                       SQL). Format set by DBBACKUPTYPE (custom/dir/file). Parallel jobs via
                       DBRESTOREJOBCOUNT. Optionally creates the DB first when DBCREATEONRESTORE=true.
  updateDatabase       Apply numbered migration files matching ^NNN_*.sql in the current directory,
                       ascending, within the [start..end] range. Empty files are skipped.
  preUpdateScripts     Run the semicolon-separated SQL files in DBPREUPDATESCRIPTS (before update).
  postUpdateScripts    Run the semicolon-separated SQL files in DBPOSTUPDATESCRIPTS (after update).
  prepareVersionTable  Extract DB objects via extract-db-objects.py and emit documentation in the
                       formats from DBVERSIONTABLEFORMATS (json;md;csv;html) to DBVERSIONTABLEOUTPUTFOLDER.
                       Object history: python extract-db-objects.py --list / --show / --diff <schema.name>
                       (points N, @NNN, vX = end of start_version_update X), --versions, --changes vX;
                       --diff opens DBDIFFTOOL or prints a unified diff.
  execSql              Run ad-hoc SQL: inline via --sql / -Sql, or a file via --sql-file / -SqlFile.
                       With neither, opens an interactive psql session against the target DB.
  runTests             Run SQL test files / suites from the tests/ folder (DBTESTSDIR). Ordering and
                       suite defaults from tests/tests.json; pg_temp assertion helpers are preloaded.
                       Filter with --test-filter; show PASS lines with --test-verbose.
                       Filter syntax: comma-separated terms, each a name substring, a glob
                       (test_popup_*), an exact name, @group (tests.json "groups"), suite/file
                       (one suite file plus the suite's setup + cleanup) or !term to exclude.
                       A filter that matches nothing, or an unknown @group, exits 1.
                       A check that fails on a known, unfixed bug: pg_temp.known_issue(issue, sql, msg)
                       reports KNOWN ISSUE (counted, not a failure); a FAIL once it passes.
  fullService          recreateDatabase + restoreDatabase + preUpdateScripts + updateDatabase +
                       postUpdateScripts, in sequence. Destructive - recreates and restores the DB.
  updateDebee          Update debee itself in the current folder from its releases (the latest, or
                       --to-version X): downloads the zip, checks its SHA-256, lists the files it adds /
                       updates / removes and asks first (-y skips). Stops when a file was changed
                       locally since the last update, unless --force (copies go to .debee/backup/).
                       Installs the scripts in DEBEESCRIPTS and the features in DEBEEFEATURES.
                       Runs on its own, without other operations.

MIGRATION FILE NAMING

  Pattern: NNN_description.sql
    NNN          exactly 3 digits (001, 060, 999) - the ordering/selection key
    _            underscore separator
    description  any text
    .sql         required extension
  Files not matching ^\d{3}_.*\.sql$ are ignored. The range is inclusive; -1 means unbounded on that
  end (start=-1, end=-1 -> all files). Start must not exceed a non-(-1) end.

OPTIONS  (PowerShell / Bash + Python)

  -Operations        / -o, --operations      Comma-separated operations (default DBOPERATIONS, else fullService)
  -Environment       / -e, --environment      Load debee.<name>.env instead of debee.env
  -UpdateStartNumber / -s, --start-number     First migration number (default: env DBUPDATESTARTNUMBER, else all)
  -UpdateEndNumber   / -n, --end-number       Last migration number  (default: env DBUPDATEENDNUMBER, else all)
  -SqlFile           / --sql-file             SQL file to run (execSql)
  -Sql               / --sql                  Inline SQL to run (execSql)
  -TestFilter        / --test-filter          Test filter: terms, globs, @group, suite/file, !term (default all)
  -TestVerbose       / --test-verbose         Show all test output including PASS lines
  -Silent, -q        / -q, --silent           Suppress orchestration messages; errors + psql output remain
  -Yes, -y           / -y, --yes              Skip production confirmation (needed for automation when DBPRODENVIRONMENT=true)
  -ToVersion         / --to-version           Release for updateDebee (default: the latest)
  -Force             / --force                updateDebee: overwrite files changed locally
  -Version, -V       / -V, --version          Print version and exit
  -Help, -h          / -h, --help             Show short help
  -Llm               / --llm                  Print this reference document
  -PrintEnv          / --print-env            Print the loaded settings with their file (passwords masked), exit
  -ExportEnv         / --export-env           Print the loaded settings as KEY=value lines (for other scripts), exit

ENVIRONMENT FILES  (loaded from the current directory)

  With -Environment/-e NAME:  debee.<NAME>.env   then  .debee.<NAME>.env   (local overrides, gitignored)
  Without an environment:     debee.env          then  .debee.env
  The base file must exist; the .local file is optional and layered on top (later wins).
  DEBEEBASEENV=<file> in an env file loads that file first (its own DEBEEBASEENV before it, any depth):
    debee.env -> debee.test.env -> debee.gcp-test.env -> .debee.gcp-test.env   (later wins)
  Only the chosen environment's local file is read, never the local files of its bases. A loop or a
  missing base stops the run. Any setting can be overridden; an empty value clears it.

ENVIRONMENT VARIABLES

  Connection (standard libpq):
    PGHOST, PGPORT, PGUSER, PGPASSWORD, PGDATABASE
  Core:
    DBDESTDB              Target database name (required by most operations)
    DBCONNECTDB           Maintenance/connect DB used while dropping/creating (e.g. postgres)
    DBRECREATESCRIPT      SQL file run by recreateDatabase
  Restore:
    DBBACKUPFILE          Path to the backup to restore
    DBBACKUPTYPE          Backup format: custom (default) / dir / file
    DBRESTOREJOBCOUNT     Parallel pg_restore jobs (-j)
    DBCREATEONRESTORE     true -> create the DB before restoring
  Operations:
    DBOPERATIONS          Operations to run when -o/-Operations is not given (default fullService)
  Migrations:
    DBUPDATESTARTNUMBER   Default start number when -s/-UpdateStartNumber not given
    DBUPDATEENDNUMBER     Default end number when -n/-UpdateEndNumber not given
    DBPREUPDATESCRIPTS    Semicolon-separated SQL files for preUpdateScripts
    DBPOSTUPDATESCRIPTS   Semicolon-separated SQL files for postUpdateScripts
  Version table:
    DBVERSIONTABLEFORMATS       Semicolon list: json;md;csv;html (default json;md)
    DBVERSIONTABLEOUTPUTFOLDER  Output directory (default .)
    DBVERSIONTABLEFILENAME      Base output filename (default db-objects)
    DBDIFFTOOL                  Diff tool for --diff, placeholders {left} {right} {left_title} {right_title}
    DBADHOCDIRECTORY            Folder of ad-hoc .sql scripts (any name, recursively) the report tracks too
  Tooling / safety:
    DBPSQLFILE            psql binary/path (default psql)
    DBPGRESTOREFILE       pg_restore binary/path (default pg_restore)
    DBPSQLVARS            Semicolon list of settings passed to every SQL file as psql variables
                          (next to DBDESTDB and DBENVIRONMENT, always passed; never a *PASSWORD*)
    DBPRODENVIRONMENT     true -> require typed 'yes' confirmation before running (bypass with -Yes/-y)
  Tests:
    DBTESTSDIR            Folder with the runTests tests (default tests)
  Env files:
    DEBEEBASEENV          Env file this one builds on (loaded first; see ENVIRONMENT FILES)
  Self-update (updateDebee):
    DEBEESCRIPTS          Scripts to install: ps1;sh;py (default: the ones in the folder)
    DEBEEFEATURES         NAME:on|off;... (default all on): AI (debee/ai), VERSIONTABLE
                          (extract-db-objects.py + template; off also stops prepareVersionTable),
                          DOCS (debee/docs, README, CHANGELOG, release notes, example tests)
    DEBEEUPDATECHECK      daily "debee X is available" line, on a terminal only; true -> also without one, false -> never (skipped with -q or CI set)
    DEBEEUPDATEURL        Release source, URL or local folder (default https://github.com/KeenMate/debee/releases)

PSQL VARIABLES

  Every SQL file debee runs (recreate, migrations, pre/post-update, execSql, tests) gets the psql
  variables DBDESTDB, DBENVIRONMENT (the -e name, empty without one) and the settings named in
  DBPSQLVARS, so one script serves every environment:
    create database :"DBDESTDB";   grant usage on schema app to :"DBAPPROLE";
  Variables are not expanded inside quoted literals or dollar-quoted bodies (DO blocks, functions).

PRODUCTION CONFIRMATION

  When DBPRODENVIRONMENT=true, debee prints the host/user/target-DB and operation list and requires
  the user to type 'yes' before proceeding. Pass -Yes/-y to skip it in automated/CI runs.

EXAMPLES

  .\debee.ps1 -Operations fullService -Environment prod
  ./debee.sh      -e dev -o restoreDatabase,updateDatabase
  python debee.py -o updateDatabase -s 10 -n 20
  .\debee.ps1 -Operations execSql -Sql "SELECT version();" -Silent
  ./debee.sh      -o execSql --sql-file script.sql
  python debee.py -o runTests --test-filter connection
  .\debee.ps1 -Operations updateDebee
"""


def format_llm_output() -> str:
    """Return a single self-contained reference document for LLM/AI assistants."""
    header = f"debee v{__version__} - PostgreSQL Migration Orchestrator"
    return header + "\n" + LLM_REFERENCE_BODY


def main():
    """Main entry point"""
    # Redirected output on Windows is cp1252: a character it lacks (Czech in a test failure) must not end the run
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    parser = argparse.ArgumentParser(
        description='PostgreSQL Migration Orchestrator - Python Version',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
    %(prog)s -e prod -o fullService
    %(prog)s -e dev -o restoreDatabase,updateDatabase
    %(prog)s -o updateDatabase -s 10 -n 20
    %(prog)s -o execSql --sql "SELECT 1;"
    %(prog)s -o execSql --sql-file script.sql
    %(prog)s -o runTests
    %(prog)s -o runTests --test-filter connection
    %(prog)s -o updateDebee

Environment files:
    debee.ENV.env              Environment-specific configuration
    .debee.ENV.env             Local overrides (git-ignored)
    debee.env                  Default configuration (when no environment specified)
    .debee.env                 Local default overrides
        """
    )

    parser.add_argument('-e', '--environment',
                        help='Environment name for configuration')
    parser.add_argument('-o', '--operations',
                        help='Comma-separated operations to perform '
                             '(recreateDatabase, restoreDatabase, updateDatabase, '
                             'preUpdateScripts, postUpdateScripts, prepareVersionTable, '
                             'execSql, runTests, fullService, updateDebee); '
                             'default: DBOPERATIONS from the env file, else fullService')
    parser.add_argument('-s', '--start-number',
                        type=int,
                        default=-1,
                        help='Starting migration file number (default: -1 for all)')
    parser.add_argument('-n', '--end-number',
                        type=int,
                        default=-1,
                        help='Ending migration file number (default: -1 for all)')
    parser.add_argument('--sql-file',
                        help='SQL file to execute (for execSql operation)')
    parser.add_argument('--sql',
                        help='SQL command to execute inline (for execSql operation)')
    parser.add_argument('--test-filter',
                        default='all',
                        help="Test filter for runTests: comma-separated name substrings, globs, exact names, @group, suite/file, !exclude (default: all)")
    parser.add_argument('--test-verbose',
                        action='store_true',
                        help='Show all test output including PASS lines (default: silent, only failures shown)')
    parser.add_argument('--to-version',
                        help='Release to install with updateDebee (default: the latest)')
    parser.add_argument('--force',
                        action='store_true',
                        help='updateDebee: overwrite files changed locally (copies go to .debee/backup/)')
    parser.add_argument('--print-env',
                        action='store_true',
                        help='Print the settings the env files give (with the file each came from, '
                             'passwords masked) and exit')
    parser.add_argument('--export-env',
                        action='store_true',
                        help='Print the settings as KEY=value lines (env file format, passwords included) '
                             'for other scripts, and exit')
    parser.add_argument('--no-color',
                        action='store_true',
                        help='Disable colored output')
    parser.add_argument('-q', '--silent',
                        action='store_true',
                        help='Suppress orchestration messages (env loading, operation banners, '
                             'final success). Warnings, errors, and psql output remain visible.')
    parser.add_argument('-y', '--yes',
                        action='store_true',
                        help='Skip production confirmation prompt (required for automation when '
                             'DBPRODENVIRONMENT=true is set in the env file).')
    parser.add_argument('-V', '--version',
                        action='version',
                        version=f'debee.py {__version__}')
    parser.add_argument('--llm',
                        action='store_true',
                        help='Print a full CLI reference document for LLM/AI assistants and exit')

    args = parser.parse_args()

    # Print LLM reference and exit
    if args.llm:
        print(format_llm_output())
        return 0

    # Disable colors if requested
    if args.no_color:
        Colors.disable()
        os.environ["NO_COLOR"] = "1"  # the updater paints its own output

    # Parse operations (none given: resolved from DBOPERATIONS once the env file is loaded)
    try:
        operations = parse_operations(args.operations) if args.operations is not None else None
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        print("Valid operations: recreateDatabase, restoreDatabase, updateDatabase, "
              "preUpdateScripts, postUpdateScripts, prepareVersionTable, execSql, runTests, fullService, "
              "updateDebee")
        return 1

    # Create orchestrator and run
    show_env = "export" if args.export_env else "print" if args.print_env else None
    orchestrator = DebeeOrchestrator(environment=args.environment, silent=args.silent or show_env is not None,
                                     assume_yes=args.yes)

    if orchestrator.run(operations, args.start_number, args.end_number,
                        sql_file=args.sql_file, sql_command=args.sql,
                        test_filter=args.test_filter,
                        test_verbose=args.test_verbose,
                        to_version=args.to_version, force=args.force, show_env=show_env):
        return 0
    else:
        return 1


if __name__ == '__main__':
    sys.exit(main())