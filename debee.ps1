#!/usr/bin/env pwsh

[CmdletBinding(DefaultParameterSetName = "Run")]
param (
	# Parameter help description
	[string]$Environment,
	[Parameter(ParameterSetName = "Run")]
	[ValidateSet("restoreDatabase", "recreateDatabase", "updateDatabase", "preUpdateScripts", "postUpdateScripts", "prepareVersionTable", "execSql", "runTests", "fullService", "updateDebee")]
	[string[]]$Operations,
	[int]$UpdateStartNumber = -1,
	[int]$UpdateEndNumber = -1,
	[string]$SqlFile,
	[string]$Sql,
	[string]$TestFilter = "all",
	[switch]$TestVerbose,
	[Alias("q")]
	[switch]$Silent,
	[Alias("y")]
	[switch]$Yes,
	[Parameter(ParameterSetName = "Run")]
	[string]$ToVersion,
	[Parameter(ParameterSetName = "Run")]
	[switch]$Force,
	[Parameter(ParameterSetName = "Run")]
	[switch]$PrintEnv,
	[Parameter(ParameterSetName = "Run")]
	[switch]$ExportEnv,
	[Parameter(Mandatory = $true, ParameterSetName = "Version")]
	[Alias("V")]
	[switch]$Version,
	[Parameter(Mandatory = $true, ParameterSetName = "Llm")]
	[switch]$Llm,
	[Parameter(Mandatory = $true, ParameterSetName = "Help")]
	[Alias("h", "?")]
	[switch]$Help
)

$DebeeVersion = "1.6.0"

function Show-DebeeHelp {
	Write-Host ""
	Write-Host "  debee v$DebeeVersion" -ForegroundColor Cyan -NoNewline
	Write-Host " — PostgreSQL Migration Orchestrator"
	Write-Host "  Use -Help for full reference"
	Write-Host ""
	Write-Host "  Usage:"
	Write-Host "    .\debee.ps1 -Operations <op>[,<op>...] [options]"
	Write-Host ""
	Write-Host "  Operations:"
	Write-Host "    recreateDatabase             " -NoNewline -ForegroundColor Green
	Write-Host "Drop and recreate database from script"
	Write-Host "    restoreDatabase              " -NoNewline -ForegroundColor Green
	Write-Host "Restore from backup (file/dir/custom)"
	Write-Host "    updateDatabase               " -NoNewline -ForegroundColor Green
	Write-Host "Apply numbered migration files in NNN_*.sql range"
	Write-Host "    preUpdateScripts             " -NoNewline -ForegroundColor Green
	Write-Host "Run scripts listed in DBPREUPDATESCRIPTS"
	Write-Host "    postUpdateScripts            " -NoNewline -ForegroundColor Green
	Write-Host "Run scripts listed in DBPOSTUPDATESCRIPTS"
	Write-Host "    prepareVersionTable          " -NoNewline -ForegroundColor Green
	Write-Host "Extract DB objects to JSON/MD/CSV/HTML"
	Write-Host "    execSql                      " -NoNewline -ForegroundColor Green
	Write-Host "Run ad-hoc SQL via -Sql or -SqlFile (interactive if neither)"
	Write-Host "    runTests                     " -NoNewline -ForegroundColor Green
	Write-Host "Run SQL test files / suites from tests/ (DBTESTSDIR)"
	Write-Host "    fullService                  " -NoNewline -ForegroundColor Green
	Write-Host "recreate + restore + pre/post + update (destructive)"
	Write-Host "    updateDebee                  " -NoNewline -ForegroundColor Green
	Write-Host "Update debee in this folder from its releases (runs on its own)"
	Write-Host ""
	Write-Host "  Options:"
	Write-Host "    -Environment <name>          Load debee.<name>.env instead of debee.env"
	Write-Host "    -UpdateStartNumber <n>       First migration file number (default: env DBUPDATESTARTNUMBER)"
	Write-Host "    -UpdateEndNumber <n>         Last migration file number (default: env DBUPDATEENDNUMBER)"
	Write-Host "    -SqlFile <path>              SQL file to execute (execSql)"
	Write-Host "    -Sql ""<query>""               SQL command to execute inline (execSql)"
	Write-Host "    -TestFilter <filter>         Test filter: terms, globs, @group, suite/file, !term (runTests, default: all)"
	Write-Host "    -TestVerbose                 Show all test output including PASS lines"
	Write-Host "    -Silent, -q                  Suppress orchestration messages (env load, banners, progress)"
	Write-Host "    -Yes, -y                     Skip production confirmation (DBPRODENVIRONMENT=true bypass)"
	Write-Host "    -ToVersion <version>         Release for updateDebee (default: the latest)"
	Write-Host "    -Force                       updateDebee: overwrite files changed locally"
	Write-Host "    -Version, -V                 Print version and exit"
	Write-Host "    -Help, -h                    Show this help"
	Write-Host "    -Llm                         Print full CLI reference for LLM/AI assistants and exit"
	Write-Host "    -PrintEnv                    Print the loaded settings with their file (passwords masked) and exit"
	Write-Host "    -ExportEnv                   Print the loaded settings as KEY=value lines (for other scripts) and exit"
	Write-Host ""
	Write-Host "  Examples:"
	Write-Host "    .\debee.ps1 -Operations execSql -Sql ""SELECT 1;"""
	Write-Host "    .\debee.ps1 -Operations execSql -Sql ""SELECT version();"" -Silent"
	Write-Host "    .\debee.ps1 -Operations updateDatabase -UpdateStartNumber 10 -UpdateEndNumber 20"
	Write-Host "    .\debee.ps1 -Operations runTests -TestFilter connection"
	Write-Host "    .\debee.ps1 -Environment prod -Operations fullService"
	Write-Host "    .\debee.ps1 -Operations updateDebee"
	Write-Host ""
}

function Show-DebeeLlm {
	Write-Host "debee v$DebeeVersion - PostgreSQL Migration Orchestrator"
	Write-Host @'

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
'@
}

if ($Version) {
	Write-Host "debee.ps1 $DebeeVersion"
	exit 0
}

if ($Llm) {
	Show-DebeeLlm
	exit 0
}

# Environment files: debee.<name>.env + .debee.<name>.env, or debee.env + .debee.env
if (-not [string]::IsNullOrWhiteSpace($Environment)) {
	$envFilePath = "debee." + $Environment + ".env"
	$localEnvFilePath = ".debee." + $Environment + ".env"
}
else {
	$envFilePath = "debee.env"
	$localEnvFilePath = ".debee.env"
}

# Keys loaded from the env files -> the file that set them last (DBPSQLVARS only passes these)
$script:EnvFileKeys = @{}
$script:EnvFiles = @()
$script:CurrentEnvFile = ""
if ($PrintEnv -or $ExportEnv) { $Silent = [switch]$true }

# DEBEEBASEENV of an env file (the last one wins), quotes removed; empty when not set
function Read-BaseEnv {
	param([string]$Path)
	$base = ""
	foreach ($line in Get-Content -LiteralPath $Path) {
		if ($line -match '^\s*DEBEEBASEENV\s*=(.*)$') {
			$base = $Matches[1].Trim()
			if ($base.Length -ge 2 -and $base[0] -eq $base[-1] -and ($base[0] -eq '"' -or $base[0] -eq "'")) {
				$base = $base.Substring(1, $base.Length - 2)
			}
		}
	}
	return $base
}

# The env file and its DEBEEBASEENV parents, root first. $null (error printed) on a loop or a missing parent.
function Get-EnvFileChain {
	param([string]$Path)
	$chain = [System.Collections.Generic.List[string]]::new()
	$chain.Add($Path)
	while ($true) {
		$base = Read-BaseEnv -Path $chain[$chain.Count - 1]
		if (-not $base) { break }
		if ($chain.Contains($base)) {
			Write-Host "Error: DEBEEBASEENV loop: $((@($chain) + $base) -join ' -> ')" -ForegroundColor Red
			return $null
		}
		if (-not (Test-Path -LiteralPath $base -PathType Leaf)) {
			Write-Host "Error: DEBEEBASEENV in $($chain[$chain.Count - 1]): $base not found" -ForegroundColor Red
			return $null
		}
		$chain.Add($base)
	}
	$chain.Reverse()
	return , [string[]]$chain.ToArray()
}

# -PrintEnv: the merged settings with the file each came from, passwords masked.
# -ExportEnv: KEY=value lines in env file format, nothing else (for other scripts).
function Write-DebeeEnv {
	param([switch]$Export)
	if (-not $Export) { Write-Output ("Environment files: " + ($script:EnvFiles -join " -> ")) }
	$keys = [string[]]@($script:EnvFileKeys.Keys)
	[Array]::Sort($keys, [StringComparer]::Ordinal)
	foreach ($key in $keys) {
		$value = [string][System.Environment]::GetEnvironmentVariable($key)
		if ($Export) {
			Write-Output "$key=$value"
		}
		else {
			if ($key.ToUpper().Contains("PASSWORD") -and $value) { $value = "********" }
			Write-Output "$key=$value  ($($script:EnvFileKeys[$key]))"
		}
	}
}

# Operations: -Operations wins, then DBOPERATIONS from the env files; with neither, the help
$operationsFromEnv = $null
if (-not $Help -and -not $Operations -and -not $PrintEnv -and -not $ExportEnv -and (Test-Path -LiteralPath $envFilePath -PathType Leaf)) {
	$chain = Get-EnvFileChain -Path $envFilePath
	if ($null -eq $chain) { exit 1 }
	foreach ($path in @($chain) + $localEnvFilePath) {
		if (Test-Path -LiteralPath $path -PathType Leaf) {
			foreach ($line in Get-Content -LiteralPath $path) {
				if ($line -match '^\s*DBOPERATIONS\s*=(.*)$') { $operationsFromEnv = $Matches[1].Trim() }
			}
		}
	}
	if ($operationsFromEnv) {
		try {
			$Operations = @($operationsFromEnv -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
		}
		catch {
			Write-Host "Error: DBOPERATIONS: invalid operation in '$operationsFromEnv'" -ForegroundColor Red
			exit 1
		}
	}
}

if ($Help -or (-not $Operations -and -not $PrintEnv -and -not $ExportEnv)) {
	Show-DebeeHelp
	exit 0
}

# Set by an operation that fails; the operation loop then exits with 1
$script:DebeeFailed = $false

function Set-Failed {
	param([string]$Message)
	if ($Message) {
		Write-Host "Error: $Message" -ForegroundColor Red
	}
	$script:DebeeFailed = $true
}

function Write-Info {
	param([Parameter(ValueFromRemainingArguments = $true)]$Message)
	if (-not $Silent) {
		Write-Host @Message
	}
}

function Prompt-User {
	param(
		[string]$Prompt,
		[object]$Default
	)

	if (-not [string]::IsNullOrEmpty($Default)) {
		if ($Default -is [bool]) {
			$Prompt += " [$( if ($Default)
      {
        'True'
      }
      else
      {
        'False'
      } )]"
		}
		else {
			$Prompt += " [$Default]"
		}
	}

	$input = Read-Host -Prompt $Prompt

	if ( [string]::IsNullOrEmpty($input)) {
		$input = $Default
	}
	else {
		if ($Default -is [bool]) {
			$input = [bool]::Parse($input)
		}
		elseif ($Default -is [int]) {
			$input = [int]::Parse($input)
		}
		elseif ($Default -is [string]) {
			# No conversion needed for string
		}
		else {
			throw "Unsupported default value type: $( $Default.GetType().FullName )"
		}

		if ($input.GetType() -ne $Default.GetType()) {
			throw "Entered value type doesn't match default value type"
		}
	}

	return $input
}

function Set-EnvVar {
	param(
		[string]$key,
		[object]$value
	)

	[System.Environment]::SetEnvironmentVariable($key, $value, [System.EnvironmentVariableTarget]::Process)
	$script:EnvFileKeys[$key] = $script:CurrentEnvFile
	# Write-Host "Env var: $key, set to: $value"
}

function Prepare-Environment {
	param (
  # Parameter help description
		[Parameter(Mandatory)]
		[string]$envFilePath
	)

	# Check if the file exists
	if (Test-Path $envFilePath) {
		Write-Info "Loading environment from $envFilePath"
		$script:CurrentEnvFile = $envFilePath
		# Read the file line by line
		$lines = Get-Content $envFilePath

		foreach ($line in $lines) {
			# Skip empty lines and lines that are comments
			if (-not [string]::IsNullOrWhiteSpace($line) -and -not $line.Trim().StartsWith("#")) {
				# Split the line into key and value
				$pair = $line -split '='
				if ($pair.Length -eq 2) {
					$key = $pair[0].Trim()
					$value = $pair[1].Trim()

					# Set the environment variable
					Set-EnvVar -key $key -value $value
				}
				else {
					Write-Warning "Skipping invalid line: $line"
				}
			}
		}

		Write-Info "Environment variables set successfully from $envFilePath"
		$script:EnvFiles += $envFilePath
	}
	else {
		Write-Host "File not found: $envFilePath"
	}
}

function Set-CurrentDatabase {
	param (
		[Parameter(Mandatory)]
		[string]$databaseName
	)

	Set-EnvVar -key "PGDATABASE" -value $databaseName
}

function Get-FilesByNumericPrefix {
	param (
		[Parameter(Mandatory = $true)]
		[int]$StartNumber,
		[Parameter(Mandatory = $true)]
		[int]$EndNumber
	)

	$rangeText = if ($StartNumber -eq -1 -and $EndNumber -eq -1) { "all" }
		elseif ($EndNumber -eq -1) { "$StartNumber onwards" }
		elseif ($StartNumber -eq -1) { "up to $EndNumber" }
		else { "$StartNumber -> $EndNumber" }
	Write-Warning "Scripts to run: $rangeText"
	# Ensure StartNumber is less than or equal to EndNumber
	if ($StartNumber -gt $EndNumber -and $EndNumber -ne -1) {
		Set-Failed "StartNumber ($StartNumber) cannot be greater than EndNumber ($EndNumber)."
		return
	}
	# All files with xxx_ pattern
	$files = Get-ChildItem -Path "." -File -Filter "???_*"

	# Initialize an empty array to store matching files
	$matchingFiles = @()

	# Iterate through each file
	foreach ($file in $files) {
		# Skip files that don't match pattern: 3 digits + underscore + name + .sql extension
		if ($file.Name -notmatch '^\d{3}_.*\.sql$') {
			Write-Info "Skipping file (not matching pattern XXX_*.sql): $($file.Name)"
			continue
		}

		# Extract the numeric prefix and convert it to an integer
		$prefix = [int]($file.Name -replace '^(\d{3})_.*$', '$1')

		if (($prefix -ge $StartNumber -or $StartNumber -eq -1) -and ($prefix -le $EndNumber -or $EndNumber -eq -1)) {
			Write-Info "File: $( $file.Name ) is within the update range."
			# Add the matching file to the $matchingFiles array
			$matchingFiles += $file
		}
	}

	Write-Info "Number of matching files: $( $matchingFiles.Count )"

	return $matchingFiles
}

function Recreate-Database {
	Set-CurrentDatabase -databaseName $Env:DBCONNECTDB

	if ([string]::IsNullOrEmpty($Env:DBRECREATESCRIPT) -or -not (Test-Path $Env:DBRECREATESCRIPT -PathType Leaf)) {
		Set-Failed "Recreation script not found: $Env:DBRECREATESCRIPT"
		return
	}

	Write-Info "Recreating database on host: "$Env:PGHOST", connected to: "$Env:PGDATABASE
	& $Env:DBPSQLFILE -v ON_ERROR_STOP=1 @PsqlVariables -f $Env:DBRECREATESCRIPT
	if ($LASTEXITCODE -ne 0) {
		Set-Failed "psql failed with exit code $LASTEXITCODE"
	}
}

function Restore-Database {
	param (
  # Parameter help description
		[string]$backupFilepath,
		[string]$backupType
	)

	Write-Info "Calculating backup type and path"

	if ( [string]::IsNullOrEmpty($backupFilepath)) {
		$backupFilepath = $Env:DBBACKUPFILE
	}

	if ( [string]::IsNullOrEmpty($backupFilepath)) {
		Write-Warning "No restore file defined, skipping"
		return
	}

	if ( [string]::IsNullOrEmpty($backupType)) {
		$backupType = $Env:DBBACKUPTYPE
	}

	$jobCount = 1

	if ([int]$Env:DBRESTOREJOBCOUNT -gt 0) {
		$jobCount = [int]$Env:DBRESTOREJOBCOUNT
	}

	Write-Warning "Restoring database with $jobCount jobs"

	switch ($backupType) {
		"file" {
			Write-Info "Restoring from file: "$backupFilepath

			Set-CurrentDatabase -databaseName $Env:DBDESTDB

			& $Env:DBPSQLFILE -v ON_ERROR_STOP=1 @PsqlVariables -f "$backupFilepath"
			if ($LASTEXITCODE -ne 0) {
				Set-Failed "psql failed with exit code $LASTEXITCODE"
			}
		}
		"dir" {
			Write-Info "Restoring from directory: "$backupFilepath

			Set-CurrentDatabase -databaseName $Env:DBDESTDB

			if ($Env:DBCREATEONRESTORE -eq $true) {
				& $Env:DBPGRESTOREFILE -v -F d -C -d $Env:DBCONNECTDB "$backupFilepath"
			}
			else {
				& $Env:DBPGRESTOREFILE -v -F d -d $Env:DBDESTDB "$backupFilepath"
			}
			if ($LASTEXITCODE -ne 0) {
				Set-Failed "pg_restore failed with exit code $LASTEXITCODE"
			}
		}
		"custom" {
			Write-Info "Restoring from custom archive: "$backupFilepath

			Set-CurrentDatabase -databaseName $Env:DBDESTDB

			if ($Env:DBCREATEONRESTORE -eq $true) {
				& $Env:DBPGRESTOREFILE -v -F c -C -d $Env:DBCONNECTDB "$backupFilepath"
			}
			else {
				& $Env:DBPGRESTOREFILE -v -F c -d $Env:DBDESTDB "$backupFilepath"
			}
			if ($LASTEXITCODE -ne 0) {
				Set-Failed "pg_restore failed with exit code $LASTEXITCODE"
			}
		}
		Default {
			Set-Failed "Unknown backup type: $backupType"
		}
	}
}

function Update-Database {
	$files = Get-FilesByNumericPrefix -StartNumber $UpdateStartNumber -EndNumber $UpdateEndNumber

	Write-Info "Number of returned files: $( $files.Count )"

	Update-DatabaseWithFiles -Files $files
}

function Run-PreUpdateScripts {
	$scriptsToRun = @()

	if (($Env:DBPREUPDATESCRIPTS).Length -eq 0) {
		Write-Info "No preupdate scripts, skipping the step"
		return
	}

	# Split the paths using semicolon as delimiter
	$scripts = $Env:DBPREUPDATESCRIPTS -split ';'

	# Iterate through each script path
	foreach ($script in $scripts) {
		# Trim any leading or trailing whitespace characters
		$scriptPath = $script.Trim()

		# Check if the file exists
		if (Test-Path -Path $scriptPath -PathType Leaf) {
			$scriptsToRun += $scriptPath
			Write-Info "Pre update script file: $( $scriptPath ) to be run."
		}
		else {
			Write-Warning "File does not exist: $scriptPath"
		}
	}

	Update-DatabaseWithFiles -Filepaths $scriptsToRun
}

function Run-PostUpdateScripts {
	$scriptsToRun = @()

	if (($Env:DBPOSTUPDATESCRIPTS).Length -eq 0) {
		Write-Info "No postupdate scripts, skipping the step"
		return
	}

	# Split the paths using semicolon as delimiter
	$scripts = $Env:DBPOSTUPDATESCRIPTS -split ';'

	# Iterate through each script path
	foreach ($script in $scripts) {
		# Trim any leading or trailing whitespace characters
		$scriptPath = $script.Trim()

		if ([string]::IsNullOrEmpty($scriptPath)) {
			Write-Warning "Post update script path empty, skipping"
			continue
		}

		# Check if the file exists
		if (Test-Path -Path $scriptPath -PathType Leaf) {
			$scriptsToRun += $scriptPath
			Write-Info "Post update script file: $( $scriptPath ) to be run."
		}
		else {
			Write-Warning "File does not exist: $scriptPath"
		}
	}

	Update-DatabaseWithFiles -Filepaths $scriptsToRun
}

function Update-DatabaseWithFiles {
	param (
		[System.IO.FileInfo[]]$Files,
		[string[]]$Filepaths
	)

	Write-Info "Updating database .."
	Set-CurrentDatabase -databaseName $Env:DBDESTDB

	Write-Info "Number of update files: $( $Files.Count )"

	foreach ($file in @($Files | Sort-Object -Property FullName | Where-Object { $_.Length -gt 0 -and $_.Name.Length -gt 0 })) {
		Write-Info ".. with file: $( $file.Name )"

		& $Env:DBPSQLFILE -q -b -n --csv -v ON_ERROR_STOP=1 @PsqlVariables -f "$($file.FullName)"
		if ($LASTEXITCODE -ne 0) {
			Set-Failed "psql failed with exit code $LASTEXITCODE in $($file.Name)"
			return
		}
	}

	foreach ($path in @($Filepaths | Where-Object { $_.Length -gt 0 })) {
		Write-Info ".. with file: $( $path )"

		& $Env:DBPSQLFILE -q -b -n --csv -v ON_ERROR_STOP=1 @PsqlVariables -f "$path"
		if ($LASTEXITCODE -ne 0) {
			Set-Failed "psql failed with exit code $LASTEXITCODE in $path"
			return
		}
	}
}

function Prepare-VersionTable {
	if (-not (Test-DebeeFeature "VERSIONTABLE")) {
		Set-Failed "prepareVersionTable is turned off (DEBEEFEATURES=VERSIONTABLE:off)"
		return
	}

	Write-Info "Preparing version table - extracting database objects"

	# Get configuration values
	$formatsStr = if ($env:DBVERSIONTABLEFORMATS) { $env:DBVERSIONTABLEFORMATS } else { "json;md" }
	$outputFolder = if ($env:DBVERSIONTABLEOUTPUTFOLDER) { $env:DBVERSIONTABLEOUTPUTFOLDER } else { "." }
	$baseFilename = if ($env:DBVERSIONTABLEFILENAME) { $env:DBVERSIONTABLEFILENAME } else { "db-objects" }

	# Remove comments from formats string (anything after #)
	if ($formatsStr -match '^([^#]*)') {
		$formatsStr = $matches[1].Trim()
	}

	# Parse formats
	$formats = $formatsStr -split ';' | Where-Object { $_.Trim() } | ForEach-Object { $_.Trim().ToLower() }

	if ($formats.Count -eq 0) {
		Write-Info "No version table formats specified, using default: json, md"
		$formats = @("json", "md")
	}

	# Validate formats
	$validFormats = @("json", "md", "markdown", "csv", "html")
	$invalidFormats = $formats | Where-Object { $_ -notin $validFormats }
	if ($invalidFormats) {
		Set-Failed "Invalid formats: $($invalidFormats -join ', '). Valid formats: json, md, csv, html"
		return
	}

	# Normalize markdown format
	$formats = $formats | ForEach-Object { if ($_ -eq "md") { "markdown" } else { $_ } }

	Write-Info "Version table configuration:"
	Write-Info "  Formats: $($formats -join ', ')"
	Write-Info "  Output folder: $outputFolder"
	Write-Info "  Base filename: $baseFilename"

	# Check if extract-db-objects.py exists
	if (-not (Test-Path "extract-db-objects.py")) {
		Set-Failed "extract-db-objects.py not found in current directory"
		return
	}

	# Create output folder if it doesn't exist
	if (-not (Test-Path $outputFolder)) {
		try {
			New-Item -ItemType Directory -Path $outputFolder -Force | Out-Null
			Write-Info "Created output folder: $outputFolder"
		}
		catch {
			Set-Failed "Failed to create output folder: $_"
			return
		}
	}

	# Determine Python command
	$pythonCmd = if (Get-Command python3 -ErrorAction SilentlyContinue) { "python3" } else { "python" }

	$generatedFiles = @()
	$warningsShown = New-Object 'System.Collections.Generic.HashSet[string]'

	try {
		# Generate each requested format
		foreach ($fmt in $formats) {
			# Determine extension
			$extension = if ($fmt -eq "markdown") { "md" } else { $fmt }
			$outputFile = Join-Path $outputFolder "$baseFilename.$extension"

			Write-Info "Generating $($fmt.ToUpper()) format: $outputFile"

			# stderr only: the warnings, or the error when it fails
			$errorLines = @(& $pythonCmd "extract-db-objects.py" --format $fmt --output $outputFile 2>&1 |
				Where-Object { $_ -is [System.Management.Automation.ErrorRecord] } | ForEach-Object { "$_" })
			if ($LASTEXITCODE -ne 0) {
				Set-Failed "Failed to generate $fmt`: $($errorLines -join "`n")"
				return
			}

			# Renames and directives the extractor could not follow (mostly the same for every format)
			foreach ($outputLine in $errorLines) {
				if ($outputLine.StartsWith("Warning: ") -and $warningsShown.Add($outputLine)) {
					Write-Host $outputLine -ForegroundColor Yellow
				}
			}

			if (Test-Path $outputFile) {
				Write-Host "Successfully generated $outputFile" -ForegroundColor Green
				$generatedFiles += $outputFile
			}
			else {
				Set-Failed "$outputFile was not created"
				return
			}
		}

		if ($generatedFiles.Count -gt 0) {
			Write-Host "Version table preparation completed successfully" -ForegroundColor Green
			Write-Info "Generated files: $($generatedFiles -join ', ')"
		}
		else {
			Write-Host "No files were generated" -ForegroundColor Yellow
		}
	}
	catch {
		Set-Failed "Failed to prepare version table: $_"
		return
	}
}

function Exec-Sql {
	param (
		[string]$File,
		[string]$Command
	)

	Set-CurrentDatabase -databaseName $Env:DBDESTDB

	if (-not [string]::IsNullOrEmpty($File)) {
		Write-Info "Executing SQL file: $File"
		& $Env:DBPSQLFILE -v ON_ERROR_STOP=1 @PsqlVariables -f "$File"
		if ($LASTEXITCODE -ne 0) {
			Set-Failed "psql failed with exit code $LASTEXITCODE"
		}
	}
	elseif (-not [string]::IsNullOrEmpty($Command)) {
		Write-Info "Executing SQL command"
		& $Env:DBPSQLFILE @PsqlVariables -c "$Command"
		if ($LASTEXITCODE -ne 0) {
			Set-Failed "psql failed with exit code $LASTEXITCODE"
		}
	}
	else {
		Write-Info "Opening interactive psql session against $Env:DBDESTDB ..."
		& $Env:DBPSQLFILE @PsqlVariables
	}
}

# Keys accepted in tests.json "defaults" and in a suite test.json
$script:TestDefaultKeys = @("isolation", "always_cleanup", "continue_on_failure", "search_path", "setup", "helpers")
$script:TestManifestKeys = $script:TestDefaultKeys + @("name", "description", "inherit_setup")

# Test helper library, created in pg_temp before every test file / suite (PostgreSQL 13+).
# Keep byte-identical with DEBEE_TEST_HELPERS_SQL in debee.py and debee.sh.
$script:DebeeTestHelpersSql = @'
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
'@

function Get-TestsDir {
	if ($Env:DBTESTSDIR) { return $Env:DBTESTSDIR }
	return "tests"
}

function ConvertTo-PosixPath {
	param([string]$Path)
	return ($Path -replace '\\', '/')
}

# runTests result detection: one result per line, whole words only (PASSWORD is not a PASS).
# The psql:file:line: prefix is ignored, as are lines that echo SQL source on errors
# (CONTEXT / QUERY / LINE n / SQL statement "..." / PL/pgSQL function ...).
function Get-TestLineKind {
	param([string]$Line)
	$text = $Line -creplace '^psql:.*?:\d+: ', ''
	if ($text -cmatch '^\s*(CONTEXT:|QUERY:|STATEMENT:|HINT:|LINE \d+:|SQL statement "|SQL function "|PL/pgSQL function |\^)') {
		return $null
	}
	if ($text -cmatch '(^|[^A-Za-z])KNOWN ISSUE:') { return "KNOWN" }
	if ($text -cmatch '(^|[^A-Za-z])FAIL([^A-Za-z]|$)') { return "FAIL" }
	if ($text.Contains("ERROR:")) { return "ERROR" }
	if ($text -cmatch '(^|[^A-Za-z])SKIP([^A-Za-z]|$)') { return "SKIP" }
	if ($text -cmatch '(^|[^A-Za-z])PASS([^A-Za-z]|$)') { return "PASS" }
	return $null
}

function New-TestResult {
	param([string]$Name = "", [bool]$IsSuite = $false)
	return [pscustomobject]@{
		Name        = $Name
		Passed      = $true
		PassCount   = 0
		FailCount   = 0
		SkipCount   = 0
		KnownCount  = 0
		ErrorCount  = 0
		Error       = $false
		SetupFailed = $false
		IsSuite     = $IsSuite
	}
}

function New-TestManifest {
	return @{
		Name              = ""
		Description       = ""
		AlwaysCleanup     = $true
		Isolation         = "none"
		Setup             = @()
		ContinueOnFailure = $true
		SearchPath        = ""
		Helpers           = $true
	}
}

# Apply runner settings from tests.json "defaults" or a suite test.json onto a manifest
function Set-TestSettings {
	param (
		[hashtable]$Manifest,
		[object]$Data,
		[string]$Source,
		[string[]]$OnlyKeys
	)

	$names = @($Data.PSObject.Properties | ForEach-Object { $_.Name })
	if ($OnlyKeys) {
		$names = @($names | Where-Object { $OnlyKeys -contains $_ })
	}

	if ($names -contains "always_cleanup") { $Manifest.AlwaysCleanup = [bool]$Data.always_cleanup }
	if ($names -contains "continue_on_failure") { $Manifest.ContinueOnFailure = [bool]$Data.continue_on_failure }
	if ($names -contains "helpers") { $Manifest.Helpers = [bool]$Data.helpers }
	if ($names -contains "isolation") {
		if (@("none", "transaction", "database") -ccontains $Data.isolation) {
			$Manifest.Isolation = $Data.isolation
		}
		else {
			Write-Warning "Unknown isolation mode '$($Data.isolation)' in $Source, using '$($Manifest.Isolation)'"
		}
	}
	if ($names -contains "search_path") {
		$value = "$($Data.search_path)".Trim()
		if ($value -and $value -cnotmatch '^[A-Za-z0-9_$", ]+$') {
			Write-Warning "Invalid search_path in $Source, ignoring: $value"
		}
		else {
			$Manifest.SearchPath = $value
		}
	}
	if ($names -contains "setup") {
		if ($Data.setup -is [System.Array]) {
			$Manifest.Setup = @($Manifest.Setup) + @($Data.setup | ForEach-Object { "$_" })
		}
		else {
			Write-Warning "'setup' in $Source must be a list, ignoring"
		}
	}

	$unknown = @($names | Where-Object { $script:TestManifestKeys -notcontains $_ } | Sort-Object)
	if ($unknown.Count -gt 0) {
		Write-Warning "Unknown key(s) in ${Source}: $($unknown -join ', ')"
	}
}

# tests.json: ordering and defaults
function Read-TestsConfig {
	param([string]$TestsDir)

	$config = @{ Order = @(); Defaults = $null; Groups = @{} }
	$testsJsonPath = Join-Path $TestsDir "tests.json"
	if (-not (Test-Path $testsJsonPath -PathType Leaf)) {
		return $config
	}
	try {
		$data = Get-Content $testsJsonPath -Raw -Encoding UTF8 | ConvertFrom-Json
	}
	catch {
		Write-Warning "Failed to read ${testsJsonPath}: $_"
		return $config
	}
	if ($null -ne $data.order) { $config.Order = @($data.order) }
	if ($null -ne $data.defaults) {
		if ($data.defaults -is [System.Management.Automation.PSCustomObject]) {
			$config.Defaults = $data.defaults
		}
		else {
			Write-Warning "'defaults' in $testsJsonPath must be an object, ignoring"
		}
	}
	if ($null -ne $data.groups) {
		$groups = @{}
		$valid = $data.groups -is [System.Management.Automation.PSCustomObject]
		if ($valid) {
			foreach ($property in $data.groups.PSObject.Properties) {
				$value = $property.Value
				if ($value -isnot [array] -or @($value | Where-Object { $_ -isnot [string] }).Count -gt 0) {
					$valid = $false
					break
				}
				$groups[$property.Name] = [string[]]@($value)
			}
		}
		if ($valid) {
			$config.Groups = $groups
		}
		else {
			Write-Warning "'groups' in $testsJsonPath must map names to lists of strings, ignoring"
		}
	}
	return $config
}

# Flatten filter terms into $Out: @group references expand inline (recursively), a leading ! negates.
# Returns $false for an unknown or recursive group.
function Expand-TestFilter {
	param (
		[string[]]$Terms,
		[hashtable]$Groups,
		[string[]]$Stack,
		[System.Collections.Generic.List[object]]$Out
	)
	foreach ($raw in $Terms) {
		$term = $raw.Trim()
		if (-not $term) { continue }
		$negated = $term.StartsWith("!")
		if ($negated) {
			$term = $term.Substring(1).Trim()
		}
		if ($term.StartsWith("@")) {
			$name = $term.Substring(1)
			if (-not $Groups.ContainsKey($name)) {
				Write-Host "Error: Unknown test group: @$name" -ForegroundColor Red
				return $false
			}
			if ($Stack -ccontains $name) {
				$chain = (@($Stack) + $name | ForEach-Object { "@$_" }) -join " -> "
				Write-Host "Error: Test group @$name includes itself: $chain" -ForegroundColor Red
				return $false
			}
			$inner = New-Object System.Collections.Generic.List[object]
			if (-not (Expand-TestFilter -Terms $Groups[$name] -Groups $Groups -Stack (@($Stack) + $name) -Out $inner)) {
				return $false
			}
			# an outer ! flips the group's own entries
			foreach ($entry in $inner) {
				$Out.Add([pscustomobject]@{ Negated = ($entry.Negated -ne $negated); Term = $entry.Term; Origin = "@$name" })
			}
		}
		else {
			$Out.Add([pscustomobject]@{ Negated = $negated; Term = $term; Origin = $raw.Trim() })
		}
	}
	return $true
}

# Glob (*, ?, [...]) against the whole name, case-sensitive; otherwise substring
function Test-TestNameMatch {
	param ([string]$Name, [string]$Pattern)
	if ($Pattern.IndexOfAny([char[]]"*?[") -ge 0) {
		return $Name -clike $Pattern
	}
	return $Name.Contains($Pattern)
}

# Items whose name matches; a pattern equal to a name selects only that item
function Get-MatchingTestItems {
	param ([object[]]$Items, [string]$Pattern, [string]$Kind)
	$candidates = @($Items | Where-Object { -not $Kind -or $_.Type -eq $Kind })
	$exact = @($candidates | Where-Object { $_.Name -ceq $Pattern })
	if ($exact.Count -gt 0) {
		return , $exact
	}
	$matching = @($candidates | Where-Object { Test-TestNameMatch -Name $_.Name -Pattern $Pattern })
	return , $matching
}

# Names of the 001-899 test files of a suite
function Get-SuiteTestFileNames {
	param ([string]$SuiteDir)
	$names = @()
	foreach ($f in (Get-ChildItem -Path $SuiteDir -File | Sort-Object Name)) {
		if ($f.Name -match '^(\d{3})_.*\.sql$') {
			$prefix = [int]$matches[1]
			if ($prefix -gt 0 -and $prefix -lt 900) { $names += $f.Name }
		}
	}
	return , $names
}

# Apply -TestFilter. Comma-separated terms; each is a substring or glob of a test name, @group
# (tests.json "groups"), suite/file to run single files of a suite, or !term to exclude.
# Returns @{ Items; FilePatterns } or $null when nothing / an unknown group matched.
function Select-TestItems {
	param ([object[]]$Items, [string]$Filter, [hashtable]$Groups)

	$terms = New-Object System.Collections.Generic.List[object]
	if (-not (Expand-TestFilter -Terms ($Filter -split ",") -Groups $Groups -Stack @() -Out $terms)) {
		return $null
	}
	$positives = @($terms | Where-Object { -not $_.Negated })
	$negatives = @($terms | Where-Object { $_.Negated })

	$whole = New-Object 'System.Collections.Generic.HashSet[string]'
	$filePatterns = @{}
	$unmatched = New-Object System.Collections.Generic.List[string]
	if ($positives.Count -eq 0 -or @($positives | Where-Object { $_.Term -ceq "all" }).Count -gt 0) {
		foreach ($item in $Items) { [void]$whole.Add($item.Name) }
	}
	foreach ($entry in $positives) {
		$term = $entry.Term
		if ($term -ceq "all") { continue }
		$matched = $false
		if ($term.Contains("/")) {
			$slash = $term.IndexOf("/")
			$suitePattern = $term.Substring(0, $slash)
			$filePattern = $term.Substring($slash + 1)
			$suites = Get-MatchingTestItems -Items $Items -Pattern $suitePattern -Kind "suite"
			foreach ($suite in $suites) {
				$fileNames = Get-SuiteTestFileNames -SuiteDir $suite.Path
				if (@($fileNames | Where-Object { Test-TestNameMatch -Name $_ -Pattern $filePattern }).Count -gt 0) {
					if (-not $filePatterns.ContainsKey($suite.Name)) {
						$filePatterns[$suite.Name] = New-Object System.Collections.Generic.List[string]
					}
					$filePatterns[$suite.Name].Add($filePattern)
					$matched = $true
				}
			}
		}
		else {
			$hits = Get-MatchingTestItems -Items $Items -Pattern $term
			foreach ($item in $hits) {
				[void]$whole.Add($item.Name)
				$matched = $true
			}
		}
		if (-not $matched) {
			if ($entry.Origin -ceq $term) { $unmatched.Add($term) } else { $unmatched.Add("$term (from $($entry.Origin))") }
		}
	}

	$excluded = New-Object 'System.Collections.Generic.HashSet[string]'
	foreach ($entry in $negatives) {
		$term = $entry.Term
		if ($term.Contains("/")) {
			Write-Warning "Excluding single suite files is not supported, ignoring: !$term"
			continue
		}
		$hits = Get-MatchingTestItems -Items $Items -Pattern $term
		if (@($hits).Count -eq 0) {
			if ($entry.Origin -ceq "!$term") { $unmatched.Add("!$term") } else { $unmatched.Add("!$term (from $($entry.Origin))") }
		}
		foreach ($hit in $hits) { [void]$excluded.Add($hit.Name) }
	}

	foreach ($term in $unmatched) {
		Write-Warning "Test filter term matched nothing: $term"
	}

	$selected = @($Items | Where-Object {
			($whole.Contains($_.Name) -or $filePatterns.ContainsKey($_.Name)) -and -not $excluded.Contains($_.Name)
		})
	if ($selected.Count -eq 0) {
		Write-Host "Error: No test items found matching filter: $Filter" -ForegroundColor Red
		return $null
	}
	# a suite selected as a whole runs all of its files
	$suiteFilePatterns = @{}
	foreach ($name in $filePatterns.Keys) {
		if (-not $whole.Contains($name)) {
			$suiteFilePatterns[$name] = [string[]]$filePatterns[$name].ToArray()
		}
	}
	return @{ Items = $selected; FilePatterns = $suiteFilePatterns }
}

# Manifest with the tests.json defaults applied (used as-is for flat test files)
function Get-DefaultTestManifest {
	param([object]$Defaults)
	$manifest = New-TestManifest
	if ($null -ne $Defaults) {
		Set-TestSettings -Manifest $manifest -Data $Defaults -Source "tests.json defaults" -OnlyKeys $script:TestDefaultKeys
	}
	return $manifest
}

# Suite manifest: built-in defaults -> tests.json defaults -> suite test.json
function Read-TestManifest {
	param (
		[Parameter(Mandatory)]
		[string]$SuiteDir,
		[object]$Defaults
	)

	$manifest = Get-DefaultTestManifest -Defaults $Defaults
	$displayName = Split-Path $SuiteDir -Leaf
	if ($displayName.StartsWith("test_")) {
		$displayName = $displayName.Substring(5)
	}
	$manifest.Name = (Get-Culture).TextInfo.ToTitleCase($displayName.Replace("_", " "))

	$manifestFile = Join-Path $SuiteDir "test.json"
	if (Test-Path $manifestFile -PathType Leaf) {
		try {
			$data = Get-Content $manifestFile -Raw -Encoding UTF8 | ConvertFrom-Json
			$names = @($data.PSObject.Properties | ForEach-Object { $_.Name })
			if ($names -contains "name") { $manifest.Name = $data.name }
			if ($names -contains "description") { $manifest.Description = $data.description }
			if ($names -contains "inherit_setup" -and $data.inherit_setup -is [bool] -and -not $data.inherit_setup) {
				$manifest.Setup = @()
			}
			Set-TestSettings -Manifest $manifest -Data $data -Source (ConvertTo-PosixPath $manifestFile)
		}
		catch {
			Write-Warning "Failed to read ${manifestFile}: $_"
		}
	}

	return $manifest
}

# psql lines loading the helper library and setting search_path
function Get-TestPreamble {
	param([hashtable]$Manifest)
	$lines = @("\set QUIET on")
	if ($Manifest.Helpers) {
		$lines += "SELECT current_setting('server_version_num')::int >= 130000 AS debee_helpers_supported \gset"
		$lines += "\if :debee_helpers_supported"
		$lines += $script:DebeeTestHelpersSql.Trim("`n")
		$lines += "\else"
		$lines += "\echo 'debee: test helpers need PostgreSQL 13+, not loaded'"
		$lines += "\endif"
	}
	if ($Manifest.SearchPath) {
		$lines += "SET search_path = $($Manifest.SearchPath);"
	}
	$lines += "\set QUIET off"
	return , $lines
}

function Get-PsqlInclude {
	param([string]$Path)
	return "\i '" + ((ConvertTo-PosixPath $Path) -replace "'", "\'") + "'"
}

# Write lines to a temp file and run it with psql (stdout + stderr merged by the OS, so lines keep
# their order). Returns @{ ExitCode; Output }; ExitCode $null = psql not found.
function Invoke-TestWrapper {
	param([string[]]$Lines)

	# the psql variables as \set lines, as this command line goes through cmd / sh
	$variableLines = @()
	for ($i = 0; $i -lt $PsqlVariables.Count; $i += 2) {
		$name, $value = $PsqlVariables[$i + 1] -split '=', 2
		$variableLines += "\set $name '" + ($value -replace '\\', '\\' -replace "'", "''") + "'"
	}
	$Lines = $variableLines + $Lines

	$psqlCmd = if ($Env:DBPSQLFILE) { $Env:DBPSQLFILE } else { "psql" }
	$psqlPath = Get-Command $psqlCmd -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
	if (-not $psqlPath) {
		Write-Host "Error: psql command not found: $psqlCmd" -ForegroundColor Red
		return @{ ExitCode = $null; Output = "" }
	}

	$tmpFile = Join-Path ([System.IO.Path]::GetTempPath()) ("debee-test-" + [guid]::NewGuid().ToString("N") + ".sql")
	try {
		[System.IO.File]::WriteAllText($tmpFile, ($Lines -join "`n") + "`n", (New-Object System.Text.UTF8Encoding($false)))

		$psi = New-Object System.Diagnostics.ProcessStartInfo
		$isWin = [System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT
		if ($isWin) {
			$psi.FileName = $Env:ComSpec
			$psi.Arguments = '/d /s /c ""' + $psqlPath.Source + '" -X -f "' + $tmpFile + '" 2>&1"'
		}
		else {
			$psi.FileName = "sh"
			$psi.Arguments = "-c '""`$0"" -X -f ""`$1"" 2>&1' '" + $psqlPath.Source + "' '" + $tmpFile + "'"
		}
		$psi.UseShellExecute = $false
		$psi.RedirectStandardOutput = $true
		$psi.StandardOutputEncoding = New-Object System.Text.UTF8Encoding($false)
		$process = [System.Diagnostics.Process]::Start($psi)
		$output = $process.StandardOutput.ReadToEnd()
		$process.WaitForExit()
		return @{ ExitCode = $process.ExitCode; Output = $output }
	}
	finally {
		if (Test-Path $tmpFile) {
			Remove-Item $tmpFile -Force
		}
	}
}

function Split-TestOutput {
	param([string]$Output)
	$lines = @($Output -split "\r?\n")
	if ($lines.Count -gt 0 -and $lines[-1] -eq "") {
		$lines = @($lines | Select-Object -First ($lines.Count - 1))
	}
	return , $lines
}

function Add-TestLineCounts {
	param([string[]]$Lines, [object]$Result)
	foreach ($line in $Lines) {
		switch (Get-TestLineKind $line) {
			"PASS" { $Result.PassCount++ }
			"FAIL" { $Result.FailCount++ }
			"SKIP" { $Result.SkipCount++ }
			"KNOWN" { $Result.KnownCount++ }
			"ERROR" { $Result.ErrorCount++ }
		}
	}
}

# Verbose: every line, coloured. Otherwise only FAIL / ERROR lines.
function Write-TestLines {
	param([string[]]$Lines, [switch]$ShowDetail)
	foreach ($line in $Lines) {
		$kind = Get-TestLineKind $line
		if ($kind -eq "FAIL" -or $kind -eq "ERROR") {
			Write-Host "  $line" -ForegroundColor Red
		}
		elseif (-not $ShowDetail) {
			continue
		}
		elseif ($kind -eq "PASS") {
			Write-Host "  $line" -ForegroundColor Green
		}
		elseif ($kind -eq "SKIP" -or $kind -eq "KNOWN") {
			Write-Host "  $line" -ForegroundColor Yellow
		}
		else {
			Write-Host "  $line"
		}
	}
}

# Run one SQL test file in its own psql session (helpers + search_path first)
function Invoke-TestSqlFile {
	param (
		[Parameter(Mandatory)]
		[string]$FilePath,
		[hashtable]$Manifest,
		[switch]$ShowDetail
	)

	$result = New-TestResult -Name (Split-Path $FilePath -Leaf)
	$run = Invoke-TestWrapper -Lines ((Get-TestPreamble -Manifest $Manifest) + @(Get-PsqlInclude $FilePath))
	if ($null -eq $run.ExitCode) {
		$result.Passed = $false
		$result.Error = $true
		return $result
	}

	$lines = Split-TestOutput $run.Output
	Add-TestLineCounts -Lines $lines -Result $result
	$result.Error = $run.ExitCode -ne 0
	$result.Passed = $result.FailCount -eq 0 -and $result.ErrorCount -eq 0 -and -not $result.Error
	if ($ShowDetail -or -not $result.Passed) {
		Write-TestLines -Lines $lines -ShowDetail:$ShowDetail
	}
	return $result
}

# Transaction isolation: shared setup + 000_* + test files in one BEGIN ... ROLLBACK.
# The setup phase stops at the first error; with continue_on_failure the test phase runs every
# statement in its own savepoint (ON_ERROR_ROLLBACK), so one failure does not hide the rest.
function Invoke-SuiteTransaction {
	param (
		[Parameter(Mandatory)]
		[hashtable]$Manifest,
		[string[]]$SetupFiles = @(),
		[string[]]$MainFiles = @(),
		[switch]$ShowDetail
	)

	$result = New-TestResult -Name $Manifest.Name -IsSuite $true

	$lines = @("\set ON_ERROR_STOP on", "BEGIN;") + (Get-TestPreamble -Manifest $Manifest)
	foreach ($f in $SetupFiles) {
		$lines += "\echo '>>>DEBEE_FILE: $(Split-Path $f -Leaf)<<<'"
		$lines += Get-PsqlInclude $f
	}
	$lines += "\echo '>>>DEBEE_PHASE: tests<<<'"
	if ($Manifest.ContinueOnFailure) {
		$lines += "\set ON_ERROR_STOP off"
		$lines += "\set ON_ERROR_ROLLBACK on"
	}
	foreach ($f in $MainFiles) {
		$lines += "\echo '>>>DEBEE_FILE: $(Split-Path $f -Leaf)<<<'"
		$lines += Get-PsqlInclude $f
	}
	$lines += "ROLLBACK;"

	$run = Invoke-TestWrapper -Lines $lines
	if ($null -eq $run.ExitCode) {
		$result.Passed = $false
		$result.Error = $true
		return $result
	}

	# Split the output into sections by file marker
	$current = "(preamble)"
	$sections = [ordered]@{ $current = (New-Object System.Collections.Generic.List[string]) }
	$testsStarted = $false
	foreach ($line in (Split-TestOutput $run.Output)) {
		if ($line -ceq ">>>DEBEE_PHASE: tests<<<") {
			$testsStarted = $true
			continue
		}
		if ($line -cmatch '^>>>DEBEE_FILE: (.+)<<<$') {
			$current = $matches[1]
			if (-not $sections.Contains($current)) {
				$sections[$current] = New-Object System.Collections.Generic.List[string]
			}
		}
		else {
			$sections[$current].Add($line)
		}
	}

	$result.Error = $run.ExitCode -ne 0
	$result.SetupFailed = $result.Error -and -not $testsStarted
	foreach ($sectionName in @($sections.Keys)) {
		$sectionLines = [string[]]$sections[$sectionName].ToArray()
		$section = New-TestResult
		Add-TestLineCounts -Lines $sectionLines -Result $section
		$result.PassCount += $section.PassCount
		$result.FailCount += $section.FailCount
		$result.SkipCount += $section.SkipCount
		$result.KnownCount += $section.KnownCount
		$result.ErrorCount += $section.ErrorCount
		if ($ShowDetail -or $section.FailCount -gt 0 -or $section.ErrorCount -gt 0) {
			if ($sectionName -ne "(preamble)" -and ($ShowDetail -or $sectionLines.Count -gt 0)) {
				Write-Host ""
				Write-Info "  -- $sectionName --"
			}
			Write-TestLines -Lines $sectionLines -ShowDetail:$ShowDetail
		}
	}

	if ($result.SetupFailed) {
		Write-Host ""
		Write-Host "  SETUP FAILED - tests not run" -ForegroundColor Red
	}
	$result.Passed = $result.FailCount -eq 0 -and $result.ErrorCount -eq 0 -and -not $result.Error
	return $result
}

# Run files one by one (isolation none / database). Returns $true if one failed.
function Invoke-SuiteFiles {
	param (
		[string[]]$Files = @(),
		[hashtable]$Manifest,
		[object]$Result,
		[switch]$ShowDetail,
		[switch]$NoCount,
		[switch]$StopOnFailure
	)

	$failed = $false
	foreach ($f in $Files) {
		$name = Split-Path $f -Leaf
		if ($ShowDetail) {
			Write-Host ""
			Write-Info "  -- $name --"
		}
		$fileResult = Invoke-TestSqlFile -FilePath $f -Manifest $Manifest -ShowDetail:$ShowDetail
		if (-not $NoCount) {
			$Result.PassCount += $fileResult.PassCount
			$Result.FailCount += $fileResult.FailCount
			$Result.SkipCount += $fileResult.SkipCount
			$Result.KnownCount += $fileResult.KnownCount
			$Result.ErrorCount += $fileResult.ErrorCount
		}
		if (-not $fileResult.Passed) {
			if (-not $ShowDetail) {
				Write-Host ""
				Write-Info "  -- $name --"
			}
			$failed = $true
			if ($StopOnFailure) {
				break
			}
		}
	}
	return $failed
}

function Invoke-CleanupFiles {
	param ([string[]]$Files = @(), [hashtable]$Manifest, [switch]$ShowDetail)
	foreach ($f in $Files) {
		$name = Split-Path $f -Leaf
		if ($ShowDetail) {
			Write-Host ""
			Write-Info "  -- $name (cleanup) --"
		}
		$cleanupResult = Invoke-TestSqlFile -FilePath $f -Manifest $Manifest -ShowDetail:$ShowDetail
		if (-not $cleanupResult.Passed) {
			if (-not $ShowDetail) {
				Write-Host ""
				Write-Info "  -- $name (cleanup) --"
			}
			Write-Warning "Cleanup file $name had issues (non-fatal)"
		}
	}
}

# Run a folder-based test suite
function Invoke-SuiteTest {
	param (
		[Parameter(Mandatory)]
		[string]$SuiteDir,
		[object]$Defaults,
		# run only matching 001-899 files (from suite/file filters)
		[string[]]$FilePatterns,
		[switch]$ShowDetail
	)

	$manifest = Read-TestManifest -SuiteDir $SuiteDir -Defaults $Defaults
	$testsDir = Get-TestsDir

	if ($ShowDetail) {
		Write-Host ""
		Write-Info "=== Suite: $($manifest.Name) ==="
		if ($manifest.Description) {
			Write-Info $manifest.Description
		}
	}

	# Shared setup files (tests.json defaults + test.json), relative to the tests folder
	$sharedSetup = @()
	foreach ($setupPath in $manifest.Setup) {
		$resolved = Join-Path $testsDir $setupPath
		if (Test-Path $resolved -PathType Leaf) {
			$sharedSetup += (ConvertTo-PosixPath $resolved)
		}
		else {
			Write-Warning "Shared setup file not found: $setupPath"
		}
	}

	# Suite files NNN_*.sql: 000 = setup, 001-899 = tests, 900-999 = cleanup
	$setupFiles = @()
	$mainFiles = @()
	$cleanupFiles = @()
	foreach ($f in (Get-ChildItem -Path $SuiteDir -File | Sort-Object Name)) {
		$relative = ConvertTo-PosixPath (Join-Path $SuiteDir $f.Name)
		if ($f.Name -match '^(\d{3})_.*\.sql$') {
			$prefix = [int]$matches[1]
			if ($prefix -ge 900) { $cleanupFiles += $relative }
			elseif ($prefix -eq 0) { $setupFiles += $relative }
			else { $mainFiles += $relative }
		}
		elseif ($f.Name -ne "test.json") {
			Write-Warning "Skipping non-matching file in suite: $($f.Name)"
		}
	}

	# suite/file filter: setup (000) and cleanup (900+) still run, tests only when they match
	if ($FilePatterns -and $FilePatterns.Count -gt 0) {
		$mainFiles = @($mainFiles | Where-Object {
				$leaf = Split-Path $_ -Leaf
				@($FilePatterns | Where-Object { Test-TestNameMatch -Name $leaf -Pattern $_ }).Count -gt 0
			})
		$selectedNames = ($mainFiles | ForEach-Object { Split-Path $_ -Leaf }) -join ", "
		Write-Info "  $(Split-Path $SuiteDir -Leaf): running only $selectedNames"
	}

	if ($manifest.Isolation -eq "transaction") {
		$result = Invoke-SuiteTransaction -Manifest $manifest -SetupFiles ($sharedSetup + $setupFiles) -MainFiles $mainFiles -ShowDetail:$ShowDetail
		$mainFailed = -not $result.Passed
	}
	else {
		$result = New-TestResult -Name $manifest.Name -IsSuite $true
		if ($manifest.Isolation -eq "database") {
			# Recreate / restore failures are reported by those steps; they do not fail the test run itself
			$failedBefore = $script:DebeeFailed
			Write-Info "  [database isolation] Recreating database..."
			Recreate-Database | Out-Host
			if ($Env:DBBACKUPFILE) {
				Write-Info "  [database isolation] Restoring database..."
				Restore-Database | Out-Host
			}
			$script:DebeeFailed = $failedBefore
			if ($Env:DBDESTDB) {
				Set-CurrentDatabase -databaseName $Env:DBDESTDB
			}
		}
		# Shared setup runs file by file and is not counted; 000_* files count like tests
		[void](Invoke-SuiteFiles -Files $sharedSetup -Manifest $manifest -Result $result -ShowDetail:$ShowDetail -NoCount)
		$mainFailed = Invoke-SuiteFiles -Files ($setupFiles + $mainFiles) -Manifest $manifest -Result $result -ShowDetail:$ShowDetail -StopOnFailure:(-not $manifest.ContinueOnFailure)
		$result.Passed = (-not $mainFailed) -and $result.FailCount -eq 0 -and $result.ErrorCount -eq 0
	}

	# Cleanup always runs individually, after the rollback in transaction mode
	if ($cleanupFiles.Count -gt 0 -and ($manifest.AlwaysCleanup -or -not $mainFailed)) {
		Invoke-CleanupFiles -Files $cleanupFiles -Manifest $manifest -ShowDetail:$ShowDetail
	}

	$result.Name = $manifest.Name
	$result.IsSuite = $true
	if ($result.Passed) {
		if ($ShowDetail -and -not $Silent) {
			Write-Host ""
			Write-Host "Suite $($manifest.Name): PASSED" -ForegroundColor Green
		}
	}
	else {
		Write-Host ""
		Write-Host "Error: Suite $($manifest.Name): FAILED" -ForegroundColor Red
	}
	return $result
}

# Run a flat test_*.sql file
function Invoke-FlatTest {
	param (
		[Parameter(Mandatory)]
		[string]$TestFile,
		[hashtable]$Manifest,
		[switch]$ShowDetail
	)

	$name = Split-Path $TestFile -Leaf
	if ($ShowDetail) {
		Write-Host ""
		Write-Info "--- $name ---"
	}
	$result = Invoke-TestSqlFile -FilePath $TestFile -Manifest $Manifest -ShowDetail:$ShowDetail
	if (-not $ShowDetail -and -not $result.Passed) {
		Write-Host ""
		Write-Host "--- $name --- " -NoNewline
		Write-Host "FAILED" -ForegroundColor Red
	}
	$result.IsSuite = $false
	return $result
}

# Run SQL test files and test suites from the tests folder (DBTESTSDIR, default tests).
# Returns $true when every test passed.
function Run-Tests {
	param (
		[string]$Filter = "all",
		[switch]$ShowDetail
	)

	$testsDir = Get-TestsDir

	if (-not (Test-Path $testsDir -PathType Container)) {
		Write-Warning "Tests directory not found: $testsDir"
		return $false
	}

	if (-not $Env:DBDESTDB) {
		Write-Host "Error: DBDESTDB not defined in environment" -ForegroundColor Red
		return $false
	}

	Set-CurrentDatabase -databaseName $Env:DBDESTDB

	# Discover test items: flat test_*.sql files + test_*/ directories
	$testItems = New-Object System.Collections.Generic.List[object]
	foreach ($entry in (Get-ChildItem -Path $testsDir | Sort-Object Name)) {
		$relative = ConvertTo-PosixPath (Join-Path $testsDir $entry.Name)
		if ($entry.PSIsContainer -and $entry.Name.StartsWith("test_")) {
			$testItems.Add([pscustomobject]@{ Type = "suite"; Path = $relative; Name = $entry.Name })
		}
		elseif (-not $entry.PSIsContainer -and $entry.Name.StartsWith("test_") -and $entry.Name.EndsWith(".sql")) {
			$testItems.Add([pscustomobject]@{ Type = "file"; Path = $relative; Name = $entry.Name })
		}
	}

	# Global ordering and defaults from tests.json
	$config = Read-TestsConfig -TestsDir $testsDir
	if ($config.Order.Count -gt 0) {
		$ordered = New-Object System.Collections.Generic.List[object]
		foreach ($name in $config.Order) {
			$match = $testItems | Where-Object { $_.Name -ceq $name } | Select-Object -First 1
			if ($match) {
				$ordered.Add($match)
				[void]$testItems.Remove($match)
			}
		}
		$ordered.AddRange($testItems)
		$testItems = $ordered
	}

	# Apply filter (terms, globs, @groups, suite/file, !exclusions)
	if ($testItems.Count -eq 0) {
		Write-Warning "No test items found in $testsDir"
		return $false
	}
	$selection = Select-TestItems -Items $testItems.ToArray() -Filter $Filter -Groups $config.Groups
	if ($null -eq $selection) {
		return $false
	}
	$selected = @($selection.Items)
	$suiteFilePatterns = $selection.FilePatterns

	$fileCount = @($selected | Where-Object { $_.Type -eq "file" }).Count
	$suiteCount = @($selected | Where-Object { $_.Type -eq "suite" }).Count
	if ($ShowDetail) {
		Write-Info "Running $($selected.Count) test item(s) ($fileCount file(s), $suiteCount suite(s))..."
	}

	$flatManifest = Get-DefaultTestManifest -Defaults $config.Defaults
	$results = New-Object System.Collections.Generic.List[object]
	foreach ($item in $selected) {
		if ($item.Type -eq "file") {
			$results.Add((Invoke-FlatTest -TestFile $item.Path -Manifest $flatManifest -ShowDetail:$ShowDetail))
		}
		else {
			$patterns = $null
			if ($suiteFilePatterns.ContainsKey($item.Name)) { $patterns = $suiteFilePatterns[$item.Name] }
			$results.Add((Invoke-SuiteTest -SuiteDir $item.Path -Defaults $config.Defaults -FilePatterns $patterns -ShowDetail:$ShowDetail))
		}
	}

	# Summary
	$totalPass = 0; $totalFail = 0; $totalSkip = 0; $totalKnown = 0; $totalErrors = 0
	$suitePassed = 0; $suiteFailed = 0; $filePassed = 0; $fileFailed = 0
	foreach ($r in $results) {
		$totalPass += $r.PassCount
		$totalFail += $r.FailCount
		$totalSkip += $r.SkipCount
		$totalKnown += $r.KnownCount
		# psql errors that are not FAIL assertions, plus runs that died without any counted line
		$totalErrors += $r.ErrorCount
		if ($r.Error -and $r.ErrorCount -eq 0 -and $r.FailCount -eq 0) { $totalErrors++ }
		if ($r.IsSuite) {
			if ($r.Passed) { $suitePassed++ } else { $suiteFailed++ }
		}
		else {
			if ($r.Passed) { $filePassed++ } else { $fileFailed++ }
		}
	}

	Write-Host ""
	Write-Info "=== Test Summary ==="
	if (-not $Silent) { Write-Host "PASSED: $totalPass" -ForegroundColor Green }
	if ($totalFail -gt 0 -or $totalErrors -gt 0) {
		Write-Host "Error: FAILED: $totalFail" -ForegroundColor Red
	}
	else {
		Write-Info "FAILED: $totalFail"
	}
	if ($totalSkip -gt 0 -and -not $Silent) {
		Write-Host "SKIPPED: $totalSkip" -ForegroundColor Yellow
	}
	if ($totalKnown -gt 0 -and -not $Silent) {
		Write-Host "KNOWN ISSUES: $totalKnown" -ForegroundColor Yellow
	}
	if ($totalErrors -gt 0) {
		Write-Host "Error: ERRORS: $totalErrors" -ForegroundColor Red
	}
	Write-Info "Total:  $($totalPass + $totalFail)"
	if ($suiteCount -gt 0) {
		Write-Info "Suites: $suitePassed passed, $suiteFailed failed"
	}
	if ($fileCount -gt 0) {
		Write-Info "Files:  $filePassed passed, $fileFailed failed"
	}

	return ($suiteFailed -eq 0 -and $fileFailed -eq 0)
}

# updateDebee and the daily update check: the same steps and messages as DEBEE_UPDATER_PY in debee.py /
# debee.sh (Python name -> here: fetch_release -> Get-DebeeRelease, get_update_plan -> Get-DebeeUpdatePlan,
# process_update_actions -> Install-DebeeUpdate, update_debee -> Update-Debee, ...). The functions carry
# "Debee" in their noun so they are easy to tell from the database operations around them.

#region Constants
$script:DebeeDefaultUpdateUrl = "https://github.com/KeenMate/debee/releases"
$script:DebeeScriptFiles = [ordered]@{ ps1 = "debee.ps1"; sh = "debee.sh"; py = "debee.py" }
$script:DebeeFeatureNames = @("AI", "VERSIONTABLE", "DOCS")
$script:DebeeOnValues = @("on", "true", "1", "yes")
$script:DebeeOffValues = @("off", "false", "0", "no")
$script:DebeeManifestPath = "debee/manifest.json"
$script:DebeeStateDirectory = ".debee"
$script:DebeeCheckFile = "$script:DebeeStateDirectory/update-check.json"
$script:DebeeCheckInterval = 24 * 60 * 60
$script:DebeeCheckTimeout = 2
$script:DebeeDownloadTimeout = 60
$script:DebeeFirstRelease = "1.5.0"
$script:DebeeVersionPattern = "^[0-9A-Za-z._-]+$"
$script:DebeeZipPattern = "^debee-[0-9A-Za-z._-]+\.zip$"
$script:DebeeSha256Pattern = "^[0-9a-fA-F]{64}$"
$script:DebeeUpdateCommandHint = ".\debee.ps1 -Operations updateDebee"
#endregion

# Set when the user answers anything but "yes": the operation loop then adds no error line
$script:DebeeAborted = $false

function Get-DebeeFullPath {
	param([string]$Path)
	if ([System.IO.Path]::IsPathRooted($Path)) { return [System.IO.Path]::GetFullPath($Path) }
	return [System.IO.Path]::GetFullPath((Join-Path (Get-Location).ProviderPath $Path))
}

# Paths and group names compare case-sensitively, as in the Python updater
function New-DebeeFileMap {
	return , (New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal))
}

function New-DebeeNameSet {
	return , (New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal))
}

function Test-DebeeJsonObject {
	param($Value)
	return $Value -is [System.Management.Automation.PSCustomObject]
}

function Get-DebeeReleaseSourceUrl {
	$baseUrl = "$Env:DEBEEUPDATEURL".Trim()
	if ($baseUrl) { return $baseUrl }
	return $script:DebeeDefaultUpdateUrl
}

# Comparable key: 1.5 == 1.5.0, 1.5.0-rc1 < 1.5.0, anything unparsable is older than any version
function Get-DebeeVersionKey {
	param([string]$Value)
	$core, $suffix = $Value -split "-", 2
	$parts = New-Object System.Collections.Generic.List[int]
	foreach ($part in $core.Split(".")) {
		$number = 0
		if (-not [int]::TryParse($part, [ref]$number)) { return , @(-1) }
		$parts.Add($number)
	}
	while ($parts.Count -lt 3) { $parts.Add(0) }
	$parts.Add($(if ($suffix) { 0 } else { 1 }))
	return , $parts.ToArray()
}

function Compare-DebeeVersion {
	param([string]$Left, [string]$Right)
	$leftKey = Get-DebeeVersionKey -Value $Left
	$rightKey = Get-DebeeVersionKey -Value $Right
	for ($i = 0; $i -lt [Math]::Max($leftKey.Count, $rightKey.Count); $i++) {
		if ($i -ge $leftKey.Count) { return -1 }
		if ($i -ge $rightKey.Count) { return 1 }
		if ($leftKey[$i] -ne $rightKey[$i]) { return [Math]::Sign($leftKey[$i] - $rightKey[$i]) }
	}
	return 0
}

# A plain relative path inside the project folder
function Test-DebeeSafePath {
	param([string]$Path)
	return [bool]($Path -and -not $Path.StartsWith("/") -and -not $Path.StartsWith("\") -and -not $Path.Contains(":") `
		-and (($Path -replace "\\", "/").Split("/") -notcontains ".."))
}

# SHA-256 of bytes, or of a file with CRLF read as LF, so a checkout with Windows line endings matches the release
function Get-DebeeSha256 {
	param([byte[]]$Bytes, [string]$Path)
	if ($Path) {
		$latin1 = [System.Text.Encoding]::GetEncoding(28591)  # one char per byte: the replace keeps every other byte
		$text = $latin1.GetString([System.IO.File]::ReadAllBytes((Get-DebeeFullPath -Path $Path)))
		$Bytes = $latin1.GetBytes($text.Replace("`r`n", "`n"))
	}
	$sha = [System.Security.Cryptography.SHA256]::Create()
	try { return ([System.BitConverter]::ToString($sha.ComputeHash($Bytes)) -replace "-", "").ToLower() }
	finally { $sha.Dispose() }
}

# A file of the release source: GitHub (or another http server) or a local folder
function Invoke-DebeeReleaseDownload {
	param([string]$BaseUrl, [string]$Path, [int]$Timeout)
	if ($BaseUrl -match "^https?://") {
		$ProgressPreference = "SilentlyContinue"  # the progress bar slows Windows PowerShell 5.1 downloads a lot
		[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
		$file = [System.IO.Path]::GetTempFileName()
		try {
			Invoke-WebRequest -Uri ($BaseUrl.TrimEnd("/") + "/" + $Path) -OutFile $file -UseBasicParsing `
				-TimeoutSec $Timeout -Headers @{ "User-Agent" = "debee" } -ErrorAction Stop | Out-Null
			return , [System.IO.File]::ReadAllBytes($file)
		}
		finally { Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue }
	}
	return , [System.IO.File]::ReadAllBytes((Get-DebeeFullPath -Path (Join-Path $BaseUrl $Path)))
}

# The release description debee.json ({version, zip, sha256}) of a version, or of the latest release
function Get-DebeeRelease {
	param([string]$BaseUrl, [string]$ReleaseVersion, [int]$Timeout)
	$path = if ($ReleaseVersion) { "download/v$ReleaseVersion/debee.json" } else { "latest/download/debee.json" }
	$bytes = Invoke-DebeeReleaseDownload -BaseUrl $BaseUrl -Path $path -Timeout $Timeout
	$release = [System.Text.Encoding]::UTF8.GetString($bytes) | ConvertFrom-Json
	if (-not (Test-DebeeJsonObject -Value $release) -or $release.version -isnot [string] -or $release.zip -isnot [string] -or
		$release.sha256 -isnot [string] -or $release.version -cnotmatch $script:DebeeVersionPattern -or
		$release.zip -cnotmatch $script:DebeeZipPattern -or $release.sha256 -cnotmatch $script:DebeeSha256Pattern) {
		throw "$path is not a debee release description"
	}
	return $release
}

# 'a; b,c' -> a, b, c
function Split-DebeeSettingList {
	param([string]$Value)
	return @(($Value -replace ",", ";").Split(";") | ForEach-Object { $_.Trim() } | Where-Object { $_ })
}

# DEBEESCRIPTS as groups (ps1, sh, py); default the scripts in the folder, else the running one
function Get-DebeeSelectedScript {
	param([string]$Running)
	$value = "$Env:DEBEESCRIPTS".Trim()
	$scripts = New-DebeeNameSet
	if (-not $value) {
		foreach ($group in $script:DebeeScriptFiles.Keys) {
			if (Test-Path -LiteralPath $script:DebeeScriptFiles[$group] -PathType Leaf) { [void]$scripts.Add($group) }
		}
		if ($scripts.Count -eq 0) { [void]$scripts.Add($Running) }
		return , $scripts
	}
	foreach ($item in Split-DebeeSettingList -Value $value) {
		$group = $item.ToLower().TrimStart(".")
		if (-not $script:DebeeScriptFiles.Contains($group)) { throw "DEBEESCRIPTS: unknown script '$item' (use ps1, sh, py)" }
		[void]$scripts.Add($group)
	}
	return , $scripts
}

# DEBEEFEATURES (NAME:on|off;...) as the set of features that are on; a mistake throws
function Get-DebeeEnabledFeature {
	$features = New-DebeeNameSet
	foreach ($name in $script:DebeeFeatureNames) { [void]$features.Add($name) }
	foreach ($item in Split-DebeeSettingList -Value "$Env:DEBEEFEATURES") {
		$written, $state = $item -split ":", 2
		$name = $written.Trim().ToUpper()
		$state = "$state".Trim().ToLower()
		if ($script:DebeeFeatureNames -notcontains $name) { throw "DEBEEFEATURES: unknown feature '$($written.Trim())' (use AI, VERSIONTABLE, DOCS)" }
		if ($script:DebeeOnValues -contains $state) { [void]$features.Add($name) }
		elseif ($script:DebeeOffValues -contains $state) { [void]$features.Remove($name) }
		else { throw "DEBEEFEATURES: '$item' must be NAME:on or NAME:off" }
	}
	return , $features
}

# DEBEEFEATURES for one feature: updateDebee reports mistakes; here anything but an off value keeps it on
function Test-DebeeFeature {
	param([string]$Name)
	$isEnabled = $true
	foreach ($item in Split-DebeeSettingList -Value "$Env:DEBEEFEATURES") {
		$itemName, $state = $item -split ":", 2
		if ($itemName.Trim().ToUpper() -eq $Name) { $isEnabled = $script:DebeeOffValues -notcontains "$state".Trim().ToLower() }
	}
	return $isEnabled
}

# Version and files of the installed debee/manifest.json; entries with unsafe paths are ignored
function Read-DebeeInstalledManifest {
	param([string]$Path)
	$result = @{ Version = ""; Files = (New-DebeeFileMap) }
	try {
		$data = [System.IO.File]::ReadAllText((Get-DebeeFullPath -Path $Path)) | ConvertFrom-Json
		if (-not (Test-DebeeJsonObject -Value $data)) { return $result }
		$version = if ($null -eq $data.version) { "" } else { $data.version }
		if ($version -isnot [string] -or ($null -ne $data.files -and -not (Test-DebeeJsonObject -Value $data.files))) { return $result }
		$result.Version = $version
		if ($null -eq $data.files) { return $result }
		foreach ($property in $data.files.PSObject.Properties) {
			if ((Test-DebeeSafePath -Path $property.Name) -and (Test-DebeeJsonObject -Value $property.Value)) {
				$result.Files[$property.Name] = @{ sha256 = "$($property.Value.sha256)"; group = "$($property.Value.group)" }
			}
		}
	}
	catch { $result = @{ Version = ""; Files = (New-DebeeFileMap) } }
	return $result
}

# Files of the release's debee/manifest.json, each checked against the extracted zip
function Read-DebeeReleaseManifest {
	param([string]$SourceRoot)
	$manifestPath = Join-Path $SourceRoot $script:DebeeManifestPath
	if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) { throw "no $script:DebeeManifestPath" }
	$files = $null
	try { $files = ([System.IO.File]::ReadAllText($manifestPath) | ConvertFrom-Json).files } catch { }
	if (-not (Test-DebeeJsonObject -Value $files) -or @($files.PSObject.Properties).Count -eq 0) {
		throw "no files in $script:DebeeManifestPath"
	}
	$result = New-DebeeFileMap
	foreach ($property in $files.PSObject.Properties) {
		$path = $property.Name
		if (-not (Test-DebeeSafePath -Path $path) -or $path -ceq $script:DebeeManifestPath) {
			throw "unsafe path in $($script:DebeeManifestPath): $path"
		}
		$entry = $property.Value
		$source = Join-Path $SourceRoot $path
		if (-not (Test-DebeeJsonObject -Value $entry) -or -not (Test-Path -LiteralPath $source -PathType Leaf) -or
			(Get-DebeeSha256 -Path $source) -cne "$($entry.sha256)") {
			throw "$path does not match the release manifest"
		}
		$result[$path] = @{ sha256 = "$($entry.sha256)"; group = "$($entry.group)" }
	}
	return , $result
}

function Save-DebeeManifest {
	param([string]$SourceRoot)
	$manifest = Get-DebeeFullPath -Path $script:DebeeManifestPath
	New-Item -ItemType Directory -Path (Split-Path -Parent $manifest) -Force -ErrorAction Stop | Out-Null
	Copy-Item -LiteralPath (Join-Path $SourceRoot $script:DebeeManifestPath) -Destination $manifest -Force -ErrorAction Stop
}

function Initialize-DebeeStateDirectory {
	$directory = Get-DebeeFullPath -Path $script:DebeeStateDirectory
	if (-not (Test-Path -LiteralPath $directory)) { New-Item -ItemType Directory -Path $directory | Out-Null }
	$ignore = Join-Path $directory ".gitignore"
	if (-not (Test-Path -LiteralPath $ignore)) { [System.IO.File]::WriteAllText($ignore, "*`n") }  # the folder ignores itself
}

function ConvertTo-DebeeSortedArray {
	param([string[]]$Items)
	$array = [string[]]@($Items | Where-Object { $_ })
	[Array]::Sort($array, [StringComparer]::Ordinal)
	return $array
}

function Write-DebeeStderr {
	param([string]$Message, [ConsoleColor]$Color)
	if ([Console]::IsErrorRedirected) {
		[Console]::Error.WriteLine($Message)
		return
	}
	$previous = [Console]::ForegroundColor
	[Console]::ForegroundColor = $Color
	try { [Console]::Error.WriteLine($Message) }
	finally { [Console]::ForegroundColor = $previous }
}

function Write-DebeeKeptFile {
	param($Kept)
	foreach ($keptFile in $Kept) { Write-Host "Left in place, $($keptFile.Reason): $($keptFile.Path)" }
}

# At most once a day: one line on stderr when a newer release exists. Never fails the run.
function Invoke-DebeeUpdateCheck {
	try {
		$setting = "$Env:DEBEEUPDATECHECK".Trim().ToLower()
		if ($script:DebeeOffValues -contains $setting -or $Env:CI) { return }
		# Only on a terminal (scripts, containers and agents don't ask), unless DEBEEUPDATECHECK=true
		if ($script:DebeeOnValues -notcontains $setting -and [Console]::IsErrorRedirected) { return }
		$baseUrl = Get-DebeeReleaseSourceUrl
		$now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
		$isFresh = $false
		$latest = ""
		try {
			$state = [System.IO.File]::ReadAllText((Get-DebeeFullPath -Path $script:DebeeCheckFile)) | ConvertFrom-Json
			$age = $now - [double]$state.checked
			$isFresh = $state.url -ceq $baseUrl -and $age -ge 0 -and $age -lt $script:DebeeCheckInterval
			if ($state.latest -is [string]) { $latest = $state.latest }
		}
		catch { }
		if (-not $isFresh) {
			$latest = ""
			try { $latest = [string](Get-DebeeRelease -BaseUrl $baseUrl -ReleaseVersion $null -Timeout $script:DebeeCheckTimeout).version }
			catch { }  # offline, blocked, a bad answer: the check stays silent
			try {
				Initialize-DebeeStateDirectory
				$json = [ordered]@{ url = $baseUrl; checked = $now; latest = $latest } | ConvertTo-Json -Compress
				[System.IO.File]::WriteAllText((Get-DebeeFullPath -Path $script:DebeeCheckFile), $json)
			}
			catch { }
		}
		if ($latest -and (Compare-DebeeVersion -Left $latest -Right $DebeeVersion) -gt 0) {
			Write-DebeeStderr -Message "debee $latest is available (you have $DebeeVersion), update with: $script:DebeeUpdateCommandHint" -Color Yellow
		}
	}
	catch { }
}

function Expand-DebeeRelease {
	param([byte[]]$Bytes, [string]$Folder)
	Add-Type -AssemblyName System.IO.Compression.FileSystem
	$archivePath = Join-Path $Folder "release.zip"
	[System.IO.File]::WriteAllBytes($archivePath, $Bytes)
	$root = Join-Path $Folder "release"
	$archive = [System.IO.Compression.ZipFile]::OpenRead($archivePath)
	try {
		foreach ($entry in $archive.Entries) {
			if (-not (Test-DebeeSafePath -Path $entry.FullName)) { throw "unsafe path in the release zip: $($entry.FullName)" }
		}
	}
	finally { $archive.Dispose() }
	[System.IO.Compression.ZipFile]::ExtractToDirectory($archivePath, $root)
	return $root
}

function New-DebeeUpdateAction {
	param([string]$Verb, [string]$Path)
	return [pscustomobject]@{ Verb = $Verb; Path = $Path }
}

# What to add, update and remove; local changes in the way (conflicts); files left alone and why
function Get-DebeeUpdatePlan {
	param($NewFiles, $OldFiles, $Wanted)
	$actions = New-Object System.Collections.Generic.List[object]
	$conflicts = New-Object System.Collections.Generic.List[string]
	$kept = New-Object System.Collections.Generic.List[object]
	foreach ($path in ConvertTo-DebeeSortedArray -Items @($Wanted)) {
		if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
			$actions.Add((New-DebeeUpdateAction -Verb "add" -Path $path))
			continue
		}
		$current = Get-DebeeSha256 -Path $path
		if ($current -ceq $NewFiles[$path].sha256) { continue }
		$installed = if ($OldFiles.ContainsKey($path)) { $OldFiles[$path].sha256 } else { "" }
		if ($installed -and $current -cne $installed) { $conflicts.Add($path) }
		$actions.Add((New-DebeeUpdateAction -Verb "update" -Path $path))
	}
	$others = New-DebeeNameSet
	foreach ($path in @($OldFiles.Keys) + @($NewFiles.Keys)) { if (-not $Wanted.Contains($path)) { [void]$others.Add($path) } }
	foreach ($path in ConvertTo-DebeeSortedArray -Items @($others)) {
		if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
		$installed = if ($OldFiles.ContainsKey($path)) { $OldFiles[$path].sha256 } else { "" }
		$released = if ($NewFiles.ContainsKey($path)) { $NewFiles[$path].sha256 } else { "" }
		if (-not $installed) {
			$kept.Add([pscustomobject]@{ Path = $path; Reason = "not installed by updateDebee" })
		}
		elseif (@($installed, $released) -ccontains (Get-DebeeSha256 -Path $path)) {
			$actions.Add((New-DebeeUpdateAction -Verb "remove" -Path $path))
		}
		else {
			$kept.Add([pscustomobject]@{ Path = $path; Reason = "changed locally" })
		}
	}
	return [pscustomobject]@{ Actions = $actions; Conflicts = $conflicts; Kept = $kept }
}

function Remove-DebeeEmptyFolder {
	param([string]$Path)
	$folder = Split-Path -Parent $Path
	while ($folder -and ($folder -replace "\\", "/").Split("/")[0] -eq "debee" -and (Test-Path -LiteralPath $folder -PathType Container) `
			-and -not (Get-ChildItem -LiteralPath $folder -Force)) {
		Remove-Item -LiteralPath $folder -Force
		$folder = Split-Path -Parent $folder
	}
}

function Get-DebeeStagedPath {
	param([string]$Path)
	return (Get-DebeeFullPath -Path $Path) + ".debee-new"
}

function Remove-DebeeStagedFile {
	param($Steps)
	foreach ($step in $Steps) {
		$staged = Get-DebeeStagedPath -Path $step.Path
		if ($step.Verb -ne "remove" -and (Test-Path -LiteralPath $staged)) { Remove-Item -LiteralPath $staged -Force }
	}
}

# Stage every new file and back up every replaced one, then swap them in; on an error undo what was done
function Install-DebeeUpdate {
	param($Actions, [string]$SourceRoot, [string]$BackupDirectory)
	$ErrorActionPreference = "Stop"
	$steps = New-Object System.Collections.Generic.List[object]
	foreach ($action in $Actions) { $steps.Add($action) }
	$manifestVerb = if (Test-Path -LiteralPath $script:DebeeManifestPath -PathType Leaf) { "update" } else { "add" }
	$steps.Add((New-DebeeUpdateAction -Verb $manifestVerb -Path $script:DebeeManifestPath))
	try {
		foreach ($step in $steps) {
			$target = Get-DebeeFullPath -Path $step.Path
			if ($step.Verb -ne "add" -and (Test-Path -LiteralPath $target -PathType Leaf)) {
				$copy = Get-DebeeFullPath -Path (Join-Path $BackupDirectory $step.Path)
				New-Item -ItemType Directory -Path (Split-Path -Parent $copy) -Force | Out-Null
				Copy-Item -LiteralPath $target -Destination $copy -Force
			}
			if ($step.Verb -ne "remove") {
				$staged = Get-DebeeStagedPath -Path $step.Path
				New-Item -ItemType Directory -Path (Split-Path -Parent $target) -Force | Out-Null
				Copy-Item -LiteralPath (Join-Path $SourceRoot $step.Path) -Destination $staged -Force
				if ($step.Path.EndsWith(".sh") -and ($IsLinux -or $IsMacOS)) { chmod 755 $staged }
			}
		}
	}
	catch {
		Remove-DebeeStagedFile -Steps $steps
		throw
	}
	$done = New-Object System.Collections.Generic.List[object]
	try {
		foreach ($step in $steps) {
			$target = Get-DebeeFullPath -Path $step.Path
			if ($step.Verb -eq "remove") {
				Remove-Item -LiteralPath $target -Force
				Remove-DebeeEmptyFolder -Path $step.Path
			}
			elseif (Test-Path -LiteralPath $target -PathType Leaf) {
				[System.IO.File]::Replace((Get-DebeeStagedPath -Path $step.Path), $target, [NullString]::Value)
			}
			else {
				[System.IO.File]::Move((Get-DebeeStagedPath -Path $step.Path), $target)
			}
			$done.Add($step)
		}
	}
	catch {
		$message = $_.Exception.Message
		try {
			for ($i = $done.Count - 1; $i -ge 0; $i--) {
				$step = $done[$i]
				$target = Get-DebeeFullPath -Path $step.Path
				if ($step.Verb -eq "add") {
					Remove-Item -LiteralPath $target -Force
					Remove-DebeeEmptyFolder -Path $step.Path
				}
				else {
					New-Item -ItemType Directory -Path (Split-Path -Parent $target) -Force | Out-Null
					Copy-Item -LiteralPath (Get-DebeeFullPath -Path (Join-Path $BackupDirectory $step.Path)) -Destination $target -Force
				}
			}
			Remove-DebeeStagedFile -Steps $steps
		}
		catch {
			throw "$message; undoing it failed too ($($_.Exception.Message)), copies of the replaced files are in $BackupDirectory"
		}
		throw "$message; nothing was changed"
	}
}

function Confirm-DebeeUpdate {
	$answer = $null
	try { $answer = Read-Host 'Type "yes" to update (anything else aborts)' } catch { $answer = $null }
	return ($null -ne $answer -and "$answer".Trim().ToLower() -eq "yes")
}

# updateDebee: install a release in the current folder. Fails through Set-Failed like the other operations.
function Update-Debee {
	param([string]$ToVersion, [switch]$AssumeYes, [switch]$Force)
	$baseUrl = Get-DebeeReleaseSourceUrl
	$ToVersion = "$ToVersion".Trim()
	if ($ToVersion -match "^v") { $ToVersion = $ToVersion.Substring(1) }
	try {
		$scripts = Get-DebeeSelectedScript -Running "ps1"
		$features = Get-DebeeEnabledFeature
	}
	catch {
		Set-Failed $_.Exception.Message
		return
	}
	try { $release = Get-DebeeRelease -BaseUrl $baseUrl -ReleaseVersion $ToVersion -Timeout $script:DebeeDownloadTimeout }
	catch {
		if ($ToVersion) {
			Set-Failed ("cannot read the release $ToVersion from ${baseUrl}: $($_.Exception.Message)" +
				" (updateDebee installs releases from $script:DebeeFirstRelease on)")
		}
		else {
			Set-Failed "cannot read the release from ${baseUrl}: $($_.Exception.Message)"
		}
		return
	}
	$releaseVersion = $release.version
	if (-not $ToVersion -and (Compare-DebeeVersion -Left $releaseVersion -Right $DebeeVersion) -lt 0) {
		Write-Host "debee $DebeeVersion is newer than the latest release $releaseVersion, nothing to update"
		return
	}

	$folder = Join-Path ([System.IO.Path]::GetTempPath()) ("debee-update-" + [guid]::NewGuid().ToString("N"))
	New-Item -ItemType Directory -Path $folder | Out-Null
	try {
		try { $archive = Invoke-DebeeReleaseDownload -BaseUrl $baseUrl -Path "download/v$releaseVersion/$($release.zip)" -Timeout $script:DebeeDownloadTimeout }
		catch {
			Set-Failed "cannot download $($release.zip): $($_.Exception.Message)"
			return
		}
		if ((Get-DebeeSha256 -Bytes $archive) -cne $release.sha256.ToLower()) {
			Set-Failed "$($release.zip): SHA-256 does not match the release, nothing was changed"
			return
		}
		try {
			$sourceRoot = Expand-DebeeRelease -Bytes $archive -Folder $folder
			$newFiles = Read-DebeeReleaseManifest -SourceRoot $sourceRoot
		}
		catch {
			Set-Failed "$($release.zip): $($_.Exception.Message)"
			return
		}

		$installed = Read-DebeeInstalledManifest -Path $script:DebeeManifestPath
		$installedVersion = if ($installed.Version -cmatch $script:DebeeVersionPattern) { $installed.Version } else { $DebeeVersion }
		$wanted = New-DebeeNameSet
		foreach ($path in $newFiles.Keys) {
			$group = $newFiles[$path].group
			if ($scripts.Contains($group) -or $features.Contains($group)) { [void]$wanted.Add($path) }
		}
		try { $plan = Get-DebeeUpdatePlan -NewFiles $newFiles -OldFiles $installed.Files -Wanted $wanted }
		catch {
			Set-Failed "cannot compare the files in this folder: $($_.Exception.Message)"
			return
		}

		if ($plan.Actions.Count -eq 0) {
			if ($installedVersion -cne $releaseVersion) {
				try { Save-DebeeManifest -SourceRoot $sourceRoot }
				catch {
					Set-Failed "cannot write $($script:DebeeManifestPath): $($_.Exception.Message)"
					return
				}
			}
			Write-Host "debee $releaseVersion is installed, nothing to update"
			Write-DebeeKeptFile -Kept $plan.Kept
			return
		}

		if ($installedVersion -cne $releaseVersion) { Write-Host "debee $installedVersion -> $releaseVersion" }
		else { Write-Host "debee $releaseVersion" }
		foreach ($action in $plan.Actions) { Write-Host ("  " + $action.Verb.PadRight(7) + " " + $action.Path) }
		Write-DebeeKeptFile -Kept $plan.Kept
		foreach ($action in $plan.Actions) {
			if ($action.Verb -eq "remove" -and $action.Path -ceq $script:DebeeScriptFiles["ps1"]) {
				Write-Host "Warning: debee.ps1 removes itself (ps1 is not in DEBEESCRIPTS)" -ForegroundColor Yellow
			}
		}
		$backupDirectory = "$script:DebeeStateDirectory/backup/$installedVersion-" + (Get-Date -Format "yyyyMMddHHmmss")
		if ($plan.Conflicts.Count -gt 0 -and -not $Force) {
			Set-Failed ("changed locally since the last update: " + ($plan.Conflicts -join ", ") +
				". Run again with -Force to overwrite them (copies go to $backupDirectory)")
			return
		}

		if (-not $AssumeYes -and -not (Confirm-DebeeUpdate)) {
			$script:DebeeAborted = $true
			Set-Failed "Update aborted by user."
			return
		}

		try {
			Initialize-DebeeStateDirectory
			Install-DebeeUpdate -Actions $plan.Actions -SourceRoot $sourceRoot -BackupDirectory $backupDirectory
		}
		catch {
			Set-Failed "update failed: $($_.Exception.Message)"
			return
		}
	}
	finally { Remove-Item -LiteralPath $folder -Recurse -Force -ErrorAction SilentlyContinue }

	$count = $plan.Actions.Count
	Write-Host "Updated debee to $releaseVersion ($count $(if ($count -eq 1) { 'file' } else { 'files' }))" -ForegroundColor Green
	if (@($plan.Actions | Where-Object { $_.Verb -ne "add" }).Count -gt 0) {
		Write-Host "Copies of the replaced files: $backupDirectory"
	}
	$notes = "debee/release-notes/$releaseVersion.md"
	if (Test-Path -LiteralPath $notes -PathType Leaf) { Write-Host "Release notes: $notes" }
}

if ($Operations -contains "updateDebee" -and $Operations.Count -gt 1) {
	Write-Host "Error: updateDebee runs on its own, without other operations" -ForegroundColor Red
	exit 1
}
if ($Operations -notcontains "updateDebee") {
	if ($ToVersion) { Write-Host "Warning: -ToVersion only applies to updateDebee, ignored" -ForegroundColor Yellow }
	if ($Force) { Write-Host "Warning: -Force only applies to updateDebee, ignored" -ForegroundColor Yellow }
}

if (-not (Test-Path $envFilePath)) {
	Write-Host "Error: Could not find $envFilePath" -ForegroundColor Red
	exit 1
}

# Read the env files: the DEBEEBASEENV chain root first, then the chosen file
$chain = Get-EnvFileChain -Path $envFilePath
if ($null -eq $chain) { exit 1 }
foreach ($path in $chain) {
	Prepare-Environment -envFilePath $path
}

# Read the local env file of the chosen environment if it exists
if (Test-Path -LiteralPath $localEnvFilePath -PathType Leaf) {
	Prepare-Environment -envFilePath $localEnvFilePath
}

if ($PrintEnv -or $ExportEnv) {
	Write-DebeeEnv -Export:$ExportEnv
	exit 0
}

if ($operationsFromEnv) { Write-Info "Operations from DBOPERATIONS: $operationsFromEnv" }

# psql variables for every SQL file debee runs: DBDESTDB, DBENVIRONMENT (the -e name, empty without)
# and the settings named in DBPSQLVARS, so one script can serve every environment (:"DBDESTDB")
$PsqlVariables = @("-v", "DBDESTDB=$Env:DBDESTDB", "-v", "DBENVIRONMENT=$Environment")
foreach ($name in @(([string]$Env:DBPSQLVARS) -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
	if ($name -notmatch '^[A-Za-z_][A-Za-z0-9_]*$') {
		Write-Host "Warning: DBPSQLVARS: invalid name '$name', skipped" -ForegroundColor Yellow
	}
	elseif ($name.ToUpper().Contains("PASSWORD")) {
		Write-Host "Warning: DBPSQLVARS: $name not passed, passwords stay out of the psql command line" -ForegroundColor Yellow
	}
	elseif (-not $script:EnvFileKeys.ContainsKey($name)) {
		Write-Host "Warning: DBPSQLVARS: $name is not set in the environment files, skipped" -ForegroundColor Yellow
	}
	else {
		$PsqlVariables += @("-v", ("$name=" + [System.Environment]::GetEnvironmentVariable($name)))
	}
}

# Resolve migration range: CLI param wins; otherwise fall back to env vars loaded above.
if ($UpdateStartNumber -eq -1 -and [int]$Env:DBUPDATESTARTNUMBER -gt 0) {
	$UpdateStartNumber = [int]$Env:DBUPDATESTARTNUMBER
}
if ($UpdateEndNumber -eq -1 -and [int]$Env:DBUPDATEENDNUMBER -ge 1) {
	$UpdateEndNumber = [int]$Env:DBUPDATEENDNUMBER
}

# Production confirmation
function Confirm-Production {
	$prodFlag = if ($Env:DBPRODENVIRONMENT) { $Env:DBPRODENVIRONMENT.Trim().ToLower() } else { "" }
	if ($prodFlag -ne "true" -and $prodFlag -ne "1") {
		return
	}
	if ($Yes) {
		return
	}

	$opsCsv = $Operations -join ","
	$sep = "=" * 50

	Write-Host ""
	Write-Host $sep -ForegroundColor Red
	Write-Host "  PRODUCTION ENVIRONMENT - CONFIRMATION REQUIRED" -ForegroundColor Red
	Write-Host $sep -ForegroundColor Red
	Write-Host ""
	if ($Environment) {
		Write-Host "  Environment:  $Environment"
	}
	$pgHost = if ($Env:PGHOST) { $Env:PGHOST } else { "localhost" }
	$pgPort = if ($Env:PGPORT) { $Env:PGPORT } else { "5432" }
	$pgUser = if ($Env:PGUSER) { $Env:PGUSER } else { "<unset>" }
	$destDb = if ($Env:DBDESTDB) { $Env:DBDESTDB } else { "<unset>" }
	Write-Host "  Host:         ${pgHost}:${pgPort}"
	Write-Host "  User:         $pgUser"
	Write-Host "  Target DB:    $destDb"
	Write-Host "  Operations:   $opsCsv"
	if ($Operations -contains "execSql") {
		if ($SqlFile) {
			Write-Host "  SQL file:     $SqlFile"
		}
		elseif ($Sql) {
			Write-Host "  SQL command:  $Sql"
		}
		else {
			Write-Host "  SQL:          (interactive psql session)"
		}
	}
	if ($Operations -contains "updateDatabase") {
		$rangeText = if ($UpdateStartNumber -eq -1 -and $UpdateEndNumber -eq -1) { "all" }
			elseif ($UpdateEndNumber -eq -1) { "$UpdateStartNumber onwards" }
			elseif ($UpdateStartNumber -eq -1) { "up to $UpdateEndNumber" }
			else { "$UpdateStartNumber -> $UpdateEndNumber" }
		Write-Host "  Migration range: $rangeText"
	}
	Write-Host ""

	# Non-interactive runs (no console, empty stdin) get $null or throw: both abort
	$response = $null
	try {
		$response = Read-Host '  Type "yes" to proceed (anything else aborts)'
	}
	catch {
		$response = $null
	}
	Write-Host ""

	if ($null -eq $response -or "$response".Trim().ToLower() -ne "yes") {
		Write-Host "Production run aborted by user." -ForegroundColor Red
		exit 1
	}
}

if ($Operations -notcontains "updateDebee") {
	if (-not $Silent) {
		Invoke-DebeeUpdateCheck
	}
	# updateDebee asks on its own
	Confirm-Production
}

# Split the operation parameter for multiple operations in one go
# Iterate through each script path
foreach ($o in $Operations) {
	Write-Info "processing: "$o
	switch ($o) {
  "recreateDatabase" {
			Write-Info "Performing recreate operation..."
			Recreate-Database
  }
  "restoreDatabase" {
			Write-Info "Performing restore operation..."
			Restore-Database
  }
  "updateDatabase" {
			Write-Info "Performing update operation..."
			Update-Database
  }
  "preUpdateScripts" {
			Write-Info "Performing pre update operation..."
			Run-PreUpdateScripts
  }
  "postUpdateScripts" {
			Write-Info "Performing post update operation..."
			Run-PostUpdateScripts
  }
  "prepareVersionTable" {
			Write-Info "Performing prepare version table operation..."
			Prepare-VersionTable
  }
  "execSql" {
			Write-Info "Performing exec SQL operation..."
			Exec-Sql -File $SqlFile -Command $Sql
  }
  "runTests" {
			Write-Info "Performing run tests operation..."
			if (-not (Run-Tests -Filter $TestFilter -ShowDetail:$TestVerbose)) {
				$script:DebeeFailed = $true
			}
  }
  "updateDebee" {
			Write-Info "Performing update debee operation..."
			Update-Debee -ToVersion $ToVersion -AssumeYes:$Yes -Force:$Force
  }
  "fullService" {
			Write-Info "Performing full service operation for us, lazy boys..."
			Recreate-Database
			Restore-Database
			Run-PreUpdateScripts
			Update-Database
			Run-PostUpdateScripts
  }
  Default {
			Write-Error "Invalid Operation specified: $o. Valid values are 'restore', 'recreate', or 'update'."
			Exit 1
  }
	}

	if ($script:DebeeFailed) {
		if (-not $script:DebeeAborted) {
			Write-Host "Error: Operation failed: $o" -ForegroundColor Red
		}
		exit 1
	}
}

if (-not $Silent) {
	Write-Host "All operations completed successfully!" -ForegroundColor Green
}
exit 0

