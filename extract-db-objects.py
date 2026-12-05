#!/usr/bin/env python3
"""extract-db-objects - index the database objects defined in debee migration files.

Reads the migration files of the current folder (NNN_*.sql, the 9N_*.sql post-update scripts and
999-examples.sql) and every .sql file under DBADHOCDIRECTORY, splits them into SQL statements and
records every CREATE / ALTER / DROP of a schema, table, view, materialized view, index, function,
procedure or trigger with its file and line range. An object's changes are its revisions. Calls of
start_version_update / stop_version_update mark the versions (releases) of the database; a version
may span several files, and every revision made inside one belongs to it.

An object keeps its history across renames: ALTER ... RENAME TO / SET SCHEMA (and ALTER SCHEMA ...
RENAME TO) continue it under the new name, triggers and indexes follow their table. Drop-and-create
is linked by directives in a comment above the statement (or after it, on its last line):
  -- debee:continues app.create_document(text)      on a CREATE: the same object, new name or signature
  -- debee:continued-by app.create_personal_document  on a DROP: the same link from the other side
  -- debee:replaces app.document_tag, app.document_category   a different object took over (linked only)
  -- debee:replaced-by app.create_entity             on a DROP: the same from the other side
  -- debee:ignore                                    leave the statement out of the history

  python extract-db-objects.py --format json --output db-objects.json   # report: json, csv, markdown, html
  python extract-db-objects.py --list auth.get_user                     # revisions of one object
  python extract-db-objects.py --show auth.get_user --at 2              # SQL of one revision (default: latest)
  python extract-db-objects.py --diff auth.get_user --from v9 --to v23  # compare two points
  python extract-db-objects.py --changes v23                            # objects one version changed

Points: N / -N (revision), @NNN (as of migration NNN), vX or vX:component (as of the end of version X).

The SQL is never copied into the index: revisions point into the files and are cut out when shown or
compared. Parsed files are cached in .debee/objects-cache.json by content hash, so only changed files
are parsed again. --diff opens the tool in DBDIFFTOOL (environment, .debee.env or debee.env), e.g.
  DBDIFFTOOL=WinMergeU.exe /e /u /dl {left_title} /dr {right_title} {left} {right}
  DBDIFFTOOL=code --diff {left} {right}
and prints a unified diff when it is not set.

Requires Python 3.7+, standard library only.
"""

import argparse
import csv
import difflib
import hashlib
import html
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from collections import Counter
from typing import Callable, Dict, Iterator, List, Optional, Tuple

# --- Constants -------------------------------------------------------------

PARSER_VERSION = 4  # bump when parsing changes: invalidates every cached file

MIGRATION_FILE_PATTERN = re.compile(r'^(\d{3})_.*\.sql$', re.IGNORECASE)
POST_UPDATE_FILE_PATTERN = re.compile(r'^9(\d)_.*\.sql$', re.IGNORECASE)
EXAMPLES_FILE_NAME = '999-examples.sql'

ADHOC_DIRECTORY_VARIABLE = 'DBADHOCDIRECTORY'
DIFF_TOOL_VARIABLE = 'DBDIFFTOOL'
ENV_FILE_NAMES = ('.debee.env', 'debee.env')  # the first file that sets a variable wins

CACHE_DIRECTORY = Path('.debee')
CACHE_FILE_NAME = 'objects-cache.json'
GITIGNORE_FILE_NAME = '.gitignore'
TEMPLATE_PATH = Path('debee') / 'version_table_template.html'
DIFF_TEMP_DIRECTORY_NAME = 'debee-diff'
DIFF_TEMP_MAX_AGE_SECONDS = 24 * 60 * 60

DEFAULT_SCHEMA = 'public'
SEARCH_PATH_USER_ENTRY = '$user'

# Version markers: the functions of the version management (positional arguments in order)
START_VERSION_FUNCTION = 'start_version_update'
STOP_VERSION_FUNCTION = 'stop_version_update'
VERSION_ARGUMENT = '_version'
TITLE_ARGUMENT = '_title'
DESCRIPTION_ARGUMENT = '_description'
COMPONENT_ARGUMENT = '_component'
VERSION_FUNCTION_ARGUMENTS = {
    START_VERSION_FUNCTION: (VERSION_ARGUMENT, TITLE_ARGUMENT, DESCRIPTION_ARGUMENT, COMPONENT_ARGUMENT),
    STOP_VERSION_FUNCTION: (VERSION_ARGUMENT, COMPONENT_ARGUMENT),
}
DEFAULT_COMPONENT = 'main'
VERSION_PREFIX = 'v'  # vX names version X in points and labels

# Directives: -- debee:<name> [object, ...] in a comment of the statement they describe
DIRECTIVE_PREFIX = 'debee:'
CONTINUES_DIRECTIVE = 'continues'
CONTINUED_BY_DIRECTIVE = 'continued-by'
REPLACES_DIRECTIVE = 'replaces'
REPLACED_BY_DIRECTIVE = 'replaced-by'
IGNORE_DIRECTIVE = 'ignore'
LINK_DIRECTIVES = (CONTINUES_DIRECTIVE, CONTINUED_BY_DIRECTIVE, REPLACES_DIRECTIVE, REPLACED_BY_DIRECTIVE)
DIRECTIVE_NAMES = LINK_DIRECTIVES + (IGNORE_DIRECTIVE,)

POINT_FORMS = 'N, -N, @NNN or vX'  # the points --at, --from and --to accept

DOLLAR_QUOTE_PATTERN = re.compile(r'\$([A-Za-z_][A-Za-z0-9_]*)?\$')
TYPE_MODIFIER_PATTERN = re.compile(r'\s*\(.*?\)')
ARRAY_SUFFIX_PATTERN = re.compile(r'^(.*?)((?:\s*\[\s*\d*\s*\])*)$')  # int[], int[3][], int []: all one array type
FILE_NAME_UNSAFE_PATTERN = re.compile(r'[<>:"/\\|?*]')

# CREATE modifiers that may stand between CREATE [OR REPLACE] and the object kind
CREATE_MODIFIERS = {'temp', 'temporary', 'unlogged', 'global', 'local', 'recursive',
                    'materialized', 'unique', 'constraint'}
TEMPORARY_MODIFIERS = {'temp', 'temporary'}
ARGUMENT_MODES = {'in', 'out', 'inout', 'variadic'}
DDL_VERBS = {'create', 'alter', 'drop'}
PLPGSQL_STATEMENT_STARTERS = {'begin', 'then', 'else', 'loop'}  # a DDL verb after one of these starts a statement

# First words of multi-word type names: an argument starting with one has no name
MULTI_WORD_TYPE_STARTS = {'double', 'character', 'char', 'bit', 'timestamp', 'time', 'interval', 'national'}

TYPE_ALIASES = {
    'int': 'integer', 'int4': 'integer', 'int8': 'bigint', 'int2': 'smallint',
    'bool': 'boolean', 'varchar': 'character varying', 'char': 'character', 'bpchar': 'character',
    'float': 'double precision', 'float8': 'double precision', 'float4': 'real', 'decimal': 'numeric',
    'timestamp': 'timestamp without time zone', 'timestamptz': 'timestamp with time zone',
    'time': 'time without time zone', 'timetz': 'time with time zone',
}

# --- Models ----------------------------------------------------------------

Signature = Tuple[str, ...]  # a routine's argument types
ObjectKey = Tuple[str, str, str, str]  # (schema, name, type, table): the key of an object in the catalog


class ObjectType(str, Enum):
    SCHEMA = 'schema'
    TABLE = 'table'
    VIEW = 'view'
    MATERIALIZED_VIEW = 'materialized view'
    INDEX = 'index'
    FUNCTION = 'function'
    PROCEDURE = 'procedure'
    TRIGGER = 'trigger'


class TokenKind(str, Enum):
    WORD = 'word'  # unquoted, lower-cased
    QUOTED = 'quoted'  # "quoted identifier"
    STRING = 'string'  # 'literal' or E'literal'
    NUMBER = 'number'
    BODY = 'body'  # the text of a $tag$...$tag$ body
    PUNCT = 'punct'


class Operation(str, Enum):
    CREATE = 'CREATE'
    CREATE_OR_REPLACE = 'CREATE_OR_REPLACE'
    ALTER = 'ALTER'
    DROP = 'DROP'


class LinkKind(str, Enum):
    """How two objects are linked, read as "target <kind> source"."""
    CONTINUES = 'continues'  # the same object under a new name or signature: histories merge
    REPLACES = 'replaces'  # a different object took over: linked, histories stay apart


class LinkCause(str, Enum):
    DIRECTIVE = 'directive'
    RENAME = 'rename'
    TABLE_RENAME = 'table rename'  # a trigger or index following its table
    SCHEMA_RENAME = 'schema rename'


class Source(str, Enum):
    MIGRATION = 'migration'
    ADHOC = 'ad-hoc'


# Sets of the enums above
ROUTINE_TYPES = (ObjectType.FUNCTION, ObjectType.PROCEDURE)
CREATE_OPERATIONS = (Operation.CREATE, Operation.CREATE_OR_REPLACE)
RELATION_TYPES = (ObjectType.TABLE, ObjectType.VIEW, ObjectType.MATERIALIZED_VIEW)  # may carry triggers and indexes
ROUTINE_KINDS = tuple(object_type.value for object_type in ROUTINE_TYPES)  # the word after CREATE / ALTER / DROP
DROPPED_KINDS = ('table', 'view', 'index') + ROUTINE_KINDS + ('trigger', 'schema')  # DROP MATERIALIZED VIEW: view
ALTERED_KINDS = ('table', 'view', 'index')  # ALTER of the definition; other kinds only rename


class ExtractError(Exception):
    """A problem the user has to fix (unknown object, bad revision, unreadable file)."""


@dataclass
class Token:
    kind: TokenKind
    text: str
    line: int


@dataclass
class Statement:
    tokens: List[Token]
    start_line: int
    end_line: int
    directives: List[Tuple[int, str]] = field(default_factory=list)  # (line, text after 'debee:')


@dataclass
class ObjectReference:
    """An object named by a rename or a directive."""
    schema: str
    object_name: str
    table_name: Optional[str] = None  # triggers
    signature: Optional[Signature] = None  # routines; None = not given
    procedure_signature: Optional[Signature] = None  # the same with OUT arguments: they count for procedures


@dataclass
class LinkDirective:
    """A continues / continued-by / replaces / replaced-by directive of a statement."""
    name: str
    targets: List[ObjectReference]
    line: int


@dataclass
class ObjectChange:
    """One statement's effect on one object, as parsed from one file."""
    object_type: ObjectType
    schema: str
    object_name: str
    operation: Operation
    start_line: int
    end_line: int
    signature: Optional[Signature] = None  # routines: argument types; None = no argument list
    table_name: Optional[str] = None  # triggers: the table they are defined on
    rename_to: Optional[ObjectReference] = None  # ALTER ... RENAME TO / SET SCHEMA: the new name
    index_table_name: Optional[str] = None  # indexes: their table (in the index's schema)
    links: List[LinkDirective] = field(default_factory=list)


@dataclass
class VersionMarker:
    """A start_version_update / stop_version_update call, as parsed from one file."""
    function_name: str  # START_VERSION_FUNCTION or STOP_VERSION_FUNCTION
    version: str
    component: str
    line: int
    title: Optional[str] = None


@dataclass
class ParsedFile:
    changes: List[ObjectChange]
    markers: List[VersionMarker]
    warnings: List[Tuple[int, str]] = field(default_factory=list)  # (line, message): misplaced directives


@dataclass(eq=False)  # identity: equal only to itself, hashable
class SqlFile:
    path: Path
    file_name: str  # as reported: the name of a migration, the relative path of an ad-hoc script
    source: Source
    migration_number: Optional[int] = None  # NNN of NNN_*.sql


MessageSink = Callable[[str], None]  # where Management sends progress and notes (the I/O layer prints them)
Position = Tuple[int, int]  # (index of the file in run order, line): orders everything that runs


@dataclass(eq=False)  # identity: equal only to itself, hashable
class Release:
    """One version of the database: from its start_version_update to its stop_version_update, or to
    the next start of the same component when the stop is missing. May span several files."""
    component: str
    version: str
    title: Optional[str]
    start_file: SqlFile
    start_line: int
    start_position: Position
    end_position: Optional[Position] = None  # set when it ends, or at the end of the migrations
    end_file: Optional[SqlFile] = None  # where it ended; None when it never did
    end_line: Optional[int] = None
    stopped: bool = False  # False: closed by the next start, or still open


@dataclass(eq=False)  # identity: equal only to itself, hashable
class ObjectRevision:
    number: int
    sql_file: SqlFile
    change: ObjectChange
    position: Position = (0, 0)
    release: Optional[Release] = None
    origin: Optional['ObjectRevision'] = None  # set on a copy: the revision of the object it continues


# What a revision changed: (type, schema, name, table, signature); the signature only for routines
Identity = Tuple[str, str, str, str, Optional[Signature]]


@dataclass
class Transition:
    """Where an object's line changed identity (rename, continues): revisions at or before
    `position` belong to `from_identity` when walking back from `to_identity`."""
    position: Position
    from_identity: Identity
    to_identity: Identity


@dataclass(eq=False)  # identity: equal only to itself, hashable
class ObjectLink:
    """source continues as / is replaced by target, stated at (or caused by) revision."""
    kind: LinkKind
    source: 'DbObject'
    target: 'DbObject'
    revision: ObjectRevision
    source_signature: Optional[Signature] = None
    cause: LinkCause = LinkCause.DIRECTIVE


@dataclass(eq=False)  # identity: equal only to itself, hashable
class DbObject:
    object_type: ObjectType
    schema: str
    object_name: str
    table_name: Optional[str] = None
    revisions: List[ObjectRevision] = field(default_factory=list)
    effective_revision: Optional[ObjectRevision] = None  # the definition in effect (see add_revision)
    live_overloads: Dict[Optional[Signature], ObjectRevision] = field(default_factory=dict, repr=False)
    moved: bool = False  # renamed away: the name holds no object until it is created again
    transitions: List[Transition] = field(default_factory=list, repr=False)
    predecessors: List[ObjectLink] = field(default_factory=list, repr=False)  # it continues / replaces these
    successors: List[ObjectLink] = field(default_factory=list, repr=False)  # these continue / replace it

    @property
    def display_name(self) -> str:
        return format_object_name(self.object_type, self.schema, self.object_name, self.table_name)

    @property
    def is_live(self) -> bool:
        if self.moved or self.effective_revision is None:
            return False
        if self.object_type in ROUTINE_TYPES:
            return bool(self.live_overloads)
        return self.effective_revision.change.operation is not Operation.DROP


@dataclass(eq=False)  # identity: equal only to itself, hashable
class PendingLink:
    """A continued-by / replaced-by whose object doesn't exist yet: linked when it is created."""
    name: str
    source: DbObject
    source_signature: Optional[Signature]
    reference: ObjectReference
    revision: ObjectRevision


@dataclass
class ObjectCatalog:
    sql_files: List[SqlFile]
    objects: Dict[ObjectKey, DbObject]
    releases: List[Release]  # in start order
    warnings: List[str] = field(default_factory=list)  # file:line: message

    @property
    def has_components(self) -> bool:
        """More than one component: labels need the component to be unambiguous."""
        return len({release.component for release in self.releases}) > 1


# --- Helpers ---------------------------------------------------------------
# names, identities and labels shared by every layer


def get_object_key(object_type: ObjectType, schema: str, object_name: str, table_name: Optional[str]) -> ObjectKey:
    return schema, object_name, object_type.value, table_name or ''


def format_object_name(object_type: ObjectType, schema: str, object_name: str, table_name: Optional[str]) -> str:
    if table_name:
        return f'{schema}.{table_name}.{object_name}'
    if object_type is ObjectType.SCHEMA:
        return object_name
    return f'{schema}.{object_name}'


def create_identity(object_type: ObjectType, schema: str, object_name: str, table_name: Optional[str],
                    signature: Optional[Signature]) -> Identity:
    """The signature only counts for routines."""
    return (object_type.value, schema, object_name, table_name or '',
            signature if object_type in ROUTINE_TYPES else None)


def get_change_identity(change: ObjectChange) -> Identity:
    return create_identity(change.object_type, change.schema, change.object_name, change.table_name, change.signature)


def get_renamed_identity(change: ObjectChange) -> Identity:
    """The identity a RENAME TO / SET SCHEMA change gives its object."""
    new_name = change.rename_to
    return create_identity(change.object_type, new_name.schema, new_name.object_name, new_name.table_name,
                           change.signature)


def is_same_identity(identity: Identity, tracked: Identity) -> bool:
    """Same object; a missing signature (DROP of all overloads, link without one) matches every overload."""
    return identity[:4] == tracked[:4] and (identity[4] is None or tracked[4] is None or identity[4] == tracked[4])


def format_signed_name(name: str, signature: Optional[Signature]) -> str:
    """name(type, type), or the name alone without an argument list"""
    return name if signature is None else f'{name}({", ".join(signature)})'


def format_identity(identity: Identity) -> str:
    object_type, schema, object_name, table_name, signature = identity
    return format_signed_name(format_object_name(ObjectType(object_type), schema, object_name, table_name or None),
                              signature)


def format_signature(signature: Optional[Signature]) -> Optional[str]:
    return None if signature is None else ', '.join(signature)


def format_overload(signature: Optional[Signature]) -> str:
    """(integer, text), or (all overloads) for a DROP without an argument list"""
    return '  (' + ('all overloads' if signature is None else format_signature(signature)) + ')'


def format_directive(name: str) -> str:
    return DIRECTIVE_PREFIX + name


def strip_version_prefix(version: str) -> str:
    return version[1:] if version[:1].lower() == VERSION_PREFIX else version


def format_release_label(release: Release, with_component: bool = True) -> str:
    """v9, or v1.1:keen_auth_permissions for a component other than main — the form --from / --to read."""
    label = VERSION_PREFIX + strip_version_prefix(release.version)
    if with_component and release.component != DEFAULT_COMPONENT:
        label += ':' + release.component
    return label


def format_revision_reference(revision: ObjectRevision) -> str:
    """file:line:OPERATION — the format the HTML dashboard parses."""
    return f'{revision.sql_file.file_name}:{revision.change.start_line}:{revision.change.operation.value}'


def format_change_location(revision: ObjectRevision) -> str:
    """file:start-end of a revision's statement"""
    return f'{revision.sql_file.file_name}:{revision.change.start_line}-{revision.change.end_line}'


def get_revision_version(revision: ObjectRevision) -> Optional[str]:
    return revision.release.version if revision.release else None


def get_release_headline(release: Release) -> Optional[str]:
    """The first line of a version's title"""
    return release.title.splitlines()[0] if release.title else None


def format_revision_title(db_object: DbObject, revision: ObjectRevision) -> str:
    release = f' ({format_release_label(revision.release)})' if revision.release else ''
    return f'{db_object.display_name} r{revision.number}{release} - {format_change_location(revision)}'


def format_safe_file_name(text: str) -> str:
    return FILE_NAME_UNSAFE_PATTERN.sub('_', text)


def escape_markdown(text: str) -> str:
    return text.replace('_', '\\_')


def format_count(count: int, noun: str) -> str:
    return f'{count} {noun}{"" if count == 1 else "s"}'


def format_location(sql_file: SqlFile, line: Optional[int]) -> str:
    return sql_file.file_name if line is None else f'{sql_file.file_name}:{line}'


# --- Parser ----------------------------------------------------------------
# SQL text -> statements -> object changes, version markers and directives


def decode_sql(content: bytes) -> str:
    try:
        return content.decode('utf-8-sig')
    except UnicodeDecodeError:
        return content.decode('latin-1')


def is_identifier_start(character: str) -> bool:
    return character.isalpha() or character == '_'


def is_identifier_character(character: str) -> bool:
    return character.isalnum() or character in '_$'


def scan_quoted(content: str, position: int, line: int, backslash_escapes: bool = False) -> Tuple[int, int, str]:
    """Scan a '...' literal or "..." identifier from its opening quote, whose doubled quote stands for
    one; returns (end position, line, the text between the quotes as written)."""
    quote = content[position]
    index = position + 1
    length = len(content)
    while index < length:
        character = content[index]
        if backslash_escapes and character == '\\':
            if index + 1 < length and content[index + 1] == '\n':
                line += 1
            index += 2
            continue
        if character == quote:
            if index + 1 < length and content[index + 1] == quote:
                index += 2
                continue
            return index + 1, line, content[position + 1:index]
        if character == '\n':
            line += 1
        index += 1
    return length, line, content[position + 1:]


def scan_block_comment(content: str, position: int, line: int) -> Tuple[int, int]:
    """Skip a /* ... */ comment (they nest) from its start; returns (end position, line)."""
    depth = 0
    length = len(content)
    while position < length:
        if content.startswith('/*', position):
            depth += 1
            position += 2
        elif content.startswith('*/', position):
            depth -= 1
            position += 2
            if depth == 0:
                break
        else:
            if content[position] == '\n':
                line += 1
            position += 1
    return position, line


def scan_dollar_body(content: str, position: int, tag: str) -> Tuple[int, str]:
    """A $tag$ ... $tag$ body from its opening tag; returns (end position, the text inside the tags)."""
    body_end = content.find(tag, position + len(tag))
    end = len(content) if body_end < 0 else body_end + len(tag)
    return end, content[position + len(tag):end - len(tag)]


def split_sql_statements(content: str, first_line: int = 1,
                         orphan_directives: Optional[List[Tuple[int, str]]] = None) -> List[Statement]:
    """Split SQL text into statements of tokens. Comments, string literals and psql backslash
    commands never produce statements; a dollar-quoted body is one BODY token holding its text,
    so code inside function bodies is not parsed (DO blocks are, see parse_do_block).
    A '-- debee:' comment belongs to the statement after it, or to the statement it follows on the
    statement's last line; one with no statement after it goes to orphan_directives."""
    statements = []
    tokens = []
    directives = []
    line = first_line
    last_token_line = first_line
    position = 0
    length = len(content)

    def finish_statement(end_line: int) -> None:
        nonlocal tokens, directives
        if tokens:
            statements.append(Statement(tokens, tokens[0].line, end_line, directives))
            tokens = []
            directives = []

    while position < length:
        character = content[position]
        dollar_quote = DOLLAR_QUOTE_PATTERN.match(content, position) if character == '$' else None
        if character == '\n':
            line += 1
            position += 1
        elif character.isspace():
            position += 1
        elif content.startswith('--', position):
            newline = content.find('\n', position)
            end = length if newline < 0 else newline
            comment = content[position + 2:end].strip()
            if comment.lower().startswith(DIRECTIVE_PREFIX):
                directive = (line, comment[len(DIRECTIVE_PREFIX):].strip())
                if not tokens and statements and statements[-1].end_line == line:
                    statements[-1].directives.append(directive)  # drop table a;  -- debee:...
                else:
                    directives.append(directive)
            position = end
        elif content.startswith('/*', position):
            position, line = scan_block_comment(content, position, line)
        elif character == '\\':
            # psql meta-command (\i, \set, \gset, \connect ...): ends the statement, runs to the end of the line
            finish_statement(line)
            newline = content.find('\n', position)
            position = length if newline < 0 else newline
        elif character == ';':
            finish_statement(line)
            position += 1
        elif character == "'":
            start_line = line
            position, line, text = scan_quoted(content, position, line)
            tokens.append(Token(TokenKind.STRING, text, start_line))
            last_token_line = line
        elif character == '"':
            start_line = line
            position, line, text = scan_quoted(content, position, line)
            tokens.append(Token(TokenKind.QUOTED, text.replace('""', '"'), start_line))
            last_token_line = line
        elif character == '$' and dollar_quote is not None \
                and not (position > 0 and is_identifier_character(content[position - 1])):
            end, body = scan_dollar_body(content, position, dollar_quote.group(0))
            tokens.append(Token(TokenKind.BODY, body, line))
            line += content.count('\n', position, end)
            position = end
            last_token_line = line
        elif is_identifier_start(character):
            end = position + 1
            while end < length and is_identifier_character(content[end]):
                end += 1
            word = content[position:end]
            if word in ('e', 'E') and end < length and content[end] == "'":
                start_line = line
                position, line, text = scan_quoted(content, end, line, backslash_escapes=True)
                tokens.append(Token(TokenKind.STRING, text, start_line))
            else:
                tokens.append(Token(TokenKind.WORD, word.lower(), line))
                position = end
            last_token_line = line
        elif character.isdigit():
            end = position + 1
            while end < length and (content[end].isdigit() or content[end] == '.'):
                end += 1
            tokens.append(Token(TokenKind.NUMBER, content[position:end], line))
            position = end
            last_token_line = line
        else:
            tokens.append(Token(TokenKind.PUNCT, character, line))
            position += 1
            last_token_line = line

    finish_statement(last_token_line)
    if orphan_directives is not None:
        orphan_directives.extend(directives)
    return statements


class TokenCursor:
    """Reads the tokens of one statement from left to right."""

    def __init__(self, tokens: List[Token]):
        self.tokens = tokens
        self.position = 0

    def peek(self, offset: int = 0) -> Optional[Token]:
        index = self.position + offset
        return self.tokens[index] if index < len(self.tokens) else None

    def read_token(self) -> Optional[Token]:
        token = self.peek()
        if token is not None:
            self.position += 1
        return token

    def remaining_tokens(self) -> List[Token]:
        return self.tokens[self.position:]

    def skip_to(self, index: int) -> None:
        self.position = index

    def is_words(self, *words: str) -> bool:
        for offset, word in enumerate(words):
            token = self.peek(offset)
            if token is None or token.kind is not TokenKind.WORD or token.text != word:
                return False
        return True

    def accept_words(self, *words: str) -> bool:
        if not self.is_words(*words):
            return False
        self.position += len(words)
        return True

    def accept_punct(self, character: str) -> bool:
        token = self.peek()
        if token is not None and token.kind is TokenKind.PUNCT and token.text == character:
            self.position += 1
            return True
        return False

    def read_word(self) -> Optional[str]:
        token = self.peek()
        if token is None or token.kind is not TokenKind.WORD:
            return None
        self.position += 1
        return token.text

    def read_identifier(self) -> Optional[str]:
        token = self.peek()
        if token is None or token.kind not in (TokenKind.WORD, TokenKind.QUOTED):
            return None
        self.position += 1
        return token.text

    def read_qualified_name(self) -> Optional[List[str]]:
        first = self.read_identifier()
        if first is None:
            return None
        parts = [first]
        while self.accept_punct('.'):
            part = self.read_identifier()
            if part is None:
                break
            parts.append(part)
        return parts

    def read_parenthesized(self) -> Optional[List[Token]]:
        """Tokens between a '(' at the cursor and its matching ')', or None when there is no '('."""
        if not self.accept_punct('('):
            return None
        depth = 1
        start = self.position
        while self.position < len(self.tokens):
            token = self.tokens[self.position]
            self.position += 1
            if token.kind is TokenKind.PUNCT and token.text == '(':
                depth += 1
            elif token.kind is TokenKind.PUNCT and token.text == ')':
                depth -= 1
                if depth == 0:
                    return self.tokens[start:self.position - 1]
        return self.tokens[start:]

    def read_signature(self, object_type: ObjectType) -> Optional[Signature]:
        """The argument types of a routine's (argument list) at the cursor; None without one."""
        argument_list = self.read_parenthesized()
        return None if argument_list is None else parse_signature(argument_list, object_type)

    def skip_to_word(self, word: str) -> bool:
        """Move past the next word outside parentheses; False when the statement has none."""
        depth = 0
        while self.position < len(self.tokens):
            token = self.tokens[self.position]
            self.position += 1
            if token.kind is TokenKind.PUNCT and token.text == '(':
                depth += 1
            elif token.kind is TokenKind.PUNCT and token.text == ')':
                depth -= 1
            elif depth == 0 and token.kind is TokenKind.WORD and token.text == word:
                return True
        return False


def split_qualified_name(parts: List[str], default_schema: str) -> Tuple[str, str]:
    if len(parts) >= 2:
        return parts[-2], parts[-1]
    return default_schema, parts[0]


def read_table_name(cursor: TokenCursor, default_schema: str) -> Optional[Tuple[str, str]]:
    """(schema, table) of the table name at the cursor (ON table of an index or trigger)"""
    parts = cursor.read_qualified_name()
    return None if parts is None else split_qualified_name(parts, default_schema)


def join_tokens(tokens: List[Token]) -> str:
    """Rebuild readable text from tokens: words separated by spaces, punctuation attached."""
    text = ''
    previous = None
    for token in tokens:
        attaches_left = token.kind is TokenKind.PUNCT and token.text in '.()[],'
        attaches_right = previous is not None and previous.kind is TokenKind.PUNCT and previous.text in '.(['
        if previous is not None and not attaches_left and not attaches_right:
            text += ' '
        text += token.text
        previous = token
    return text


def normalize_argument_type(argument_tokens: List[Token], object_type: ObjectType) -> str:
    """Reduce one routine argument to its type, or '' when it isn't part of the routine's identity."""
    for index, token in enumerate(argument_tokens):
        if ((token.kind is TokenKind.WORD and token.text == 'default')
                or (token.kind is TokenKind.PUNCT and token.text == '=')):
            argument_tokens = argument_tokens[:index]
            break
    if not argument_tokens:
        return ''

    first = argument_tokens[0]
    if first.kind is TokenKind.WORD and first.text in ARGUMENT_MODES:
        if first.text == 'out' and object_type is ObjectType.FUNCTION:
            return ''  # OUT arguments are not part of a function's identity
        argument_tokens = argument_tokens[1:]

    # Drop the argument name, if present
    if len(argument_tokens) > 1 and argument_tokens[0].kind in (TokenKind.WORD, TokenKind.QUOTED) \
            and argument_tokens[0].text not in MULTI_WORD_TYPE_STARTS \
            and not (argument_tokens[1].kind is TokenKind.PUNCT and argument_tokens[1].text in '.(['):
        argument_tokens = argument_tokens[1:]

    type_name = TYPE_MODIFIER_PATTERN.sub('', join_tokens(argument_tokens))  # typmods don't matter
    type_name = re.sub(r'^pg_catalog\.', '', type_name)
    element_type, array_suffix = ARRAY_SUFFIX_PATTERN.match(type_name).groups()
    return TYPE_ALIASES.get(element_type, element_type) + '[]' * array_suffix.count('[')


def split_argument_list(argument_list_tokens: List[Token]) -> List[List[Token]]:
    """The tokens of each argument of a parenthesized list, split at top-level commas."""
    arguments = [[]]
    depth = 0
    for token in argument_list_tokens:
        if token.kind is TokenKind.PUNCT and token.text in '([':
            depth += 1
        elif token.kind is TokenKind.PUNCT and token.text in ')]':
            depth -= 1
        elif token.kind is TokenKind.PUNCT and token.text == ',' and depth == 0:
            arguments.append([])
            continue
        arguments[-1].append(token)
    return arguments


def parse_signature(argument_list_tokens: List[Token], object_type: ObjectType) -> Signature:
    types = (normalize_argument_type(argument, object_type) for argument in split_argument_list(argument_list_tokens))
    return tuple(type_name for type_name in types if type_name)


def create_change(statement: Statement, operation: Operation, object_type: ObjectType, schema: str, object_name: str,
                  signature: Optional[Signature] = None, table_name: Optional[str] = None,
                  rename_to: Optional[ObjectReference] = None) -> ObjectChange:
    return ObjectChange(object_type, schema, object_name, operation, statement.start_line, statement.end_line,
                        signature, table_name, rename_to)


def parse_create(cursor: TokenCursor, statement: Statement, default_schema: str) -> List[ObjectChange]:
    operation = Operation.CREATE_OR_REPLACE if cursor.accept_words('or', 'replace') else Operation.CREATE
    modifiers = set()
    while cursor.peek() is not None and cursor.peek().kind is TokenKind.WORD and cursor.peek().text in CREATE_MODIFIERS:
        modifiers.add(cursor.read_word())
    kind = cursor.read_word()

    def change(object_type, schema, object_name, signature=None, table_name=None):
        return [create_change(statement, operation, object_type, schema, object_name, signature, table_name)]

    if kind in ('table', 'view'):
        if modifiers & TEMPORARY_MODIFIERS:
            return []  # session-only, not a database object
        cursor.accept_words('if', 'not', 'exists')
        parts = cursor.read_qualified_name()
        if parts is None:
            return []
        if kind == 'table':
            object_type = ObjectType.TABLE
        else:
            object_type = ObjectType.MATERIALIZED_VIEW if 'materialized' in modifiers else ObjectType.VIEW
        return change(object_type, *split_qualified_name(parts, default_schema))

    if kind == 'index':
        cursor.accept_words('concurrently')
        cursor.accept_words('if', 'not', 'exists')
        if cursor.is_words('on'):
            return []  # unnamed index
        index_name = cursor.read_identifier()
        if index_name is None or not cursor.accept_words('on'):
            return []
        cursor.accept_words('only')
        table = read_table_name(cursor, default_schema)
        if table is None:
            return []
        schema, table_name = table
        index_change = change(ObjectType.INDEX, schema, index_name)  # an index lives in its table's schema
        index_change[0].index_table_name = table_name
        return index_change

    if kind in ROUTINE_KINDS:
        object_type = ObjectType(kind)
        parts = cursor.read_qualified_name()
        if parts is None:
            return []
        signature = cursor.read_signature(object_type)
        return change(object_type, *split_qualified_name(parts, default_schema), signature=signature)

    if kind == 'trigger':
        trigger_name = cursor.read_identifier()
        if trigger_name is None or not cursor.skip_to_word('on'):
            return []
        table = read_table_name(cursor, default_schema)
        if table is None:
            return []
        schema, table_name = table
        return change(ObjectType.TRIGGER, schema, trigger_name, table_name=table_name)

    if kind == 'schema':
        cursor.accept_words('if', 'not', 'exists')
        cursor.accept_words('authorization')  # CREATE SCHEMA AUTHORIZATION role: the schema is named after the role
        schema_name = cursor.read_identifier()
        return [] if schema_name is None else change(ObjectType.SCHEMA, schema_name, schema_name)

    return []


def parse_drop(cursor: TokenCursor, statement: Statement, default_schema: str) -> List[ObjectChange]:
    materialized = cursor.accept_words('materialized')
    kind = cursor.read_word()
    if kind not in DROPPED_KINDS:
        return []
    cursor.accept_words('concurrently')
    cursor.accept_words('if', 'exists')
    changes = []

    def add(object_type, schema, object_name, signature=None, table_name=None):
        changes.append(create_change(statement, Operation.DROP, object_type, schema, object_name, signature,
                                     table_name))

    if kind == 'trigger':
        trigger_name = cursor.read_identifier()
        if trigger_name is not None and cursor.accept_words('on'):
            table = read_table_name(cursor, default_schema)
            if table is not None:
                schema, table_name = table
                add(ObjectType.TRIGGER, schema, trigger_name, table_name=table_name)
        return changes

    while True:
        parts = cursor.read_qualified_name()
        if parts is None:
            break
        if kind == 'schema':
            add(ObjectType.SCHEMA, parts[-1], parts[-1])
        elif kind in ROUTINE_KINDS:
            object_type = ObjectType(kind)
            add(object_type, *split_qualified_name(parts, default_schema), signature=cursor.read_signature(object_type))
        elif kind == 'view' and materialized:
            add(ObjectType.MATERIALIZED_VIEW, *split_qualified_name(parts, default_schema))
        else:
            add(ObjectType(kind), *split_qualified_name(parts, default_schema))
        if not cursor.accept_punct(','):
            break
    return changes


def parse_rename(cursor: TokenCursor, schema: str, object_name: str) -> Optional[ObjectReference]:
    """The new name after RENAME TO new / SET SCHEMA new; None for any other action."""
    if cursor.accept_words('rename', 'to'):
        new_name = cursor.read_identifier()
        return None if new_name is None else ObjectReference(schema, new_name)
    if cursor.accept_words('set', 'schema'):
        new_schema = cursor.read_identifier()
        return None if new_schema is None else ObjectReference(new_schema, object_name)
    return None


def parse_alter(cursor: TokenCursor, statement: Statement, default_schema: str) -> List[ObjectChange]:
    """ALTER of a table, view, materialized view or index; of a schema, routine or trigger only
    RENAME TO / SET SCHEMA (the other actions are not tracked)."""
    def change(object_type, schema, object_name, rename_to=None, signature=None, table_name=None):
        return [create_change(statement, Operation.ALTER, object_type, schema, object_name, signature, table_name,
                              rename_to)]

    if cursor.accept_words('materialized', 'view'):
        object_type = ObjectType.MATERIALIZED_VIEW
    else:
        kind = cursor.read_word()
        if kind == 'schema':
            schema_name = cursor.read_identifier()
            if schema_name is None or not cursor.accept_words('rename', 'to'):
                return []
            new_name = cursor.read_identifier()
            if new_name is None:
                return []
            return change(ObjectType.SCHEMA, schema_name, schema_name, ObjectReference(new_name, new_name))
        if kind in ROUTINE_KINDS:
            object_type = ObjectType(kind)
            parts = cursor.read_qualified_name()
            if parts is None:
                return []
            signature = cursor.read_signature(object_type)
            schema, object_name = split_qualified_name(parts, default_schema)
            rename_to = parse_rename(cursor, schema, object_name)
            return [] if rename_to is None else change(object_type, schema, object_name, rename_to, signature)
        if kind == 'trigger':
            trigger_name = cursor.read_identifier()
            if trigger_name is None or not cursor.accept_words('on'):
                return []
            table = read_table_name(cursor, default_schema)
            if table is None or not cursor.accept_words('rename', 'to'):
                return []
            new_name = cursor.read_identifier()
            if new_name is None:
                return []
            schema, table_name = table
            return change(ObjectType.TRIGGER, schema, trigger_name, ObjectReference(schema, new_name, table_name),
                          table_name=table_name)
        if kind not in ALTERED_KINDS:
            return []
        object_type = ObjectType(kind)
    cursor.accept_words('if', 'exists')
    cursor.accept_words('only')
    if cursor.is_words('all', 'in'):
        return []  # ALTER TABLE ALL IN TABLESPACE
    parts = cursor.read_qualified_name()
    if parts is None:
        return []
    schema, object_name = split_qualified_name(parts, default_schema)
    return change(object_type, schema, object_name, parse_rename(cursor, schema, object_name))


def parse_search_path_schema(cursor: TokenCursor) -> Optional[str]:
    """The schema unqualified CREATEs go to after SET [SESSION | LOCAL] search_path TO / = ..."""
    cursor.accept_words('session') or cursor.accept_words('local')
    if not cursor.accept_words('search_path'):
        return None
    if not (cursor.accept_words('to') or cursor.accept_punct('=')):
        return None
    while cursor.peek() is not None:
        token = cursor.read_token()
        if token.kind in (TokenKind.WORD, TokenKind.QUOTED, TokenKind.STRING) and token.text != SEARCH_PATH_USER_ENTRY:
            return DEFAULT_SCHEMA if token.kind is TokenKind.WORD and token.text == 'default' else token.text
    return None


def parse_statement(statement: Statement, default_schema: str) -> Tuple[List[ObjectChange], str]:
    """Object changes made by one statement, and the default schema for the statements after it."""
    cursor = TokenCursor(statement.tokens)
    if cursor.accept_words('create'):
        return parse_create(cursor, statement, default_schema), default_schema
    if cursor.accept_words('drop'):
        return parse_drop(cursor, statement, default_schema), default_schema
    if cursor.accept_words('alter'):
        return parse_alter(cursor, statement, default_schema), default_schema
    if cursor.accept_words('set'):
        return [], parse_search_path_schema(cursor) or default_schema
    return [], default_schema


def parse_do_block(statement: Statement, default_schema: str, warnings: List[Tuple[int, str]]) -> List[ObjectChange]:
    """Changes made by a DO block: it runs during the migration, unlike a function body. Finds DDL
    that starts a PL/pgSQL statement (first, or after begin / then / else / loop); DDL built as a
    string for EXECUTE can't be known without running it. Directives inside the block apply too."""
    body = next((token for token in statement.tokens if token.kind is TokenKind.BODY), None)
    if body is None:
        return []
    changes = []
    orphan_directives = []
    for inner_statement in split_sql_statements(body.text, body.line, orphan_directives=orphan_directives):
        ignored, links = parse_directives(inner_statement, default_schema, warnings)
        if ignored:
            continue
        inner_changes = []
        tokens = inner_statement.tokens
        for index, token in enumerate(tokens):
            if token.kind is not TokenKind.WORD or token.text not in DDL_VERBS:
                continue
            previous = tokens[index - 1] if index else None
            if previous is None or (previous.kind is TokenKind.WORD and previous.text in PLPGSQL_STATEMENT_STARTERS):
                sub_statement = Statement(tokens[index:], token.line, inner_statement.end_line)
                inner_changes.extend(parse_statement(sub_statement, default_schema)[0])
        changes.extend(attach_links(links, inner_changes, warnings))
    warn_orphan_directives(orphan_directives, warnings)
    return changes


def parse_object_references(text: str, default_schema: str) -> Tuple[List[ObjectReference], Optional[str]]:
    """'schema.name, name(integer, text), schema.table.trigger' -> references, or an error message."""
    statements = split_sql_statements(text)
    cursor = TokenCursor(statements[0].tokens if statements else [])
    references = []
    while True:
        parts = cursor.read_qualified_name()
        if parts is None:
            return references, 'expected an object name' + (' after ","' if references else '')
        argument_list = cursor.read_parenthesized()
        signature = procedure_signature = None
        if argument_list is not None:  # a function or a procedure: which one is known only when it is looked up
            signature = parse_signature(argument_list, ObjectType.FUNCTION)
            procedure_signature = parse_signature(argument_list, ObjectType.PROCEDURE)
        if len(parts) >= 3:
            references.append(ObjectReference(parts[-3], parts[-1], parts[-2], signature, procedure_signature))
        else:
            schema, object_name = split_qualified_name(parts, default_schema)
            references.append(ObjectReference(schema, object_name, None, signature, procedure_signature))
        if not cursor.accept_punct(','):
            break
    if cursor.peek() is not None or len(statements) > 1:
        return references, f'unexpected "{join_tokens(cursor.remaining_tokens())}"'
    return references, None


def parse_directives(statement: Statement, default_schema: str,
                     warnings: List[Tuple[int, str]]) -> Tuple[bool, List[LinkDirective]]:
    """The statement's debee: directives: (ignore it, its link directives). Mistakes become warnings."""
    ignored = False
    links = []
    for line, text in statement.directives:
        name, _, rest = text.partition(' ')
        name = name.lower()
        if name not in DIRECTIVE_NAMES:
            warnings.append((line, f'unknown directive {format_directive(name)} (use {", ".join(DIRECTIVE_NAMES)})'))
        elif name == IGNORE_DIRECTIVE:
            ignored = True  # anything after it is a reason for the reader
        else:
            targets, error = parse_object_references(rest, default_schema)
            if error:
                warnings.append((line, f'{format_directive(name)}: {error}'))
            else:
                links.append(LinkDirective(name, targets, line))
    return ignored, links


def attach_links(links: List[LinkDirective], changes: List[ObjectChange],
                 warnings: List[Tuple[int, str]]) -> List[ObjectChange]:
    """Give each link directive to the statement's changes it fits: continues / replaces to a CREATE,
    continued-by / replaced-by to a DROP."""
    for link in links:
        operations = CREATE_OPERATIONS if link.name in (CONTINUES_DIRECTIVE, REPLACES_DIRECTIVE) else (Operation.DROP,)
        fitting = [change for change in changes if change.operation in operations]
        if not fitting:
            expected = 'CREATE' if operations is CREATE_OPERATIONS else 'DROP'
            warnings.append((link.line, f'{format_directive(link.name)} belongs to a {expected} of a tracked object'))
        for change in fitting:
            change.links.append(link)
    return changes


def parse_version_marker(statement: Statement) -> Optional[VersionMarker]:
    """A start_version_update / stop_version_update call in a SELECT: positional or named arguments
    (_component := 'x' / _component => 'x'); only literal values are understood."""
    tokens = statement.tokens
    if not tokens or tokens[0].kind is not TokenKind.WORD or tokens[0].text != 'select':
        return None
    for index, token in enumerate(tokens):
        if token.kind is not TokenKind.WORD or token.text not in VERSION_FUNCTION_ARGUMENTS:
            continue
        cursor = TokenCursor(tokens)
        cursor.skip_to(index + 1)
        argument_list = cursor.read_parenthesized()
        if argument_list is None:
            continue
        parameter_names = VERSION_FUNCTION_ARGUMENTS[token.text]
        values = {}
        for position, argument in enumerate(split_argument_list(argument_list)):
            name = parameter_names[position] if position < len(parameter_names) else None
            if len(argument) >= 3 and argument[0].kind is TokenKind.WORD \
                    and argument[1].kind is argument[2].kind is TokenKind.PUNCT \
                    and argument[1].text + argument[2].text in (':=', '=>'):
                name = argument[0].text
                argument = argument[3:]
            if name and argument and argument[0].kind in (TokenKind.STRING, TokenKind.NUMBER):
                values[name] = argument[0].text.replace("''", "'")
        if VERSION_ARGUMENT not in values:
            return None
        return VersionMarker(token.text, values[VERSION_ARGUMENT], values.get(COMPONENT_ARGUMENT, DEFAULT_COMPONENT),
                             token.line, values.get(TITLE_ARGUMENT))
    return None


def warn_orphan_directives(orphan_directives: List[Tuple[int, str]], warnings: List[Tuple[int, str]]) -> None:
    for line, text in orphan_directives:
        warnings.append((line, f'{format_directive(text)} has no statement after it'))


def parse_sql_file(content: str) -> ParsedFile:
    """All object changes and version markers in one file. Every file starts with the default
    search_path: debee runs each file in its own psql session."""
    changes = []
    markers = []
    warnings = []
    orphan_directives = []
    default_schema = DEFAULT_SCHEMA
    for statement in split_sql_statements(content, orphan_directives=orphan_directives):
        ignored, links = parse_directives(statement, default_schema, warnings)
        if ignored:
            continue
        if TokenCursor(statement.tokens).is_words('do'):
            statement_changes = parse_do_block(statement, default_schema, warnings)
        else:
            marker = parse_version_marker(statement)
            if marker is not None:
                markers.append(marker)
                statement_changes = []
            else:
                statement_changes, default_schema = parse_statement(statement, default_schema)
        changes.extend(attach_links(links, statement_changes, warnings))
    warn_orphan_directives(orphan_directives, warnings)
    return ParsedFile(changes, markers, warnings)


# --- Providers -------------------------------------------------------------
# files, the parse cache, settings, the diff tool


def get_sql_files(adhoc_directory: Optional[str]) -> List[SqlFile]:
    """Migration files of the current folder in run order, then the ad-hoc scripts by path."""
    ordered = []
    for path in Path('.').iterdir():
        if not path.is_file() or path.suffix.lower() != '.sql':  # *.SQL too, as the orchestrators run them
            continue
        name = path.name
        migration_match = MIGRATION_FILE_PATTERN.match(name)
        post_update_match = POST_UPDATE_FILE_PATTERN.match(name)
        if migration_match:
            number = int(migration_match.group(1))
            ordered.append(((0, number, name), SqlFile(path, name, Source.MIGRATION, number)))
        elif post_update_match:
            ordered.append(((1, int(post_update_match.group(1)), name), SqlFile(path, name, Source.MIGRATION)))
        elif name.lower() == EXAMPLES_FILE_NAME:
            ordered.append(((2, 0, name), SqlFile(path, name, Source.MIGRATION)))

    if adhoc_directory and Path(adhoc_directory).is_dir():
        for path in Path(adhoc_directory).glob('**/*.sql'):
            if path.is_file():
                try:
                    file_name = path.resolve().relative_to(Path.cwd().resolve()).as_posix()
                except ValueError:
                    file_name = path.as_posix()
                ordered.append(((3, 0, file_name), SqlFile(path, file_name, Source.ADHOC)))

    return [sql_file for _, sql_file in sorted(ordered, key=lambda item: item[0])]


def get_file_bytes(path: Path) -> bytes:
    try:
        return path.read_bytes()
    except OSError as error:
        raise ExtractError(f'Cannot read {path}: {error}')


def get_file_lines(path: Path) -> List[str]:
    return decode_sql(get_file_bytes(path)).splitlines()


def get_cache() -> dict:
    cache_path = CACHE_DIRECTORY / CACHE_FILE_NAME
    try:
        cache = json.loads(cache_path.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return {}
    return cache if cache.get('parser_version') == PARSER_VERSION else {}


def save_cache(cache: dict) -> None:
    try:
        CACHE_DIRECTORY.mkdir(exist_ok=True)
        gitignore_path = CACHE_DIRECTORY / GITIGNORE_FILE_NAME
        if not gitignore_path.exists():
            gitignore_path.write_text('*\n', encoding='utf-8')  # the cache folder ignores itself
        (CACHE_DIRECTORY / CACHE_FILE_NAME).write_text(json.dumps(cache), encoding='utf-8')
    except OSError as error:
        print(f'Warning: cache not saved: {error}', file=sys.stderr)


def get_setting(name: str) -> Optional[str]:
    """A variable from the environment, else from .debee.env / debee.env in the current folder."""
    if os.environ.get(name):
        return os.environ[name]
    for env_file_name in ENV_FILE_NAMES:
        try:
            lines = Path(env_file_name).read_text(encoding='utf-8-sig').splitlines()
        except OSError:
            continue
        for line in lines:
            key, separator, value = line.partition('=')
            if separator and key.strip() == name and value.strip():
                return value.split(' #')[0].strip()
    return None


def get_template() -> Optional[str]:
    try:
        return TEMPLATE_PATH.read_text(encoding='utf-8')
    except OSError:
        return None


def save_text(path: str, text: str) -> None:
    with open(path, 'w', encoding='utf-8', newline='') as output_file:
        output_file.write(text)


def get_diff_directory() -> Path:
    """A new folder for one comparison; folders older than a day are removed."""
    root = Path(tempfile.gettempdir()) / DIFF_TEMP_DIRECTORY_NAME
    root.mkdir(exist_ok=True)
    for old_directory in root.iterdir():
        try:
            if time.time() - old_directory.stat().st_mtime > DIFF_TEMP_MAX_AGE_SECONDS:
                shutil.rmtree(old_directory, ignore_errors=True)
        except OSError:
            pass
    return Path(tempfile.mkdtemp(dir=root))


def run_diff_tool(command_template: str, placeholders: Dict[str, str]) -> None:
    """Start the diff tool and return without waiting (GUI tools stay open)."""
    arguments = shlex.split(command_template, posix=os.name != 'nt')
    arguments = [argument[1:-1] if len(argument) > 1 and argument[0] == argument[-1] == '"' else argument
                 for argument in arguments]
    if not any('{left}' in argument for argument in arguments):
        arguments += ['{left}', '{right}']
    try:
        arguments = [argument.format(**placeholders) for argument in arguments]
    except (KeyError, IndexError, ValueError) as error:
        raise ExtractError(f'{DIFF_TOOL_VARIABLE} may only use {{left}} {{right}} {{left_title}} {{right_title}}: {error}')
    executable = shutil.which(arguments[0]) or arguments[0]  # finds code.cmd and friends on Windows
    try:
        subprocess.Popen([executable] + arguments[1:])
    except OSError as error:
        raise ExtractError(f'Cannot start {DIFF_TOOL_VARIABLE} "{arguments[0]}": {error}')


# --- Mappers ---------------------------------------------------------------
# parsed changes <-> cache records


def map_reference_to_record(reference: ObjectReference) -> dict:
    return {'schema': reference.schema, 'object_name': reference.object_name, 'table_name': reference.table_name,
            'signature': None if reference.signature is None else list(reference.signature),
            'procedure_signature': (None if reference.procedure_signature is None
                                    else list(reference.procedure_signature))}


def map_record_to_reference(record: dict) -> ObjectReference:
    return ObjectReference(record['schema'], record['object_name'], record['table_name'],
                           None if record['signature'] is None else tuple(record['signature']),
                           None if record['procedure_signature'] is None else tuple(record['procedure_signature']))


def map_change_to_record(change: ObjectChange) -> dict:
    return {
        'object_type': change.object_type.value, 'schema': change.schema, 'object_name': change.object_name,
        'operation': change.operation.value, 'start_line': change.start_line, 'end_line': change.end_line,
        'signature': None if change.signature is None else list(change.signature),
        'table_name': change.table_name,
        'rename_to': None if change.rename_to is None else map_reference_to_record(change.rename_to),
        'on_table': change.index_table_name,
        'links': [{'name': link.name, 'line': link.line,
                   'targets': [map_reference_to_record(target) for target in link.targets]} for link in change.links],
    }


def map_record_to_change(record: dict) -> ObjectChange:
    return ObjectChange(
        ObjectType(record['object_type']), record['schema'], record['object_name'], Operation(record['operation']),
        record['start_line'], record['end_line'],
        None if record['signature'] is None else tuple(record['signature']), record['table_name'],
        None if record['rename_to'] is None else map_record_to_reference(record['rename_to']), record['on_table'],
        [LinkDirective(link['name'], [map_record_to_reference(target) for target in link['targets']], link['line'])
         for link in record['links']])


def map_marker_to_record(marker: VersionMarker) -> dict:
    return {'function_name': marker.function_name, 'version': marker.version, 'component': marker.component,
            'line': marker.line, 'title': marker.title}


def map_record_to_marker(record: dict) -> VersionMarker:
    return VersionMarker(record['function_name'], record['version'], record['component'], record['line'],
                         record['title'])


# --- Management ------------------------------------------------------------
# the catalog: objects, revisions, versions, links; points and comparisons


def parse_sql_files(sql_files: List[SqlFile], use_cache: bool, on_message: MessageSink) -> Dict[str, ParsedFile]:
    """Changes and version markers per file; files whose content hash is in the cache are not parsed again."""
    cache = get_cache() if use_cache else {}
    cached_files = cache.get('files', {})
    new_cache_files = {}
    parsed_files = {}
    parsed_count = 0
    for sql_file in sql_files:
        content = get_file_bytes(sql_file.path)
        content_hash = hashlib.sha256(content).hexdigest()
        cached = cached_files.get(sql_file.file_name)
        if cached and cached.get('sha256') == content_hash:
            parsed_file = ParsedFile([map_record_to_change(record) for record in cached['changes']],
                                     [map_record_to_marker(record) for record in cached['markers']],
                                     [tuple(warning) for warning in cached['warnings']])
        else:
            parsed_file = parse_sql_file(decode_sql(content))
            parsed_count += 1
        parsed_files[sql_file.file_name] = parsed_file
        new_cache_files[sql_file.file_name] = {
            'sha256': content_hash,
            'changes': [map_change_to_record(change) for change in parsed_file.changes],
            'markers': [map_marker_to_record(marker) for marker in parsed_file.markers],
            'warnings': parsed_file.warnings,
        }
    cached_count = len(sql_files) - parsed_count
    on_message(f'Scanned {len(sql_files)} SQL files ({parsed_count} parsed, {cached_count} from cache)')
    if use_cache and (parsed_count or set(cached_files) != set(new_cache_files)):
        save_cache({'parser_version': PARSER_VERSION, 'files': new_cache_files})
    return parsed_files


def get_newest_live_overload(db_object: DbObject) -> ObjectRevision:
    return list(db_object.live_overloads.values())[-1]


def get_latest_signature(db_object: DbObject) -> Optional[Signature]:
    """The overload a link or rename without an argument list means: the only live one, else the
    newest one with an argument list."""
    live_signatures = [signature for signature in db_object.live_overloads if signature is not None]
    if len(live_signatures) == 1:
        return live_signatures[0]
    for revision in reversed(db_object.revisions):
        if revision.change.signature is not None:
            return revision.change.signature
    return None


def get_object_identity(db_object: DbObject, signature: Optional[Signature] = None) -> Identity:
    return create_identity(db_object.object_type, db_object.schema, db_object.object_name, db_object.table_name,
                           signature)


def get_lineage_revisions(db_object: DbObject, identity: Identity, start_index: int):
    """The revisions of one line of an object, newest first, from start_index back: those of
    `identity`, and before a rename or continuation those of the identity it came from."""
    start_position = db_object.revisions[start_index].position
    transitions = sorted((transition for transition in db_object.transitions if transition.position <= start_position),
                         key=lambda transition: transition.position, reverse=True)
    transition_index = 0
    for index in range(start_index, -1, -1):
        revision = db_object.revisions[index]
        while transition_index < len(transitions) and revision.position <= transitions[transition_index].position:
            transition = transitions[transition_index]
            if is_same_identity(transition.to_identity, identity):
                identity = transition.from_identity
            transition_index += 1
        if is_same_identity(get_change_identity(revision.change), identity):
            yield revision


def get_copy(db_object: DbObject, revision: ObjectRevision) -> ObjectRevision:
    origin = revision.origin or revision
    return next(candidate for candidate in db_object.revisions if (candidate.origin or candidate) is origin)


def renumber_revisions(db_object: DbObject) -> None:
    db_object.revisions.sort(key=lambda revision: revision.position)
    for number, revision in enumerate(db_object.revisions, 1):
        revision.number = number


def get_reference_signature(reference: ObjectReference, object_type: ObjectType) -> Optional[Signature]:
    """The arguments a reference gives, as they identify an object of this type: OUT arguments count
    for a procedure, not for a function."""
    return reference.procedure_signature if object_type is ObjectType.PROCEDURE else reference.signature


def is_reference_to(reference: ObjectReference, change: ObjectChange) -> bool:
    return ((reference.schema, reference.object_name, reference.table_name or '')
            == (change.schema, change.object_name, change.table_name or '')
            and (reference.signature is None
                 or get_reference_signature(reference, change.object_type) == change.signature))


def format_reference(reference: ObjectReference) -> str:
    """As written: with every argument, OUT ones too"""
    name = format_object_name(ObjectType.TABLE, reference.schema, reference.object_name, reference.table_name)
    return format_signed_name(name, reference.procedure_signature)


class CatalogBuilder:
    """Builds the objects in run order: revisions, versions, renames and directive links."""

    def __init__(self):
        self.objects = {}
        self.warnings = []
        self.pending_links = []
        self.table_name_by_index = {}  # (schema, index name) -> table name

    def warn(self, sql_file: SqlFile, line: int, message: str) -> None:
        self.warnings.append(f'{sql_file.file_name}:{line}: {message}')

    def ensure_object(self, object_type: ObjectType, schema: str, object_name: str,
                      table_name: Optional[str]) -> DbObject:
        key = get_object_key(object_type, schema, object_name, table_name)
        db_object = self.objects.get(key)
        if db_object is None:
            db_object = self.objects[key] = DbObject(object_type, schema, object_name, table_name)
        return db_object

    def add_revision(self, revision: ObjectRevision) -> DbObject:
        """Append a revision to its object. A routine's last revision is the newest definition of an
        overload that still exists: dropping one overload doesn't hide the others."""
        change = revision.change
        db_object = self.ensure_object(change.object_type, change.schema, change.object_name, change.table_name)
        revision.number = len(db_object.revisions) + 1
        db_object.revisions.append(revision)
        db_object.effective_revision = revision
        if change.operation in CREATE_OPERATIONS:
            db_object.moved = False

        if change.object_type in ROUTINE_TYPES:
            live_overloads = db_object.live_overloads
            if change.operation is not Operation.DROP:
                live_overloads.pop(change.signature, None)
                live_overloads[change.signature] = revision
            elif change.signature is None:
                live_overloads.clear()
            else:
                live_overloads.pop(change.signature, None)
                if live_overloads:
                    db_object.effective_revision = get_newest_live_overload(db_object)
        return db_object

    def continue_object(self, source: DbObject, source_identity: Identity, target: DbObject, target_identity: Identity,
                        revision: ObjectRevision, cause: LinkCause) -> None:
        """target carries on source's line: it gets copies of the line's revisions up to `revision` (the
        rename, or the statement with the directive), so its history and points reach back across the
        change of name or signature."""
        cut = max((index for index, candidate in enumerate(source.revisions) if candidate.position <= revision.position),
                  default=None)
        lineage_revisions = [] if cut is None else list(get_lineage_revisions(source, source_identity, cut))
        known = {candidate.origin or candidate for candidate in target.revisions}
        for candidate in reversed(lineage_revisions):
            origin = candidate.origin or candidate
            if origin not in known:
                known.add(origin)
                target.revisions.append(ObjectRevision(0, candidate.sql_file, candidate.change, candidate.position,
                                                       candidate.release, origin))
        for transition in source.transitions:
            if transition.position <= revision.position and transition not in target.transitions:
                target.transitions.append(transition)
        if source_identity != target_identity:
            start_position = lineage_revisions[0].position if lineage_revisions else revision.position
            target.transitions.append(Transition(start_position, source_identity, target_identity))
        renumber_revisions(target)
        link = ObjectLink(LinkKind.CONTINUES, source, target, revision, source_identity[4], cause)
        if source is not target:  # a new overload continuing an old one is listed once
            source.successors.append(link)
        target.predecessors.append(link)

    def move_object(self, source: DbObject, new_schema: str, new_name: str,
                    new_table: Optional[str], revision: ObjectRevision, cause: LinkCause,
                    signatures: Optional[List[Optional[Signature]]] = None) -> DbObject:
        """A rename: the live object (for a routine: the given overloads, default all live ones) continues
        under the new name, the old name holds nothing until it is created again."""
        target = self.ensure_object(source.object_type, new_schema, new_name, new_table)
        if source.object_type in ROUTINE_TYPES:
            for signature in signatures if signatures is not None else list(source.live_overloads):
                self.continue_object(source, get_object_identity(source, signature), target,
                                     get_object_identity(target, signature), revision, cause)
                live_revision = source.live_overloads.pop(signature, None)
                if live_revision is not None:
                    target.live_overloads.pop(signature, None)
                    target.live_overloads[signature] = get_copy(target, live_revision)
            if target.live_overloads:
                target.effective_revision = get_newest_live_overload(target)
            elif target.effective_revision is None and target.revisions:
                target.effective_revision = target.revisions[-1]
            if source.live_overloads:
                source.effective_revision = get_newest_live_overload(source)
            else:
                source.moved = True
        else:
            self.continue_object(source, get_object_identity(source), target, get_object_identity(target), revision,
                                 cause)
            target.effective_revision = get_copy(target, source.effective_revision)
            source.moved = True
        target.moved = False
        return target

    def link_replacement(self, source: DbObject, target: DbObject, revision: ObjectRevision) -> None:
        """target took over from source: linked, the histories stay apart."""
        if any(link.target is target and link.kind is LinkKind.REPLACES for link in source.successors):
            return
        link = ObjectLink(LinkKind.REPLACES, source, target, revision)
        source.successors.append(link)
        target.predecessors.append(link)

    def search_link_object(self, reference: ObjectReference, preferred_type: ObjectType) -> Optional[DbObject]:
        """The object a directive names: the same type as the statement's object when there are several."""
        candidates = [db_object for db_object in self.objects.values()
                      if (db_object.schema, db_object.object_name, db_object.table_name or '')
                      == (reference.schema, reference.object_name, reference.table_name or '')
                      and (reference.signature is None
                           or any(revision.change.signature == get_reference_signature(reference, db_object.object_type)
                                  for revision in db_object.revisions))]
        preferred = [db_object for db_object in candidates if db_object.object_type is preferred_type]
        if preferred:
            return preferred[0]
        return candidates[0] if len(candidates) == 1 else None

    def add_change(self, sql_file: SqlFile, change: ObjectChange, position: Position, release: Optional[Release]) -> None:
        if change.rename_to is not None and change.object_type in ROUTINE_TYPES and change.signature is None:
            existing = self.objects.get(get_object_key(change.object_type, change.schema, change.object_name, None))
            if existing is not None:
                change.signature = get_latest_signature(existing)  # ALTER FUNCTION f RENAME TO g: its only overload
        revision = ObjectRevision(0, sql_file, change, position, release)
        db_object = self.add_revision(revision)

        if change.object_type is ObjectType.INDEX:
            if change.operation in CREATE_OPERATIONS and change.index_table_name:
                self.table_name_by_index[(change.schema, change.object_name)] = change.index_table_name
            elif change.operation is Operation.DROP:
                self.table_name_by_index.pop((change.schema, change.object_name), None)
        if change.rename_to is not None:
            self.rename(db_object, revision)
        if change.operation in CREATE_OPERATIONS:
            self.resolve_pending_links(db_object, change)
        for link in change.links:
            for reference in link.targets:
                self.apply_link(link, reference, db_object, revision)

    def rename(self, db_object: DbObject, revision: ObjectRevision) -> None:
        change = revision.change
        new_name = change.rename_to
        if db_object.object_type is ObjectType.SCHEMA:
            old_schema = db_object.schema
            self.move_object(db_object, new_name.object_name, new_name.object_name, None, revision, LinkCause.RENAME)
            for other in list(self.objects.values()):
                if other.schema == old_schema and other.object_type is not ObjectType.SCHEMA and other.is_live:
                    self.move_object(other, new_name.object_name, other.object_name, other.table_name,
                                revision, LinkCause.SCHEMA_RENAME)
            self.table_name_by_index = {(new_name.object_name if schema == old_schema else schema, index_name): table
                                 for (schema, index_name), table in self.table_name_by_index.items()}
            return

        signatures = [change.signature] if db_object.object_type in ROUTINE_TYPES else None
        self.move_object(db_object, new_name.schema, new_name.object_name, new_name.table_name,
                    revision, LinkCause.RENAME, signatures)
        if db_object.object_type in RELATION_TYPES:
            self.move_dependents(db_object.schema, db_object.object_name, new_name.schema, new_name.object_name, revision)

    def move_dependents(self, old_schema: str, old_table: str, new_schema: str, new_table: str,
                        revision: ObjectRevision) -> None:
        """Triggers follow their table; indexes follow it to another schema."""
        for other in list(self.objects.values()):
            if other.object_type is ObjectType.TRIGGER and other.schema == old_schema \
                    and other.table_name == old_table and other.is_live:
                self.move_object(other, new_schema, other.object_name, new_table, revision, LinkCause.TABLE_RENAME)
        for (schema, index_name), table in list(self.table_name_by_index.items()):
            if (schema, table) != (old_schema, old_table):
                continue
            del self.table_name_by_index[(schema, index_name)]
            self.table_name_by_index[(new_schema, index_name)] = new_table
            index_object = self.objects.get(get_object_key(ObjectType.INDEX, schema, index_name, None))
            if new_schema != old_schema and index_object is not None and index_object.is_live:
                self.move_object(index_object, new_schema, index_name, None, revision, LinkCause.TABLE_RENAME)

    def apply_link(self, link: LinkDirective, reference: ObjectReference, db_object: DbObject,
                   revision: ObjectRevision) -> None:
        change = revision.change
        if link.name in (CONTINUES_DIRECTIVE, REPLACES_DIRECTIVE):  # on a CREATE: the reference came before
            source = self.search_link_object(reference, change.object_type)
            if source is None or not any(candidate.position < revision.position for candidate in source.revisions):
                self.warn(revision.sql_file, link.line, f'{format_directive(link.name)} {format_reference(reference)}: '
                          'no such object before this statement')
            elif link.name == REPLACES_DIRECTIVE:
                self.link_replacement(source, db_object, revision)
            else:
                self.continue_lineage(source, get_reference_signature(reference, source.object_type), db_object,
                                   get_change_identity(change), revision)
            return
        # on a DROP: the reference exists already or is created later
        target = self.search_link_object(reference, change.object_type)
        pending = PendingLink(link.name, db_object, change.signature, reference, revision)
        if target is not None and target is not db_object and target.is_live:
            self.complete_link(pending, target, target.effective_revision.change)
        else:
            self.pending_links.append(pending)

    def continue_lineage(self, source: DbObject, source_signature: Optional[Signature], target: DbObject,
                      target_identity: Identity, revision: ObjectRevision) -> None:
        if source.object_type in ROUTINE_TYPES and source_signature is None:
            source_signature = get_latest_signature(source)
        self.continue_object(source, get_object_identity(source, source_signature), target, target_identity, revision,
                             LinkCause.DIRECTIVE)

    def complete_link(self, pending: PendingLink, target: DbObject, target_change: ObjectChange) -> None:
        if pending.name == REPLACED_BY_DIRECTIVE:
            self.link_replacement(pending.source, target, pending.revision)
        else:
            target_identity = get_object_identity(
                target, get_reference_signature(pending.reference, target.object_type) or target_change.signature)
            self.continue_lineage(pending.source, pending.source_signature, target, target_identity, pending.revision)

    def resolve_pending_links(self, db_object: DbObject, change: ObjectChange) -> None:
        for pending in list(self.pending_links):
            if pending.source is not db_object and is_reference_to(pending.reference, change):
                self.pending_links.remove(pending)
                self.complete_link(pending, db_object, change)

    def finish(self) -> None:
        for pending in self.pending_links:
            self.warn(pending.revision.sql_file, pending.revision.change.start_line,
                      f'{format_directive(pending.name)} {format_reference(pending.reference)}: '
                      'never created after this statement')


def build_catalog(sql_files: List[SqlFile], parsed_files: Dict[str, ParsedFile]) -> ObjectCatalog:
    """Every object with its revisions in run order, and the versions they belong to. A version runs
    from its start to its stop, or to the next start of its component when the stop is missing;
    only numbered migrations carry versions (post-update and ad-hoc scripts run outside them)."""
    builder = CatalogBuilder()
    releases = []
    open_releases = {}  # component -> Release; the last one started is the innermost
    last_migration_index = -1
    for file_index, sql_file in enumerate(sql_files):
        parsed_file = parsed_files[sql_file.file_name]
        for line, message in parsed_file.warnings:
            builder.warn(sql_file, line, message)
        carries_versions = sql_file.migration_number is not None
        if carries_versions:
            last_migration_index = file_index
        events = [(change.start_line, 1, change) for change in parsed_file.changes]
        if carries_versions:
            events += [(marker.line, 0, marker) for marker in parsed_file.markers]
        for line, _, event in sorted(events, key=lambda item: item[:2]):
            position = (file_index, line)
            if isinstance(event, VersionMarker):
                previous = open_releases.pop(event.component, None)
                if previous is not None:
                    previous.end_position = position
                    previous.end_file = sql_file
                    previous.end_line = line
                    previous.stopped = event.function_name == STOP_VERSION_FUNCTION
                if event.function_name == START_VERSION_FUNCTION:
                    release = Release(event.component, event.version, event.title, sql_file, line, position)
                    releases.append(release)
                    open_releases[event.component] = release
                continue
            release = list(open_releases.values())[-1] if carries_versions and open_releases else None
            builder.add_change(sql_file, event, position, release)
    for release in open_releases.values():
        release.end_position = (last_migration_index, sys.maxsize)  # never ended: up to the last migration
    builder.finish()
    return ObjectCatalog(sql_files, builder.objects, releases, builder.warnings)


def get_project_catalog(use_cache: bool, on_message: MessageSink) -> ObjectCatalog:
    sql_files = get_sql_files(get_setting(ADHOC_DIRECTORY_VARIABLE))
    return build_catalog(sql_files, parse_sql_files(sql_files, use_cache, on_message))


def get_object(objects: Dict[ObjectKey, DbObject], reference: str, object_type: Optional[str]) -> DbObject:
    """Resolve 'schema.name', 'name' or (triggers) 'schema.table.trigger' to one object."""
    parts = reference.split('.')
    candidates = []
    for db_object in objects.values():
        if object_type and db_object.object_type.value != object_type:
            continue
        if len(parts) == 1:
            matches = db_object.object_name == parts[0]
        elif len(parts) == 2:
            matches = (db_object.schema, db_object.object_name) == (parts[0], parts[1])
        else:
            matches = (db_object.schema, db_object.table_name, db_object.object_name) == tuple(parts[-3:])
        if matches:
            candidates.append(db_object)
    if not candidates:
        lowered = [part.lower() for part in parts]
        if lowered != parts:
            return get_object(objects, '.'.join(lowered), object_type)
        raise ExtractError(f'No object named {reference}' + (f' of type {object_type}' if object_type else ''))
    if len(candidates) > 1:
        listed = ', '.join(f'{candidate.display_name} ({candidate.object_type.value})' for candidate in candidates)
        raise ExtractError(f'{reference} is ambiguous: {listed}. Qualify the name or use --type.')
    return candidates[0]


def get_sorted_objects(objects: Dict[ObjectKey, DbObject]) -> List[DbObject]:
    return [objects[key] for key in sorted(objects)]


def split_revisions_by_source(db_object: DbObject) -> Tuple[List[ObjectRevision], List[ObjectRevision]]:
    migration_revisions = [revision for revision in db_object.revisions if revision.sql_file.source is Source.MIGRATION]
    adhoc_revisions = [revision for revision in db_object.revisions if revision.sql_file.source is Source.ADHOC]
    return migration_revisions, adhoc_revisions


def get_links(links: List[ObjectLink], kind: LinkKind) -> List[ObjectLink]:
    return [link for link in links if link.kind is kind]


def get_revision_name(db_object: DbObject, revision: ObjectRevision) -> Optional[str]:
    """The name a revision was made under, when it isn't the object's own (before a rename)."""
    change = revision.change
    if (change.object_type, change.schema, change.object_name, change.table_name or '') == \
            (db_object.object_type, db_object.schema, db_object.object_name, db_object.table_name or ''):
        return None
    return format_object_name(change.object_type, change.schema, change.object_name, change.table_name)


def get_revisions_by_release(catalog: ObjectCatalog) -> Dict[Release, List[Tuple[DbObject, ObjectRevision]]]:
    """Revisions per version, in run order."""
    revisions_by_release = {}
    for db_object in catalog.objects.values():
        for revision in db_object.revisions:
            if revision.release and revision.origin is None:
                revisions_by_release.setdefault(revision.release, []).append((db_object, revision))
    for revisions in revisions_by_release.values():
        revisions.sort(key=lambda item: item[1].position)
    return revisions_by_release


def is_release_point(point: str) -> bool:
    return point[:1].lower() == VERSION_PREFIX


def parse_migration_point(point: str) -> int:
    if not point[1:].isdigit():
        raise ExtractError(f'Invalid point {point}: use {POINT_FORMS}')
    return int(point[1:])


def get_release(releases: List[Release], point: str) -> Release:
    """The version named by vX or vX:component. Without a component, X must belong to one component."""
    version, _, component = point[1:].partition(':')
    candidates = [release for release in releases
                  if strip_version_prefix(release.version) == strip_version_prefix(version)
                  and (not component or release.component == component)]
    if not candidates:
        if not releases:
            raise ExtractError(f'No version {point}: the migrations have no {START_VERSION_FUNCTION} calls')
        raise ExtractError(f'No version {point}' + (f' of component {component}' if component else '')
                           + '. Run --versions to see them.')
    components = sorted({release.component for release in candidates})
    if len(components) > 1:
        labels = ', '.join(f'{VERSION_PREFIX}{strip_version_prefix(version)}:{name}' for name in components)
        raise ExtractError(f'{point} is ambiguous: {labels}')
    return candidates[-1]


def get_revision_as_of(db_object: DbObject, label: str, is_included: Callable[[ObjectRevision], bool],
                       on_message: MessageSink) -> ObjectRevision:
    """The last revision a point includes, following the line of the definition in effect: another
    overload of a routine, or the object a renamed one replaced under the same name, doesn't count
    unless the line has nothing at that point."""
    candidates = [revision for revision in db_object.revisions if is_included(revision)]
    if not candidates:
        replaced = [link.source.display_name for link in db_object.predecessors if link.kind is LinkKind.REPLACES]
        hint = f' (it replaces {", ".join(replaced)})' if replaced else ''
        raise ExtractError(f'{db_object.display_name} does not exist yet as of {label}{hint}')
    current = db_object.effective_revision
    identity = get_change_identity(current.change)
    in_line = next((revision for revision in get_lineage_revisions(db_object, identity, current.number - 1)
                    if is_included(revision)), None)
    if in_line is not None:
        return in_line
    fallback = candidates[-1]
    on_message(f'Note: {format_identity(identity)} has no revision as of {label}; '
               f'using r{fallback.number} of {format_identity(get_change_identity(fallback.change))}')
    return fallback


def get_revision_at(db_object: DbObject, point: str, releases: List[Release],
                    on_message: MessageSink) -> ObjectRevision:
    """A revision from N (1-based), -N (from the end), @NNN (the last revision as of migration NNN)
    or vX[:component] (the last revision as of the end of version X)."""
    revisions = db_object.revisions
    if point.startswith('@'):
        migration_number = parse_migration_point(point)
        return get_revision_as_of(
            db_object, f'migration {point[1:]}',
            lambda revision: revision.sql_file.migration_number is not None
            and revision.sql_file.migration_number <= migration_number, on_message)
    if is_release_point(point):
        release = get_release(releases, point)
        return get_revision_as_of(db_object, format_release_label(release),
                                  lambda revision: revision.position <= release.end_position, on_message)
    try:
        number = int(point)
    except ValueError:
        raise ExtractError(f'Invalid point {point}: use {POINT_FORMS}')
    index = number - 1 if number > 0 else len(revisions) + number
    if number == 0 or not 0 <= index < len(revisions):
        raise ExtractError(f'{db_object.display_name} has revisions 1..{len(revisions)}, not {point}')
    return revisions[index]


def get_previous_revision(db_object: DbObject, revision: ObjectRevision) -> ObjectRevision:
    """The revision before this one in its line: for a routine the same overload, across renames the
    old name, so a change to another overload doesn't hide the one that matters. A DROP before a
    re-create is skipped: the definitions are compared."""
    identity = get_change_identity(revision.change)
    previous = next((candidate for candidate in get_lineage_revisions(db_object, identity, revision.number - 1)
                     if candidate is not revision and candidate.change.operation is not Operation.DROP), None)
    if previous is None:
        raise ExtractError(f'r{revision.number} is the first revision of {format_identity(identity)}; nothing before it'
                           ' (use --from and --to to compare with another one)')
    return previous


def get_diff_revisions(db_object: DbObject, from_point: Optional[str], to_point: Optional[str],
                       releases: List[Release], on_message: MessageSink) -> Tuple[ObjectRevision, ObjectRevision]:
    """(from, to) for --diff. Without points: the definition in effect and the one before it in its line;
    --to alone: that point and the one before it in its line."""
    if from_point is None and to_point is None:
        if len(db_object.revisions) < 2:
            raise ExtractError(f'{db_object.display_name} has only one revision; nothing to compare')
        current = db_object.effective_revision
        return get_previous_revision(db_object, current), current
    to_revision = get_revision_at(db_object, to_point or '-1', releases, on_message)
    if from_point is not None:
        return get_revision_at(db_object, from_point, releases, on_message), to_revision
    return get_previous_revision(db_object, to_revision), to_revision


def build_revision_text(db_object: DbObject, revision: ObjectRevision) -> str:
    """The SQL of a revision, cut from its file. An ALTER is shown with the statements it builds on
    (back to the last CREATE, across renames), so a table's revision reads as its definition at that point."""
    part_revisions = [revision]
    if revision.change.operation is Operation.ALTER:
        for earlier in get_lineage_revisions(db_object, get_change_identity(revision.change), revision.number - 1):
            if earlier is revision:
                continue
            part_revisions.append(earlier)
            if earlier.change.operation is not Operation.ALTER:
                break
    parts = []
    lines_by_path = {}
    for part_revision in reversed(part_revisions):
        path = part_revision.sql_file.path
        if path not in lines_by_path:
            lines_by_path[path] = get_file_lines(path)
        change = part_revision.change
        header = f'-- r{part_revision.number} {format_change_location(part_revision)} {change.operation.value}'
        if part_revision.release:
            header += f' ({format_release_label(part_revision.release)})'
        parts.append(header + '\n' + '\n'.join(lines_by_path[path][change.start_line - 1:change.end_line]))
    return '\n\n'.join(parts) + '\n'


# --- I/O -------------------------------------------------------------------
# reports, lists, the comparison, the command line


def count_objects_by_type(objects: Dict[ObjectKey, DbObject]) -> str:
    """'function: 2, table: 3', sorted by type"""
    counts = Counter(db_object.object_type.value for db_object in objects.values())
    return ', '.join(f'{key}: {value}' for key, value in sorted(counts.items()))


def join_revisions(revisions: List[ObjectRevision], format_revision: Callable[[ObjectRevision], str]) -> str:
    """The revisions of one report cell, '-' for none"""
    return '<br>'.join(format_revision(revision) for revision in revisions) or '-'


def map_object_to_report_record(db_object: DbObject) -> dict:
    last_change = db_object.effective_revision.change
    record = {
        'schema': db_object.schema,
        'object_name': db_object.object_name,
        'object_type': db_object.object_type.value,
    }
    if db_object.table_name:
        record['table_name'] = db_object.table_name
    record.update({
        'last_update_file': db_object.effective_revision.sql_file.file_name,
        'last_update_line': last_change.start_line,
        'last_update_end_line': last_change.end_line,
        'last_update_operation': last_change.operation.value,
        'last_update_source': db_object.effective_revision.sql_file.source.value,
        'total_updates': len(db_object.revisions),
        'all_updates': [],
    })
    for revision in db_object.revisions:
        update = {
            'file': revision.sql_file.file_name,
            'line': revision.change.start_line,
            'end_line': revision.change.end_line,
            'operation': revision.change.operation.value,
            'source': revision.sql_file.source.value,
        }
        if db_object.object_type in ROUTINE_TYPES:
            update['signature'] = format_signature(revision.change.signature)
        update['version'] = get_revision_version(revision)
        update['component'] = revision.release.component if revision.release else None
        name = get_revision_name(db_object, revision)
        if name:
            update['name'] = name
        if revision.change.rename_to is not None:
            update['renamed_to'] = format_identity(get_renamed_identity(revision.change))
        record['all_updates'].append(update)
    for key, links, is_predecessor in (('continues', get_links(db_object.predecessors, LinkKind.CONTINUES), True),
                                       ('replaces', get_links(db_object.predecessors, LinkKind.REPLACES), True),
                                       ('continued_by', get_links(db_object.successors, LinkKind.CONTINUES), False),
                                       ('replaced_by', get_links(db_object.successors, LinkKind.REPLACES), False)):
        if links:
            record[key] = [map_link_to_report_record(link, is_predecessor) for link in links]
    return record


def format_link_object(link: ObjectLink, is_predecessor: bool) -> str:
    if not is_predecessor:
        return link.target.display_name
    if link.kind is LinkKind.CONTINUES:
        return format_identity(get_object_identity(link.source, link.source_signature))
    return link.source.display_name


def map_link_to_report_record(link: ObjectLink, is_predecessor: bool) -> dict:
    revision = link.revision
    return {'object': format_link_object(link, is_predecessor), 'cause': link.cause.value,
            'file': revision.sql_file.file_name, 'line': revision.change.start_line,
            'version': get_revision_version(link.revision)}


def generate_json(objects: Dict[ObjectKey, DbObject]) -> str:
    return json.dumps([map_object_to_report_record(db_object) for db_object in get_sorted_objects(objects)], indent=2)


def generate_csv(objects: Dict[ObjectKey, DbObject]) -> str:
    output = io.StringIO()
    writer = csv.writer(output, lineterminator='\n')
    writer.writerow(['Schema', 'ObjectName', 'ObjectType', 'LastUpdateFile', 'LastUpdateLine', 'TotalUpdates',
                     'LastUpdateSource', 'AllUpdates'])
    for db_object in get_sorted_objects(objects):
        all_updates = '; '.join(f'{format_revision_reference(revision)}({revision.sql_file.source.value})'
                                for revision in db_object.revisions)
        effective_revision = db_object.effective_revision
        last_source = 'Ad-hoc' if effective_revision.sql_file.source is Source.ADHOC else 'Migration'
        writer.writerow([db_object.schema, db_object.object_name, db_object.object_type.value,
                         effective_revision.sql_file.file_name, effective_revision.change.start_line,
                         len(db_object.revisions), last_source, all_updates])
    return output.getvalue()


def format_markdown_revision(revision: ObjectRevision) -> str:
    return escape_markdown(f'{revision.sql_file.file_name}:{revision.change.start_line}')


def generate_markdown(objects: Dict[ObjectKey, DbObject]) -> str:
    lines = [
        '# Database Objects Tracking\n',
        '| Schema | Object Name | Type | Last File | Line | Updates | Migration Updates | Ad-hoc Updates |',
        '|--------|-------------|------|-----------|------|---------|------------------|----------------|',
    ]
    for db_object in get_sorted_objects(objects):
        migration_revisions, adhoc_revisions = split_revisions_by_source(db_object)
        migration_text = join_revisions(migration_revisions, format_markdown_revision)
        adhoc_text = join_revisions(adhoc_revisions, format_markdown_revision)
        lines.append(
            f'| {escape_markdown(db_object.schema)} | {escape_markdown(db_object.object_name)} | '
            f'{db_object.object_type.value} | {escape_markdown(db_object.effective_revision.sql_file.file_name)} | '
            f'{db_object.effective_revision.change.start_line} | {len(db_object.revisions)} | '
            f'{migration_text} | {adhoc_text} |')

    count_by_schema = Counter(db_object.schema for db_object in objects.values())
    adhoc_update_count = sum(1 for db_object in objects.values()
                             for revision in split_revisions_by_source(db_object)[1] if revision.origin is None)
    update_count = sum(1 for db_object in objects.values() for revision in db_object.revisions if revision.origin is None)
    lines += [
        '\n## Summary',
        f'- **Total Objects**: {len(objects)}',
        f"- **By Type**: {count_objects_by_type(objects)}",
        f"- **By Schema**: {', '.join(f'{key}: {value}' for key, value in sorted(count_by_schema.items()))}",
    ]
    if adhoc_update_count:
        lines.append(f'- **Updates**: {update_count - adhoc_update_count} migration, {adhoc_update_count} ad-hoc')
    return '\n'.join(lines)


def map_object_to_dashboard_row(db_object: DbObject) -> dict:
    migration_revisions, adhoc_revisions = split_revisions_by_source(db_object)
    return {
        'schema': db_object.schema,
        'object_name': db_object.object_name,
        'object_type': db_object.object_type.value,
        'last_file': db_object.effective_revision.sql_file.file_name,
        'last_line': db_object.effective_revision.change.start_line,
        'last_operation': db_object.effective_revision.change.operation.value,
        'update_count': len(db_object.revisions),
        'migration_updates': join_revisions(migration_revisions, format_revision_reference),
        'adhoc_updates': join_revisions(adhoc_revisions, format_revision_reference),
    }


def generate_html(objects: Dict[ObjectKey, DbObject], template: Optional[str]) -> str:
    rows = [map_object_to_dashboard_row(db_object) for db_object in get_sorted_objects(objects)]
    has_adhoc_updates = any(row['adhoc_updates'] != '-' for row in rows)
    if template:
        data_script = (f'function loadData() {{\n            tableData = {json.dumps(rows, indent=12)};\n'
                       f'            filteredData = [...tableData];\n'
                       f'            hasAdhocUpdates = {str(has_adhoc_updates).lower()};\n        }}')
        pattern = r'function loadData\(\) \{[^}]*// For now, using empty array[^}]*\}'
        output, replaced = re.subn(pattern, lambda _: data_script, template)
        if replaced:
            return output
        print('Warning: loadData() not found in the template, using the plain HTML table', file=sys.stderr)

    columns = ['schema', 'object_name', 'object_type', 'last_file', 'last_line', 'update_count',
               'migration_updates', 'adhoc_updates']
    headers = ['Schema', 'Object Name', 'Type', 'Last File', 'Line', 'Updates', 'Migration Updates', 'Ad-hoc Updates']
    lines = ['<!DOCTYPE html>', '<html lang="en">', '<head>', '<meta charset="UTF-8">',
             '<title>Database Objects Tracking</title>',
             '<style>body { font-family: Arial, sans-serif; margin: 20px; } '
             'table { border-collapse: collapse; width: 100%; } '
             'th, td { padding: 8px; text-align: left; border: 1px solid #ddd; vertical-align: top; } '
             'th { background-color: #4CAF50; color: white; } tr:nth-child(even) { background-color: #f2f2f2; }</style>',
             '</head>', '<body>', '<h1>Database Objects Tracking</h1>', '<table>',
             '<thead><tr>' + ''.join(f'<th>{header}</th>' for header in headers) + '</tr></thead>', '<tbody>']
    for row in rows:
        cells = (html.escape(str(row[column])).replace('&lt;br&gt;', '<br>') for column in columns)
        lines.append('<tr>' + ''.join(f'<td>{cell}</td>' for cell in cells) + '</tr>')
    lines += ['</tbody>', '</table>', '</body>', '</html>']
    return '\n'.join(lines)


def generate_revision_list(db_object: DbObject, has_components: bool) -> str:
    lines = [f'{db_object.display_name} ({db_object.object_type.value}), {format_count(len(db_object.revisions), "revision")}:']
    labels = {revision: format_release_label(revision.release, has_components) if revision.release else ''
              for revision in db_object.revisions}
    label_width = max(len(label) for label in labels.values())
    for link in db_object.predecessors:
        lines.append(f'  {link.kind.value} {format_link_object(link, True)} '
                     f'({format_link_location(link, has_components)})')
    for revision in db_object.revisions:
        change = revision.change
        marker = '*' if revision is db_object.effective_revision and not db_object.moved else ' '
        line = f' {marker}{revision.number:>3}  '
        if label_width:
            line += f'{labels[revision]:<{label_width}}  '
        line += f'{change.operation.value:<17} {format_change_location(revision)}'
        if revision.sql_file.source is Source.ADHOC:
            line += '  (ad-hoc)'
        if db_object.object_type in ROUTINE_TYPES:
            line += format_overload(change.signature)
        name = get_revision_name(db_object, revision)
        if name:
            line += f'  as {name}'
        if change.rename_to is not None:
            new_name = change.rename_to
            line += f'  -> {format_object_name(change.object_type, new_name.schema, new_name.object_name, new_name.table_name)}'
        lines.append(line)
    lines.append('  * = definition in effect')
    for link in db_object.successors:
        verb = 'continued as' if link.kind is LinkKind.CONTINUES else 'replaced by'
        lines.append(f'  {verb} {format_link_object(link, False)} ({format_link_location(link, has_components)})')
    return '\n'.join(lines)


def format_link_location(link: ObjectLink, has_components: bool) -> str:
    revision = link.revision
    parts = [] if link.cause is LinkCause.DIRECTIVE else [link.cause.value]
    if revision.release:
        parts.append(format_release_label(revision.release, has_components))
    parts.append(f'{revision.sql_file.file_name}:{revision.change.start_line}')
    return ', '.join(parts)


def format_release_range(release: Release) -> str:
    start = format_location(release.start_file, release.start_line)
    if release.end_file is None:
        return f'{start} .. (no stop)'
    if release.end_file is release.start_file:
        end = f'{release.end_line}'
        start += '-'
    else:
        end = format_location(release.end_file, release.end_line)
        start += ' .. '
    return start + end + ('' if release.stopped else ' (ended by the next start, no stop)')


def generate_release_list(catalog: ObjectCatalog) -> str:
    if not catalog.releases:
        return f'No versions: the migrations have no {START_VERSION_FUNCTION} calls.'
    revisions_by_release = get_revisions_by_release(catalog)
    labels = [format_release_label(release, catalog.has_components) for release in catalog.releases]
    label_width = max(len(label) for label in labels)
    lines = []
    for label, release in zip(labels, catalog.releases):
        count = len(revisions_by_release.get(release, []))
        line = f'  {label:<{label_width}}  {format_count(count, "change"):<12} {format_release_range(release)}'
        if release.title:
            line += f'  "{get_release_headline(release)}"'
        lines.append(line)
    return f'{format_count(len(catalog.releases), "version")}:\n' + '\n'.join(lines)


def generate_change_list(catalog: ObjectCatalog, point: str) -> str:
    """The object changes of one version (vX) or one migration number (@NNN)."""
    if is_release_point(point):
        release = get_release(catalog.releases, point)
        changes = get_revisions_by_release(catalog).get(release, [])
        title = format_release_label(release) + (f' "{get_release_headline(release)}"' if release.title else '')
        lines = [title, f'  {format_release_range(release)}']
    elif point.startswith('@'):
        migration_number = parse_migration_point(point)
        changes = sorted(((db_object, revision) for db_object in catalog.objects.values()
                          for revision in db_object.revisions
                          if revision.sql_file.migration_number == migration_number and revision.origin is None),
                         key=lambda item: item[1].position)
        lines = [f'Migration {point[1:]}']
    else:
        raise ExtractError(f'Invalid point {point} for --changes: use vX or @NNN')
    object_count = len({db_object for db_object, _ in changes})
    lines.append(f'  {format_count(len(changes), "change")} to {format_count(object_count, "object")}:')
    for db_object, revision in changes:
        change = revision.change
        line = (f'    {change.operation.value:<17} {db_object.object_type.value:<17} {db_object.display_name}  '
                f'r{revision.number}  {format_change_location(revision)}')
        if db_object.object_type in ROUTINE_TYPES:
            line += format_overload(change.signature)
        lines.append(line)
    return '\n'.join(lines)


def compare_revisions(db_object: DbObject, from_revision: ObjectRevision, to_revision: ObjectRevision,
                     diff_tool: Optional[str]) -> None:
    left_title = format_revision_title(db_object, from_revision)
    if from_revision is to_revision:
        print(f'No change: both points are {left_title}', file=sys.stderr)
        return
    right_title = format_revision_title(db_object, to_revision)
    left_text = build_revision_text(db_object, from_revision)
    right_text = build_revision_text(db_object, to_revision)
    if not diff_tool:
        sys.stdout.writelines(difflib.unified_diff(
            left_text.splitlines(keepends=True), right_text.splitlines(keepends=True), left_title, right_title))
        return
    directory = get_diff_directory()
    left_path = directory / format_safe_file_name(f'{left_title}.sql')
    right_path = directory / format_safe_file_name(f'{right_title}.sql')
    save_text(str(left_path), left_text)
    save_text(str(right_path), right_text)
    print(f'Comparing {left_title}  ->  {right_title}', file=sys.stderr)
    run_diff_tool(diff_tool, {'left': str(left_path), 'right': str(right_path),
                              'left_title': left_title, 'right_title': right_title})


def print_warnings(catalog: ObjectCatalog, in_full: bool) -> None:
    if in_full:
        for warning in catalog.warnings:
            print(f'Warning: {warning}', file=sys.stderr)
    elif catalog.warnings:
        print(f'{format_count(len(catalog.warnings), "warning")} about renames and directives '
              '(the report lists them)', file=sys.stderr)


def print_message(text: str) -> None:
    print(text, file=sys.stderr)


def parse_arguments(argv: Optional[List[str]]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description='Index database objects in debee migration files; list, show and compare their revisions.',
        epilog='Points: N (revision, 1-based), -N (from the end), @NNN (as of migration NNN), vX or vX:component '
               f'(as of the end of version X). --diff opens {DIFF_TOOL_VARIABLE} (placeholders {{left}} {{right}} '
               '{left_title} {right_title}) or prints a unified diff.')
    commands = parser.add_mutually_exclusive_group()
    commands.add_argument('--list', metavar='OBJECT', help='list the revisions of an object')
    commands.add_argument('--show', metavar='OBJECT', help='print the SQL of an object at one point (--at, default -1)')
    commands.add_argument('--diff', metavar='OBJECT', help='compare an object at two points (--from, --to)')
    commands.add_argument('--versions', action='store_true', help='list the versions (start_version_update calls)')
    commands.add_argument('--changes', metavar='POINT', help='list the object changes of a version (vX) or migration (@NNN)')
    parser.add_argument('--format', choices=['json', 'csv', 'markdown', 'html'], default='json',
                        help='report format (default: json)')
    parser.add_argument('--output', help='report file (default: stdout)')
    parser.add_argument('--type', choices=[object_type.value for object_type in ObjectType],
                        help='object type, when a name is ambiguous')
    parser.add_argument('--at', metavar='POINT', default='-1', help='point for --show (default: -1 = latest revision)')
    parser.add_argument('--from', metavar='POINT', dest='from_point',
                        help='older point for --diff (default: the definition before --to in its line)')
    parser.add_argument('--to', metavar='POINT', dest='to_point', help='newer point for --diff (default: -1 = latest revision)')
    parser.add_argument('--tool', help=f'diff tool command (overrides {DIFF_TOOL_VARIABLE})')
    parser.add_argument('--no-cache', action='store_true', help=f'parse every file, ignore {CACHE_DIRECTORY / CACHE_FILE_NAME}')
    return parser.parse_args(argv)


def configure_output() -> None:
    """Redirected output is UTF-8 like the SQL files, not the Windows ANSI code page."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, 'reconfigure') and not stream.isatty():
            stream.reconfigure(encoding='utf-8')


def main(argv: Optional[List[str]] = None) -> int:
    configure_output()
    arguments = parse_arguments(argv)
    try:
        catalog = get_project_catalog(not arguments.no_cache, print_message)
        objects = catalog.objects
        is_report = not (arguments.versions or arguments.changes or arguments.list or arguments.show or arguments.diff)
        print_warnings(catalog, in_full=is_report)

        if arguments.versions:
            print(generate_release_list(catalog))
            return 0
        if arguments.changes:
            print(generate_change_list(catalog, arguments.changes))
            return 0
        if arguments.list or arguments.show or arguments.diff:
            db_object = get_object(objects, arguments.list or arguments.show or arguments.diff, arguments.type)
            if arguments.list:
                print(generate_revision_list(db_object, catalog.has_components))
            elif arguments.show:
                revision = get_revision_at(db_object, arguments.at, catalog.releases, print_message)
                print(f'-- {format_revision_title(db_object, revision)}', file=sys.stderr)
                sys.stdout.write(build_revision_text(db_object, revision))
            else:
                from_revision, to_revision = get_diff_revisions(db_object, arguments.from_point, arguments.to_point,
                                                                catalog.releases, print_message)
                compare_revisions(db_object, from_revision, to_revision, arguments.tool or get_setting(DIFF_TOOL_VARIABLE))
            return 0

        summary = count_objects_by_type(objects)
        print(f'Found {len(objects)} database objects' + (f' ({summary})' if summary else ''), file=sys.stderr)

        if arguments.format == 'json':
            report = generate_json(objects)
        elif arguments.format == 'csv':
            report = generate_csv(objects)
        elif arguments.format == 'markdown':
            report = generate_markdown(objects)
        else:
            report = generate_html(objects, get_template())

        if arguments.output:
            save_text(arguments.output, report)
            print(f'Output saved to: {arguments.output}', file=sys.stderr)
        else:
            sys.stdout.write(report if report.endswith('\n') else report + '\n')
        return 0
    except ExtractError as error:
        print(f'Error: {error}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
