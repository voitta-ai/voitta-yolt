#!/usr/bin/env python3
"""YOLT argv-level rule classifier.

Given a list of argv tokens for a single simple command, classify the call
as safe / unsafe / unknown by consulting `rules/shell.json`. This module is
language-agnostic w.r.t. Bash quoting and decomposition; it expects the
caller (the grammar-driven walker in `grammar_classifier.py`) to have
already produced argv from the AST.

The rule schema lives in `rules/shell.json`. Major shapes:

  - `commands`: dict of cmd_name -> spec. Spec defaults: "safe", "unsafe",
    "ask", "subcommand", "delegate_to_argument", "aws_cli", "gcloud_cli",
    "az_cli". Subcommand specs carry safe / unsafe lists and patterns.
  - `interpreters`: dict of cmd_name -> spec for `python3 -c`, `bash -c`,
    `python3 file.py`. Inline-flag scripts get delegated to a Python AST
    analyzer; bash inline scripts re-enter via the grammar walker (the
    grammar walker passes itself in as the bash analyzer).
  - `shell_builtins_safe`: list of always-safe builtins.

Settings I/O (`load_shell_rules`, `load_allow_patterns`, `match_allow_patterns`)
also lives here for symmetry.
"""

import contextvars
import json
import os
import re
from fnmatch import fnmatch
from pathlib import Path


DECISION_SAFE = "safe"
DECISION_UNSAFE = "unsafe"
DECISION_UNKNOWN = "unknown"
# Refused outright rather than asked about. Only the git policy layer
# produces this, and only by upgrading a decision that was already
# `unsafe` -- nothing can go straight from safe or unknown to deny.
DECISION_DENY = "deny"
# Not judged at all: the line has a shape the grammar is known to parse
# differently from bash (a redirected `&&`/`||` list as a pipeline stage),
# so any verdict read off the tree could be wrong.
# The reason names a form that parses reliably. It means "rewrite this",
# not "this mutates". Only a `deny` found on the same line outranks it.
DECISION_REJECT = "reject"

# A command name that bash computes before it runs anything: an expansion
# (`$X`, `${X}`, `$"..."`), a backtick substitution, or a glob (`r?`, `r*`,
# `[r]m`). A lone `[` is the test command.
_NONLITERAL_NAME_RE = re.compile(r"[$`*?]|\[.+\]")


def _last_component(word):
    """`word` after its last `/` that is outside a `${...}`."""
    depth, start = 0, 0
    for i, ch in enumerate(word):
        if ch == "{" and i and word[i - 1] == "$":
            depth += 1
        elif ch == "}" and depth:
            depth -= 1
        elif ch == "/" and not depth:
            start = i + 1
    return word[start:]

SUBSTITUTION_PLACEHOLDER = "__YOLT_SUB__"

# The directories a relative write target may be relative to, set by the
# grammar walker as it follows `cd`: a tuple of absolute paths, CWD_UNRESOLVED
# once a `cd` it cannot resolve has run, or None when nothing is known (a
# relative target is then matched as written).
CWD_UNRESOLVED = "unresolved"
WRITE_CWDS = contextvars.ContextVar("yolt_write_cwds", default=None)

# Words of the command being classified that hold an expansion outside
# quotes, as the grammar walker reads them. Bash splits such a value into
# fields, so in `$X/bin/y` the first word of `$X` can be the program and
# `/bin/y` an argument. A quoted expansion (`"$X"/bin/y`) stays one word.
SPLIT_WORDS = contextvars.ContextVar("yolt_split_words", default=frozenset())

# Reason marker for an inline `python3 -c` script the static analyzer could
# not parse. A parse bail is not evidence of a destructive call, so
# format_unsafe_reason() (yolt_analyzer) keys on this prefix to render a
# dedicated message instead of the standard "mutating command" envelope.
# Only the `-c` path uses it; `python3 file.py` parse errors keep the
# SyntaxError reason because there the broken file is the real problem.
# See issue #37.
UNANALYZABLE_INLINE_PYTHON_PREFIX = (
    "could not statically analyze inline python3 -c script"
)

ASSIGNMENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_COMMAND_OPTS_RE = re.compile(r"^-[pvV]+$")
BASH_PATTERN_RE = re.compile(r"^Bash\((.*)\)$")


# --- SQL safety detection (used by sql_cli default) ---
#
# Conservative scan: strip string literals and comments, then look for
# mutating keywords anywhere. If none, classify by the first remaining
# keyword. This treats `EXPLAIN DELETE FROM t` as unsafe (the DELETE
# keyword is still present even though it would not execute); we accept
# that false-positive to keep the rule simple.
#
# Keyword-only scanning misses side-effecting *functions* called from
# inside an otherwise read-looking statement (`SELECT pg_terminate_backend(...)`,
# `SELECT LOAD_FILE('/etc/passwd')`, `SELECT load_extension('evil.so')`).
# After the keyword pass we therefore scan `IDENT(` function calls against
# per-dialect deny lists, plus MySQL `INTO OUTFILE/DUMPFILE` file-write
# tokens. Dialect is taken from the CLI name (psql->postgres, mysql/mariadb
# ->mysql, sqlite3->sqlite, duckdb->duckdb). See issue #26.

SQL_MUTATING_KEYWORDS = frozenset({
    "INSERT", "UPDATE", "DELETE", "DROP", "CREATE", "ALTER",
    "TRUNCATE", "REPLACE", "MERGE", "GRANT", "REVOKE",
    "VACUUM", "REINDEX", "ATTACH", "DETACH",
    "COMMIT", "ROLLBACK", "BEGIN", "SAVEPOINT", "RELEASE",
    "CALL", "EXEC", "EXECUTE", "DO",
    "COPY", "LOAD", "IMPORT",
    "LOCK", "UNLOCK",
    "SET", "RESET",
})

SQL_SAFE_FIRST_KEYWORDS = frozenset({
    "SELECT", "WITH", "EXPLAIN", "SHOW", "DESCRIBE", "DESC",
    "VALUES", "TABLE",
})

# Strip comments and string/identifier literals before keyword scanning.
# Order in the regex matters — line comments are matched before block
# comments to keep nested `/*` inside `-- ...` from leaking through.
_SQL_STRIP_RE = re.compile(
    r"""
    --[^\n]*               # -- line comment
    | /\*.*?\*/            # /* block comment */
    | '(?:[^']|'')*'       # 'single' quoted string ('' is escape)
    | \"(?:[^\"]|\"\")*\"  # "double" quoted ident/string
    | `[^`]*`              # `backtick` ident (MySQL)
    | \$(\w*)\$.*?\$\1\$   # $$...$$ / $tag$...$tag$ dollar-quoted string (Postgres)
    """,
    re.DOTALL | re.VERBOSE,
)

_SQL_WORD_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\b")

# sqlite3 has a separate "dot-command" namespace (.tables, .schema, ...)
# that runs inside the CLI but isn't SQL. Most read state; a few load
# or write files.
SQLITE_DOT_SAFE = frozenset({
    ".tables", ".schema", ".databases", ".indexes", ".indices",
    ".show", ".help", ".headers", ".mode", ".width", ".print",
    ".timer", ".eqp", ".changes", ".dbinfo", ".dbconfig",
    ".fullschema", ".scanstats", ".limit", ".nullvalue",
    ".separator", ".prompt", ".excel", ".version", ".lint",
    ".stats", ".explain", ".binary", ".filectrl",
})
SQLITE_DOT_UNSAFE = frozenset({
    ".import", ".load", ".save", ".backup", ".restore",
    ".system", ".shell", ".read", ".cd", ".open", ".dump",
    ".archive", ".clone", ".log", ".recover",
})

# SQL dialect per CLI name. mysql and mariadb share a dialect.
SQL_DIALECT_BY_CLI = {
    "psql": "postgres",
    "mysql": "mysql",
    "mariadb": "mysql",
    "sqlite3": "sqlite",
    "duckdb": "duckdb",
}

# Side-effecting functions that can be called from inside a SELECT and so
# slip past the keyword + safe-first-keyword check. Names are lowercase for
# case-insensitive matching. See issue #26 for the source enumeration.
SQL_SIDE_EFFECT_FUNCTIONS = {
    "postgres": frozenset({
        "pg_terminate_backend", "pg_cancel_backend", "pg_promote",
        "pg_reload_conf", "pg_rotate_logfile",
        "nextval", "setval",
        "lo_unlink", "lo_export", "lo_import",
        "pg_read_file", "pg_read_binary_file", "pg_ls_dir",
        "dblink_exec", "pg_logical_emit_message",
        "pg_advisory_lock", "pg_advisory_xact_lock",
        "pg_sleep", "pg_sleep_for", "pg_sleep_until",
        "set_config",
    }),
    "mysql": frozenset({
        "load_file", "get_lock", "sleep", "benchmark",
    }),
    "sqlite": frozenset({
        "load_extension", "randomblob",
    }),
    "duckdb": frozenset(),
}

# MySQL `SELECT ... INTO OUTFILE/DUMPFILE '...'` writes a file with no
# function call and no mutating keyword. Require the `INTO` context so a
# plain read of a column/table named `outfile`/`dumpfile` is not flagged.
_MYSQL_INTO_OUTFILE_RE = re.compile(r"\bINTO\s+(?:OUTFILE|DUMPFILE)\b")

# Postgres `pg_*` system functions are a mostly-side-effecting set, so any
# pg_-prefixed call is denied unless it is a known read-only one (exact name
# or a read-only prefix such as `pg_get_*`). See issue #26.
PG_READONLY_FUNCTIONS = frozenset({
    "pg_database_size", "pg_relation_size", "pg_total_relation_size",
    "pg_typeof", "pg_size_pretty",
})
PG_READONLY_PREFIXES = ("pg_get_",)

# Function-call identifier immediately followed by `(` (optional whitespace).
_SQL_FUNC_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s*\(")


def _classify_sql_functions(cmd_name, dialect, stripped):
    """Scan stripped+uppercased SQL for side-effecting function calls.
    Returns a (decision, reason) tuple when a denied function is found,
    else None. `stripped` has had comments/literals removed already."""
    if dialect is None:
        return None
    deny = SQL_SIDE_EFFECT_FUNCTIONS.get(dialect, frozenset())
    for m in _SQL_FUNC_RE.finditer(stripped):
        ident = m.group(1).lower()
        if ident in deny:
            retval = (DECISION_UNSAFE,
                      "{}: side-effecting function {}()".format(cmd_name, ident))
            return retval
        if dialect == "postgres" and ident.startswith("pg_"):
            if ident in PG_READONLY_FUNCTIONS:
                continue
            if any(ident.startswith(p) for p in PG_READONLY_PREFIXES):
                continue
            retval = (DECISION_UNSAFE,
                      "{}: postgres system function {}() not read-only "
                      "allowlisted".format(cmd_name, ident))
            return retval
    return None


def classify_sql_text(cmd_name, sql, dialect=None):
    """Return (decision, reason) for a single SQL string passed to a
    SQL CLI. Handles sqlite3 dot-commands too — they're not SQL but they
    arrive through the same channel (positional / -cmd / -e).

    `dialect` overrides the CLI→dialect lookup. SQL CLIs leave it None and
    the dialect is derived from `cmd_name`; payload scanning of cloud-API
    flags (see `classify_aws`) passes it explicitly because the synthetic
    `cmd_name` (e.g. "aws athena start-query-execution") is not a known
    SQL CLI."""
    sql = sql.strip()
    if not sql:
        retval = (DECISION_SAFE, "{}: empty SQL".format(cmd_name))
        return retval

    if cmd_name == "sqlite3" and sql.startswith("."):
        first_line = sql.split("\n", 1)[0].strip()
        dot_tokens = first_line.split()
        dot = dot_tokens[0] if dot_tokens else ""
        if dot in SQLITE_DOT_SAFE:
            retval = (DECISION_SAFE,
                      "sqlite3 dot-cmd {}: read-only".format(dot))
            return retval
        if dot in SQLITE_DOT_UNSAFE:
            retval = (DECISION_UNSAFE,
                      "sqlite3 dot-cmd {}: mutating".format(dot))
            return retval
        retval = (DECISION_UNKNOWN,
                  "sqlite3 dot-cmd {}: no rule".format(dot))
        return retval

    stripped = _SQL_STRIP_RE.sub(" ", sql).upper()
    if dialect is None:
        dialect = SQL_DIALECT_BY_CLI.get(cmd_name)

    first_word = None
    for m in _SQL_WORD_RE.finditer(stripped):
        word = m.group(1)
        if first_word is None:
            first_word = word
        if word in SQL_MUTATING_KEYWORDS:
            retval = (DECISION_UNSAFE,
                      "{}: SQL contains mutating keyword {}".format(cmd_name, word))
            return retval

    if dialect == "mysql" and _MYSQL_INTO_OUTFILE_RE.search(stripped):
        retval = (DECISION_UNSAFE,
                  "{}: SQL writes file via INTO OUTFILE/DUMPFILE".format(cmd_name))
        return retval

    func_decision = _classify_sql_functions(cmd_name, dialect, stripped)
    if func_decision is not None:
        return func_decision

    if first_word == "PRAGMA":
        if "=" in stripped:
            retval = (DECISION_UNSAFE,
                      "{}: PRAGMA assignment".format(cmd_name))
            return retval
        retval = (DECISION_SAFE, "{}: PRAGMA read".format(cmd_name))
        return retval

    if first_word in SQL_SAFE_FIRST_KEYWORDS:
        retval = (DECISION_SAFE,
                  "{}: read-only SQL ({})".format(cmd_name, first_word))
        return retval

    if first_word is None:
        retval = (DECISION_SAFE, "{}: no SQL keywords".format(cmd_name))
        return retval

    retval = (DECISION_UNKNOWN,
              "{}: unclassified SQL ({})".format(cmd_name, first_word))
    return retval


def parse_sql_cli_argv(cmd_args, spec):
    """Walk argv for a SQL CLI, returning (sql_strings, sql_from_file).
    `spec` carries: sql_flags (list), valueless_flags (list),
    sql_file_flags (list), sql_positional_index (int or None)."""
    sql_flags = set(spec.get("sql_flags", []))
    sql_file_flags = set(spec.get("sql_file_flags", []))
    valueless = set(spec.get("valueless_flags", []))
    sql_positional_index = spec.get("sql_positional_index")

    sqls = []
    positionals = []
    file_input = False

    i = 0
    while i < len(cmd_args):
        tok = cmd_args[i]

        if tok.startswith("--") and "=" in tok:
            flag, _, value = tok.partition("=")
            if flag in sql_flags:
                sqls.append(value)
            elif flag in sql_file_flags:
                file_input = True
            i += 1
            continue

        if tok in sql_flags:
            if i + 1 < len(cmd_args):
                sqls.append(cmd_args[i + 1])
                i += 2
                continue
            i += 1
            continue

        if tok in sql_file_flags:
            file_input = True
            if i + 1 < len(cmd_args) and not cmd_args[i + 1].startswith("-"):
                i += 2
                continue
            i += 1
            continue

        if tok in valueless:
            i += 1
            continue

        if tok.startswith("-") and len(tok) > 1:
            if i + 1 < len(cmd_args) and not cmd_args[i + 1].startswith("-"):
                i += 2
                continue
            i += 1
            continue

        positionals.append(tok)
        i += 1

    if (
        sql_positional_index is not None
        and sql_positional_index < len(positionals)
    ):
        sqls.append(positionals[sql_positional_index])

    retval = (sqls, file_input)
    return retval


def load_shell_rules(rules_dir, user_overrides_path=None, validate=True):
    """Load shell rules from rules_dir/shell.json plus optional overrides.
    Overrides merge per top-level key, one level deep.

    By default the merged result is schema-checked via `validate_shell_rules`
    and a `ShellRulesValidationError` is raised on drift, so malformed rule
    data (including user overrides under `~/.claude/yolt/shell.json`) fails
    at load time rather than degrading silently to `unknown` at classify
    time. Pass `validate=False` to skip — useful for tests that construct
    intentionally-malformed rule fixtures."""
    rules = {}

    default_path = Path(rules_dir) / "shell.json"
    if default_path.exists():
        with open(default_path, "r") as f:
            rules = json.load(f)

    if user_overrides_path and Path(user_overrides_path).exists():
        with open(user_overrides_path, "r") as f:
            overrides = json.load(f)
        merge_shell_overrides(rules, overrides)

    if validate:
        errors = validate_shell_rules(rules)
        if errors:
            raise ShellRulesValidationError(default_path, user_overrides_path, errors)

    return rules


def merge_shell_overrides(rules, overrides):
    """Merge a user-override dict into loaded shell rules, one level deep per
    top-level key — the exact semantics `load_shell_rules` applies to
    `~/.claude/yolt/shell.json`. A dict value is shallow-`update`d into the
    existing top-level dict (so a `commands` override adds or replaces
    individual command specs); any other value replaces wholesale (so an
    override of `safe_write_targets` replaces the whole list rather than
    extending it). Mutates and returns `rules`.

    Extracted so a caller validating a candidate override runs the same
    merge the hook performs, with no second copy of the merge rule to
    drift from this one (issue #45). The reviewer that originally needed
    it is gone (#100); the operator's own `~/.claude/yolt/` overrides
    still go through here."""
    for key, value in overrides.items():
        if key in rules and isinstance(rules[key], dict) and isinstance(value, dict):
            rules[key].update(value)
        else:
            rules[key] = value
    return rules


class ShellRulesValidationError(ValueError):
    """Raised when shell rule data references keys or defaults the
    classifier does not implement. Carries the source paths and the full
    list of error strings so callers can log them verbatim."""

    def __init__(self, default_path, user_overrides_path, errors):
        self.default_path = default_path
        self.user_overrides_path = user_overrides_path
        self.errors = list(errors)
        message = "shell rules failed validation ({} error(s)): {}".format(
            len(self.errors), "; ".join(self.errors),
        )
        super().__init__(message)


def load_allow_patterns(settings_paths):
    """Read Claude Code settings.json files and return the list of inner
    Bash() allow patterns (the part between the parentheses)."""
    patterns = []
    seen = set()
    for path in settings_paths:
        if not path:
            continue
        p = Path(path)
        if not p.exists():
            continue
        try:
            with open(p, "r") as f:
                data = json.load(f)
        except (OSError, ValueError):
            continue
        permissions = data.get("permissions") or {}
        allow = permissions.get("allow") or []
        if not isinstance(allow, list):
            continue
        for entry in allow:
            if not isinstance(entry, str):
                continue
            m = BASH_PATTERN_RE.match(entry.strip())
            if not m:
                continue
            inner = m.group(1).strip()
            if not inner or inner in seen:
                continue
            seen.add(inner)
            patterns.append(inner)
    return patterns


def match_allow_patterns(command, patterns):
    """Return the matching pattern if `command` matches any allow pattern,
    else None. Matching is fnmatch against the unwrapped inner pattern."""
    if not patterns:
        return None
    cmd = command.strip()
    for pat in patterns:
        if fnmatch(cmd, pat):
            return pat
    return None


def aggregate_decisions(decisions):
    """Combine (decision, reason) results.

    Precedence: deny > reject > unsafe > unknown > safe. `deny` outranks
    everything because one refused segment condemns the whole command line
    -- there is no way to run `A && B` with B refused. `reject` outranks the
    rest because a line holding a shape the grammar misparses has no
    reliable verdict for anything else on it.
    """
    if not decisions:
        return (DECISION_SAFE, "nothing to classify")

    # De-duplicated, order preserved. A statement can contribute the same
    # reason more than once -- `echo a > $X; echo b > $Y` produced
    # "writes to a file via redirection; writes to a file via redirection" --
    # and repeating it tells the reader nothing the first one did not.
    def _reasons(level):
        seen = {}
        for decision, reason in decisions:
            if decision == level and reason not in seen:
                seen[reason] = None
        retval = list(seen)
        return retval

    deny_reasons = _reasons(DECISION_DENY)
    if deny_reasons:
        return (DECISION_DENY, "; ".join(deny_reasons))

    reject_reasons = _reasons(DECISION_REJECT)
    if reject_reasons:
        return (DECISION_REJECT, "; ".join(reject_reasons))

    unsafe_reasons = _reasons(DECISION_UNSAFE)
    unknown_reasons = _reasons(DECISION_UNKNOWN)
    safe_reasons = _reasons(DECISION_SAFE)

    if unsafe_reasons:
        return (DECISION_UNSAFE, "; ".join(unsafe_reasons))
    if unknown_reasons:
        return (DECISION_UNKNOWN, "; ".join(unknown_reasons))
    return (DECISION_SAFE, "; ".join(safe_reasons) if safe_reasons else "no commands")


def _expand_home(path):
    """Resolve a write target to one canonical spelling before matching.

    A deny list matched with fnmatch is only as good as the spelling handed
    to it. Three spellings of one file used to reach two different verdicts:

        ~/.claude/settings.json       -> unsafe
        $HOME/.claude/settings.json   -> safe      (#128)
        ~/.claude//settings.json      -> safe      (#128)

    The shell expands $HOME before the command runs, but the classifier never
    sees that -- tree-sitter hands it the literal token. So the expansion has
    to happen here, or the deny list is one keystroke from optional.

    normpath collapses duplicate slashes and resolves `..`, which closes the
    third spelling and makes `~/.claude/skills/../../.bashrc` land on the
    `~/.bashrc` entry rather than escaping both.
    """
    home = os.environ.get("HOME")
    if home:
        for prefix in ("~/", "$HOME/", "${HOME}/"):
            if path.startswith(prefix):
                path = home + "/" + path[len(prefix):]
                break
    tmpdir = os.environ.get("TMPDIR")
    if tmpdir:
        for prefix in ("$TMPDIR/", "${TMPDIR}/"):
            if path.startswith(prefix):
                path = tmpdir.rstrip("/") + "/" + path[len(prefix):]
                break
    # A trailing slash distinguishes a directory target from a file, and
    # `~/.claude/skills/` should still match `~/.claude/skills/*`.
    trailing = "/" if path.endswith("/") and len(path) > 1 else ""
    # POSIX normpath keeps a leading `//`, but Linux and macOS both read it
    # as `/`, and `HOME=/` makes `~/etc/hosts` spell it that way.
    retval = re.sub(r"^/{2,}", "/", os.path.normpath(path)) + trailing
    return retval


_BRACE_RE = re.compile(r"\{([^{}]*,[^{}]*)\}")
# `{a..z}` / `{1..9}`: matched as a wildcard rather than enumerated.
_BRACE_SEQ_RE = re.compile(r"\{[^{},]*\.\.[^{},]*\}")
_GLOB_CHARS = frozenset("*?[")
_MAX_SPELLINGS = 64


def _target_spellings(target):
    """The paths a write target may name, after the shell's quote removal
    and brace expansion, as `(spellings, complete)`. Brace sequences become
    `*`; glob characters stay for the caller. `complete` is False when the
    expansion hit the cap, so the spellings are not all of them."""
    if "\\" in target:
        target = re.sub(r"\\(.)", r"\1", target)
    target = _BRACE_SEQ_RE.sub("*", target)
    out = [target]
    while any(_BRACE_RE.search(t) for t in out):
        expanded = []
        for t in out:
            m = _BRACE_RE.search(t)
            if m is None:
                expanded.append(t)
                continue
            for alt in m.group(1).split(","):
                expanded.append(t[:m.start()] + alt + t[m.end():])
        if len(expanded) > _MAX_SPELLINGS:
            return (out, False)
        out = expanded
    return (out, True)


def _glob_literal_ends(pattern):
    """The literal text before the first and after the last glob character."""
    idx = [i for i, ch in enumerate(pattern) if ch in _GLOB_CHARS]
    if not idx:
        return (pattern, pattern)
    return (pattern[:idx[0]], pattern[idx[-1] + 1:])


def _globs_may_overlap(a, b):
    """Whether some path could match both globs. Two globs that share a
    path must agree on their literal start and end, so this is a sound
    over-approximation: it may say yes for a pair that cannot overlap,
    never no for a pair that can."""
    a_head, a_tail = _glob_literal_ends(a)
    b_head, b_tail = _glob_literal_ends(b)
    return ((a_head.startswith(b_head) or b_head.startswith(a_head))
            and (a_tail.endswith(b_tail) or b_tail.endswith(a_tail)))


def _is_unresolved_path(target):
    """Whether `target` still holds an expansion or substitution after the
    environment paths `_expand_home` knows are resolved. Such a path can
    name any file, so the deny check treats it as a match and the safe
    check never passes it."""
    expanded = _expand_home(target)
    return ("$" in expanded or "`" in expanded
            or SUBSTITUTION_PLACEHOLDER in expanded)


def shell_inline_index(args):
    """Index in a shell's `args` of the option carrying `-c`, alone or in a
    cluster (`-lc`), or None. Only leading options count: after the first
    operand, the script file, `-c` is an argument to that script."""
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--" or len(a) < 2 or a[0] not in "-+":
            return None
        if a[0] == "-" and a[1] != "-" and "c" in a[1:]:
            return i
        i += 2 if a[1] != "-" and ("o" in a[1:] or "O" in a[1:]) else 1
    return None


def _read_option(args, i, letters, names):
    """The option at `args[i]` as `(option, value, end)`. `option` is the
    letter or long name when it is one of those that take a value, else
    None; `value` is None when it is missing; `end` is the index after it.
    GNU accepts any unambiguous prefix of a long name."""
    tok = args[i]
    option, value = None, None
    if tok.startswith("--"):
        name, eq, attached = tok[2:].partition("=")
        option = next((n for n in names if name and n.startswith(name)), None)
        value = attached if eq else None
    else:
        for j, letter in enumerate(tok[1:], 2):
            if letter in letters:
                option, value = letter, tok[j:] or None
                break
    if option is None:
        return (None, None, i + 1)
    if value is None and i + 1 < len(args):
        return (option, args[i + 1], i + 2)
    return (option, value, i + 1)


# Wrappers whose options are all known, as `(flag letters, value letters,
# flag names, value names)`. The others are read every way they may be read.
_FLOCK_VALUE_NAMES = ("timeout", "wait", "conflict-exit-code", "start",
                      "length", "fd")
_WRAPPER_OPTIONS = {
    "stdbuf": ("", "ioe", (), ("input", "output", "error")),
    "caffeinate": ("dimsu", "tw", (), ()),
    "setsid": ("cfw", "", ("ctty", "fork", "wait"), ()),
    "chronic": ("ev", "", (), ()),
    "unbuffer": ("p", "", (), ()),
    "strace": ("ACcdDfhikqrtTvVwxyYzZ", "abeIoOpPsSUXEu", (), ()),
    "flock": ("sexnoFu", "wE", (
        "shared", "exclusive", "unlock", "nonblocking", "nonblock", "nb",
        "close", "no-fork", "verbose", "fcntl"), _FLOCK_VALUE_NAMES),
}
_WRAPPER_OPTIONS["gstdbuf"] = _WRAPPER_OPTIONS["stdbuf"]


def exact_wrapped_command(cmd_name, args):
    """What a wrapper in `_WRAPPER_OPTIONS` runs, as a list of no or one
    argv. None when an option is not in the table, or when a word before
    the command may split into several."""
    if cmd_name not in _WRAPPER_OPTIONS:
        return None
    flags, values, flag_names, value_names = _WRAPPER_OPTIONS[cmd_name]
    has_fd = False
    i = 0
    while i < len(args) and args[i].startswith("-") and args[i] != "-":
        tok = args[i]
        i += 1
        if tok == "--":
            break
        if tok.startswith("--"):
            name, eq, _ = tok[2:].partition("=")
            if name in value_names:
                i += 0 if eq else 1
                has_fd = has_fd or name == "fd"
            elif name not in flag_names or eq:
                return None
            continue
        for j, letter in enumerate(tok[1:], 2):
            if letter in values:
                i += 0 if tok[j:] else 1
                break
            if letter not in flags:
                return None
    if cmd_name == "flock" and not has_fd:
        i += 1
        if args[i:i + 1] and args[i].startswith("-"):
            return None
    if any(a in SPLIT_WORDS.get() for a in args[:i]):
        return None
    return [args[i:]] if i < len(args) else []


def wrapper_shell_strings(cmd_name, args):
    """The strings `flock FILE -c STRING`, `flock --fd N -c STRING` and
    `script -c STRING` hand to a shell."""
    found = []
    i = 0
    if cmd_name == "flock":
        has_fd = False
        while i < len(args) and args[i].startswith("-") \
                and args[i] not in ("--", "-c", "--command"):
            option, _, i = _read_option(args, i, "wE", _FLOCK_VALUE_NAMES)
            has_fd = has_fd or option == "fd"
        if args[i:i + 1] == ["--"]:
            i += 1
        # Only this exact word: in place of the lock file, or after it.
        # With `--fd` the word after that belongs to the command.
        for at in (i,) if has_fd else (i, i + 1):
            if args[at:at + 1] in (["-c"], ["--command"]):
                found = args[at + 1:at + 2]
                break
    elif cmd_name == "script":
        # GNU getopt finds options after the file name too.
        while i < len(args) and args[i] != "--":
            if not args[i].startswith("-"):
                i += 1
                continue
            at = i
            option, value, i = _read_option(args, i, "cBEIOomTt", (
                "command", "echo", "log-in", "log-out", "log-io",
                "log-timing", "logging-format", "output-limit"))
            if option == "t":
                # Its value is optional and only ever attached.
                i = at + 1
            if option in ("c", "command") and value is not None:
                found.append(value)
    return found


_ENV_NAMES = ("env", "genv")
# Options of `env` that take a value, GNU and BSD together.
_ENV_VALUE_LETTERS = "uCPSaLU"
_ENV_VALUE_NAMES = ("split-string", "chdir", "unset", "argv0")
# An `env -S` string that `env` splits at the blanks and changes nowhere else.
_ENV_PLAIN_SPLIT_RE = re.compile(r"[A-Za-z0-9_@%+=:,./~ \t-]*\Z")


def split_env_options(args):
    """`(args, directory, opaque)` for the arguments of `env`: with each
    `-S` string replaced by its words, which `env` reads as arguments of
    its own; the last `-C` directory or None; and whether a `-S` string has
    anything besides plain words, which ends the scan."""
    args = list(args)
    directory = None
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--" or not tok.startswith("-"):
            break
        option, value, end = _read_option(
            args, i, _ENV_VALUE_LETTERS, _ENV_VALUE_NAMES)
        if option is not None and value is None:
            break
        if option in ("S", "split-string"):
            if SUBSTITUTION_PLACEHOLDER in value \
                    or not _ENV_PLAIN_SPLIT_RE.match(value):
                return (args, directory, True)
            args[i:end] = value.split()
            continue
        if option in ("C", "chdir"):
            directory = value
        i = end
    return (args, directory, False)


def _is_relative_path(spelling):
    return bool(spelling) and spelling[0] not in "/~$" \
        and SUBSTITUTION_PLACEHOLDER not in spelling


def _write_target_note(target):
    """Why a write argument matched the deny check."""
    if _is_unresolved_path(target) or (
            WRITE_CWDS.get() == CWD_UNRESOLVED
            and _is_relative_path(target)):
        return "path cannot be resolved statically"
    return "protected path"


def _path_matches_target_list(target, patterns):
    """Return True if `target` may name a path matching any glob in
    `patterns`: the deny-list check, shared by redirect writes and command
    write-args. Every spelling the shell could resolve the target to is
    tried, raw and `~/`-expanded; a target that is itself a glob
    (`~/.bash?c`) matches when it could name a listed path. An expansion
    too large to enumerate counts as a match."""
    if not patterns:
        return False
    spellings, complete = _target_spellings(target)
    if not complete or _is_unresolved_path(target):
        return True
    cwds = WRITE_CWDS.get()
    if cwds is not None:
        # A relative target names a file under whichever directory the
        # command runs in; every one the line may have moved to is tried.
        relative = [sp for sp in spellings if _is_relative_path(sp)]
        if relative and cwds == CWD_UNRESOLVED:
            return True
        spellings = [sp for sp in spellings if sp not in relative] + [
            os.path.join(cwd, sp) for sp in relative for cwd in cwds]
    for spelling in spellings:
        expanded = _expand_home(spelling)
        is_glob = any(ch in _GLOB_CHARS for ch in spelling)
        for pat in patterns:
            pat_expanded = _expand_home(pat)
            if fnmatch(spelling, pat) or fnmatch(expanded, pat_expanded):
                return True
            if is_glob and _globs_may_overlap(expanded, pat_expanded):
                return True
    return False


def _path_matches_safe_write_targets(target, safe_write_targets):
    """Return True if every spelling of `target` matches `safe_write_targets`.
    Shared by flag-value writes (e.g. `find -fprint FILE`) and `> file`
    redirects. Only the normalized spelling is matched: the raw one let
    `/tmp/../x` pass as a `/tmp/*` write. A spelling with an unexpanded
    variable or substitution is never safe, since its value can carry
    `../`."""
    if not safe_write_targets:
        return False
    spellings, complete = _target_spellings(target)
    if not complete:
        return False
    for spelling in spellings:
        expanded = _expand_home(spelling)
        if _is_unresolved_path(expanded):
            return False
        if not any(fnmatch(expanded, _expand_home(pat))
                   for pat in safe_write_targets):
            return False
    return True


def _method_lifted_flags(cmd_args, lift):
    """Flags from `lift["lifts"]` that stop counting as
    `unsafe_flag_any_value` because the command's method is explicitly one of
    `lift["methods"]` (`gh api -X GET ... -f q=x` sends the fields as a query
    string; without `-X`, gh switches to POST). Returns a set, empty unless
    the method is provably read-only.

    The args are walked the way pflag parses them, so the method found is the
    one gh will use: the last `-X`/`--method` wins, `-XGET`, `-X=GET`,
    `--method=GET` and bundles like `-iXGET` are read, and a flag that takes
    a value swallows the next token even when it looks like a flag (so
    `-H -XGET` is a header, not a method). Anything this cannot model -- an
    unlisted flag, a bundle letter it does not know -- fails closed: no lift.
    """
    if not lift:
        return set()
    # The lift reads values the shell has not produced yet. A token that can
    # still change at run time -- a variable, a substitution, an ANSI-C or
    # backslash escape, a glob, a brace list -- can expand to `-X POST`, to
    # `graphql`, or to `k=@file`, so no lift unless every argument is literal.
    for tok in cmd_args:
        if SUBSTITUTION_PLACEHOLDER in tok or any(c in tok for c in "$`\\*?[{"):
            return set()
    methods = {m.upper() for m in lift.get("methods", [])}
    method_flags = set(lift.get("method_flags", []))
    value_flags = set(lift.get("value_flags", [])) | method_flags
    bool_flags = set(lift.get("bool_flags", []))
    header_flags = set(lift.get("header_flags", []))
    refuse_path = [s.lower() for s in lift.get("refuse_path_substrings", [])]
    refuse_header = [s.lower() for s in lift.get("refuse_header_substrings", [])]

    method = None
    headers = []
    positionals = []
    i = 0
    while i < len(cmd_args):
        tok = cmd_args[i]
        if tok == "--":
            positionals.extend(cmd_args[i + 1:])
            break
        if tok.startswith("--"):
            name, eq, inline = tok.partition("=")
            if name in value_flags:
                if eq:
                    value = inline
                elif i + 1 < len(cmd_args):
                    value = cmd_args[i + 1]
                    i += 1
                else:
                    return set()
                if name in method_flags:
                    method = value
                if name in header_flags:
                    headers.append(value)
            elif name not in bool_flags or eq:
                return set()
        elif tok.startswith("-") and len(tok) > 1:
            j = 1
            while j < len(tok):
                flag = "-" + tok[j]
                if flag in bool_flags:
                    j += 1
                    continue
                if flag not in value_flags:
                    return set()
                value = tok[j + 1:]
                if value.startswith("="):
                    value = value[1:]
                if not value:
                    if i + 1 >= len(cmd_args):
                        return set()
                    value = cmd_args[i + 1]
                    i += 1
                if flag in method_flags:
                    method = value
                if flag in header_flags:
                    headers.append(value)
                break
        else:
            positionals.append(tok)
        i += 1

    # gh compares with strings.EqualFold; ASCII-only keeps an exotic spelling
    # gh might fold differently on the unlifted side.
    if method is None or not method.isascii() or method.upper() not in methods:
        return set()
    for p in positionals:
        if any(s in p.lower() for s in refuse_path):
            return set()
    for h in headers:
        if any(s in h.lower() for s in refuse_header):
            return set()
    return set(lift.get("lifts", []))


def check_unsafe_flags(cmd_args, spec, safe_write_targets=None,
                       unsafe_write_targets=None):
    """Check whether cmd_args contains a flag combination the command spec
    declares unsafe. Returns a human-readable description, or None.

    Recognized fields on `spec`:

    - `unsafe_flags_without_value`: list of flags that are unsafe by their
      presence alone (`find -delete`).
    - `unsafe_flag_values`: dict flag -> list of values. Match is
      case-insensitive equality against the value (`curl -X POST`).
    - `unsafe_flag_any_value`: list of flags unsafe whenever they appear,
      regardless of value (`curl -d ...`), except those `method_lift`
      clears (see `_method_lifted_flags`).
    - `unsafe_flag_value_prefix`: dict flag -> fnmatch glob pattern.
      The flag carries a value (inline `--flag=value` or split
      `--flag value`); the value is matched against the glob
      (`find -exec rm`, `gh api --input body.json`). `"*"` matches any
      value.
    - `unsafe_write_flag_values`: list of flags whose immediately
      following value is a file path the command will write to
      (`find -fprint FILE`, `sort -o FILE`, `curl -o FILE`). The value
      is checked against the top-level `unsafe_write_targets` deny list
      ONLY, so an ordinary path cannot become unsafe through it -- the
      same contract as `write_target_last_positional`. Prefer this over
      `write_flag_value_targets` below.
    - `write_flag_value_targets`: the same idea with an added white
      list. The value is checked against `unsafe_write_targets` first
      (a match flags a protected-path write) and then against
      `safe_write_targets` (a NON-matching path also makes the call
      unsafe). That second half is why no shipped rule uses this field:
      it turns `find -fprint ./results.txt` unsafe. Kept for a caller
      that wants write targets confined to a known-safe set.
    - `write_value_prefix_targets`: list of token prefixes whose suffix
      is a write-target path (`dd of=PATH`). The suffix is checked
      against `unsafe_write_targets`.
    - `write_target_last_positional` / `write_target_all_positional`:
      the last / every non-flag positional argument is a write-target
      path (`cp SRC DST`, `tee FILE...`). Checked against
      `unsafe_write_targets`.

    The last three only consult the deny list. The commands that use
    them are already `default: unsafe`, so a deny match upgrades the
    reason from a generic prompt to a specific protected-path one; a
    non-match falls through to the command default.
    """
    unsafe_flag_values = spec.get("unsafe_flag_values", {})
    unsafe_flag_any_value = set(spec.get("unsafe_flag_any_value", []))
    unsafe_flag_any_value -= _method_lifted_flags(cmd_args, spec.get("method_lift"))
    unsafe_flags_without_value = set(spec.get("unsafe_flags_without_value", []))
    unsafe_flag_value_prefix = spec.get("unsafe_flag_value_prefix", {})
    write_flag_value_targets = set(spec.get("write_flag_value_targets", []))
    unsafe_write_flag_values = set(spec.get("unsafe_write_flag_values", []))

    def _match_flag(flag, inline_value, next_arg):
        """One (flag, value) candidate against this spec. Reason, or None."""
        if flag in unsafe_flags_without_value:
            retval = "{} (no value)".format(flag)
            return retval

        if flag in unsafe_flag_values:
            value = inline_value if inline_value is not None else next_arg
            if value is not None:
                value_upper = value.upper() if isinstance(value, str) else value
                for unsafe_val in unsafe_flag_values[flag]:
                    if value_upper == unsafe_val.upper():
                        retval = "{} {}".format(flag, value)
                        return retval

        if flag in unsafe_flag_value_prefix:
            value = inline_value if inline_value is not None else next_arg
            if value is not None:
                pat = unsafe_flag_value_prefix[flag]
                if fnmatch(value, pat):
                    retval = "{} {}".format(flag, value)
                    return retval

        if flag in unsafe_write_flag_values:
            value = inline_value if inline_value is not None else next_arg
            if value is not None and _path_matches_target_list(
                value, unsafe_write_targets
            ):
                retval = "{} {} ({})".format(flag, value, _write_target_note(value))
                return retval

        if flag in write_flag_value_targets:
            value = inline_value if inline_value is not None else next_arg
            if value is not None:
                if _path_matches_target_list(value, unsafe_write_targets):
                    retval = "{} {} ({})".format(flag, value, _write_target_note(value))
                    return retval
                if not _path_matches_safe_write_targets(value, safe_write_targets):
                    retval = "{} {}".format(flag, value)
                    return retval

        if flag in unsafe_flag_any_value:
            retval = flag
            return retval

        retval = None
        return retval

    i = 0
    while i < len(cmd_args):
        tok = cmd_args[i]
        next_arg = cmd_args[i + 1] if i + 1 < len(cmd_args) else None

        flag = tok
        inline_value = None
        if "=" in tok and tok.startswith("-"):
            flag, _, inline_value = tok.partition("=")

        hit = _match_flag(flag, inline_value, next_arg)
        if hit:
            return hit

        # A short-option cluster hides an encoded flag from a whole-token
        # match. `curl -XPOST` attaches the value; `curl -sX POST` buries the
        # letter mid-cluster; `curl -dsecret=1` does both and additionally
        # defeats the `=` partition above, which yields the flag `-dsecret`.
        # In POSIX short-option syntax every character is an option letter and
        # the first one taking a value consumes the rest of the cluster, or the
        # next argument when it ends the cluster.
        #
        # Every position is tried because this cannot know which unencoded
        # letters take values, so an encoded letter sitting inside an earlier
        # flag's value still matches. That over-matches rather than under-
        # matches, which is the right direction for a gate whose output is a
        # prompt.
        if len(tok) > 2 and tok.startswith("-") and not tok.startswith("--"):
            for pos in range(1, len(tok)):
                rest = tok[pos + 1:]
                hit = _match_flag(
                    "-" + tok[pos], rest if rest else None, next_arg
                )
                if hit:
                    return hit

        i += 1
    # Write-target arguments routed through the unsafe_write_targets deny
    # list. The commands carrying these fields are already
    # `default: unsafe`, so a match upgrades the reason to a specific
    # protected-path one; a non-match falls through to the default.
    if unsafe_write_targets:
        for pref in spec.get("write_value_prefix_targets", []):
            for tok in cmd_args:
                if tok.startswith(pref):
                    value = tok[len(pref):]
                    if value and _path_matches_target_list(
                        value, unsafe_write_targets
                    ):
                        return "{}{} ({})".format(pref, value, _write_target_note(value))

        positionals = [a for a in cmd_args if not a.startswith("-")]
        targets = []
        if spec.get("write_target_all_positional"):
            targets = positionals
        elif spec.get("write_target_last_positional") and positionals:
            targets = [positionals[-1]]
        for value in targets:
            if _path_matches_target_list(value, unsafe_write_targets):
                return "{} ({})".format(value, _write_target_note(value))

    return None


_ALLOWED_DEFAULTS = frozenset({
    "safe", "unsafe", "ask", "unknown",
    "subcommand", "delegate_to_argument",
    "aws_cli", "gcloud_cli", "az_cli", "sql_cli",
})

_ALLOWED_TOP_LEVEL_KEYS = frozenset({
    "_meta", "_safe_write_targets_note", "_unsafe_write_targets_note",
    "shell_builtins_safe", "shell_keywords",
    "safe_write_targets", "unsafe_write_targets",
    "commands", "interpreters",
    "policies", "_policies_note",
    "_commands_note",
    "default_branch_allow_repos", "_default_branch_allow_repos_note",
})

_ALLOWED_COMMAND_KEYS = frozenset({
    "default", "_note", "_skip_first_positional",
    "unsafe_flag_values", "unsafe_flag_any_value",
    "unsafe_flags_without_value", "unsafe_flag_value_prefix",
    "write_flag_value_targets", "unsafe_write_flag_values",
    "write_value_prefix_targets",
    "write_target_last_positional", "write_target_all_positional",
    "valueless_flags",
    "safe_subcommands", "unsafe_subcommands",
    "safe_subcommand_patterns", "unsafe_subcommand_patterns",
    "nested_subcommand",
    "empty_decision",
    "service_overrides",
    "safe_operation_patterns", "unsafe_operation_patterns",
    "sql_flags", "sql_file_flags", "sql_positional_index",
    "sql_payload_flags",
    "method_lift",
})

_ALLOWED_METHOD_LIFT_KEYS = frozenset({
    "_note", "methods", "method_flags", "lifts", "value_flags", "bool_flags",
    "header_flags", "refuse_path_substrings", "refuse_header_substrings",
})

_ALLOWED_SQL_PAYLOAD_FLAG_KEYS = frozenset({"flag", "dialect"})

_ALLOWED_EMPTY_DECISIONS = frozenset({"safe", "unsafe"})

_ALLOWED_SERVICE_OVERRIDE_KEYS = frozenset({
    "_note",
    "safe_subcommands", "unsafe_subcommands",
    "safe_operation_patterns", "unsafe_operation_patterns",
    "extra_safe_patterns",
})

_ALLOWED_INTERPRETER_KEYS = frozenset({
    "inline_flag", "module_flag", "delegate", "read_script_file",
    "safe_modules", "unsafe_modules",
    "safe_module_patterns", "unsafe_module_patterns",
    "nested_modules",
})

_ALLOWED_NESTED_MODULE_KEYS = frozenset({
    "default",
    "safe_subcommands", "unsafe_subcommands",
    "safe_subcommand_patterns", "unsafe_subcommand_patterns",
})

# `_classify_nested_module` only resolves "safe" and "unsafe"; any other
# value silently degrades to `unknown` at classify time, which is exactly
# the drift this validator exists to catch.
_ALLOWED_NESTED_MODULE_DEFAULTS = frozenset({"safe", "unsafe"})


_ALLOWED_POLICY_KEYS = frozenset({"_note", "enabled", "deny"})
_ALLOWED_POLICY_ENTRY_KEYS = frozenset({
    "_note", "argv", "refuse_when", "only_flags",
})


def _validate_policies(policies, errors):
    """Schema-check the `policies` block.

    A deny policy can only turn `unsafe` into `deny`, so a typo here costs
    a refusal that should not have happened -- the loud failure, not the
    silent one. It is still a hard error, because a policy the classifier
    silently ignores is a guard the operator believes they have and does
    not.
    """
    from git_policy import PREDICATES

    if not isinstance(policies, dict):
        errors.append("policies: must be a dict")
        return

    for name, spec in policies.items():
        if name.startswith("_"):
            continue
        path = "policies.{}".format(name)
        if not isinstance(spec, dict):
            errors.append("{}: must be a dict".format(path))
            continue
        for key in spec:
            if key not in _ALLOWED_POLICY_KEYS:
                errors.append("{}: unknown key '{}'".format(path, key))

        entries = spec.get("deny", [])
        if not isinstance(entries, list):
            errors.append("{}.deny: must be a list".format(path))
            continue
        for i, entry in enumerate(entries):
            entry_path = "{}.deny[{}]".format(path, i)
            if not isinstance(entry, dict):
                errors.append("{}: must be a dict".format(entry_path))
                continue
            for key in entry:
                if key not in _ALLOWED_POLICY_ENTRY_KEYS:
                    errors.append(
                        "{}: unknown key '{}'".format(entry_path, key))
            argv = entry.get("argv")
            if not isinstance(argv, list) or not argv:
                errors.append(
                    "{}.argv: must be a non-empty list".format(entry_path))
            predicates = entry.get("refuse_when", [])
            if not isinstance(predicates, list):
                errors.append(
                    "{}.refuse_when: must be a list".format(entry_path))
                continue
            for predicate in predicates:
                if predicate not in PREDICATES:
                    errors.append(
                        "{}.refuse_when: unknown predicate '{}' "
                        "(valid: {})".format(
                            entry_path, predicate, ", ".join(PREDICATES)))


def validate_shell_rules(rules):
    """Schema-check a loaded shell.json. Returns a list of error strings —
    empty list means the data only uses keys / defaults the classifier
    actually evaluates. Catches drift where the rule file references a
    field the implementation silently ignores."""
    errors = []

    for key in rules:
        if key not in _ALLOWED_TOP_LEVEL_KEYS:
            errors.append("top-level: unknown key '{}'".format(key))

    commands = rules.get("commands", {})
    if not isinstance(commands, dict):
        errors.append("commands: must be a dict")
        commands = {}

    for name, spec in commands.items():
        if not isinstance(spec, dict):
            errors.append("commands.{}: must be a dict".format(name))
            continue
        _validate_command_spec("commands.{}".format(name), spec, errors)

    interpreters = rules.get("interpreters", {})
    if not isinstance(interpreters, dict):
        errors.append("interpreters: must be a dict")
        interpreters = {}

    for name, spec in interpreters.items():
        if not isinstance(spec, dict):
            errors.append("interpreters.{}: must be a dict".format(name))
            continue
        for key in spec:
            if key not in _ALLOWED_INTERPRETER_KEYS:
                errors.append(
                    "interpreters.{}: unknown key '{}'".format(name, key)
                )
        nested = spec.get("nested_modules", {})
        if isinstance(nested, dict):
            for mod, mod_spec in nested.items():
                if not isinstance(mod_spec, dict):
                    errors.append(
                        "interpreters.{}.nested_modules.{}: must be a dict"
                        .format(name, mod)
                    )
                    continue
                for key in mod_spec:
                    if key not in _ALLOWED_NESTED_MODULE_KEYS:
                        errors.append(
                            "interpreters.{}.nested_modules.{}: unknown key '{}'"
                            .format(name, mod, key)
                        )
                mod_default = mod_spec.get("default")
                if (
                    mod_default is not None
                    and mod_default not in _ALLOWED_NESTED_MODULE_DEFAULTS
                ):
                    errors.append(
                        "interpreters.{}.nested_modules.{}: unknown default '{}'"
                        .format(name, mod, mod_default)
                    )

    _validate_policies(rules.get("policies", {}), errors)
    _validate_allow_repos(rules.get("default_branch_allow_repos", []), errors)

    return errors


def _validate_allow_repos(repos, errors):
    """Each entry must be exactly `owner/name`. A malformed entry would
    match nothing, which keeps the refusal -- the loud direction -- but an
    exemption the operator believes they configured and do not have is the
    same silent-guard problem `_validate_policies` refuses. Issue #161."""
    path = "default_branch_allow_repos"
    if not isinstance(repos, list):
        errors.append("{}: must be a list".format(path))
        return
    for i, repo in enumerate(repos):
        parts = repo.split("/") if isinstance(repo, str) else []
        if len(parts) != 2 or not all(parts) or any(
                c.isspace() or c in ":@" for c in repo):
            errors.append(
                "{}[{}]: must be 'owner/name', got {!r}".format(path, i, repo))


def _validate_command_spec(path, spec, errors):
    for key in spec:
        if key not in _ALLOWED_COMMAND_KEYS:
            errors.append("{}: unknown key '{}'".format(path, key))

    default = spec.get("default")
    if default is not None and default not in _ALLOWED_DEFAULTS:
        errors.append("{}: unknown default '{}'".format(path, default))

    empty_decision = spec.get("empty_decision")
    if empty_decision is not None and empty_decision not in _ALLOWED_EMPTY_DECISIONS:
        errors.append(
            "{}: empty_decision must be 'safe' or 'unsafe', got '{}'".format(
                path, empty_decision
            )
        )

    lift = spec.get("method_lift")
    if lift is not None:
        if not isinstance(lift, dict):
            errors.append("{}.method_lift: must be a dict".format(path))
        else:
            for key in lift:
                if key not in _ALLOWED_METHOD_LIFT_KEYS:
                    errors.append(
                        "{}.method_lift: unknown key '{}'".format(path, key))
            for key in ("methods", "method_flags", "lifts"):
                if not lift.get(key):
                    errors.append(
                        "{}.method_lift.{}: required".format(path, key))

    nested = spec.get("nested_subcommand", {})
    if isinstance(nested, dict):
        for sub, sub_spec in nested.items():
            if not isinstance(sub_spec, dict):
                errors.append(
                    "{}.nested_subcommand.{}: must be a dict".format(path, sub)
                )
                continue
            _validate_command_spec(
                "{}.nested_subcommand.{}".format(path, sub),
                sub_spec,
                errors,
            )

    overrides = spec.get("service_overrides", {})
    if isinstance(overrides, dict):
        for svc, svc_spec in overrides.items():
            if not isinstance(svc_spec, dict):
                errors.append(
                    "{}.service_overrides.{}: must be a dict".format(path, svc)
                )
                continue
            for key in svc_spec:
                if key not in _ALLOWED_SERVICE_OVERRIDE_KEYS:
                    errors.append(
                        "{}.service_overrides.{}: unknown key '{}'"
                        .format(path, svc, key)
                    )

    payload_flags = spec.get("sql_payload_flags", {})
    if isinstance(payload_flags, dict):
        for op_key, entry in payload_flags.items():
            if op_key.startswith("_"):
                continue
            entry_path = "{}.sql_payload_flags.{}".format(path, op_key)
            if not isinstance(entry, dict):
                errors.append("{}: must be a dict".format(entry_path))
                continue
            for key in entry:
                if key not in _ALLOWED_SQL_PAYLOAD_FLAG_KEYS:
                    errors.append(
                        "{}: unknown key '{}'".format(entry_path, key)
                    )
            if not entry.get("flag"):
                errors.append("{}: missing 'flag'".format(entry_path))


def parse_aws_positionals(cmd_args):
    """Walk aws CLI args skipping flags. Return (service, operation, trailing)."""
    service = None
    operation = None
    trailing = []

    i = 0
    while i < len(cmd_args):
        tok = cmd_args[i]
        if tok.startswith("--"):
            if "=" in tok:
                i += 1
                continue
            if tok in {"--no-cli-pager", "--no-paginate", "--no-verify-ssl",
                      "--no-sign-request", "--debug"}:
                i += 1
                continue
            if i + 1 < len(cmd_args) and not cmd_args[i + 1].startswith("-"):
                i += 2
                continue
            i += 1
            continue
        if tok.startswith("-") and len(tok) > 1:
            i += 1
            continue
        if service is None:
            service = tok
        elif operation is None:
            operation = tok
        else:
            trailing.append(tok)
        i += 1

    return (service, operation, trailing)


def extract_flag_value(cmd_args, flag):
    """Return the value passed to `flag` in cmd_args, or None if the flag is
    absent (or present with no following value). Handles both `--flag value`
    and `--flag=value` forms."""
    retval = None
    eq_prefix = flag + "="
    i = 0
    while i < len(cmd_args):
        tok = cmd_args[i]
        if tok == flag:
            if i + 1 < len(cmd_args):
                retval = cmd_args[i + 1]
            break
        if tok.startswith(eq_prefix):
            retval = tok[len(eq_prefix):]
            break
        i += 1
    return retval


class RuleClassifier:
    """Classifies a simple command (argv tokens already reconstructed) by
    consulting rule data. The grammar-driven walker owns decomposition;
    this class is purely the rule-lookup half."""

    MAX_RECURSION_DEPTH = 8
    CLASSIFY_BUDGET = 512

    def __init__(self, rules, python_analyzer_factory=None, bash_analyzer=None,
                 in_directory=None):
        self.rules = rules
        self.commands = rules.get("commands", {})
        self.shell_builtins_safe = set(rules.get("shell_builtins_safe", []))
        self._active = 0
        self._budget = self.CLASSIFY_BUDGET
        self.interpreters = rules.get("interpreters", {})
        self.safe_write_targets = list(rules.get("safe_write_targets", []))
        self.unsafe_write_targets = list(rules.get("unsafe_write_targets", []))
        self.python_analyzer_factory = python_analyzer_factory
        # When a `bash -c '<script>'` interpreter call needs nested analysis,
        # the grammar walker injects itself here as a callable
        # (script: str) -> (decision, reason).
        self.bash_analyzer = bash_analyzer
        # Injected the same way: `(directory, physical, judge)` runs
        # `judge()` with the walker's directory moved there, for `env -C`.
        self.in_directory = in_directory
        # How the `env -C` being judged is followed, one of CHDIR_READINGS.
        self._chdir = None

    def classify_tokens(self, tokens, _depth=0):
        # Wrappers classify several readings each, so nested wrappers
        # multiply the work. A fixed budget per outermost call keeps a
        # crafted prefix from stalling the hook (a timed-out hook lets the
        # command run); exhausting it is a refusal, not a pass. `bash -c`
        # re-enters at depth 0, so the reset keys on the outermost call,
        # not on the depth.
        if self._active == 0:
            self._budget = self.CLASSIFY_BUDGET
        self._budget -= 1
        if self._budget < 0:
            return (DECISION_UNSAFE, "too many readings to classify")
        self._active += 1
        try:
            retval = self._classify_tokens(tokens, _depth)
        finally:
            self._active -= 1
        return retval

    def _classify_tokens(self, tokens, _depth):
        if _depth > self.MAX_RECURSION_DEPTH:
            return (DECISION_UNSAFE, "max recursion depth")

        if not tokens:
            return (DECISION_SAFE, "empty")

        cmd_name = os.path.basename(tokens[0])
        cmd_args = tokens[1:]

        # Which program runs is decided by a value this cannot read: a
        # variable, a substitution's output, a glob match. No rule can be
        # looked up for it, and "no rule" would be silence in the hook, so
        # it asks. Only the last path component counts when the word
        # cannot split: `"$DIR"/rm` and `"$VENV/bin/python"` name their
        # program in plain text.
        # A `/` inside `${...}` is part of the expansion, not a path
        # separator: `${X:-/bin/rm}` has no plain last component. Nor has
        # a word bash may split: its last component may be an argument.
        spelled = tokens[0] if tokens[0] in SPLIT_WORDS.get() \
            else _last_component(tokens[0])
        if _NONLITERAL_NAME_RE.search(spelled) \
                or SUBSTITUTION_PLACEHOLDER in spelled:
            return (DECISION_UNSAFE,
                    "command name is not literal: {}. Write the program's "
                    "name out".format(
                        spelled.replace(SUBSTITUTION_PLACEHOLDER, "$(...)")))

        if cmd_name in self.shell_builtins_safe:
            return (DECISION_SAFE, "builtin: {}".format(cmd_name))

        if cmd_name in self.interpreters:
            return self.classify_interpreter(cmd_name, cmd_args, _depth=_depth)

        if cmd_name in self.commands:
            return self.classify_known_command(cmd_name, cmd_args, _depth=_depth)

        return (DECISION_UNKNOWN, "no rule: {}".format(cmd_name))

    def classify_interpreter(self, name, cmd_args, _depth):
        spec = self.interpreters[name]
        inline_flag = spec.get("inline_flag")
        module_flag = spec.get("module_flag")
        delegate = spec.get("delegate", "unknown")
        read_script_file = spec.get("read_script_file", False)

        inline_code = None
        if delegate == "bash":
            idx = shell_inline_index(cmd_args)
            if idx is not None and idx + 1 < len(cmd_args):
                inline_code = cmd_args[idx + 1]
            elif cmd_args in (["--version"], ["--help"]):
                return (DECISION_UNKNOWN, "{} {}".format(name, cmd_args[0]))
            elif idx is None:
                # Here a shell's stdin is out of sight (`env bash <<EOF`
                # reaches this layer without its heredoc), and a script
                # file is never read.
                return (DECISION_UNSAFE,
                        "{} runs a script yolt cannot see".format(name))
        elif inline_flag and inline_flag in cmd_args:
            idx = cmd_args.index(inline_flag)
            if idx + 1 < len(cmd_args):
                inline_code = cmd_args[idx + 1]

        if inline_code is not None:
            if delegate == "python":
                return self.classify_python_source(
                    inline_code, "{} {} ...".format(name, inline_flag),
                    inline=True,
                )
            if delegate == "bash":
                if self.bash_analyzer is None:
                    return (DECISION_UNKNOWN, "bash analyzer unavailable")
                d, r = self.bash_analyzer(inline_code, _depth + 1)
                return (d, "{} -c -> {}".format(name, r))
            return (DECISION_UNKNOWN, "cannot analyze inline {}".format(delegate))

        # `python3 -m <module> [args...]` — classify by module name. The
        # module-rule data lives in `interpreters.<name>.{safe,unsafe}_modules`
        # plus `nested_modules` for cases like `pip` where the subcommand
        # decides (install/uninstall = unsafe, list/show/freeze = safe).
        if module_flag and module_flag in cmd_args:
            idx = cmd_args.index(module_flag)
            if idx + 1 < len(cmd_args):
                module = cmd_args[idx + 1]
                module_args = cmd_args[idx + 2:]
                return self._classify_module(name, module, module_args, spec)
            return (DECISION_UNKNOWN, "{} {}: no module".format(name, module_flag))

        if read_script_file and delegate == "python":
            for arg in cmd_args:
                if arg.startswith("-"):
                    continue
                if arg.endswith(".py") or os.path.isfile(arg):
                    try:
                        with open(arg, "r") as f:
                            code = f.read()
                    except (OSError, UnicodeDecodeError) as e:
                        return (DECISION_UNKNOWN, "cannot read {}: {}".format(arg, e))
                    return self.classify_python_source(code, "{} {}".format(name, arg))
                break

        return (DECISION_UNKNOWN, "{} invocation not analyzable".format(name))

    def _classify_module(self, name, module, module_args, spec):
        safe_modules = set(spec.get("safe_modules", []))
        unsafe_modules = set(spec.get("unsafe_modules", []))
        nested = spec.get("nested_modules", {})

        if module in safe_modules:
            return (DECISION_SAFE, "{} -m {}: read-only".format(name, module))
        if module in unsafe_modules:
            return (DECISION_UNSAFE, "{} -m {}: mutating".format(name, module))

        if module in nested:
            return self._classify_nested_module(
                name, module, module_args, nested[module]
            )

        for pat in spec.get("safe_module_patterns", []):
            if fnmatch(module, pat):
                return (DECISION_SAFE,
                        "{} -m {}: matches safe pattern".format(name, module))
        for pat in spec.get("unsafe_module_patterns", []):
            if fnmatch(module, pat):
                return (DECISION_UNSAFE,
                        "{} -m {}: matches unsafe pattern".format(name, module))

        return (DECISION_UNKNOWN, "{} -m {}: no rule".format(name, module))

    def _classify_nested_module(self, name, module, args, mod_spec):
        safe_subs = set(mod_spec.get("safe_subcommands", []))
        unsafe_subs = set(mod_spec.get("unsafe_subcommands", []))

        sub = None
        for a in args:
            if not a.startswith("-"):
                sub = a
                break

        label = "{} -m {}".format(name, module)

        if sub is None:
            default = mod_spec.get("default")
            if default == "safe":
                return (DECISION_SAFE, "{}: read-only".format(label))
            if default == "unsafe":
                return (DECISION_UNSAFE, "{}: mutating".format(label))
            return (DECISION_UNKNOWN, "{}: no subcommand".format(label))

        if sub in safe_subs:
            return (DECISION_SAFE, "{} {}: read-only".format(label, sub))
        if sub in unsafe_subs:
            return (DECISION_UNSAFE, "{} {}: mutating".format(label, sub))

        return (DECISION_UNKNOWN, "{} {}: no rule".format(label, sub))

    def classify_python_source(self, source, description, inline=False):
        if self.python_analyzer_factory is None:
            return (DECISION_UNKNOWN, "python analyzer unavailable")
        analyzer = self.python_analyzer_factory()
        result = analyzer.analyze(source)
        if result.get("safe"):
            return (DECISION_SAFE, "python: {}".format(description))
        if result.get("unresolved"):
            return (DECISION_UNKNOWN, "python {}: {}".format(
                description, result.get("reason", "delegated subprocess argv")))
        if inline and result.get("parse_error"):
            reason = "{} (parser bailed at line {})".format(
                UNANALYZABLE_INLINE_PYTHON_PREFIX,
                result.get("parse_error_lineno", "?"),
            )
            return (DECISION_UNSAFE, reason)
        return (DECISION_UNSAFE, "python {}: {}".format(
            description, result.get("reason", "destructive call")
        ))

    def classify_known_command(self, cmd_name, cmd_args, _depth):
        spec = self.commands[cmd_name]
        default = spec.get("default", "unknown")

        unsafe_match = check_unsafe_flags(
            cmd_args, spec,
            safe_write_targets=self.safe_write_targets,
            unsafe_write_targets=self.unsafe_write_targets,
        )
        if unsafe_match:
            return (DECISION_UNSAFE, "{}: flag {}".format(cmd_name, unsafe_match))

        if default == "safe":
            return (DECISION_SAFE, "{}: read-only".format(cmd_name))
        if default == "unsafe":
            return (DECISION_UNSAFE, "{}: mutating".format(cmd_name))
        if default == "ask":
            return (DECISION_UNKNOWN, "{}: rules punt".format(cmd_name))
        if default == "subcommand":
            return self.classify_subcommand(cmd_name, cmd_args, spec, _depth=_depth)
        if default == "delegate_to_argument":
            return self.classify_delegate_to_argument(cmd_name, cmd_args, spec, _depth=_depth)
        if default == "aws_cli":
            return self.classify_aws(cmd_args, spec)
        if default == "gcloud_cli":
            return self.classify_verb_cli(cmd_args, spec, label="gcloud")
        if default == "az_cli":
            return self.classify_verb_cli(cmd_args, spec, label="az")
        if default == "sql_cli":
            return self.classify_sql_cli(cmd_name, cmd_args, spec)

        return (DECISION_UNKNOWN, "{}: unknown default '{}'".format(cmd_name, default))

    def classify_subcommand(self, cmd_name, cmd_args, spec, _depth):
        valueless = set(spec.get("valueless_flags", []))
        positional = self._skip_flags(cmd_args, valueless_flags=valueless)
        if not positional:
            return (DECISION_UNKNOWN, "{}: no subcommand".format(cmd_name))

        sub = positional[0]
        rest = positional[1:]
        remaining_args = cmd_args[cmd_args.index(sub) + 1:] if sub in cmd_args else rest

        nested = spec.get("nested_subcommand", {})
        if sub in nested:
            nested_spec = nested[sub]
            nested_unsafe = check_unsafe_flags(
                remaining_args, nested_spec,
                safe_write_targets=self.safe_write_targets,
                unsafe_write_targets=self.unsafe_write_targets,
            )
            if nested_unsafe:
                return (DECISION_UNSAFE, "{} {}: flag {}".format(cmd_name, sub, nested_unsafe))
            if "default" in nested_spec:
                nested_default = nested_spec["default"]
                if nested_default == "safe":
                    return (DECISION_SAFE, "{} {}: read-only".format(cmd_name, sub))
                if nested_default == "unsafe":
                    return (DECISION_UNSAFE, "{} {}: mutating".format(cmd_name, sub))
            empty_decision = nested_spec.get("empty_decision")
            if empty_decision and not rest:
                if empty_decision == "safe":
                    return (DECISION_SAFE, "{} {}: read-only (no positional)".format(cmd_name, sub))
                if empty_decision == "unsafe":
                    return (DECISION_UNSAFE, "{} {}: mutating (no positional)".format(cmd_name, sub))
            return self._match_subcommand_lists(
                "{} {}".format(cmd_name, sub), rest, nested_spec
            )

        return self._match_subcommand_lists(cmd_name, positional, spec)

    def _match_subcommand_lists(self, label, positional, spec):
        safe_subs = set(spec.get("safe_subcommands", []))
        unsafe_subs = set(spec.get("unsafe_subcommands", []))
        safe_patterns = spec.get("safe_subcommand_patterns", [])
        unsafe_patterns = spec.get("unsafe_subcommand_patterns", [])

        if not positional:
            return (DECISION_UNKNOWN, "{}: no subcommand".format(label))

        sub = positional[0]

        if sub in safe_subs:
            return (DECISION_SAFE, "{} {}: read-only".format(label, sub))
        if sub in unsafe_subs:
            return (DECISION_UNSAFE, "{} {}: mutating".format(label, sub))
        for pat in safe_patterns:
            if fnmatch(sub, pat):
                return (DECISION_SAFE, "{} {}: matches safe pattern {}".format(label, sub, pat))
        for pat in unsafe_patterns:
            if fnmatch(sub, pat):
                return (DECISION_UNSAFE, "{} {}: matches unsafe pattern {}".format(label, sub, pat))

        return (DECISION_UNKNOWN, "{} {}: no rule".format(label, sub))

    def classify_delegate_to_argument(self, cmd_name, cmd_args, spec, _depth):
        readings = self.wrapped_commands(cmd_name, cmd_args, spec)
        if readings is None:
            return (DECISION_SAFE, "command -v: lookup")
        argvs, directory, opaque, complete = readings
        if not argvs and not opaque:
            return (DECISION_UNKNOWN, "{}: no wrapped command".format(cmd_name))

        def judge():
            return [self.classify_tokens(a, _depth=_depth + 1) for a in argvs]

        if directory is None or self.in_directory is None:
            decisions = judge()
        elif self._chdir is not None:
            decisions = self._judge_moved(directory, judge)
        else:
            decisions = []
            for self._chdir in self.CHDIR_READINGS:
                try:
                    decisions += self._judge_moved(directory, judge)
                finally:
                    self._chdir = None
        if opaque:
            decisions.append((
                DECISION_UNSAFE,
                "env -S: yolt does not read quotes, escapes or expansions "
                "in the split string. Write the command without -S"))
        if not complete:
            decisions.append(
                (DECISION_UNKNOWN, "{}: no wrapped command".format(cmd_name)))
        d, r = aggregate_decisions(decisions)
        return (d, "{} wraps: {}".format(cmd_name, r))

    # `env -C DIR` is judged in the shell's own directory too, so following
    # it can only make the verdict stricter. DIR is followed as text, like
    # `cd`, and through symlinks, like `chdir`. A nested `env -C` keeps the
    # outer one's reading, so their number does not multiply.
    CHDIR_READINGS = ("stay", "text", "physical")

    def _judge_moved(self, directory, judge):
        if self._chdir == "stay":
            return judge()
        return self.in_directory(directory, self._chdir == "physical", judge)

    @classmethod
    def wrapped_commands(cls, cmd_name, cmd_args, spec):
        """Every command a wrapper may run, for the rules and the policy
        layer alike. Returns None for a lookup that runs nothing, else
        `(argvs, directory, opaque, complete)`: `directory` is where
        `env -C` runs them, or None; `opaque` marks an `env -S` string that
        is not read; `complete` is as in `delegate_starts`."""
        readings = cls.delegate_starts(cmd_name, cmd_args, spec)
        if readings is None:
            return None
        starts, complete = readings
        argvs = [cmd_args[s:] for s in starts]
        exact = exact_wrapped_command(cmd_name, cmd_args)
        if exact is not None:
            argvs, complete = exact, bool(exact)
        elif cmd_name == "flock":
            # With `--fd` there is no lock file to skip.
            argvs += [cmd_args[s:] for s in cls.delegate_starts(
                cmd_name, cmd_args, {})[0]]
        argvs += [["sh", "-c", text]
                  for text in wrapper_shell_strings(cmd_name, cmd_args)]
        if cmd_name not in _ENV_NAMES:
            return (argvs, None, False, complete)
        expanded, directory, opaque = split_env_options(cmd_args)
        if expanded != cmd_args:
            # The readings of the unsplit words stay: they only add.
            starts, split_complete = cls.delegate_starts(
                cmd_name, expanded, spec)
            complete = complete and split_complete
            argvs += [a for a in (expanded[s:] for s in starts)
                      if a not in argvs]
        return (argvs, directory, opaque, complete)

    @staticmethod
    def delegate_starts(cmd_name, cmd_args, spec):
        """Every index in `cmd_args` where the wrapped command may start.

        Returns None for `command -v` / `-V`, which runs nothing, else
        `(starts, complete)`; `complete` is False when the scan ran off the
        end, so one reading is "no wrapped command". The policy layer uses
        the same readings, so a wrapper hides a command from neither.
        """
        skip_first_positional = spec.get("_skip_first_positional", False)

        # `command -v X` / `command -V X` print where X resolves and run
        # nothing; every other form of `command` runs X. Only a literal
        # option cluster of `command`'s own letters counts: anything else
        # beginning with `-` is not known to be a lookup.
        if cmd_name == "command":
            for tok in cmd_args:
                if not _COMMAND_OPTS_RE.match(tok):
                    break
                if "v" in tok or "V" in tok:
                    return None

        # Where the wrapped command starts depends on which of the wrapper's
        # options take a value, and this table does not know that per
        # wrapper. A word right after an option is either that option's
        # value or the command, so every reading is classified and the
        # strictest verdict wins.
        starts = []
        i = 0
        while i < len(cmd_args):
            tok = cmd_args[i]
            if tok == "--" and i > 0 and i + 1 < len(cmd_args) \
                    and cmd_args[i - 1].startswith("-") \
                    and len(cmd_args[i - 1]) > 1 \
                    and cmd_args[i + 1].startswith("-"):
                # `xargs -I -- -n 1 cmd`: with an option on both sides this
                # is the first one's value, or the end of the options.
                starts.append(i + 1)
                i += 1
                continue
            if tok == "--":
                i += 1
                if skip_first_positional and i < len(cmd_args):
                    # `timeout -- 10 cmd`: the positional still comes first.
                    starts.append(i)
                    i += 1
                # `env -- - NAME=1 cmd`: a lone dash and assignments still
                # precede the command.
                if cmd_name in _ENV_NAMES:
                    if cmd_args[i:i + 1] == ["-"]:
                        i += 1
                    while i < len(cmd_args) and "=" in cmd_args[i]:
                        if not ASSIGNMENT_RE.match(cmd_args[i]):
                            starts.append(i)
                        i += 1
                break
            if tok.startswith("-") and len(tok) > 1:
                i += 1
                continue
            # `env - cmd`: a lone dash is `-i`.
            if cmd_name in _ENV_NAMES and (tok == "-" or "=" in tok):
                # `env` takes any word with a `=`; one that is no shell
                # assignment (`A-B=1`, `$X=1`) is read as a command as well.
                if tok != "-" and not ASSIGNMENT_RE.match(tok):
                    starts.append(i)
                i += 1
                continue
            # A word after an option is the command, or the option's value,
            # or -- when a positional is still to be skipped -- that
            # positional (`timeout -v 10 cmd`), making the next word the
            # command. Each reading is a start; scanning on covers the
            # option-value reading (`timeout --signal KILL 10 cmd`).
            prev = cmd_args[i - 1] if i > 0 else ""
            if prev.startswith("-") and len(prev) > 1 and "=" not in prev:
                starts.append(i)
                if skip_first_positional and i + 1 < len(cmd_args):
                    starts.append(i + 1)
                i += 1
                continue
            if skip_first_positional:
                skip_first_positional = False
                i += 1
                continue
            break

        if i < len(cmd_args):
            starts.append(i)
        return (starts, i < len(cmd_args))

    def classify_aws(self, cmd_args, spec):
        service, operation, _ = parse_aws_positionals(cmd_args)
        if service is None:
            return (DECISION_UNKNOWN, "aws: no service")
        if operation is None:
            return (DECISION_UNKNOWN, "aws {}: no operation".format(service))

        verb_decision, verb_reason = self._classify_aws_verb(
            service, operation, spec
        )

        payload_flags = spec.get("sql_payload_flags", {})
        entry = payload_flags.get("{} {}".format(service, operation))
        if entry is None:
            return (verb_decision, verb_reason)

        retval = self._scan_aws_sql_payload(
            cmd_args, service, operation, entry, verb_decision, verb_reason
        )
        return retval

    def _scan_aws_sql_payload(self, cmd_args, service, operation, entry,
                              verb_decision, verb_reason):
        """Refine an aws decision by scanning the SQL string the operation
        carries in a flag (e.g. athena `--query-string`, rds-data `--sql`).

        A write verb is a hard floor: `start-*` / `execute-*` stay unsafe
        regardless of payload, so payload scanning cannot weaken an
        un-overridden mutating operation. Below that floor the SQL governs,
        which (a) refines an unknown verb such as `timestream-query query`
        to safe/unsafe by its payload, and (b) lets a user who has marked
        the operation safe (via an `extra_safe_patterns` override) still get
        destructive SQL flagged instead of blanket-allowed."""
        label = "aws {} {}".format(service, operation)
        if verb_decision == DECISION_UNSAFE:
            retval = (verb_decision, verb_reason)
            return retval

        flag = entry.get("flag")
        sql = extract_flag_value(cmd_args, flag)
        if sql is None:
            # The operation is registered as SQL-bearing but the payload is
            # not on the expected flag — absent, interactive, or supplied via
            # an alternate input form such as `--cli-input-json`. The scanner
            # cannot inspect it, so a verb-safe override must NOT blanket-allow
            # the call; downgrade to unknown so Claude Code prompts. (A verb
            # already classified unsafe returned above.)
            retval = (DECISION_UNKNOWN,
                      "{}: registered SQL op but no {} payload to scan; "
                      "not certifying safe".format(label, flag))
            return retval

        dialect = entry.get("dialect")
        payload_decision, payload_reason = classify_sql_text(
            label, sql, dialect=dialect
        )
        retval = (payload_decision,
                  "{} (payload scan; verb: {})".format(
                      payload_reason, verb_decision))
        return retval

    def _classify_aws_verb(self, service, operation, spec):
        service_overrides = spec.get("service_overrides", {})
        per_service = service_overrides.get(service, {})

        safe_subs = set(per_service.get("safe_subcommands", []))
        unsafe_subs = set(per_service.get("unsafe_subcommands", []))
        if operation in safe_subs:
            return (DECISION_SAFE, "aws {} {}: read-only".format(service, operation))
        if operation in unsafe_subs:
            return (DECISION_UNSAFE, "aws {} {}: mutating".format(service, operation))

        for pat in per_service.get("extra_safe_patterns", []):
            if fnmatch(operation, pat):
                return (DECISION_SAFE, "aws {} {}: service override safe".format(service, operation))

        for pat in per_service.get("safe_operation_patterns", []):
            if fnmatch(operation, pat):
                return (DECISION_SAFE, "aws {} {}: service-safe pattern".format(service, operation))
        for pat in per_service.get("unsafe_operation_patterns", []):
            if fnmatch(operation, pat):
                return (DECISION_UNSAFE, "aws {} {}: service-unsafe pattern".format(service, operation))

        for pat in spec.get("safe_operation_patterns", []):
            if fnmatch(operation, pat):
                return (DECISION_SAFE, "aws {} {}: global read-only".format(service, operation))
        for pat in spec.get("unsafe_operation_patterns", []):
            if fnmatch(operation, pat):
                return (DECISION_UNSAFE, "aws {} {}: global mutating".format(service, operation))

        return (DECISION_UNKNOWN, "aws {} {}: unclassified".format(service, operation))

    def classify_sql_cli(self, cmd_name, cmd_args, spec):
        sqls, file_input = parse_sql_cli_argv(cmd_args, spec)
        if file_input:
            return (DECISION_UNKNOWN,
                    "{}: SQL from file (opaque)".format(cmd_name))
        if not sqls:
            return (DECISION_UNKNOWN,
                    "{}: no inline SQL (interactive or stdin)".format(cmd_name))
        decisions = [classify_sql_text(cmd_name, s) for s in sqls]
        return aggregate_decisions(decisions)

    def classify_verb_cli(self, cmd_args, spec, label):
        positional = self._skip_flags(cmd_args)
        if len(positional) < 2:
            return (DECISION_UNKNOWN, "{}: too few positionals".format(label))

        verb = positional[-1]
        safe_verbs = {"list", "describe", "get", "show", "export", "version", "help"}
        unsafe_verbs = {
            "create", "delete", "update", "replace", "set", "add", "remove",
            "deploy", "run", "execute", "exec", "ssh",
            "enable", "disable", "reset", "rollback", "promote", "restart",
            "scale", "resize",
        }
        if verb in safe_verbs:
            return (DECISION_SAFE, "{} {}: read verb".format(label, verb))
        if verb in unsafe_verbs:
            return (DECISION_UNSAFE, "{} {}: write verb".format(label, verb))
        return (DECISION_UNKNOWN, "{} {}: unknown verb".format(label, verb))

    @staticmethod
    def _skip_flags(cmd_args, valueless_flags=None):
        valueless_flags = valueless_flags or set()
        positional = []
        i = 0
        while i < len(cmd_args):
            tok = cmd_args[i]
            if tok.startswith("--"):
                if "=" in tok:
                    i += 1
                    continue
                if tok in valueless_flags:
                    i += 1
                    continue
                if i + 1 < len(cmd_args) and not cmd_args[i + 1].startswith("-"):
                    i += 2
                    continue
                i += 1
                continue
            if tok.startswith("-") and len(tok) > 1:
                if tok in valueless_flags:
                    i += 1
                    continue
                if len(tok) > 2 and not tok[2].isalpha():
                    i += 1
                    continue
                if i + 1 < len(cmd_args) and not cmd_args[i + 1].startswith("-"):
                    i += 2
                    continue
                i += 1
                continue
            positional.append(tok)
            i += 1
        return positional
