#!/usr/bin/env python3
"""YOLT grammar-driven Bash classifier.

Walks a tree-sitter-bash AST instead of string-walking. Each AST node type
maps to a visitor: `command` reconstructs argv and calls into the rule
classifier, `redirected_statement` checks redirect targets, control-flow
nodes (`for_statement`, `if_statement`, `while_statement`, `case_statement`,
`subshell`, ...) are walked transparently into their bodies.

Design rationale: see GitHub issue #4. The previous string walker
accumulated quote-state edge cases (the bash `'\\''` close-escape-open
idiom inside `$(...)` is the trigger that broke this open). A maintained
grammar removes the whole class.
"""

import codecs
import itertools
import json
import os
import re
import sys
from fnmatch import fnmatch
from pathlib import Path

import tree_sitter_bash as _tsb
from tree_sitter import Language, Parser

from rule_classifier import (
    _expand_home,
    _is_unresolved_path,
    _write_target_note,
    shell_inline_index,
    _path_matches_safe_write_targets,
    _path_matches_target_list,
    DECISION_SAFE, DECISION_UNSAFE, DECISION_UNKNOWN, DECISION_DENY,
    DECISION_REJECT,
    CWD_UNRESOLVED,
    SUBSTITUTION_PLACEHOLDER,
    WRITE_CWDS,
    SPLIT_WORDS,
    RuleClassifier,
    aggregate_decisions,
    load_shell_rules,
)


_BASH_LANG = Language(_tsb.language())

# Redirect-target node types that carry readable surface text. A
# `concatenation` is the `$HOME/path` shape; the expansions are a bare
# `$VAR` target, which resolves to no known-safe glob and so costs a prompt.
_REDIR_TARGET_NODES = ("concatenation", "simple_expansion", "expansion")

# A write redirect whose target could not be read. Distinct from None, which
# means "not a write redirect at all" -- see #128.
UNEXTRACTABLE_WRITE_TARGET = object()

_PYTHON_INTERPRETERS = {
    "python", "python3",
    "python3.10", "python3.11", "python3.12", "python3.13",
}

_BASH_INTERPRETERS = {"bash", "sh", "zsh", "dash", "ksh"}

_VAR_REF_RE = re.compile(
    r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))")
# Expansions `_expand_home` resolves from the environment when the line
# never spells them. A line that does spell one leaves it unresolved: which
# binding is in force at the write (an assignment, `unset`, `read`, ...) is
# not something this reads.
_ENV_PATH_VARS = {"HOME", "TMPDIR"}
# Shell values that are always digits, so they cannot carry `/` or `..`
# out of the directory a target names.
_DIGIT_PARAMS_RE = re.compile(r"\$(?:[$!?#]|\{[$!?#]\})")
_DIGIT_VARS = {"RANDOM", "PPID", "SECONDS", "LINENO", "UID", "EUID"}
# Names the shell itself sets or reads (`read`, `cd`, `getopts`, word
# splitting, ...): never resolved from an assignment on the line.
_SHELL_MANAGED_VARS = {
    "REPLY", "OPTARG", "OPTIND", "MAPFILE", "PWD", "OLDPWD", "IFS",
    "CDPATH", "PATH", "COPROC", "PIPESTATUS", "FUNCNAME", "GROUPS", "_",
}
# Commands that can bind any variable out of sight of a static reading.
_VAR_OPAQUE_COMMANDS = {"eval", "source", ".", "trap"}
# Builtins that bind the variable named by an argument. Their arguments
# must be plain words, or the name may be assembled where `_spelled`
# cannot see it (`read F\OO`, `declare ${X}OO=...`).
_VAR_BINDING_COMMANDS = {
    "read", "mapfile", "readarray", "getopts", "unset", "printf", "let",
    "select", "export", "declare", "typeset", "local", "readonly",
}
# Prefixes that run the next word as the command (`builtin unset X`,
# `time read X`); their own options are skipped.
_VAR_PREFIX_COMMANDS = {"builtin", "command", "time"}
# A backslash escape in an unquoted word that bash turns into the plain
# character. Only characters no later stage reads as syntax: `\~`, `\$`,
# `\*` and the like keep their backslash, since without it they would look
# like a home directory, a variable or a glob that bash never expands.
_WORD_ESCAPE_RE = re.compile(r"\\([A-Za-z0-9_./:=+@%\n-])")
_WORD_CONTINUATION_RE = re.compile(rb"(?:\\\n)+")
# `{fd}` right before a redirect names the variable that gets the descriptor.
_FD_VARIABLE_RE = re.compile(r"\{[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]*\])?\}")
# The rest of a redirect target that can be appended as it is written.
_TARGET_REST_RE = re.compile(r"[A-Za-z0-9_%./:=+,@$-]*")
_REDIRECT_NODES = ("file_redirect", "heredoc_redirect", "herestring_redirect")
_PLAIN_WORD_RE = re.compile(r"^[A-Za-z0-9_%./:=+,@-]*$")
_MAX_VAR_VALUES = 16
_MAX_VAR_DEPTH = 8
_MKTEMP_SAFE_FLAGS = {"-d", "-q", "-u", "--directory", "--quiet", "--dry-run"}

# Words bash reads as syntax in command position. tree-sitter-bash knows
# them too, so one that surfaces as a command's name marks a place where
# the grammar gave up on a compound command and read its words as a simple
# one: after `!`, `{ rm x; }` becomes a command named `{` with `rm` as an
# argument. `time` is not here: the rules treat it as a wrapper, and
# `_misparsed_reserved_word` looks at what it wraps.
_RESERVED_COMMAND_WORDS = {
    "{", "}", "!", "if", "then", "elif", "else", "fi", "for", "while",
    "until", "do", "done", "case", "esac", "select", "function", "coproc",
}

_WRITE_REDIR_OPS = {">", ">>", "&>", "&>>", "1>", "1>>", "2>", "2>>",
                    ">|", ">&"}


class GrammarClassifier:
    """Top-level classifier. Parses Bash via tree-sitter, walks the AST,
    and aggregates per-command decisions."""

    MAX_RECURSION_DEPTH = 8

    def __init__(self, rules, python_analyzer_factory=None, cwd=None,
                 policy=None):
        self.rules = rules
        self.python_analyzer_factory = python_analyzer_factory
        # The shell's directory when the command starts, and the deny
        # policy that may consult git state there. `_cwd` is re-derived per
        # `classify()` call because a leading `cd` moves it.
        self.cwd = cwd
        self.policy = policy
        self._cwd = cwd
        self.safe_write_targets = list(rules.get("safe_write_targets", ["/dev/null"]))
        self.unsafe_write_targets = list(rules.get("unsafe_write_targets", []))
        self._rules = RuleClassifier(
            rules,
            python_analyzer_factory=python_analyzer_factory,
            bash_analyzer=self._bash_inline_analyzer,
            in_directory=self._in_directory,
        )
        self._parser = Parser(_BASH_LANG)
        self._vars = None
        # What `cat <<EOF |` feeds to the command after the pipe, keyed by
        # that command's start byte, as `_shell_stdin` returns it.
        self._piped_stdin = {}

    # --- Public API ---

    def classify(self, command, _depth=0):
        if _depth > self.MAX_RECURSION_DEPTH:
            return (DECISION_UNSAFE, "max recursion depth")
        if not command or not command.strip():
            return (DECISION_SAFE, "empty")

        src = command.encode("utf-8")
        tree = self._parser.parse(src)
        root = tree.root_node

        # Bash runs what the grammar cannot parse -- an unterminated
        # heredoc only warns, and a line the grammar rejects may be one bash
        # accepts. Unknown would be silence in the hook, so it asks.
        if root.has_error:
            return (DECISION_UNSAFE, "tree-sitter parse error")

        # A shape the grammar parses differently from bash is not judged:
        # every verdict below would be read off the wrong tree.
        misparsed = self._misparsed_reserved_word(root, src) \
            or self._misparsed_redirect(root, src)

        cwds_token = None
        if _depth == 0:
            self._cwd = self.cwd
            cwds_token = WRITE_CWDS.set(
                (os.path.abspath(self.cwd),) if self.cwd else None)

        # Each parse has its own variables: a `bash -c` body cannot see
        # the outer line's assignments, and must not replace them.
        # The same goes for the piped scripts, whose keys are offsets into
        # this source.
        # And a `cd` in there does not move this shell.
        outer_vars, outer_piped = self._vars, self._piped_stdin
        outer_cwd = self._cwd
        self._vars = self._scan_variables(root, src)
        self._piped_stdin = {}
        try:
            decisions = []
            self._walk(root, src, decisions, _depth)
        finally:
            self._vars, self._piped_stdin = outer_vars, outer_piped
            self._cwd = outer_cwd
            if cwds_token is not None:
                WRITE_CWDS.reset(cwds_token)
        if misparsed is not None:
            # The walk still ran, for one purpose: a deny. A misparsed
            # redirect leaves every argv as bash has it, so the deny policy
            # reads the right words. A reserved word read as a command name
            # does not, and a deny may be missed there; one that is found
            # still stands, since it only makes the answer stricter. Every
            # other verdict read off the tree is dropped in favor of the
            # reject.
            if decisions:
                result = aggregate_decisions(decisions)
                if result[0] == DECISION_DENY:
                    return result
            return (DECISION_REJECT, misparsed)
        if not decisions:
            return (DECISION_SAFE, "no commands")
        return aggregate_decisions(decisions)

    _REASON_SLICE_MAX = 80

    def _misparsed_redirect(self, root, src):
        """The rewrite advice for the first pipeline stage that is a
        redirect the grammar hangs on a whole `&&`/`||` list, or None when
        the line has none.

        Bash binds a redirect to the one command it follows, so
        `cd d && git log 2>&1 | head` runs as `cd d && (git log 2>&1 | head)`.
        tree-sitter-bash instead yields

            pipeline
              redirected_statement
                list               'cd d && git log'
                file_redirect      '2>&1'
              command              'head'

        which makes `cd d` a pipeline stage and puts the redirect on both
        commands. Nothing here re-derives what bash would do: the shape is
        the reason, and the advice is built from source text alone.

        Without the pipe (`cd d && git log 2>&1`) the redirect still hangs
        on the list, but the list is not a stage of anything and
        `_walk_redirected` reads it as bash does, so that shape is judged."""
        stack = [root]
        node = None
        while stack:
            n = stack.pop()
            if n.type == "redirected_statement" \
                    and n.parent is not None and n.parent.type == "pipeline" \
                    and self._first_child(n, "list") is not None:
                node = n
                break
            stack.extend(reversed(n.children))
        if node is None:
            return None

        def clip(text):
            text = text.split("\n", 1)[0].strip()
            if len(text) > self._REASON_SLICE_MAX:
                text = text[:self._REASON_SLICE_MAX] + "..."
            return text

        lst = self._first_child(node, "list")
        last = lst.named_children[-1]
        last_text = clip(self._slice(last, src))
        redirects = [c for c in node.children
                     if c.type in ("file_redirect", "heredoc_redirect")]
        redir_text = clip(self._slice(redirects[0], src))
        retval = (
            "redirect `{}` follows the `&&`/`||` list `{}` inside a pipeline: "
            "bash pipes `{}` alone, the parser the whole list, so yolt does "
            "not judge this line. Rewrite it"
        ).format(redir_text, clip(self._slice(lst, src)), last_text)

        # Only grouping is offered. It is the one rewrite that keeps the
        # line's meaning: `git -C DIR` and a `cd` on its own line each
        # change what runs, or where, in some case.
        if any(c.type == "heredoc_redirect" for c in redirects):
            # `{ CMD <<EOF; }` on one line is a parse error: the brace
            # closes after the heredoc's end line.
            advice = (
                "brace the redirected command, closing the brace on the "
                "line after the heredoc ends: `{ CMD <<EOF`, the body, "
                "`EOF`, `}`")
        else:
            # A fixed template, never a copy of the line: a quoted rewrite
            # differs from the original in some case (an escaped trailing
            # space, a leading `!`, `time`, `|&`), and a template has
            # nothing in it that can.
            advice = (
                "group the redirected command with its redirect and "
                "keep every operator as written, as in "
                "`A && { CMD 2>&1; } | NEXT` (or `A || { CMD 2>&1; } | "
                "NEXT`), with `! ( CMD 2>&1 )` as the group when a `!` "
                "leads CMD")
        return "{}: {}.".format(retval, advice)

    def _misparsed_reserved_word(self, root, src):
        """The rewrite advice for the first command the grammar built out
        of a compound command's words, or None when the line has none.

        Two shapes. A command whose name is a reserved word: bash reads
        `! { rm x; }` as a negated group, tree-sitter-bash as

            negated_command
              command            '{ rm x'
                command_name     '{'
            command              '}'

        so `rm` is an argument and is never judged. And `time` in front of
        a compound command, which bash times as a whole and the grammar
        reads as `time` with the compound's words, or a subshell, as its
        arguments. Only an unquoted word counts: `'{' x` and `./if x` run
        a program by that name in bash too."""
        hit = None
        stack = [root]
        while stack and hit is None:
            n = stack.pop()
            stack.extend(reversed(n.children))
            if n.type != "command":
                continue
            name = self._first_child(n, "command_name")
            if name is None or len(name.children) != 1 \
                    or name.children[0].type != "word":
                continue
            words = self._slice(name, src).split()
            if not words:
                continue
            if words[0] in _RESERVED_COMMAND_WORDS:
                hit = words[0]
            elif words == ["time"]:
                for c in n.children[n.children.index(name) + 1:]:
                    text = self._slice(c, src)
                    if c.type == "word" and text.startswith("-"):
                        continue
                    if c.type == "subshell" or (
                            c.type == "word"
                            and text in _RESERVED_COMMAND_WORDS):
                        hit = "time"
                    break
        if hit is None:
            return None
        if hit == "time":
            return (
                "`time` is followed by a compound command or a `!`: bash "
                "times all of it, the parser reads its words as arguments "
                "of `time`, so yolt does not judge this line. Rewrite it: "
                "time a shell that runs it, as in `time bash -c 'CMDS'`.")
        if hit == "coproc":
            return (
                "`coproc` runs what follows it as a coprocess, which the "
                "parser reads as arguments of a command named `coproc`, so "
                "yolt does not judge this line. Rewrite it without "
                "`coproc`.")
        return (
            "`{}` is in command position: bash reads it as shell syntax, "
            "the parser as the name of a command, so yolt does not judge "
            "this line. Rewrite it: after a `!`, put the compound command "
            "in a subshell, as in `! ( CMDS )`.").format(hit)

    def suggest_allow_pattern(self, command):
        """Best-effort `Bash(...)` allow hint for a single primary command.

        This is intentionally narrow and only covers the self-PR workflow
        write shapes we document today. Compound shells with multiple
        primary commands return `None` rather than guessing."""
        if not command or not command.strip():
            return None

        src = command.encode("utf-8")
        tree = self._parser.parse(src)
        root = tree.root_node
        if root.has_error:
            return None

        commands = []
        self._collect_primary_command_nodes(root, commands)
        if len(commands) != 1:
            return None

        argv = self._argv_from_command(commands[0], src)
        if not argv:
            return None
        return self._suggest_allow_pattern_from_argv(argv)

    # --- AST walker ---

    _CHILD_SHELLS = ("command_substitution", "process_substitution",
                     "subshell")

    def _walk(self, node, src, decisions, _depth):
        t = node.type

        if t == "command":
            self._walk_leading_redirects(node, src, decisions, _depth)
            d, r = self._classify_command_node(node, src, _depth)
            decisions.append((d, r))
            return

        if t == "redirected_statement":
            self._walk_redirected(node, src, decisions, _depth)
            return

        if t == "variable_assignment":
            for c in node.children:
                if c.type in ("command_substitution", "process_substitution"):
                    self._walk(c, src, decisions, _depth)
            return

        if t == "function_definition":
            # Defining a function does not run it. Body is dormant.
            return

        # Pass through: program, list, pipeline, negated_command,
        # subshell, compound_statement, command_substitution,
        # process_substitution, if_statement, for_statement,
        # while_statement, case_statement, do_group, etc.
        outer_cwd = self._cwd
        for c in node.children:
            self._walk(c, src, decisions, _depth)
        # A `cd` in a child shell does not move the shell around it.
        if t in self._CHILD_SHELLS:
            self._cwd = outer_cwd

    def _walk_redirected(self, node, src, decisions, _depth):
        # What the redirects themselves run: a substitution in a target
        # (`> $(cmd)`, `< $(cmd)`, `2> >(cmd)`), a substitution in an
        # unquoted heredoc body, and a command chained after the heredoc
        # start (`cat <<EOF | sh`), which the grammar nests inside the
        # heredoc redirect.
        for c in node.children:
            if c.type == "file_redirect":
                self._collect_substitutions(c, src, decisions, _depth + 1)
            elif c.type == "heredoc_redirect":
                self._walk_heredoc_redirect(c, src, decisions, _depth)
        # The grammar hangs a trailing redirect on a whole `&&` list
        # (`cd /etc && echo hi > hosts`), so the target is judged before the
        # walk reaches the `cd`s in front of it. Directories only accumulate,
        # so taking them in now is safe for every shape.
        for cd in self._cd_commands(node):
            self._track_write_cwds(self._argv_from_command(cd, src))
        self._judge_write_redirects(self._file_redirects(node), src, decisions)

        # Words after a redirect belong to the command it follows. When that
        # is not a simple command (`export > f X=1`) nothing below reads
        # them, so the line asks.
        if self._tail_command(node) is None and any(
                self._words_after_redirect(c, src)
                for c in node.children if c.type in _REDIRECT_NODES):
            decisions.append((
                DECISION_UNSAFE,
                "words after a redirect that yolt cannot attach to a "
                "command. Write the redirect last"))

        cmd_node = self._first_child(node, "command")
        heredoc_node = self._first_child(node, "heredoc_redirect")
        # The grammar hangs a heredoc that follows an `&&`/`||` list on the
        # whole list (`cd d && python3 - <<EOF`); bash feeds it to the last
        # command. Without this the Python body was never analyzed. A shell
        # in that position is left alone: it stays "reads its script from
        # stdin", which asks.
        list_node = self._first_child(node, "list")
        list_tail = None
        if cmd_node is None and list_node is not None \
                and list_node.named_children[-1].type == "command":
            list_tail = list_node.named_children[-1]
        py_node = cmd_node if cmd_node is not None else list_tail
        if py_node is not None and heredoc_node is not None:
            argv = self._argv_from_command(py_node, src)
            # `-c`, `-m` or a script names the program, so the heredoc is
            # its input. In the list form the body is then left alone and
            # the command is judged like any other; the plain form keeps
            # judging both, as it always has.
            if py_node is list_tail and self._python_names_program(argv):
                argv = None
            if argv and os.path.basename(argv[0]) in _PYTHON_INTERPRETERS:
                body = self._heredoc_body(heredoc_node, src)
                if body is not None:
                    decisions.append(self._classify_python(
                        body, "{} <<heredoc".format(argv[0]),
                    ))
                    # Only a bare `python3` or `python3 -` reads its program
                    # from the heredoc. With anything else on the command
                    # line (`-c`, `-m`, a script, a substitution) the
                    # heredoc may be data, and the command is judged too.
                    stdin_source = argv[1:] in ([], ["-"])
                    if py_node is list_tail:
                        # The commands in front of it in the list still run.
                        for c in list_node.children:
                            if c != list_tail or not stdin_source:
                                self._walk(c, src, decisions, _depth)
                            else:
                                self._walk_around_python(
                                    c, src, decisions, _depth)
                        return
                    if stdin_source:
                        # Don't double-classify the bare argv.
                        self._walk_around_python(
                            cmd_node, src, decisions, _depth)
                        return

        for c in node.children:
            if c.type in ("file_redirect", "heredoc_redirect"):
                continue
            self._walk(c, src, decisions, _depth)

    def _walk_around_python(self, node, src, decisions, _depth):
        """Judge what else runs on a Python command whose program is in a
        heredoc: its leading redirects, and `cmd` in `X=$(cmd) python3`."""
        self._walk_leading_redirects(node, src, decisions, _depth)
        for c in node.children:
            if c.type != "file_redirect":
                self._collect_substitutions(c, src, decisions, _depth + 1)

    def _walk_leading_redirects(self, node, src, decisions, _depth):
        """Judge the redirects written in front of a command's name
        (`> f cmd`), which the grammar puts inside the command."""
        redirects = [c for c in node.children if c.type == "file_redirect"]
        for c in redirects:
            self._collect_substitutions(c, src, decisions, _depth + 1)
        self._judge_write_redirects(redirects, src, decisions)

    def _judge_write_redirects(self, redirects, src, decisions):
        """Append the decisions the redirects' write targets call for."""
        write_targets = []
        unresolved_target = None
        for c in redirects:
            t = self._redirect_write_target(c, src)
            if t is UNEXTRACTABLE_WRITE_TARGET:
                unresolved_target = self._slice(c.children[-1], src)
            elif t is not None:
                resolved = self._resolve_vars(t, c.start_byte)
                if resolved is None:
                    unresolved_target = t
                else:
                    write_targets.extend(resolved)
        # A target this cannot resolve to a path -- a variable the line
        # does not assign, a substitution, a node shape nobody anticipated
        # -- can name any file, protected ones included. Unknown would be
        # silence in the hook, so it asks.
        if unresolved_target is None:
            unresolved_target = next(
                (t for t in write_targets if _is_unresolved_path(t)), None)
        if unresolved_target is not None:
            decisions.append(
                (DECISION_UNSAFE,
                 "writes to a path that cannot be resolved statically "
                 "'{}' via redirection".format(unresolved_target)),
            )
            write_targets = [
                t for t in write_targets if not _is_unresolved_path(t)]
        # Evaluate EVERY write redirect with unsafe > unknown > safe
        # precedence. A safe first redirect must not mask a later unsafe or
        # unknown target -- e.g. `echo x > /tmp/ok > ~/.bashrc` and
        # `echo x > /tmp/ok 2> ~/.bashrc` both still write ~/.bashrc.
        # Deny list is checked before the safe list, so a protected path
        # (e.g. ~/.claude/settings.json) overrides a broader safe glob
        # (~/.claude/*) and classifies unsafe.
        unsafe_target = next(
            (t for t in write_targets if self._target_is_unsafe_write(t)),
            None,
        )
        if unsafe_target is not None:
            decisions.append(
                (DECISION_UNSAFE,
                 ("writes to protected path '{}' via redirection"
                  if _write_target_note(unsafe_target) == "protected path"
                  else "writes to a path that cannot be resolved statically "
                  "'{}' via redirection").format(unsafe_target)),
            )
            # Symmetric with the unknown branch below: record and continue.
            # Returning here masked the command's own reason --
            # `rm -rf /tmp/x > ~/.bashrc` reported only the redirect, never
            # `rm: mutating`. The verdict is unsafe either way, so this was
            # never a security gap, but the reason is not decoration:
            # `scripts/replay_unsafe.py` groups the corpus BY reason and #100
            # drafts the non-delegable list from that grouping.
        # A target already reported as unsafe must not ALSO be reported as
        # unclassifiable: an unsafe target is not a safe one, so the bare
        # `not safe` test fired for it too and one redirect recorded two
        # decisions. Aggregation picked the right verdict either way, which
        # is why it was invisible, but "writes to a protected path" and
        # "could not be classified" are contradictory claims about the same
        # token.
        if any(
            not self._target_is_safe_write(t)
            and not self._target_is_unsafe_write(t)
            for t in write_targets
        ):
            decisions.append(
                (DECISION_UNKNOWN, "writes to a file via redirection"),
            )
            # Deliberately NOT returning. An unknown redirect target must not
            # mask the command's own verdict: `terraform destroy ... > $LOG`
            # is `terraform destroy: mutating` first and an unclassifiable
            # redirect second. Aggregation already ranks unsafe above unknown,
            # so falling through yields the stricter of the two rather than
            # whichever was noticed first.

    @staticmethod
    def _python_names_program(argv):
        """Whether a Python command line names its own program (`-c`, `-m`
        or a script path), so that stdin is input and not source. False on
        any doubt: a bare `-`, no program at all, or a word that is not
        plain text."""
        i = 1
        while i < len(argv):
            a = argv[i]
            if a in ("-c", "-m"):
                return True
            if a in ("-W", "-X", "--check-hash-based-pycs"):
                i += 2
                continue
            if not a or a == "-" or _PLAIN_WORD_RE.match(a) is None:
                return False
            if not a.startswith("-"):
                return True
            if not a.startswith("--"):
                # A cluster: `-uc` is `-u -c`, and `-W`/`-X` take the rest
                # of the token, or the next argument, as their value.
                for j, ch in enumerate(a[1:], 1):
                    if ch in "cm":
                        return True
                    if ch in "WX":
                        i += j == len(a) - 1
                        break
            i += 1
        return False

    # --- Command classification ---

    def _classify_command_node(self, node, src, _depth):
        split = []
        argv = self._argv_from_command(node, src, split)
        token = SPLIT_WORDS.set(frozenset(
            self._resolve_arg(a, node.start_byte)
            for a, s in zip(argv, split) if s))
        try:
            result = self._classify_command_words(node, src, _depth)
        finally:
            SPLIT_WORDS.reset(token)
        # Bash expands `r{m,} -rf d` to `rm -rf d` before it looks for a
        # command, so the words judged above are not the words that run.
        # Nothing here expands them: the line asks, and a stronger verdict
        # read off the written words (a deny, a mutating rule) still stands.
        if self._has_brace_expansion(node, src):
            return aggregate_decisions([result, (
                DECISION_UNSAFE,
                "brace expansion: bash runs other words than the ones "
                "written. Write the words out, or quote the braces if they "
                "are literal")])
        return result

    def _has_brace_expansion(self, command_node, src):
        """True when the command's name or one of its arguments holds an
        unquoted `{a,b}` or `{a..b}`.

        The grammar gives a numeric sequence as a `brace_expression`,
        alone or inside a `concatenation`, and every other form as a
        `concatenation` with `{` and `}` as words of their own. A pair
        with no `,` or `..`
        between them (`HEAD@{1}`, `{}`, `-I{}`) is literal in bash too.
        A quoted or escaped brace is not a word of its own, so it is never
        counted."""
        words = []
        for c in self._command_words(command_node, src):
            words.extend(c.children if c.type == "command_name" else [c])
        for w in words:
            if w.type == "brace_expression":
                return True
            if w.type != "concatenation":
                continue
            inner = None
            for part in w.children:
                if part.type == "brace_expression":
                    return True
                text = self._slice(part, src)
                if part.type == "word" and text == "{":
                    if inner is None:
                        inner = ""
                    else:
                        inner += text
                elif inner is not None:
                    if part.type == "word" and text == "}":
                        if "," in inner or ".." in inner:
                            return True
                        inner = None
                    else:
                        inner += text
        return False

    def _classify_command_words(self, node, src, _depth):
        argv = self._argv_from_command(node, src)
        if not argv:
            return (DECISION_SAFE, "empty command")
        argv = [self._resolve_arg(a, node.start_byte) for a in argv]

        cmd_name = os.path.basename(argv[0])

        # Argv is built; classify any nested $(...) / <(...) inside the
        # argument nodes separately so destructive substitutions can't
        # smuggle past as opaque placeholders. This includes a `-c` script:
        # the outer shell runs `$(...)` in `bash -c "echo $(...)"`.
        sub_decisions = []
        # `_walk` has already done the redirects in front of the name.
        for c in node.children:
            if c.type != "file_redirect":
                self._collect_substitutions(c, src, sub_decisions, _depth + 1)

        # bash -c '<script>' / sh -c '<script>': re-parse the body.
        # `-c` may sit in a cluster (`bash -lc '...'`); the script is the
        # next argument either way.
        c_flag = None
        if cmd_name in _BASH_INTERPRETERS:
            idx = shell_inline_index(argv[1:])
            c_flag = idx + 1 if idx is not None else None
        if c_flag is not None:
            idx = c_flag
            if idx + 1 < len(argv):
                inline = argv[idx + 1]
                d, r = self.classify(inline, _depth=_depth + 1)
                return aggregate_decisions(sub_decisions + [
                    (d, "{} -c -> {}".format(cmd_name, r))])

        if cmd_name in _BASH_INTERPRETERS:
            return aggregate_decisions(
                sub_decisions + [self._classify_shell(node, argv, src, _depth)])

        # Sourcing a shell profile yolt protects from writes runs nothing
        # an agent could have put there, and the login shell runs it anyway.
        # Only while nothing on the line can point HOME elsewhere.
        if cmd_name in ("source", ".") and self._vars is not None \
                and not self._spelled("HOME") and not self._vars["rebinds"] \
                and self._sources_protected_profile(node, src):
            return aggregate_decisions(sub_decisions + [
                (DECISION_UNKNOWN,
                 "{}: a shell profile yolt protects from writes".format(
                     cmd_name))])

        # A literal `cd` moves the directory the policy layer will judge,
        # and it has to be tracked before the sibling commands are
        # classified: `cd <repo> && git push` is the whole reason this
        # exists.
        if cmd_name == "cd":
            self._track_cd(argv)

        result = self._rules.classify_tokens(argv)
        result = self._maybe_deny_by_policy(argv, result)
        if sub_decisions:
            return aggregate_decisions(sub_decisions + [result])
        return result

    def _cd_commands(self, node):
        """Every `cd` command in a redirected statement's body."""
        out, stack = [], [c for c in node.children
                          if c.type not in ("file_redirect", "heredoc_redirect")]
        while stack:
            n = stack.pop()
            if n.type == "command":
                name = self._first_child(n, "command_name")
                if name is not None and name.text == b"cd":
                    out.append(n)
            stack.extend(n.children)
        return out

    def _track_write_cwds(self, argv):
        """Add the directory a `cd` may move to to WRITE_CWDS, the set a
        relative write target is judged against. Every directory the line
        may be in is kept, not only the last: the walk is in source order,
        but a `cd` in a subshell, a branch or a failed `cd` leaves the
        shell where it was. One the walker cannot resolve makes every
        later relative target unresolved."""
        cwds = WRITE_CWDS.get()
        if cwds is None or cwds == CWD_UNRESOLVED:
            return
        args = [a for a in argv[1:] if a != "--"]
        args = [a for a in args if not (a.startswith("-") and a != "-")]
        target = args[0] if args else "~"
        if target == "~" or target.startswith("~/"):
            home = os.environ.get("HOME")
            if not home or self._vars is None or not self._env_var_ok("HOME"):
                WRITE_CWDS.set(CWD_UNRESOLVED)
                return
            target = home + target[1:]
        if target == "-" or target.startswith("~") or any(
                ch in target for ch in "$`*{}?[") \
                or SUBSTITUTION_PLACEHOLDER in target:
            WRITE_CWDS.set(CWD_UNRESOLVED)
            return
        added = [os.path.normpath(os.path.join(c, target)) for c in cwds]
        merged = tuple(dict.fromkeys(cwds + tuple(added)))
        WRITE_CWDS.set(merged if len(merged) <= _MAX_VAR_VALUES
                       else CWD_UNRESOLVED)

    def _track_cd(self, argv):
        """Follow a literal `cd` so the policy layer judges the directory
        the later commands actually run in.

        `cd /path/to/worktree && git push --force` is the shape this exists
        for. Anything the walker cannot resolve statically -- an expansion,
        `cd -`, a substitution -- sets the tracked directory to None, which
        disables the policy for the rest of the invocation rather than
        letting it judge the wrong tree.
        """
        # `cd -` is the previous directory, which no static walk can know.
        # It has to be tested BEFORE flags are filtered out, or it is
        # discarded as a flag and `cd -` silently resolves to $HOME -- which
        # is both wrong and the opposite of unresolvable.
        self._track_write_cwds(argv)
        raw = argv[1:]
        if "-" in raw:
            self._cwd = None
            return
        args = [a for a in raw if not a.startswith("-")]
        if not args:
            self._cwd = os.path.expanduser("~")
            return
        target = args[0]
        # Anything the walker cannot resolve to one literal path. Brace
        # expansion and `?` are here for completeness rather than risk:
        # an unexpanded `{a,b}` would not exist on disk, so the probe would
        # fail and deny nothing either way. Marking it explicitly keeps the
        # unresolvable set a statement of intent instead of a list of the
        # cases someone happened to think of.
        if any(ch in target for ch in "$`*{}?"):
            self._cwd = None
            return
        target = os.path.expanduser(target)
        if os.path.isabs(target):
            self._cwd = target
        elif self._cwd is not None:
            self._cwd = os.path.normpath(os.path.join(self._cwd, target))

    def _maybe_deny_by_policy(self, argv, result):
        """Give the policy layer a chance to upgrade `unsafe` -> `deny`.

        Only `unsafe` is offered. The policy exists to refuse a narrow set
        of writes the static rules already flagged; it must never be able
        to reach something the rules cleared, so `safe` and `unknown` are
        not routed through it.

        What a `None` from the policy means, since it is the common case
        and the reason this is safe:

            SOLO          -> no deny; `unsafe` stands, operator is asked
            UNDETERMINED  -> no deny; `unsafe` stands, operator is asked
            SHARED        -> deny

        `UNDETERMINED` is not a pessimistic default or a retry signal. It
        is every probe failure -- git missing, `user.email` unset, remote
        never fetched, timeout, garbled output -- and it deliberately lands
        in the same bucket as SOLO. The ancestor of this policy (#82) used
        the same probes to *grant*, where collapsing "definitely not" into
        "cannot tell" was safe. Inverted it is not: an unset `user.email`
        read as SHARED would deny every force push in the repository.

        See `git_policy.authorship`, and the tests in
        `tests/test_git_policy.py` -- `FailedProbeNeverDenies` at the
        policy layer, `ProbeFailureNeverDeniesThroughTheClassifier` at this
        one.
        """
        if self.policy is None or result[0] != DECISION_UNSAFE:
            return result
        reason = self._policy_reason(argv, (self._cwd,) * 3, 0)
        if reason is None:
            return result
        return (DECISION_DENY, reason)

    def _in_directory(self, directory, physical, judge):
        """`judge()` as if a `cd` to `directory` came first, for a command
        that `env -C` moves. The shell itself stays where it is. With
        `physical` the path is taken as `chdir` takes it: symlinks are
        followed before `..`, and `~` is a name."""
        cwd, token = self._cwd, WRITE_CWDS.set(WRITE_CWDS.get())
        try:
            if physical and "$" not in directory \
                    and SUBSTITUTION_PLACEHOLDER not in directory \
                    and (cwd is not None or os.path.isabs(directory)):
                directory = os.path.realpath(
                    os.path.join(cwd or "/", directory))
            self._track_cd(self._cd_argv(directory))
            return judge()
        finally:
            self._cwd = cwd
            WRITE_CWDS.reset(token)

    @staticmethod
    def _cd_argv(directory):
        # `env -C -` names a directory; `cd -` does not.
        if directory.startswith("-"):
            directory = "./" + directory
        return ["cd", directory]

    def _policy_reason(self, argv, cwds, _depth):
        """The policy's deny reason for `argv` or for any command a wrapper
        in it may run (`env`, `nice`, `timeout`, `command`, ...), read at
        the same start positions the rule classifier classifies (#178).
        `cwds` holds the directory under each of the rule layer's
        CHDIR_READINGS of an `env -C`; a deny in any stands."""
        for cwd in dict.fromkeys(cwds):
            reason = self.policy.evaluate(argv, cwd)
            if reason is not None:
                return reason
        if _depth > self.MAX_RECURSION_DEPTH:
            return None
        cmd_name = os.path.basename(argv[0])
        spec = self._rules.commands.get(cmd_name)
        if not spec or spec.get("default") != "delegate_to_argument":
            return None
        readings = self._rules.wrapped_commands(cmd_name, argv[1:], spec)
        if readings is None:
            return None
        argvs, directory, _, _ = readings
        if directory is not None:
            shell_cwd = self._cwd
            moved = [cwds[0]]
            for start, physical in ((cwds[1], False), (cwds[2], True)):
                self._cwd = start
                moved.append(self._in_directory(
                    directory, physical, lambda: self._cwd))
            self._cwd = shell_cwd
            cwds = tuple(moved)
        for wrapped in argvs:
            reason = self._policy_reason(wrapped, cwds, _depth + 1)
            if reason is not None:
                return reason
        return None

    def _walk_heredoc_redirect(self, node, src, decisions, _depth):
        """Classify what a heredoc redirect runs besides its target, which
        `_walk_redirected` judges with the other write targets."""
        start = self._first_child(node, "heredoc_start")
        quoted = start is not None and any(
            ch in self._slice(start, src) for ch in "'\"\\")
        # `cat <<EOF | sh`: the grammar nests the pipe inside the heredoc
        # redirect, and the first command after it reads the body on stdin.
        feeder = self._first_child(node.parent, "command") \
            if node.parent is not None else None
        if feeder is not None:
            argv = self._argv_from_command(feeder, src)
            if argv and os.path.basename(argv[0]) == "cat" \
                    and all(a == "-" or a.startswith("-") for a in argv[1:]):
                pipe = self._first_child(node, "pipeline")
                reader = self._first_command(pipe) if pipe is not None else None
                if reader is not None:
                    self._piped_stdin[reader.start_byte] = \
                        self._shell_stdin(feeder, src)
        for c in node.children:
            if c.type == "file_redirect" or c in node.children_by_field_name(
                    "argument"):
                self._collect_substitutions(c, src, decisions, _depth + 1)
            elif c.type == "heredoc_body":
                if quoted:
                    continue
                subs = []
                self._collect_substitutions(c, src, subs, _depth + 1)
                decisions.extend(subs)
                # The grammar does not parse every substitution in a body
                # (backticks, `<<-` bodies), and the shell runs them all.
                body = self._slice(c, src)
                parsed = self._count_nodes(c, "command_substitution")
                if "`" in body or body.count("$(") > parsed:
                    decisions.append(
                        (DECISION_UNSAFE,
                         "heredoc body runs a command substitution that "
                         "could not be parsed"))
            elif c.type not in ("heredoc_start", "heredoc_end"):
                self._walk(c, src, decisions, _depth)

    def _heredoc_script(self, node, src):
        """A heredoc's body as a shell would read it, `(text, literal)`:
        literal when the delimiter is quoted or the body has nothing the
        shell expands. None when there is no body."""
        start = self._first_child(node, "heredoc_start")
        body = self._first_child(node, "heredoc_body")
        if body is None:
            return None
        text = self._slice(body, src)
        if any(c.type == "<<-" for c in node.children):
            text = "\n".join(line.lstrip("\t") for line in text.split("\n"))
        quoted = start is not None and any(
            ch in self._slice(start, src) for ch in "'\"\\")
        literal = quoted or not any(ch in text for ch in "$`\\")
        return (text, literal)

    def _sources_protected_profile(self, node, src):
        """Whether `node` is `source FILE` / `. FILE` with FILE a literal
        path that is itself on the unsafe write-target list, not a glob."""
        argv = self._argv_from_command(node, src)
        if len(argv) < 2 or os.path.basename(argv[0]) not in ("source", "."):
            return False
        path = argv[1]
        for prefix in ("$HOME/", "${HOME}/"):
            if path.startswith(prefix):
                path = "~/" + path[len(prefix):]
        if any(ch in path for ch in "$`*?[{\\") or not path.startswith(("/", "~/")):
            return False
        path = _expand_home(path)
        return any(_expand_home(t) == path for t in self.unsafe_write_targets
                   if not any(ch in t for ch in "*?[{"))

    def _first_command(self, node):
        """The leftmost command under `node`: the one a pipe feeds."""
        n = node
        while n is not None and n.type != "command":
            n = next((c for c in n.children if c.type not in ("|", "|&")), None)
        return n

    def _classify_shell(self, node, argv, src, _depth):
        """A shell run without `-c`: its script is a file yolt does not
        read, stdin yolt cannot see, or a literal heredoc / herestring,
        which is classified line by line like any other command."""
        name = os.path.basename(argv[0])
        # The argv walk keeps a herestring as a word; it is stdin, not a
        # script argument.
        args = [a for a in argv[1:] if not a.startswith("<<<")]
        reads_stdin = noexec = False
        i = 0
        while i < len(args):
            a = args[i]
            if a == "--":
                i += 1
                break
            if a in ("--version", "--help") and len(args) == 1:
                return (DECISION_UNKNOWN, "{} {}".format(name, a))
            if a.startswith("--"):
                i += 1
                continue
            if len(a) > 1 and a[0] in "-+":
                reads_stdin = reads_stdin or "s" in a[1:]
                noexec = noexec or "n" in a[1:]
                i += 2 if ("o" in a[1:] or "O" in a[1:]) else 1
                continue
            break
        if noexec:
            return (DECISION_UNKNOWN, "{} -n: syntax check only".format(name))
        if i < len(args) and not reads_stdin:
            return (DECISION_UNSAFE,
                    "{} runs script '{}', which yolt does not read".format(
                        name, args[i]))
        scripts, provable = self._shell_stdin(node, src)
        piped = self._piped_stdin.get(node.start_byte)
        if piped is not None:
            # A redirect of its own takes the place of the pipe.
            provable = piped[1] and not self._stdin_redirects(node, src)
            scripts = piped[0] + scripts
        if not scripts:
            return (DECISION_UNSAFE,
                    "{} reads its script from stdin, which yolt cannot "
                    "see".format(name))
        decisions = []
        for text, literal in scripts:
            if literal:
                d, r = self.classify(text, _depth=_depth + 1)
                decisions.append((d, "{} <<script -> {}".format(name, r)))
            else:
                decisions.append((
                    DECISION_UNSAFE,
                    "{} reads a script with expansions yolt cannot "
                    "resolve".format(name)))
        if not provable:
            decisions.append((
                DECISION_UNSAFE,
                "{}: yolt cannot tell which redirect its script comes "
                "from. Give it one heredoc or herestring".format(name)))
        return aggregate_decisions(decisions)

    def _stdin_redirects(self, command_node, src):
        """The redirects that may feed a command's stdin, as `(node,
        direct)`. `direct` is False for one the grammar hangs on a list,
        pipeline or negation that the command ends.

        A redirect of another descriptor (`3<f`) is left out only when it
        is no heredoc or herestring; `_shell_stdin` tells those apart."""
        found = [(c, True) for c in command_node.children
                 if c.type in _REDIRECT_NODES]
        node, parent = command_node, command_node.parent
        while parent is not None and parent.type in self._TAIL_PARENTS \
                and self._tail_child(parent) == node:
            if parent.type == "redirected_statement":
                found += [(c, node == command_node) for c in parent.children
                          if c.type in _REDIRECT_NODES]
            node, parent = parent, parent.parent
        # `bash <<EOF < f`: the grammar puts the second in the first.
        for n, direct in list(found):
            if n.type == "heredoc_redirect":
                found += [(c, direct) for c in n.children
                          if c.type in _REDIRECT_NODES]
        return [(n, direct) for n, direct in found
                if n.type != "file_redirect" or self._reads_stdin(n, src)]

    def _reads_stdin(self, file_redirect, src):
        """Whether a file redirect sets descriptor 0. `{fd}< f` counts too,
        which only makes the answer stricter."""
        fd = self._first_child(file_redirect, "file_descriptor")
        if fd is not None:
            return self._slice(fd, src).strip("0") == ""
        return any(c.type.startswith("<") for c in file_redirect.children)

    def _shell_stdin(self, command_node, src):
        """`(scripts, provable)`: the text of every heredoc and herestring
        on the command, each as `(text, literal)`, and whether the command
        provably reads the one script there. It does not when a second
        redirect of stdin may win, when the script goes to another
        descriptor (`3<<EOF`, `{fd}<<EOF`), or when the grammar hangs the
        redirect on a statement around the command."""
        redirects = self._stdin_redirects(command_node, src)
        scripts = []
        provable = len(redirects) == 1
        for n, direct in redirects:
            script = None
            if n.type == "heredoc_redirect":
                script = self._heredoc_script(n, src)
            elif n.type == "herestring_redirect":
                script = self._herestring_script(n, src)
            if script is not None:
                scripts.append(script)
            fd = self._first_child(n, "file_descriptor")
            if script is None or not direct \
                    or src[n.start_byte - 1:n.start_byte] == b"}" \
                    or (fd is not None and self._slice(fd, src).strip("0")):
                provable = False
        return scripts, provable

    def _herestring_script(self, h, src):
        """The literal text of a `<<<` herestring, `(text, literal)`."""
        if not h.named_children:
            return None
        v = h.named_children[0]
        text = self._slice(v, src)
        # At a backslash-newline the grammar ends the word and bash does
        # not: the script goes on in what follows.
        if src[h.end_byte:h.end_byte + 1] == b"\\":
            return (text, False)
        if v.type == "raw_string":
            return (text[1:-1], True)
        if v.type == "string":
            text = text[1:-1]
        elif v.type != "word":
            return (text, False)
        return (text, not any(ch in text for ch in "$`\\"))

    @staticmethod
    def _count_nodes(node, node_type):
        count, stack = 0, [node]
        while stack:
            n = stack.pop()
            count += n.type == node_type
            stack.extend(n.children)
        return count

    def _collect_substitutions(self, node, src, decisions, _depth):
        if node.type in ("command_substitution", "process_substitution"):
            self._walk(node, src, decisions, _depth)
            return
        for c in node.children:
            self._collect_substitutions(c, src, decisions, _depth)

    def _collect_primary_command_nodes(self, node, commands):
        if node.type in ("command_substitution", "process_substitution",
                         "function_definition"):
            return
        if node.type == "redirected_statement":
            cmd = self._first_child(node, "command")
            if cmd is not None:
                commands.append(cmd)
                return
        if node.type == "command":
            commands.append(node)
            return
        for c in node.children:
            self._collect_primary_command_nodes(c, commands)

    # --- Argv reconstruction ---

    _SPLITTING_NODES = ("simple_expansion", "expansion",
                        "command_substitution")

    def _may_split(self, node, src):
        """True when bash may make several words of this one: it holds an
        expansion outside quotes, whose value is split into fields, or a
        quoted one that names all positional parameters or all elements
        of an array (`"$@"`, `"${a[@]}"`), which gives a word for each."""
        if node.type == "command_name":
            return any(self._may_split(c, src) for c in node.children)
        if node.type in self._SPLITTING_NODES:
            return True
        if node.type == "string":
            return any(c.type in ("simple_expansion", "expansion")
                       and "@" in self._slice(c, src)
                       for c in node.children)
        return node.type == "concatenation" and any(
            self._may_split(c, src) for c in node.children)

    # What a redirect may hang on while the words after it still belong to
    # the last simple command inside.
    _TAIL_PARENTS = ("redirected_statement", "list", "pipeline",
                     "negated_command")

    @staticmethod
    def _tail_child(node):
        """The last part of a statement, leaving out its redirects."""
        parts = [c for c in node.named_children
                 if c.type not in _REDIRECT_NODES and c.type != "comment"]
        return parts[-1] if parts else None

    def _tail_command(self, node):
        """The simple command a redirect on `node` follows, or None."""
        while node is not None and node.type in self._TAIL_PARENTS:
            node = self._tail_child(node)
        return node if node is not None and node.type == "command" else None

    @staticmethod
    def _glued(src, start, end):
        """True when nothing, or only backslash-newlines, separates two
        nodes: bash reads them as one word."""
        return start == end or bool(
            _WORD_CONTINUATION_RE.fullmatch(src[start:end]))

    def _words_after_redirect(self, node, src):
        """The command's words the grammar put inside this redirect.

        Bash allows a redirect anywhere among a command's words. In
        `git 2> f push` the grammar makes `push` a second destination of
        the redirect, and in `git <<EOF push` an argument of the heredoc."""
        words = []
        if node.type == "heredoc_redirect":
            arguments = node.children_by_field_name("argument")
            for c in node.children:
                if c.type == "file_redirect":
                    words += self._words_after_redirect(c, src)
                elif c in arguments:
                    words.append(c)
        elif node.type == "file_redirect":
            end = self._redirect_target_end(node, src)
            words = [c for c in node.children_by_field_name("destination")
                     if c.start_byte >= end]
        return words

    def _redirect_target_end(self, node, src):
        """The byte where a file redirect's target ends. The grammar may
        split the target and take the rest for another word: at a
        backslash-newline, or in `> a-$t.txt`. What touches the target is
        still the target."""
        rest = node.children_by_field_name("destination")
        closing = [c for c in node.children if c.type in (">&-", "<&-")]
        if closing:
            end = closing[0].end_byte
        elif rest:
            end = rest[0].end_byte
            rest = rest[1:]
        else:
            return node.end_byte
        if node.parent is not None and node.parent.type == "command":
            siblings = node.parent.children
            rest = rest + siblings[siblings.index(node) + 1:]
        for c in rest:
            # A redirect operator ends the word: `>a>b ls` has two targets.
            if c.type in _REDIRECT_NODES \
                    or not self._glued(src, end, c.start_byte):
                break
            end = c.end_byte
        return end

    def _trailing_words(self, command_node, src):
        """The words from the redirects that follow a command, which the
        grammar hangs on the statement around it."""
        words = []
        node, parent = command_node, command_node.parent
        while parent is not None and parent.type in self._TAIL_PARENTS \
                and self._tail_child(parent) == node:
            if parent.type == "redirected_statement":
                for c in parent.children:
                    if c.type in _REDIRECT_NODES:
                        words += self._words_after_redirect(c, src)
            node, parent = parent, parent.parent
        return words

    def _command_words(self, command_node, src):
        """The nodes of a command's words as bash has them, assignments in
        front included and redirects left out."""
        words = []
        end = 0
        for c in command_node.children:
            if c.type == "file_redirect":
                end = self._redirect_target_end(c, src)
            elif c.type == "herestring_redirect":
                end = c.end_byte
            elif c.start_byte >= end:
                # A word that touches a herestring is part of it.
                if end and self._glued(src, end, c.start_byte):
                    end = c.end_byte
                    continue
                words.append(c)
        words += self._trailing_words(command_node, src)
        return [w for w in words if not self._is_fd_variable(w, src)]

    @staticmethod
    def _is_fd_variable(node, src):
        """True for the `{fd}` of `{fd}> f`, which is no word of the
        command: bash stores the descriptor it opens in that variable."""
        return src[node.end_byte:node.end_byte + 1] in (b"<", b">") \
            and _FD_VARIABLE_RE.fullmatch(
                src[node.start_byte:node.end_byte].decode("utf-8", "replace")
            ) is not None

    def _argv_from_command(self, command_node, src, split=None):
        """The command's words. With `split`, a list, it gets one flag per
        word: whether bash may split that word into several."""
        argv = []
        prev = None
        for c in self._command_words(command_node, src):
            if c.type == "variable_assignment":
                # Pre-command env assignment, e.g. `FOO=bar baz`. Skip.
                prev = None
                continue
            text = self._node_text(c, src)
            # A backslash-newline with no space on either side continues
            # the word: bash runs `r\<newline>m` as `rm`. The grammar ends
            # the word there and starts another. It also splits some words
            # in two with nothing between them (`a-$t.txt`).
            if prev is not None and argv and self._glued(
                    src, prev.end_byte, c.start_byte):
                argv[-1] += text
                if split is not None:
                    split[-1] = split[-1] or self._may_split(c, src)
            else:
                argv.append(text)
                if split is not None:
                    split.append(self._may_split(c, src))
            prev = c
        return argv

    def _node_text(self, node, src):
        t = node.type
        if t == "raw_string":
            txt = self._slice(node, src)
            if len(txt) >= 2 and txt[0] == "'" and txt[-1] == "'":
                return txt[1:-1]
            return txt
        if t == "string":
            return self._reconstruct_string(node, src)
        if t == "ansi_c_string":
            txt = self._slice(node, src)
            if txt.startswith("$'") and txt.endswith("'"):
                return txt[2:-1]
            return txt
        if t == "concatenation":
            return "".join(self._node_text(c, src) for c in node.children)
        if t in ("command_substitution", "process_substitution",
                 "arithmetic_expansion"):
            return SUBSTITUTION_PLACEHOLDER
        if t == "command_name":
            if len(node.children) == 1:
                return self._node_text(node.children[0], src)
            return self._slice(node, src)
        if t == "word":
            # Outside quotes bash drops a backslash and keeps the character
            # after it (`r\m` runs `rm`), and drops a backslash-newline
            # whole. Left in, the escape kept a name off every rule. See
            # `_WORD_ESCAPE_RE` for the escapes that are left alone.
            return _WORD_ESCAPE_RE.sub(
                lambda m: "" if m.group(1) == "\n" else m.group(1),
                self._slice(node, src))
        # number, simple_expansion, expansion, escape_sequence,
        # variable_name, etc.: surface text.
        return self._slice(node, src)

    def _reconstruct_string(self, node, src):
        """Rebuild the value of a double-quoted string from its children.

        The bytes between two adjacent children are part of the string and
        have to be carried across (#115). tree-sitter-bash ends a
        `string_content` run at a newline and starts a fresh one after it,
        so a multi-line `"..."` arrives as one child per line with the
        newlines belonging to no child at all. Concatenating only the
        children welds every line onto the next: a multi-line
        `python3 -c "..."` reached the Python analyzer as a single line,
        `ast.parse` raised on it, and the inline path turned that into
        "could not statically analyze inline python3 -c script (parser
        bailed at line 1)" -- for every such command, since after the weld
        there is only ever a line 1. The gate then parked read-only scripts
        for a human, which is the safe direction but the wrong answer.

        Gap bytes are copied verbatim rather than normalized to "\n": what
        is uncovered is literal string text, and the analyzer downstream
        wants it exactly as the shell would pass it."""
        out = []
        prev_end = None
        for c in node.children:
            if prev_end is not None and c.start_byte > prev_end:
                out.append(src[prev_end:c.start_byte].decode("utf-8", "replace"))
            prev_end = c.end_byte
            if c.type == '"':
                continue
            if c.type in ("command_substitution", "process_substitution",
                          "arithmetic_expansion"):
                out.append(SUBSTITUTION_PLACEHOLDER)
            else:
                out.append(self._slice(c, src))
        return "".join(out)

    # --- Helpers ---

    @staticmethod
    def _file_redirects(node):
        """Every `file_redirect` belonging to this statement.

        A heredoc nests its redirect one level deeper than a plain one:

            redirected_statement
              command            'cat'
              heredoc_redirect   "<<'X' > ~/.ssh/authorized_keys"
                file_redirect      '> ~/.ssh/authorized_keys'

        A scan of direct children alone therefore finds nothing for
        `cat <<'X' > target`, the write target never reaches the deny list,
        and the statement is judged on the verb -- so `cat` reported
        `read-only` for a command installing an SSH key, and the hook
        granted it. Issue #136.
        """
        retval = []
        for child in node.children:
            if child.type == "file_redirect":
                retval.append(child)
            elif child.type == "heredoc_redirect":
                retval.extend(
                    g for g in child.children if g.type == "file_redirect"
                )
        return retval

    def _redirect_write_target(self, redirect_node, src):
        """Return the target path of a write redirect (`> FILE`, `>> FILE`),
        or None if this redirect is not a write. The caller classifies the
        target's tier (unsafe / safe / unknown); this only extracts it."""
        op = None
        target = None
        rest = None
        first = redirect_node.child_by_field_name("destination")
        if first is not None:
            rest = src[first.end_byte:self._redirect_target_end(
                redirect_node, src)].decode("utf-8", "replace")
        for c in redirect_node.children:
            if c.type in _WRITE_REDIR_OPS:
                op = c.type
            elif target is not None:
                continue
            elif c.type == "number" and op == ">&":
                # `>&2`, `2>&1`: duplicates a descriptor, writes no file,
                # unless the grammar cut a file name after its digits.
                if re.fullmatch(r"[0-9]*", (rest or "").replace("\\\n", "")):
                    return None
                target = self._slice(c, src)
            elif c.type == "word":
                target = self._slice(c, src)
            elif c.type == "concatenation":
                # `"$HOME"/.bashrc`, `~/".bashrc"`: the quotes are not part
                # of the path, and left in they kept it off both lists.
                target = self._unquote_concatenation(c, src)
            elif c.type == "string":
                target = self._reconstruct_string(c, src)
            elif c.type in ("ansi_c_string", "translated_string"):
                target = self._dollar_quoted_text(c, src)
            elif c.type == "raw_string":
                # `> '/path/with space'` parses as a `raw_string`. Single
                # quotes suppress every expansion, so unlike a `string` the
                # content needs no reconstruction -- only the quotes come
                # off. Until #132 this matched no branch, the target stayed
                # None, and quoting a protected path turned an `ask` into
                # silence.
                target = self._slice(c, src).strip("'")
            elif c.type in _REDIR_TARGET_NODES:
                # `> $HOME/.ssh/authorized_keys` parses as a `concatenation`,
                # not a `word`. Before #128 neither branch matched, the
                # target stayed None, and the caller read that as "not a
                # write redirect" -- so the redirect was dropped entirely and
                # the line was judged on `echo` alone. Take the surface text
                # and let `_expand_home` resolve it.
                target = self._slice(c, src)
        if op is None:
            return None
        if target is None:
            # A write redirect whose target this cannot read. NOT the same as
            # "no write redirect", and that conflation is what made #128 a
            # grant rather than a prompt. Any node shape nobody anticipated
            # lands here and must cost friction, never silence.
            return UNEXTRACTABLE_WRITE_TARGET
        if rest:
            # The grammar cut the target short. Plain text is put back;
            # anything bash would still expand or unquote is not guessed.
            rest = rest.replace("\\\n", "")
            if not _TARGET_REST_RE.fullmatch(rest):
                return UNEXTRACTABLE_WRITE_TARGET
            # The cut may fall between a `$` and its name, and the `$` is
            # not in the text read off the first part.
            if self._slice(first, src).endswith("$") \
                    and not target.endswith("$"):
                target += "$"
            target += rest
        return target

    def _unquote_concatenation(self, node, src):
        """The path a concatenation names, with each quoted part's quotes
        removed. Expansions stay as written for `_expand_home`."""
        parts = []
        for c in node.children:
            if c.type == "string":
                parts.append(self._reconstruct_string(c, src))
            elif c.type == "raw_string":
                parts.append(self._slice(c, src)[1:-1])
            elif c.type in ("ansi_c_string", "translated_string"):
                parts.append(self._dollar_quoted_text(c, src))
            elif c.type == "$":
                # `~/$".bashrc"` splits into word, `$`, string: the `$` is
                # the locale-translation marker, not part of the path.
                continue
            else:
                parts.append(self._slice(c, src))
        return "".join(parts)

    def _dollar_quoted_text(self, node, src):
        """The value of `$'...'` (escapes decoded) or `$"..."`."""
        if node.type == "translated_string":
            inner = [c for c in node.children if c.type == "string"]
            return self._reconstruct_string(inner[0], src) if inner else self._slice(node, src)
        body = self._node_text(node, src)
        try:
            return codecs.decode(body, "unicode_escape")
        except (UnicodeDecodeError, ValueError):
            return body

    # --- Variables ---
    #
    # A write target that holds `$NAME` is judged on the values the line
    # itself gives NAME, and only in one shape: NAME is spelled exactly once
    # on the line other than as `$NAME` / `${NAME}`, and that once is a
    # literal assignment at the top level (or a `for NAME in` over literal
    # words, for uses in its body). Any other way a name can be bound --
    # `read`, `unset`, `printf -v`, `declare -n`, `${NAME:=...}`, a trap, a
    # wrapped builtin -- spells it a second time and leaves it unresolved,
    # which asks. Guessing which of several bindings is in force is what
    # this deliberately does not do.

    def _scan_variables(self, root, src):
        """`{"text": source, "opaque": bool, "nodes": {name: node}}` for
        `_resolve_vars`; `nodes` holds the single binding node per name."""
        text = src.decode("utf-8", "replace")
        # `rebinds`: something other than sourcing a protected shell profile
        # may bind a name out of sight.
        scope = {"text": text, "opaque": False, "rebinds": False,
                 "nodes": {}, "memo": {}}
        stack = [root]
        while stack:
            n = stack.pop()
            stack.extend(n.children)
            if n.type == "command":
                if self._may_bind_unseen(n, src):
                    scope["opaque"] = True
                    if not self._sources_protected_profile(n, src):
                        scope["rebinds"] = True
            elif n.type == "unset_command":
                if any(c.type != "word" or not _PLAIN_WORD_RE.match(self._slice(c, src))
                       for c in n.children[1:]):
                    scope["opaque"] = scope["rebinds"] = True
            elif n.type == "declaration_command":
                for c in n.children[1:]:
                    if c.type == "variable_assignment":
                        first = c.children[0] if c.children else None
                        if first is None or first.type != "variable_name":
                            scope["opaque"] = scope["rebinds"] = True
                    elif c.type not in ("variable_name", "word") or not \
                            _PLAIN_WORD_RE.match(self._slice(c, src)):
                        scope["opaque"] = scope["rebinds"] = True
            elif n.type == "variable_assignment" and self._is_top_level_assignment(n):
                first = n.children[0] if n.children else None
                if first is not None and first.type == "variable_name" \
                        and "=" in [c.type for c in n.children]:
                    scope["nodes"].setdefault(self._slice(first, src), []).append(n)
            elif n.type == "for_statement":
                c = self._first_child(n, "variable_name")
                if c is not None:
                    scope["nodes"].setdefault(self._slice(c, src), []).append(n)
        return scope

    def _may_bind_unseen(self, node, src):
        """Whether this command could bind a variable under a name the
        line never spells as one token: `eval` / `source` / `trap` in any
        spelling, a command whose name is not a plain word, or a binding
        builtin with an argument that is not a plain word."""
        words = [c for c in node.children if c.type != "variable_assignment"]
        words += self._trailing_words(node, src)
        if not words:
            return False
        head = words[0]
        head_text = self._slice(head, src)
        if head.type != "command_name" or not _PLAIN_WORD_RE.match(head_text):
            return True
        names = [os.path.basename(head_text)]
        args = words[1:]
        while names[-1] in _VAR_PREFIX_COMMANDS:
            while args and self._slice(args[0], src).startswith("-"):
                args = args[1:]
            if not args:
                break
            if args[0].type != "word" or not _PLAIN_WORD_RE.match(self._slice(args[0], src)):
                return True
            names.append(os.path.basename(self._slice(args[0], src)))
            args = args[1:]
        if any(n in _VAR_OPAQUE_COMMANDS for n in names):
            return True
        if names[-1] in _VAR_BINDING_COMMANDS:
            if names[-1] == "printf" and not any(
                    re.match(r"^-[A-Za-z]*v", self._slice(a, src)) for a in args):
                return False
            return any(a.type != "word" or not _PLAIN_WORD_RE.match(self._slice(a, src))
                       for a in args)
        return False

    @staticmethod
    def _is_top_level_assignment(node):
        """A statement of its own at the top of the line, in the
        foreground: `NAME=v;` or `export NAME=v;`. Not a prefix (`NAME=v
        cmd`), not in a chain, branch, loop, pipeline, subshell, function,
        and not followed by `&`."""
        n = node
        if n.parent is not None and n.parent.type == "declaration_command":
            keyword = n.parent.children[0].type if n.parent.children else ""
            if keyword != "export" or any(
                    c.type == "word" for c in n.parent.children):
                return False
            n = n.parent
        if n.parent is None or n.parent.type != "program":
            return False
        nxt = n.next_sibling
        return nxt is None or nxt.type != "&"

    def _for_words(self, node, src):
        """The values a `for NAME in WORDS` loop binds: each literal word,
        or None when the list is absent (positional parameters) or any word
        expands, globs or substitutes."""
        words = []
        seen_in = False
        for c in node.children:
            if c.type == "in":
                seen_in = True
            elif c.type in (";", "do_group", "\n"):
                break
            elif seen_in:
                if c.type == "word" and not any(ch in "*?[{$`\\" for ch in self._slice(c, src)):
                    words.append(self._slice(c, src))
                elif c.type == "raw_string":
                    words.append(self._slice(c, src)[1:-1])
                else:
                    return None
        return words if seen_in and words else None

    def _assignment_value(self, node, src):
        """The literal text an assignment stores, `$NAME` references kept
        for `_resolve_vars`, or None when it is not literal."""
        t = node.type
        if t == "command_substitution":
            return self._mktemp_value(node, src)
        stack = [node]
        while stack:
            n = stack.pop()
            if n.type in ("command_substitution", "process_substitution",
                          "arithmetic_expansion", "brace_expression"):
                return None
            stack.extend(n.children)
        if t in ("word", "simple_expansion", "expansion", "number"):
            return self._slice(node, src)
        if t == "string":
            return self._reconstruct_string(node, src)
        if t == "raw_string":
            return self._slice(node, src)[1:-1]
        if t == "concatenation":
            return self._unquote_concatenation(node, src)
        return None

    def _mktemp_value(self, node, src):
        """A stand-in for what `$(mktemp ...)` prints: a fresh name under
        $TMPDIR (or /tmp). None for any form that can place it elsewhere --
        a template argument, `-p DIR`, `--tmpdir`."""
        cmds = [c for c in node.children if c.type == "command"]
        if len(cmds) != 1 or len(node.named_children) != 1:
            return None
        if any(c.type in _REDIRECT_NODES for c in cmds[0].children):
            # `$(> f mktemp)` prints nothing here.
            return None
        argv = self._argv_from_command(cmds[0], src)
        if not argv or os.path.basename(argv[0]) != "mktemp":
            return None
        args = argv[1:]
        i = 0
        while i < len(args):
            a = args[i]
            if a in _MKTEMP_SAFE_FLAGS:
                i += 1
            elif a == "-t" and i + 1 < len(args) and "/" not in args[i + 1]:
                i += 2
            else:
                return None
        if not self._env_var_ok("TMPDIR"):
            return None
        base = os.environ.get("TMPDIR") or "/tmp"
        return base.rstrip("/") + "/mktemp.XXXXXXXX"

    def _spelled(self, name):
        """How often the line spells `name` other than as `$name` or
        `${name}` -- every place it could be bound, and then some."""
        memo = self._vars["memo"]
        if ("#", name) not in memo:
            text = self._vars["text"]
            word = re.compile(r"(?<![A-Za-z0-9_])" + re.escape(name)
                              + r"(?![A-Za-z0-9_])")
            refs = re.compile(r"\$" + re.escape(name) + r"(?![A-Za-z0-9_])|\$\{"
                              + re.escape(name) + r"\}")
            # `printf -vNAME` glues the name to the option.
            glued = re.compile(r"-[A-Za-z]*v[\"']?" + re.escape(name)
                               + r"(?![A-Za-z0-9_])")
            memo[("#", name)] = (len(word.findall(text))
                                 - len(refs.findall(text))
                                 + len(glued.findall(text)))
        return memo[("#", name)]

    def _env_var_ok(self, name):
        """Whether `$name` (HOME, TMPDIR) can be left for `_expand_home`
        to read from the environment: nothing on the line can rebind it."""
        return not self._spelled(name) and not self._vars["opaque"]

    def _name_values(self, name, pos, depth, src):
        """The values `name` may hold at byte `pos`, or None."""
        scope = self._vars
        if name in _SHELL_MANAGED_VARS or scope["opaque"]:
            return None
        nodes = scope["nodes"].get(name, [])
        if self._spelled(name) != 1 or len(nodes) != 1:
            return None
        node = nodes[0]
        if node.type == "for_statement":
            body = self._first_child(node, "do_group")
            if body is None or not (body.start_byte <= pos < body.end_byte):
                return None
            return self._for_words(node, src)
        if node.end_byte > pos:
            return None
        rest = node.children[2:]
        value = self._assignment_value(rest[0], src) if rest else ""
        if value is None:
            return None
        return self._resolve_vars(value, node.start_byte, depth + 1)

    def _resolve_vars(self, text, pos, _depth=0):
        """Every text `text` can expand to at byte `pos`, each `$NAME` the
        line assigns (see above) replaced by its values. None when a name
        cannot be resolved. $HOME and $TMPDIR (and `~`) stay for
        `_expand_home` when the line never spells them and nothing on it
        can bind a name out of sight; otherwise they are unresolved. Any
        other expansion stays as written, and the matchers treat it as
        unresolvable."""
        scope = self._vars
        if scope is None or _depth > _MAX_VAR_DEPTH:
            return None
        src = scope["text"].encode("utf-8")
        text = _DIGIT_PARAMS_RE.sub("0", text)
        if text == "~" or text.startswith("~/"):
            if not self._env_var_ok("HOME"):
                return None
        names = []
        for m in _VAR_REF_RE.finditer(text):
            name = m.group(1) or m.group(2)
            if name not in names:
                names.append(name)
        if not names:
            return [text]
        choices = []
        for name in names:
            key = (name, pos, _depth)
            if key not in scope["memo"]:
                if name in _ENV_PATH_VARS:
                    values = [None] if self._env_var_ok(name) else None
                elif name in _DIGIT_VARS and not self._spelled(name):
                    values = ["0"]
                else:
                    values = self._name_values(name, pos, _depth, src)
                scope["memo"][key] = values
            values = scope["memo"][key]
            if values is None:
                return None
            choices.append(values)
        out = []
        for combo in itertools.product(*choices):
            if len(out) >= _MAX_VAR_VALUES:
                return None
            subst = dict(zip(names, combo))

            def repl(m):
                value = subst[m.group(1) or m.group(2)]
                return m.group(0) if value is None else value
            out.append(_VAR_REF_RE.sub(repl, text))
        return out

    def _resolve_arg(self, arg, pos):
        """`arg` with the line's own variables substituted, when every
        value is a plain word; several values come back as one brace list,
        which the write-target matchers expand. Otherwise `arg` unchanged.
        Never under a changed IFS, which would split the value."""
        if "$" not in arg and not arg.startswith("~"):
            return arg
        if self._vars is None:
            return arg
        resolved = None
        if "IFS" not in self._vars["text"]:
            resolved = self._resolve_vars(arg, pos)
        if not resolved:
            return self._mask_rebound_env(arg)
        if any(ch.isspace() or ch in "*?[{},"
               for value in resolved for ch in value):
            return arg
        values = list(dict.fromkeys(resolved))
        if len(values) == 1:
            return values[0]
        return "{" + ",".join(values) + "}"

    def _mask_rebound_env(self, arg):
        """`arg` with each HOME / TMPDIR reference (and a leading `~`) the
        line may rebind replaced by the substitution placeholder, so the
        rule layer reads it as unresolved instead of expanding it from the
        environment."""
        if arg.startswith("~") and (arg == "~" or arg.startswith("~/")) \
                and not self._env_var_ok("HOME"):
            arg = SUBSTITUTION_PLACEHOLDER + arg[1:]

        def repl(m):
            name = m.group(1) or m.group(2)
            if name in _ENV_PATH_VARS and not self._env_var_ok(name):
                return SUBSTITUTION_PLACEHOLDER
            return m.group(0)
        return _VAR_REF_RE.sub(repl, arg)

    def _target_is_safe_write(self, target):
        """Match `target` against rules/shell.json#safe_write_targets. The
        rule layer's matcher, so redirects and command write-args agree."""
        return _path_matches_safe_write_targets(target, self.safe_write_targets)

    def _target_is_unsafe_write(self, target):
        """Match `target` against rules/shell.json#unsafe_write_targets --
        dotfile / config / startup paths dangerous enough to classify
        unsafe (ask with a specific reason) rather than unknown. Checked
        before the safe list so an entry here overrides a broader safe
        glob (the ~/.claude/settings.json carve-out)."""
        return _path_matches_target_list(target, self.unsafe_write_targets)

    # The rule layer's function, not a copy of it. These two had identical
    # bodies and identical blind spots, so #128 was open in both places and
    # fixing either alone would have left the other.
    _expand_home = staticmethod(_expand_home)

    def _heredoc_body(self, heredoc_node, src):
        for c in heredoc_node.children:
            if c.type == "heredoc_body":
                return self._slice(c, src)
        return None

    def _classify_python(self, source, description):
        if self.python_analyzer_factory is None:
            return (DECISION_UNKNOWN, "python analyzer unavailable")
        analyzer = self.python_analyzer_factory()
        result = analyzer.analyze(source)
        if result.get("safe"):
            return (DECISION_SAFE, "python: {}".format(description))
        if result.get("unresolved"):
            return (DECISION_UNKNOWN, "python {}: {}".format(
                description, result.get("reason", "delegated subprocess argv")))
        return (DECISION_UNSAFE, "python {}: {}".format(
            description, result.get("reason", "destructive call"),
        ))

    def _bash_inline_analyzer(self, script, depth):
        """Used by RuleClassifier for `bash -c <script>` interpreters."""
        return self.classify(script, _depth=depth)

    @staticmethod
    def _suggest_allow_pattern_from_argv(argv):
        cmd_name = os.path.basename(argv[0])
        if cmd_name == "git":
            return GrammarClassifier._suggest_git_allow_pattern(argv)
        if cmd_name == "gh":
            return GrammarClassifier._suggest_gh_allow_pattern(argv)
        return None

    @staticmethod
    def _suggest_git_allow_pattern(argv):
        prefix = ["git"]
        i = 1
        if i + 1 < len(argv) and argv[i] == "-C":
            prefix.extend(["-C", "*"])
            i += 2

        if i >= len(argv) or argv[i].startswith("-"):
            return None

        sub = argv[i]
        if sub in {"add", "commit"}:
            return "Bash({} {}*)".format(" ".join(prefix), sub)

        if sub != "push":
            return None

        hint = prefix + ["push"]
        j = i + 1
        if j < len(argv) and argv[j] == "-u":
            hint.append("-u")
            j += 1
        if j + 1 >= len(argv):
            return None

        remote = argv[j]
        branch = argv[j + 1]
        if remote != "origin":
            return None

        # Mapped push (`git push origin <local>:<remote>`) carries the
        # full `local:remote` refspec in `branch`. Generalize only the
        # remote side to `feature/*` so the hint covers the branch family,
        # not a single literal pair. See issue #37.
        if ":" in branch:
            local, remote_ref = branch.split(":", 1)
            if remote_ref.startswith("feature/"):
                branch_pat = "{}:feature/*".format(local)
            else:
                branch_pat = "{}:{}".format(local, remote_ref)
        elif branch.startswith("feature/"):
            branch_pat = "feature/*"
        else:
            branch_pat = branch
        hint.extend([remote, branch_pat])
        return "Bash({})".format(" ".join(hint))

    @staticmethod
    def _suggest_gh_allow_pattern(argv):
        if len(argv) < 3:
            return None

        namespace = argv[1]
        action = argv[2]
        # The gh surface that still classifies after Phase 3 (#100). This
        # map used to hold `pr` and `issue`, which that phase delegated to
        # auto mode -- leaving a hint generator that could only fire for
        # commands the hook no longer has an opinion about.
        allowed = {
            "release": {"create", "delete"},
            "repo": {"fork"},
            "run": {"cancel"},
        }
        if action in allowed.get(namespace, set()):
            return "Bash(gh {} {}*)".format(namespace, action)
        return None

    @staticmethod
    def _slice(node, src):
        return src[node.start_byte:node.end_byte].decode("utf-8", "replace")

    @staticmethod
    def _first_child(node, type_name):
        for c in node.children:
            if c.type == type_name:
                return c
        return None


def build_classifier(rules, python_analyzer_factory=None, cwd=None):
    """The one construction point for a classifier that will be asked to
    `classify()`. Every entry point goes through here.

    It exists because the plain constructor is too easy to call
    incompletely, and incompletely is indistinguishable from correctly.
    The deny layer is parasitic -- it narrows an existing `unsafe` and can
    never originate a verdict -- so a classifier built without `policy=`
    does not error, does not warn, and does not return anything a caller
    could tell apart from a real answer. It just quietly never denies.

    That shipped: through v2.0.0 the CLI answered `unsafe` for
    `git push --force origin master` while the hook answered `deny`, and a
    downstream consumer built deny handling against it that could not fire
    (#143). The same mistake had already been made once in the replay
    harness during #100. Two instances of one shape is the argument for a
    factory rather than a third fix.

    `cwd` stays explicit rather than defaulting to `os.getcwd()` here: the
    hook takes it from the host payload and legitimately passes `None` when
    the host did not supply one, and silently substituting this process's
    directory would judge a command against the wrong repository."""
    from git_policy import load_policies

    retval = GrammarClassifier(
        rules,
        python_analyzer_factory=python_analyzer_factory,
        cwd=cwd,
        policy=load_policies(rules),
    )
    return retval


def classify_command(command, rules, python_analyzer_factory=None, cwd=None):
    """Module-level convenience wrapper."""
    classifier = build_classifier(
        rules,
        python_analyzer_factory=python_analyzer_factory,
        cwd=cwd,
    )
    retval = classifier.classify(command)
    return retval


def run_cli():
    """CLI: read a shell command from argv and print its classification.

    `--no-user-allow` drops the Claude Code settings files from the allow-pattern
    sources. They are permissions a human wrote for an interactive terminal, and
    a consumer that is not that terminal -- a service classifying commands on
    behalf of whoever can talk to it -- inherits them silently otherwise, so its
    auto-run set is whatever the operator once allowed themselves. That is a
    confused deputy, and only the consumer knows which it is; the Claude Code
    hook keeps the default.
    """
    argv = [a for a in sys.argv[1:] if a != "--no-user-allow"]
    no_user_allow = len(argv) != len(sys.argv) - 1

    # `--cwd DIR` says which directory the command would run in. The git
    # deny predicates need it: which branch a `git push` targets, and who
    # authored the commits it would move, are properties of a repository,
    # not of the command text. Defaults to this process's directory, which
    # is right for a shell wrapper and wrong for a service classifying on
    # behalf of somebody else -- so it is overridable. A directory that is
    # not a repository is safe: every probe fails, every predicate reads
    # UNDETERMINED, and no deny can be produced from a failed probe.
    cwd = os.getcwd()
    if "--cwd" in argv:
        i = argv.index("--cwd")
        if i + 1 >= len(argv):
            print("--cwd needs a directory", file=sys.stderr)
            sys.exit(1)
        cwd = argv[i + 1]
        argv = argv[:i] + argv[i + 2:]

    if not argv:
        print(
            "Usage: grammar_classifier.py [--no-user-allow] [--cwd DIR] "
            "'<shell command>'",
            file=sys.stderr,
        )
        sys.exit(1)

    if argv[0].startswith("--"):
        # An unrecognized leading flag used to be consumed AS the command.
        # `--cwd` on a build predating it classified as `no rule: --cwd`,
        # and `--no-user-allow` did the same before 1.2.0 -- so every
        # verdict became a verdict about the flag string. That is silent,
        # and for a consumer treating anything but `safe` as a refusal it
        # parks every command with nothing to diagnose. It also hides the
        # real command: `--dry-run "rm -rf /tmp/x"` read `unknown` because
        # the `rm` was never examined, not because it was judged. A shell
        # command does not begin with `--`, so reject it loudly instead.
        print(
            "unrecognized option {!r}: expected a shell command. "
            "Supported options are --no-user-allow and --cwd DIR.".format(
                argv[0]),
            file=sys.stderr,
        )
        sys.exit(1)

    command = argv[0]
    yolt_dir = Path(__file__).resolve().parent.parent
    rules = load_shell_rules(
        rules_dir=yolt_dir / "rules",
        user_overrides_path=Path.home() / ".claude" / "yolt" / "shell.json",
    )

    # `--no-user-allow` is accepted and does nothing, deliberately. Phase 1
    # removed the allow path entirely, so there is no inherited allow-pattern
    # surface left for it to switch off -- the behaviour it asked for is now
    # unconditional. It stays in the signature because consumers pass it
    # unconditionally, and a removed flag would be read as the command,
    # turning every verdict into a verdict about the string
    # "--no-user-allow". See the 2.0.0 compatibility note.
    _ = no_user_allow

    # Python analyzer factory — lazy import so this CLI works without
    # the rule data dir for python rules.
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from yolt_analyzer import SafetyAnalyzer, load_rules as load_py_rules

    py_rules = load_py_rules(
        rules_dir=yolt_dir / "rules",
        user_overrides_path=Path.home() / ".claude" / "yolt" / "rules.json",
    )

    def factory():
        # A python-free RuleClassifier for argv inspection. It cannot recurse
        # into this analyzer because it has no python_analyzer_factory, and it
        # reads the same shell rules, so a literal `subprocess.run([...])` argv
        # is judged exactly as the equivalent shell command. Issue #162.
        return SafetyAnalyzer(
            py_rules, argv_classify=RuleClassifier(rules).classify_tokens)

    decision, reason = classify_command(
        command,
        rules,
        python_analyzer_factory=factory,
        cwd=cwd,
    )

    # The CLI never reports `safe`. A static reading of a shell command
    # cannot vouch that it runs no code: the shell decides that at run time,
    # through more routes than rule data can enumerate. A consumer that
    # auto-runs `safe` would be trusting a claim this tool cannot back.
    # `unknown` says what is true, that yolt has no objection, and leaves the
    # decision to the consumer's own gate. The hook is unaffected: there
    # `safe` and `unknown` were already the same silent exit.
    if decision == DECISION_SAFE:
        decision, reason = DECISION_UNKNOWN, "no objection: {}".format(reason)

    # How many allow patterns were in play is part of the verdict's meaning: the
    # same command classifies differently under a different settings file, and
    # without this a consumer cannot see -- or log at startup -- how large the
    # inherited auto-run surface is.
    print(json.dumps(
        # `allow_patterns` is retained and is honestly 0: Phase 1 removed the
        # allow path, so no allow pattern is ever in play for any verdict.
        # Kept because a consumer asserting it is 0 at startup is asserting
        # something true about 2.0.0, which is a better contract than trusting
        # a flag to stay a no-op. See the 2.0.0 compatibility note.
        {"decision": decision, "reason": reason, "allow_patterns": 0},
        indent=2,
    ))
    sys.exit(0)


if __name__ == "__main__":
    run_cli()
