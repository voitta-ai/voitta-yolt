#!/usr/bin/env python3
"""YOLT (You Only Live Twice) - Python script safety analyzer for Claude Code.

Analyzes Python scripts for potentially destructive operations.
Safe scripts get auto-allowed; destructive scripts prompt for review.

Zero external dependencies - stdlib only.
"""

import ast
import datetime
import json
import os
import sys
import symtable
from fnmatch import fnmatch
from pathlib import Path

# Both hook entry points run this file as a script, so its directory is
# already sys.path[0]; the guard is for callers that import the module by
# path.
_HOOKS_DIR = str(Path(__file__).resolve().parent)
if _HOOKS_DIR not in sys.path:
    sys.path.insert(0, _HOOKS_DIR)

# This import used to be unguarded, on the theory that failing loudly
# beats silently writing credentials to disk. Measured, it did neither:
# ModuleNotFoundError exits 1, a non-zero non-2 exit from PreToolUse is
# *non-blocking*, and hook stderr is not surfaced - so every Bash command
# ran unclassified, nothing was logged, and nobody was told. Strictly
# worse than the tree-sitter path, which degrades gracefully.
#
# Guarded now. The degradation keeps the two things that matter:
# classification still happens (it never needed the redactor), and no
# command text is written anywhere. See issue #93.
try:
    from secret_redact import find_secrets, redact  # noqa: E402
    REDACTOR_IMPORT_ERROR = None
except ImportError as exc:  # pragma: no cover - exercised via subprocess
    find_secrets = None
    redact = None
    REDACTOR_IMPORT_ERROR = str(exc)


def load_rules(rules_dir, user_overrides_path=None):
    """Load and merge rules from default + user overrides."""
    rules = {}

    default_path = Path(rules_dir) / "default.json"
    if default_path.exists():
        with open(default_path, "r") as f:
            rules = json.load(f)

    if user_overrides_path and Path(user_overrides_path).exists():
        with open(user_overrides_path, "r") as f:
            overrides = json.load(f)
        for key, value in overrides.items():
            if key in rules and isinstance(rules[key], dict) and isinstance(value, dict):
                rules[key].update(value)
            else:
                rules[key] = value

    return rules


class SafetyAnalyzer(ast.NodeVisitor):
    """AST visitor that checks Python code against safety rules.

    Import-binding resolution
    -------------------------
    Before the AST walk, a pre-pass scans only the *direct module-level*
    statements of the parsed tree and builds two data structures:

      - `_module_events`: a line-ordered list of binding events (imports
        and reassignments) at module scope. Used to compute the binding
        snapshot effective at any given source line, so a module-scope
        call resolves against the bindings that existed *just before* it,
        not against the final state of the module. This matters when
        the script imports, calls, then later rebinds or re-imports the
        same name — the earlier call should still see the original
        binding.
      - `alias_table`: the *final* module snapshot, applied to deferred
        function / lambda bodies after local shadowing is checked.

    Supported import forms (recorded as binding events):

      - `import mod`                       -> {"mod": "mod"}
      - `import mod as alias`              -> {"alias": "mod"}
      - `import mod.sub`                   -> {"mod": "mod"}
      - `import mod.sub as alias`          -> {"alias": "mod.sub"}
      - `from mod import name`             -> {"name": "mod.name"}
      - `from mod import name as alias`    -> {"alias": "mod.name"}

    Scope rules:

      - Only top-of-file (direct module-body) imports are honored.
        Imports nested under control flow (`if cond: import x`,
        `if False:` branches, `try`/`except`, `with`) or inside a
        function/class body are NOT honored — we cannot statically prove
        they execute, so the surface name is left alone.
      - Module-scope reassignments (`name = ...`, `for name in ...`,
        `name += ...`, `with ... as name:`, including assignments
        inside top-level `if`/`for` blocks) are recorded as "drop"
        events at their source line, so a later module-scope call no
        longer resolves through the old binding.
      - Function / lambda bodies may shadow imported names locally.
        That local shadowing suppresses alias rewriting inside the
        deferred scope, but does not mutate the module-level snapshot.
      - Class bodies execute immediately and have their own ordered
        local bindings, so they need a class-local shadowing layer on
        top of the surrounding module snapshot.

    `_resolve` rewrites the leading binding of each call target. Names
    that have no recorded binding effective at the call's position are
    left unchanged — we never guess. Still out of scope: variable
    rebinding via attribute access, starred imports
    (`from mod import *`), relative imports (`from . import x`), and
    proving object identity for arbitrary locals."""

    def __init__(self, rules, argv_classify=None):
        """`argv_classify` takes an argv list and returns (decision, reason),
        normally `RuleClassifier.classify_tokens`. When supplied, a
        `subprocess` call whose argv is a literal list is judged by the SAME
        rules the shell path uses instead of being refused for being a
        subprocess at all. Without it the behaviour is unchanged. Issue #162."""
        self.argv_classify = argv_classify
        # Subprocess calls whose literal argv the shell rules did not call
        # unsafe. They are not findings, but they are not cleared either:
        # their presence makes the verdict `unresolved` (host decides),
        # never `safe`. Issue #162.
        self.delegated = []
        # Set by `analyze` when the module could change what a literal
        # argv does (rebinding subprocess, writing the environment, or
        # executing code the analyzer cannot see). Delegation is then off
        # for the whole module. Issue #162.
        self._argv_delegation_blocked = False

        self.rules = rules
        self.findings = []
        self.imports = set()
        self.import_modules = set()
        self.safe_imports = set(rules.get("_safe_imports", []))
        # Final module snapshot: used for deferred function / lambda
        # bodies after local shadowing is checked. Populated by
        # `_collect_top_level_bindings` before the AST walk.
        self.alias_table = {}
        # Ordered list of (lineno, name, target_or_None) module-scope
        # binding events. `target=None` means the event drops the binding
        # (reassignment). Snapshots at any line are computed by replaying
        # events with `lineno < line`.
        self._module_events = []
        # Tracks whether the current AST position is inside a function
        # or class body. Calls at depth 0 use position-specific
        # resolution; deeper calls use the final snapshot.
        self._scope_depth = 0
        # Lexically-active deferred scopes (functions / lambdas). Each
        # entry is the set of names that shadow outer bindings.
        self._shadow_stack = []
        # Symbol-table-derived shadow sets keyed by AST scope location.
        # Key shape: ("function", lineno, col_offset, name_or_"lambda").
        self._scope_shadow_map = {}
        # Immediate class-body scopes layered on top of module scope.
        self._class_scope_stack = []

    def visit_Import(self, node):
        for alias in node.names:
            top_level = alias.name.split(".")[0]
            self.imports.add(alias.name)
            self.import_modules.add(top_level)
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        if not node.module:
            self.generic_visit(node)
            return
        top_level = node.module.split(".")[0]
        self.imports.add(node.module)
        self.import_modules.add(top_level)
        self.generic_visit(node)

    def visit_FunctionDef(self, node):
        self._visit_function_like(node)

    def visit_AsyncFunctionDef(self, node):
        self._visit_function_like(node)

    def visit_Lambda(self, node):
        # Defaults run at lambda-creation time (module scope); body runs
        # when the lambda is called.
        for d in node.args.defaults:
            self.visit(d)
        for d in node.args.kw_defaults:
            if d is not None:
                self.visit(d)
        self._push_deferred_scope(node)
        try:
            self.visit(node.body)
        finally:
            self._pop_deferred_scope()

    def visit_ClassDef(self, node):
        # Decorators, bases, and keywords evaluate in the surrounding
        # scope at the class statement's position.
        for d in node.decorator_list:
            self.visit(d)
        for b in node.bases:
            self.visit(b)
        for kw in node.keywords:
            self.visit(kw.value)

        # The class body itself executes immediately in its own local
        # namespace, with ordered shadowing over the surrounding scope.
        class_pos = (node.lineno, getattr(node, "col_offset", 0))
        class_scope = {
            "base": self._table_for_class_definition(class_pos),
            "events": self._collect_class_scope_events(node.body),
            "scope_depth_at_entry": self._scope_depth,
        }
        self._class_scope_stack.append(class_scope)
        try:
            for stmt in node.body:
                self.visit(stmt)
        finally:
            self._class_scope_stack.pop()

    def _visit_function_like(self, node):
        """Walk a `def` / `async def` carefully: decorators, positional
        defaults, and keyword-only defaults are unconditionally executed
        at definition time, so they resolve against the position-aware
        module snapshot. The function body is deferred until the
        function is called, so `_scope_depth` is bumped only across the
        body.

        Annotations (parameter and return) are intentionally NOT visited.
        Under `from __future__ import annotations` (PEP 563) they are
        stored as strings and never evaluated, and PEP 649 makes lazy
        annotation evaluation the default in newer Python. Treating
        annotation expressions as destructive call sites would create
        false positives in code that explicitly opted into deferred
        annotations, and the false-negative risk (someone hiding a
        destructive call inside a parameter type hint) is not a credible
        attack pattern."""
        for d in node.decorator_list:
            self.visit(d)
        for d in node.args.defaults:
            self.visit(d)
        for d in node.args.kw_defaults:
            if d is not None:
                self.visit(d)
        self._push_deferred_scope(node)
        try:
            for stmt in node.body:
                self.visit(stmt)
        finally:
            self._pop_deferred_scope()

    def _push_deferred_scope(self, node):
        """Enter a deferred function / lambda scope. The body resolves
        against the final module snapshot, but any names declared local
        in the lexical function stack suppress alias rewriting."""
        self._scope_depth += 1
        self._shadow_stack.append(self._shadow_names_for_scope(node))

    def _pop_deferred_scope(self):
        self._shadow_stack.pop()
        self._scope_depth -= 1

    def _shadow_names_for_scope(self, node):
        """Look up the precomputed local-shadow set for a function or
        lambda scope. If matching metadata is absent, fall back to an
        empty set rather than guessing."""
        key = self._scope_key_for_node(node)
        shadow = self._scope_shadow_map.get(key)
        if shadow is None:
            return set()
        return set(shadow)

    @staticmethod
    def _scope_key_for_node(node):
        """Build a key that uniquely identifies a deferred function or
        lambda scope. `col_offset` is required to disambiguate multiple
        scopes that share a line and a name — e.g. two lambdas on the
        same source line both have name "lambda" and the same lineno."""
        col = getattr(node, "col_offset", 0)
        if isinstance(node, ast.Lambda):
            return ("function", node.lineno, col, "lambda")
        return ("function", node.lineno, col, node.name)

    def _collect_top_level_bindings(self, tree):
        """Walk the module-level body (only) and build the source-order
        binding event list plus the final snapshot. See class docstring
        for the scoping rationale.

        Events are keyed by `(lineno, col_offset)` so that same-line
        events resolve in source order. The semicolon one-liner form
        `import os as x; x.system(...)` puts both the binding and the
        call on the same line; the binding has a smaller col_offset
        and must be visible to the later call."""
        if not isinstance(tree, ast.Module):
            return

        events = []

        for stmt in tree.body:
            pos = (stmt.lineno, getattr(stmt, "col_offset", 0))
            if isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    if alias.asname:
                        events.append((pos, alias.asname, alias.name))
                    else:
                        # `import os.path` binds the top-level name `os`.
                        top_level = alias.name.split(".")[0]
                        events.append((pos, top_level, top_level))
            elif isinstance(stmt, ast.ImportFrom):
                if not stmt.module:
                    # Relative imports: package context unavailable, skip.
                    continue
                for alias in stmt.names:
                    if alias.name == "*":
                        # Starred imports: bound names are not statically
                        # knowable, do not guess.
                        continue
                    local = alias.asname or alias.name
                    events.append((
                        pos,
                        local,
                        "{}.{}".format(stmt.module, alias.name),
                    ))
            else:
                # Walk this top-level statement collecting module-scope
                # reassignments as drop events keyed to their source
                # position. For FunctionDef / AsyncFunctionDef / ClassDef
                # the walker descends into decorator_list, args.defaults,
                # args.kw_defaults, bases, and keyword values — every
                # expression that executes at definition time in module
                # scope. The function / class body itself is skipped by
                # `_walk_module_scope`. The FunctionDef / ClassDef node
                # itself yields no binding event because none of the
                # branches below match an Import/Assign/etc on it; the
                # statement's own name (`f` / `C`) is intentionally not
                # treated as a rewriteable alias target.
                for node in self._walk_module_scope(stmt):
                    node_pos = (
                        getattr(node, "lineno", stmt.lineno),
                        getattr(node, "col_offset", 0),
                    )
                    if isinstance(node, ast.Assign):
                        for tgt in node.targets:
                            for name in self._names_in_target(tgt):
                                events.append((node_pos, name, None))
                    elif isinstance(node, ast.AugAssign):
                        for name in self._names_in_target(node.target):
                            events.append((node_pos, name, None))
                    elif isinstance(node, ast.AnnAssign):
                        if node.value is not None:
                            for name in self._names_in_target(node.target):
                                events.append((node_pos, name, None))
                    elif isinstance(node, ast.For):
                        for name in self._names_in_target(node.target):
                            events.append((node_pos, name, None))
                    elif isinstance(node, ast.With):
                        for item in node.items:
                            if item.optional_vars is not None:
                                for name in self._names_in_target(
                                    item.optional_vars
                                ):
                                    events.append((node_pos, name, None))
                    elif isinstance(node, ast.NamedExpr):
                        # PEP 572: walrus `name := expr` binds at module
                        # scope when written there directly or inside a
                        # comprehension / generator expression that has
                        # no enclosing function. Drop the previous
                        # import binding so a later module-scope call to
                        # `name` is not still rewritten through it.
                        for name in self._names_in_target(node.target):
                            events.append((node_pos, name, None))

        # Stable sort by (lineno, col_offset) preserves source order.
        events.sort(key=lambda e: e[0])
        self._module_events = events

        # Final snapshot for function / class bodies.
        final = {}
        for _, name, target in events:
            if target is None:
                final.pop(name, None)
            else:
                final[name] = target
        self.alias_table = final

    def _collect_class_scope_events(self, body):
        """Collect ordered local-name binding events for a class body.
        These bindings shadow module aliases for later direct class-body
        calls, but they are not themselves resolved to dotted imports."""
        events = []
        for stmt in body:
            events.extend(self._binding_events_in_immediate_scope(stmt))
        events.sort(key=lambda e: e[0])
        return events

    def _snapshot_at_pos(self, pos):
        """Replay binding events strictly before `pos` and return the
        resulting name -> target dict. Used for module-scope calls so
        they see the binding state effective at their position rather
        than the final module state.

        `pos` is a `(lineno, col_offset)` tuple so that a call later
        on the same line as its binding (e.g. semicolon one-liner
        `import os as x; x.system(...)`) still sees the binding."""
        snapshot = {}
        for evt_pos, name, target in self._module_events:
            if evt_pos >= pos:
                break
            if target is None:
                snapshot.pop(name, None)
            else:
                snapshot[name] = target
        return snapshot

    @staticmethod
    def _class_snapshot_at_pos(scope, pos):
        """Apply class-local shadowing events strictly before `pos`
        on top of the class scope's surrounding base snapshot.

        `pos` is `(lineno, col_offset)` to match `_snapshot_at_pos`."""
        snapshot = dict(scope["base"])
        for evt_pos, name in scope["events"]:
            if evt_pos >= pos:
                break
            snapshot.pop(name, None)
        return snapshot

    def _current_immediate_table(self, pos):
        """Return the surrounding immediate-execution binding snapshot
        for the current position: innermost class scope if present,
        otherwise module scope."""
        if self._class_scope_stack:
            return self._class_snapshot_at_pos(
                self._class_scope_stack[-1], pos
            )
        return self._snapshot_at_pos(pos)

    def _direct_class_body_table(self, pos):
        """Return the innermost class-body snapshot when the current
        position is in that class's direct body, not in a nested
        deferred scope such as a method or lambda."""
        if not self._class_scope_stack:
            return None
        scope = self._class_scope_stack[-1]
        if scope["scope_depth_at_entry"] != self._scope_depth:
            return None
        return self._class_snapshot_at_pos(scope, pos)

    def _table_for_class_definition(self, pos):
        """Resolve the surrounding snapshot that a class body starts
        from. Class bodies nested under deferred scopes still see the
        final module alias table, with outer function shadowing handled
        separately via `_shadow_stack`."""
        if self._scope_depth > 0:
            return dict(self.alias_table)
        return self._current_immediate_table(pos)

    @staticmethod
    def _names_in_target(target):
        """Extract the bare-name targets from an assignment target.
        Handles `x`, `(x, y)`, `[x, y]`, and starred-tuple cases. Attribute
        / subscript targets (`obj.x = ...`, `arr[0] = ...`) do not rebind
        a local name so they're ignored."""
        retval = set()
        if isinstance(target, ast.Name):
            retval.add(target.id)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                retval.update(SafetyAnalyzer._names_in_target(elt))
        elif isinstance(target, ast.Starred):
            retval.update(SafetyAnalyzer._names_in_target(target.value))
        return retval

    @staticmethod
    def _walk_module_scope(stmt):
        """Yield every descendant of `stmt` that still lives in module
        scope. Walks past `if`/`for`/`while`/`try`/`with` since those
        share the enclosing scope, and stops at function, class, and
        lambda BODIES which introduce their own scope. The decorator,
        default, and keyword expressions of a def / lambda / class
        execute at definition time in the enclosing scope, so the
        walker descends into them even when the enclosing definition
        boundary is reached — otherwise a walrus inside a lambda
        default like `lambda y=(x := 1): y` would be silently dropped
        and a subsequent module-scope call to `x` would still resolve
        through any earlier import binding."""
        yield stmt
        if isinstance(stmt, ast.Lambda):
            for d in stmt.args.defaults:
                yield from SafetyAnalyzer._walk_module_scope(d)
            for d in stmt.args.kw_defaults:
                if d is not None:
                    yield from SafetyAnalyzer._walk_module_scope(d)
            return
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for d in stmt.decorator_list:
                yield from SafetyAnalyzer._walk_module_scope(d)
            for d in stmt.args.defaults:
                yield from SafetyAnalyzer._walk_module_scope(d)
            for d in stmt.args.kw_defaults:
                if d is not None:
                    yield from SafetyAnalyzer._walk_module_scope(d)
            return
        if isinstance(stmt, ast.ClassDef):
            for d in stmt.decorator_list:
                yield from SafetyAnalyzer._walk_module_scope(d)
            for b in stmt.bases:
                yield from SafetyAnalyzer._walk_module_scope(b)
            for kw in stmt.keywords:
                yield from SafetyAnalyzer._walk_module_scope(kw.value)
            return
        for child in ast.iter_child_nodes(stmt):
            yield from SafetyAnalyzer._walk_module_scope(child)

    @staticmethod
    def _walk_immediate_scope(stmt):
        """Yield descendants that still execute in the current immediate
        scope. Stops at nested function / class / lambda bodies and at
        comprehension scopes."""
        yield stmt
        if isinstance(
            stmt,
            (
                ast.FunctionDef,
                ast.AsyncFunctionDef,
                ast.ClassDef,
                ast.Lambda,
                ast.ListComp,
                ast.SetComp,
                ast.DictComp,
                ast.GeneratorExp,
            ),
        ):
            return
        for child in ast.iter_child_nodes(stmt):
            yield from SafetyAnalyzer._walk_immediate_scope(child)

    def _binding_events_in_immediate_scope(self, stmt):
        """Collect ordered local-binding events produced by `stmt` in an
        immediate-execution scope such as a class body. Each event is
        `((lineno, col_offset), name)` so same-line bindings resolve
        in source order."""
        events = []
        stmt_pos = (stmt.lineno, getattr(stmt, "col_offset", 0))
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                local = alias.asname or alias.name.split(".")[0]
                events.append((stmt_pos, local))
            return events
        if isinstance(stmt, ast.ImportFrom):
            for alias in stmt.names:
                if alias.name == "*":
                    continue
                events.append((stmt_pos, alias.asname or alias.name))
            return events
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            events.append((stmt_pos, stmt.name))
            return events

        for node in self._walk_immediate_scope(stmt):
            node_pos = (
                getattr(node, "lineno", stmt.lineno),
                getattr(node, "col_offset", 0),
            )
            if isinstance(node, ast.Assign):
                for tgt in node.targets:
                    for name in self._names_in_target(tgt):
                        events.append((node_pos, name))
            elif isinstance(node, ast.AugAssign):
                for name in self._names_in_target(node.target):
                    events.append((node_pos, name))
            elif isinstance(node, ast.AnnAssign):
                if node.value is not None:
                    for name in self._names_in_target(node.target):
                        events.append((node_pos, name))
            elif isinstance(node, (ast.For, ast.AsyncFor)):
                for name in self._names_in_target(node.target):
                    events.append((node_pos, name))
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    if item.optional_vars is not None:
                        for name in self._names_in_target(item.optional_vars):
                            events.append((node_pos, name))
            elif isinstance(node, ast.ExceptHandler):
                if node.name:
                    events.append((node_pos, node.name))
            elif isinstance(node, ast.NamedExpr):
                for name in self._names_in_target(node.target):
                    events.append((node_pos, name))
        return events

    def visit_Call(self, node):
        call_name = self._get_call_name(node)
        if call_name:
            self._check_call(call_name, node)

        if call_name == "open":
            self._check_open_mode(node)

        self.generic_visit(node)

    def _get_call_name(self, node):
        """Extract the full dotted name of a function call, rewriting the
        leading binding via the position-appropriate alias table. Module-
        scope calls resolve against the binding snapshot effective just
        before their line; calls inside function / class bodies resolve
        against the final module snapshot."""
        if isinstance(node.func, ast.Name):
            return self._resolve(node.func.id, node)
        if isinstance(node.func, ast.Attribute):
            parts = []
            current = node.func
            while isinstance(current, ast.Attribute):
                parts.append(current.attr)
                current = current.value
            if isinstance(current, ast.Name):
                parts.append(current.id)
            parts.reverse()
            return self._resolve(".".join(parts), node)
        return None

    def _resolve(self, name, node):
        """Rewrite the leading segment of `name` if it is a recorded
        binding effective at the call's position; otherwise return `name`
        unchanged. Never guesses for unknown leading names - see class
        docstring for the supported forms and out-of-scope cases."""
        head, sep, rest = name.partition(".")
        for shadowed in reversed(self._shadow_stack):
            if head in shadowed:
                return name
        pos = (node.lineno, getattr(node, "col_offset", 0))
        table = self._direct_class_body_table(pos)
        if table is None and self._scope_depth == 0:
            table = self._current_immediate_table(pos)
        elif table is None:
            table = self.alias_table
        if head not in table:
            return name
        resolved_head = table[head]
        if sep:
            return "{}.{}".format(resolved_head, rest)
        return resolved_head

    def _matches_pattern(self, name, pattern):
        """Check if a name matches a glob pattern.

        Matches against both the full dotted name and just the method name,
        since variable names obscure the actual object type in static analysis.
        """
        if fnmatch(name, pattern):
            return True
        method = name.rsplit(".", 1)[-1] if "." in name else name
        retval = fnmatch(method, pattern)
        return retval

    def _check_call(self, call_name, node):
        """Check a function call against all rule categories."""
        for category, category_rules in self.rules.items():
            if category.startswith("_") or not isinstance(category_rules, dict):
                continue

            trigger_imports = category_rules.get("trigger_imports", [])
            if trigger_imports:
                if not any(imp in self.import_modules for imp in trigger_imports):
                    continue

            safe_patterns = (
                category_rules.get("safe_methods", [])
                + category_rules.get("safe_calls", [])
            )
            for pattern in safe_patterns:
                if self._matches_pattern(call_name, pattern):
                    return

            destructive_patterns = (
                category_rules.get("destructive_methods", [])
                + category_rules.get("destructive_calls", [])
            )
            for pattern in destructive_patterns:
                if self._matches_pattern(call_name, pattern):
                    if self._subprocess_argv_is_delegated(category, call_name, node):
                        return
                    source_line = ""
                    if hasattr(self, "source_lines") and 0 < node.lineno <= len(self.source_lines):
                        source_line = self.source_lines[node.lineno - 1].strip()
                    self.findings.append({
                        "type": "destructive",
                        "call": call_name,
                        "pattern": pattern,
                        "category": category,
                        "line": node.lineno,
                        "source_line": source_line,
                    })
                    return

    # Keyword arguments that change what a literal argv does: run it
    # through a shell, swap the program, run Python before exec, or set
    # the child's environment (`GIT_EXTERNAL_DIFF` makes `git diff` run a
    # program). Any of them keeps master's refusal. Issue #162.
    _ARGV_EFFECT_KEYWORDS = frozenset(
        ("shell", "executable", "preexec_fn", "env")
    )

    def _subprocess_argv_is_delegated(self, category, call_name, node):
        """True when a subprocess call carries a fully literal argv the
        shell rules do not call unsafe. The call is recorded in
        `self.delegated`, which makes the verdict `unresolved` rather than
        `safe`: this path may lower a refusal to "the host decides", never
        to a grant. In the hook `unknown` is a silent exit just as `safe`
        is, so the repository's own read-only gate runs again, including
        inside subagents, where only `unsafe` is turned into a deny.

        Measured before the fix: `git rev-parse --short HEAD` classified
        `unknown` as a shell command and `unsafe` as
        `subprocess.run(["git", "rev-parse", "--short", "HEAD"])`. The second
        verdict removed a repository's own read-only validation gate while the
        first let it run. Issue #162.

        Refused (master's finding stands) when any argv element is not a
        string literal (`["git", "reset", *extra, "--hard"]` hides the
        flag that matters), when a keyword in `_ARGV_EFFECT_KEYWORDS` or a
        `**kwargs` is present, or when the module blocked delegation (see
        `_module_blocks_argv_delegation`).
        """
        retval = False
        if category != "subprocess" or self.argv_classify is None:
            return retval
        if not call_name.startswith("subprocess.") or self._argv_delegation_blocked:
            return retval
        if not node.args:
            return retval
        first = node.args[0]
        if not isinstance(first, (ast.List, ast.Tuple)) or not first.elts:
            return retval
        tokens = []
        for elt in first.elts:
            if not (isinstance(elt, ast.Constant) and isinstance(elt.value, str)):
                return retval
            tokens.append(elt.value)
        for kw in node.keywords:
            if kw.arg is None or kw.arg in self._ARGV_EFFECT_KEYWORDS:
                return retval
        if self._git_global_options_execute(tokens):
            return retval
        from rule_classifier import (
            DECISION_DENY, DECISION_REJECT, DECISION_UNSAFE)
        try:
            decision, reason = self.argv_classify(tokens)
        except Exception:
            # A classifier that cannot answer must not grant. Issue #162.
            return retval
        if decision in (DECISION_UNSAFE, DECISION_DENY, DECISION_REJECT):
            return retval
        self.delegated.append({
            "call": call_name,
            "line": node.lineno,
            "argv": tokens,
            "shell_reason": reason,
        })
        retval = True
        return retval

    # git global options that take a value as a separate token.
    _GIT_VALUED_GLOBALS = frozenset(
        ("-C", "-c", "--git-dir", "--work-tree", "--namespace",
         "--super-prefix", "--config-env", "--exec-path", "--list-cmds")
    )

    @classmethod
    def _git_global_options_execute(cls, tokens):
        """True when a git argv carries a global option that can make a
        read-only subcommand run a program: `-c` (`core.pager`,
        `core.fsmonitor`, `diff.external`, `alias.x=!...`), `--config-env`
        or `--exec-path`. Only options before the subcommand count; `-c`
        after it means something else (`git log -c`).

        The shell path calls these argv `unknown` today, which is a silent
        exit in the hook, so delegating them would let a Python script run
        what master refused. Master's refusal stays until both paths call
        them unsafe. Issue #162.
        """
        retval = False
        if not tokens or os.path.basename(tokens[0]) != "git":
            return retval
        i = 1
        while i < len(tokens) and tokens[i].startswith("-"):
            tok = tokens[i]
            if (tok.startswith("-c") or tok.startswith("--config-env")
                    or tok.startswith("--exec-path")):
                retval = True
                return retval
            if tok in cls._GIT_VALUED_GLOBALS:
                i += 2
            else:
                i += 1
        return retval

    # Names whose call means the analyzer is not seeing the code that runs.
    _OPAQUE_CALLS = frozenset(
        ("exec", "eval", "compile", "__import__", "setattr")
    )
    # Methods that write the process environment a child inherits.
    _ENV_WRITE_METHODS = frozenset(
        ("putenv", "update", "setdefault", "__setitem__")
    )

    @classmethod
    def _module_blocks_argv_delegation(cls, tree):
        """True when the module could change what a literal subprocess argv
        does, so its argv cannot be judged by the shell rules alone.

        Covers, by local name bound to the `subprocess` or `os` modules or
        to anything imported from them: rebinding (`subprocess.run =
        os.system`, `run = ...`), aliasing (`str = os.remove`), assigning into the environment
        (`os.environ[k] = v`), calling an environment writer
        (`os.putenv`, `os.environ.update`), and any `exec` / `eval` /
        `compile` / `__import__` / `setattr` call or `importlib` import.
        Coarse on purpose: a hit only keeps master's refusal. Issue #162.
        """
        watched = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    if top == "importlib":
                        return True
                    if top in ("subprocess", "os"):
                        watched.add(alias.asname or top)
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                if top == "importlib":
                    return True
                if top in ("subprocess", "os"):
                    for alias in node.names:
                        watched.add(alias.asname or alias.name)

        def root_name(expr):
            while isinstance(expr, (ast.Attribute, ast.Subscript)):
                expr = expr.value
            if isinstance(expr, ast.Name):
                return expr.id
            return None

        def touches_watched(target):
            if isinstance(target, (ast.Tuple, ast.List)):
                return any(touches_watched(t) for t in target.elts)
            if isinstance(target, ast.Starred):
                return touches_watched(target.value)
            return root_name(target) in watched

        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                targets = node.targets
            elif isinstance(node, (ast.AugAssign, ast.AnnAssign)):
                targets = [node.target]
            else:
                targets = []
            if any(touches_watched(t) for t in targets):
                return True
            # Aliasing a watched callable under a new name (`run =
            # subprocess.run`, `str = os.remove`) hides it from pattern
            # matching, which otherwise surfaced it only because the
            # subprocess call itself was a finding.
            value = getattr(node, "value", None)
            if (targets and isinstance(value, (ast.Name, ast.Attribute))
                    and root_name(value) in watched):
                return True
            if isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Name) and func.id in cls._OPAQUE_CALLS:
                    return True
                if (isinstance(func, ast.Attribute)
                        and func.attr in cls._ENV_WRITE_METHODS
                        and root_name(func) in watched):
                    return True
        retval = False
        return retval

    def _check_open_mode(self, node):
        """Special handling for open() - check the file mode argument."""
        file_rules = self.rules.get("file_io", {})
        if not file_rules.get("check_open_mode", False):
            return

        destructive_modes = set(file_rules.get("destructive_open_modes", []))

        mode = None
        if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant):
            mode = node.args[1].value
        else:
            for kw in node.keywords:
                if kw.arg == "mode" and isinstance(kw.value, ast.Constant):
                    mode = kw.value.value

        if mode is None:
            return

        if mode in destructive_modes:
            source_line = ""
            if hasattr(self, "source_lines") and 0 < node.lineno <= len(self.source_lines):
                source_line = self.source_lines[node.lineno - 1].strip()
            self.findings.append({
                "type": "destructive",
                "call": "open(mode='{}')".format(mode),
                "pattern": "open with mode '{}'".format(mode),
                "category": "file_io",
                "line": node.lineno,
                "source_line": source_line,
            })

    def analyze(self, source):
        """Analyze Python source code and return safety assessment."""
        try:
            tree = ast.parse(source)
        except SyntaxError as e:
            # `parse_error` lets inline `python3 -c` callers tell a parse
            # bail apart from a real destructive finding (issue #37). The
            # SyntaxError reason is kept for the `python3 file.py` path,
            # where a genuine syntax error in the file is the real problem.
            retval = {
                "safe": False,
                "reason": "SyntaxError: {}".format(e),
                "parse_error": True,
                "parse_error_lineno": e.lineno,
                "findings": [],
            }
            return retval

        self.source_lines = source.splitlines()
        self._scope_shadow_map = self._build_scope_shadow_map(source, tree)
        self._collect_top_level_bindings(tree)
        if self.argv_classify is not None:
            self._argv_delegation_blocked = (
                self._module_blocks_argv_delegation(tree))
        self.visit(tree)

        is_safe = len(self.findings) == 0 and len(self.delegated) == 0

        retval = {
            "safe": is_safe,
            "findings": self.findings,
            "imports": sorted(self.imports),
            "unknown_imports": sorted(self.import_modules - self.safe_imports),
        }

        if not self.findings and self.delegated:
            # Not a finding and not a grant: the shell rules did not call
            # any of these argv unsafe, so the host decides. Issue #162.
            retval["unresolved"] = True
            retval["delegated"] = self.delegated
            retval["reason"] = "; ".join(
                "L{}: {} argv delegated ({})".format(
                    d["line"], d["call"], d["shell_reason"])
                for d in self.delegated
            )
            return retval

        if not is_safe:
            reasons = []
            for f in self.findings:
                reasons.append(
                    "L{}: {} matches destructive pattern '{}' ({})".format(
                        f["line"], f["call"], f["pattern"], f["category"]
                    )
                )
            retval["reason"] = "; ".join(reasons)

        return retval

    # Symtable function-type scopes that are NOT real function bodies for
    # our alias-shadow lookup. Comprehensions either have their own scope
    # (Python 3.10 / 3.11 for all four; Python 3.12+ only `genexpr`) or
    # are inlined; either way the analyzer never pushes a deferred-function
    # scope for them, so we skip the scope itself but still recurse to
    # collect any function / lambda nested inside it.
    _COMPREHENSION_SCOPE_NAMES = frozenset(
        ("genexpr", "listcomp", "setcomp", "dictcomp")
    )

    @staticmethod
    def _build_scope_shadow_map(source, tree):
        """Build a unique-keyed map of deferred-scope shadow sets.

        For each function / lambda the analyzer might push as a
        deferred scope, record the set of identifiers that shadow
        outer aliases. The key is
        `("function", lineno, col_offset, name_or_"lambda")` so
        sibling scopes that share a line and a name (two lambdas on
        the same source line, both keyed `"lambda"`) get distinct
        entries.

        `symtable` does not expose `col_offset`, so we pair its
        entries with AST nodes by `(lineno, name)` group: within each
        group symtable yields registrations in CPython's
        AST-visit order, and AST `col_offset` order matches that
        visit order for siblings parsed from the same source span
        (the colliding case). We sort each AST group by `col_offset`
        and zip with the matching symtable group. A length mismatch
        within a group raises rather than silently mis-shadowing.

        Comprehension scopes (`genexpr` / `listcomp` / `setcomp` /
        `dictcomp`) are skipped on the symtable side because the
        analyzer never pushes a deferred function scope for them.
        Their inner functions / lambdas are still collected by
        recursing into the comprehension's child table."""
        from collections import defaultdict

        sym_groups = defaultdict(list)

        def sym_walk(table):
            for child in table.get_children():
                if child.get_type() == "annotation":
                    continue
                if child.get_type() == "function":
                    if (
                        child.get_name()
                        not in SafetyAnalyzer._COMPREHENSION_SCOPE_NAMES
                    ):
                        shadowed = set()
                        for ident in child.get_identifiers():
                            sym = child.lookup(ident)
                            if (
                                sym.is_local()
                                or sym.is_parameter()
                                or sym.is_imported()
                            ):
                                shadowed.add(ident)
                        sym_groups[
                            (child.get_lineno(), child.get_name())
                        ].append(shadowed)
                sym_walk(child)

        sym_walk(symtable.symtable(source, "<yolt>", "exec"))

        ast_groups = defaultdict(list)
        for node in ast.walk(tree):
            if isinstance(
                node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
            ):
                name = (
                    "lambda" if isinstance(node, ast.Lambda) else node.name
                )
                ast_groups[(node.lineno, name)].append(node)

        result = {}
        for group_key in set(sym_groups) | set(ast_groups):
            sym_list = sym_groups.get(group_key, [])
            ast_list = sorted(
                ast_groups.get(group_key, []),
                key=lambda n: getattr(n, "col_offset", 0),
            )
            if len(sym_list) != len(ast_list):
                raise RuntimeError(
                    "yolt: symtable / AST function-scope count mismatch"
                    " for (lineno={}, name={!r}): symtable={}, AST={}"
                    .format(
                        group_key[0], group_key[1],
                        len(sym_list), len(ast_list),
                    )
                )
            for shadowed, node in zip(sym_list, ast_list):
                col = getattr(node, "col_offset", 0)
                result[
                    ("function", node.lineno, col, group_key[1])
                ] = shadowed
        return result


def make_hook_response(decision, reason=None):
    """Build the Claude Code hook JSON response."""
    output = {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
        }
    }
    if reason:
        output["hookSpecificOutput"]["permissionDecisionReason"] = reason
    return output


SUBAGENT_DENY_PREFIX = (
    "Denied rather than asked: no operator is reachable from a background "
    "subagent, so an approval prompt would hang forever. Re-run this from "
    "the main session, or add a matching permissions.allow entry.\n\n"
)

# Permission modes in which the operator has blanket-authorised ahead of
# time, so an `ask` from this hook is not a question anybody was going to
# be asked. Converting it to `deny` inside a subagent would override an
# explicit pre-authorisation rather than protect against a hang. Issue
# #80, gap 1.
#
# `auto` is deliberately NOT in this set, which departs from the list in
# #80. Auto mode delegates the *decision* to a classifier; it does not
# put an operator behind a hook's `ask`, so a subagent that receives one
# still has nobody to answer it. The costs are wildly asymmetric — a
# wrong deny fails in seconds with a reason the agent can report upward,
# a wrong ask wedged an agent for 2h37m in the #80 probe — so `auto`
# keeps the deny.
SUBAGENT_DENY_EXEMPT_MODES = frozenset({"bypassPermissions", "dontAsk"})

# Tools whose input carries a filesystem path the tool writes to.
#
# Deliberately a closed list. Guessing which field of an arbitrary MCP
# payload is a write target will eventually guess wrong, and the failure
# mode of a wrong guess is a false `deny` in a subagent, which is exactly
# the wedge this hook exists to avoid. An unlisted tool falls through to
# `unknown` and the host decides. Issue #99.
TOOL_WRITE_PATH_FIELDS = {
    "Write": ("file_path",),
    "Edit": ("file_path",),
    "MultiEdit": ("file_path",),
    "NotebookEdit": ("notebook_path",),
}


# Deep enough for any real tool payload, shallow enough that the walk
# cannot exhaust the stack. Issue #99.
_TOOL_INPUT_MAX_DEPTH = 64


def tool_input_text(tool_input):
    """Flatten a tool input to the text the credential scanner reads.

    Every string anywhere in the payload, joined. A credential can ride
    in a `Write` body, a `WebFetch` url, or an arbitrary MCP argument,
    and enumerating the field that carries it per tool is the same
    losing game as enumerating write-target fields — except here the
    cost of over-reaching is a false warning rather than a false deny,
    so this one reaches everywhere.
    """
    parts = []

    def walk(value, depth=0):
        # Bounded, and the bound is not cosmetic. With the matcher widened
        # to `*` this runs on every tool call, including MCP payloads this
        # repo does not author. An unbounded walk raised RecursionError at
        # roughly 1,000 levels of nesting and the hook exited non-zero --
        # which for a PreToolUse hook is the one outcome that must never
        # happen, since every other failure path here exits 0 precisely so
        # a broken guard cannot break the session.
        #
        # Truncating the scan costs a missed credential warning, which is
        # advisory. Raising costs the tool call.
        if depth > _TOOL_INPUT_MAX_DEPTH:
            return
        if isinstance(value, str):
            parts.append(value)
        elif isinstance(value, dict):
            for item in value.values():
                walk(item, depth + 1)
        elif isinstance(value, (list, tuple)):
            for item in value:
                walk(item, depth + 1)

    walk(tool_input)
    retval = "\n".join(parts)
    return retval


def make_gated_response(message, permission_mode, agent_id):
    """Build the response for a decision YOLT objects to.

    `ask` normally, `deny` inside a subagent — no operator is reachable
    from a background subagent, so the approval dialog never surfaces and
    nothing times out; the agent wedges indefinitely (observed at 2h37m
    in #80). `deny` is strictly more restrictive than `ask` and fails in
    seconds with a reason the agent can report upward. Issues #76, #77.

    The subagent conversion is skipped in the modes listed in
    `SUBAGENT_DENY_EXEMPT_MODES`, where the operator pre-authorised and
    there was no prompt to hang on. Issue #80, gap 1.
    """
    if agent_id and permission_mode not in SUBAGENT_DENY_EXEMPT_MODES:
        retval = make_hook_response("deny", SUBAGENT_DENY_PREFIX + message)
        return retval
    retval = make_hook_response("ask", message)
    return retval


def _run_hook_non_bash(tool_name, tool_input, permission_mode, agent_id):
    """PreToolUse path for every tool that is not Bash. Always exits.

    The matcher covers `*` as of #99, because the wedge #80 observed was
    a `Write`, not a Bash call — a guard registered on one tool is not a
    guard. Two things happen here and nothing else:

      1. the agent-steering write check (`classify_tool_input`), and
      2. the credential advisory, over every string in the payload.

    There is no shell parsing, no rule lookup and no argv: a structured
    tool has none of those. Anything not covered by (1) falls through to
    `unknown` so the host decides.
    """
    text = tool_input_text(tool_input)
    advisory = format_secret_advisory(text, tool_name=tool_name or "tool")

    try:
        hooks_dir = Path(__file__).resolve().parent
        if str(hooks_dir) not in sys.path:
            sys.path.insert(0, str(hooks_dir))
        from grammar_classifier import GrammarClassifier
        from rule_classifier import DECISION_UNSAFE, load_shell_rules
        yolt_dir = hooks_dir.parent
        shell_rules = load_shell_rules(
            rules_dir=yolt_dir / "rules",
            user_overrides_path=Path.home() / ".claude" / "yolt" / "shell.json",
        )
    except Exception as e:
        # Broad on purpose. `ShellRulesValidationError` cannot be named
        # here — it is imported inside this same try, so an ImportError
        # would leave the except clause itself undefined.
        # The write-target list lives in the shell rules, so without them
        # there is no check to make. Carry the advisory if there is one
        # and let the host decide the rest — never fail the tool call.
        _log_hook_decision(_tool_log_subject(tool_name, tool_input),
                           "rules-unavailable", str(e),
                           permission_mode, agent_id, tool_name=tool_name)
        _emit_advisory_only(advisory)
        sys.exit(0)

    # Deliberately bare, and not routed through build_classifier:
    # nothing here calls classify(). This instance is used only for
    # `_target_is_unsafe_write`, a pure lookup against the rules, so
    # it has no command to judge, no directory to judge it in, and no
    # verdict for a deny policy to narrow.
    classifier = GrammarClassifier(shell_rules)
    decision, reason = classify_tool_input(
        tool_name, tool_input, classifier._target_is_unsafe_write,
    )
    _log_hook_decision(_tool_log_subject(tool_name, tool_input),
                       decision, reason, permission_mode, agent_id,
                       tool_name=tool_name)

    if decision == DECISION_UNSAFE:
        response = make_gated_response(reason, permission_mode, agent_id)
        print(json.dumps(attach_secret_advisory(response, advisory)))
        sys.exit(0)

    _emit_advisory_only(advisory)
    sys.exit(0)


def _emit_advisory_only(advisory):
    """Emit a response carrying only the advisory, or nothing at all.

    Omitting `permissionDecision` leaves the host's own handling intact,
    so a warning costs the fallthrough nothing.
    """
    if advisory:
        response = {"hookSpecificOutput": {"hookEventName": "PreToolUse"}}
        print(json.dumps(attach_secret_advisory(response, advisory)))


def _tool_log_subject(tool_name, tool_input):
    """What goes in the log record's `command` field for a non-Bash call.

    A path when the tool has one, the tool name otherwise. Deliberately
    not the payload: a `Write` body can be a megabyte, and the log is
    append-only.
    """
    for field in TOOL_WRITE_PATH_FIELDS.get(tool_name, ()):
        target = tool_input.get(field)
        if isinstance(target, str) and target.strip():
            retval = "{} {}".format(tool_name, target)
            return retval
    retval = str(tool_name or "(no tool)")
    return retval


def classify_tool_input(tool_name, tool_input, is_unsafe_write):
    """Decide a non-Bash tool call. Returns `(decision, reason)`.

    Exactly one question is asked: does this write to a path that steers
    the agent — settings, hooks, skills, commands, agents, memory, MCP
    config — as listed in `rules/shell.json#unsafe_write_targets`? That
    is the self-modification shape, and it is the one thing on the
    non-delegable list that a non-Bash tool can reach today.

    Everything else is `unknown`. This is not a second classifier for
    structured tools and must not grow into one: the host's own vetting
    covers the general case, and a rule set that tries to out-guess it
    per tool is the treadmill this realignment exists to end. Issue #99.
    """
    from rule_classifier import DECISION_UNKNOWN, DECISION_UNSAFE

    for field in TOOL_WRITE_PATH_FIELDS.get(tool_name, ()):
        target = tool_input.get(field)
        if isinstance(target, str) and target.strip() and is_unsafe_write(target):
            retval = (
                DECISION_UNSAFE,
                "{} writes to protected path '{}'".format(tool_name, target),
            )
            return retval
    retval = (DECISION_UNKNOWN, "no rule: {}".format(tool_name or "(no tool)"))
    return retval


def format_unsafe_reason(reason, allow_hint=None):
    from rule_classifier import UNANALYZABLE_INLINE_PYTHON_PREFIX

    # `"; " not in reason` keeps this to single-command reasons. A compound
    # (aggregate_decisions joins siblings with "; ") falls back to the full
    # envelope so a destructive sibling's reason is never swallowed.
    if "; " not in reason and reason.startswith(UNANALYZABLE_INLINE_PYTHON_PREFIX):
        # Inline `python3 -c` script the analyzer could not parse. Don't
        # call it "mutating" — it may be valid; YOLT just can't inspect a
        # one-line multi-statement string. Point the user at a file-based
        # form the analyzer can read. See issue #37.
        detail = reason[len(UNANALYZABLE_INLINE_PYTHON_PREFIX):].strip()
        message = (
            "YOLT: Could not statically analyze inline python3 -c script\n"
            "  {}. Write the script to a file under /tmp/\n"
            "  and run `python3 /tmp/<name>.py` instead.".format(detail)
        )
    else:
        message = "YOLT: Mutating command detected:\n  {}".format(reason)
    if allow_hint:
        message += (
            "\n\nTo skip this prompt in future, add to "
            "~/.claude/settings.json#permissions.allow:\n"
            '  "{}"'.format(allow_hint)
        )
    return message


# Kept to three short lines on purpose. This rides along with a prompt
# the user is already reading, and a wall of text on every
# credential-bearing command is the fastest route to the whole feature
# being switched off. The full rationale lives in the README.
SECRET_ADVISORY_HEADER = (
    "YOLT: possible credential on this command line ({}). Not blocked.\n"
    "It will persist in the transcript, session memory and the allowlist, "
    "and `argv` is visible to `ps`. Keep it out of `argv`:\n"
    "  KEY=\"$(fetch-secret)\" sh -c 'curl -H \"X-Api-Key: $KEY\" "
    "https://service/endpoint'"
)

# Non-Bash tools have no argv and no `ps` exposure, so the Bash remedy
# does not apply and quoting it would be noise. The persistence half of
# the warning is the half that still holds. Issue #99.
SECRET_ADVISORY_HEADER_TOOL = (
    "YOLT: possible credential in this {} call ({}). Not blocked.\n"
    "It will persist in the transcript and in session memory, which "
    "outlive the call. Pass it by reference (an env var, a secret-manager "
    "lookup) rather than by value where the tool allows it."
)

# Any of these disables the warning. An exact `== "0"` test looks precise
# and behaves as a trap: a user who reaches for `false` or `off` to
# silence a noisy control sees no change and concludes it is broken.
SECRET_WARN_OFF_VALUES = frozenset(
    {"0", "false", "no", "off", "n", "disable", "disabled"}
)


def format_secret_advisory(command, tool_name=None):
    """Build the credential warning for `command`, or None if clean.

    `tool_name` selects the wording. Left unset (the Bash path) the
    message keeps the `argv` / `ps` framing and the shell remedy. Set to
    a non-Bash tool it drops both, because neither applies and advice
    that does not apply is how a control earns its way into being
    ignored. Issue #99.

    Advisory only — this never changes YOLT's decision. A control that
    false-positives on legitimate work gets switched off and then
    protects nothing, so this warns and suggests the fix rather than
    refusing. See `SECRET_WARN_OFF_VALUES` for the disable switch, and
    issue #85.

    The text reports shape and character offset only. The matched value
    is never interpolated into it: a warning that quotes the secret puts
    the secret straight into the transcript it is warning about.

    Never raises. The scan runs in the critical path of every Bash call,
    so a bug in a credential pattern must cost the warning and nothing
    else — the safety decision is already made by this point, and it is
    strictly more important than the advisory.
    """
    retval = None
    setting = os.environ.get("YOLT_SECRET_WARN", "").strip().lower()
    if setting in SECRET_WARN_OFF_VALUES:
        return retval
    if find_secrets is None:
        # Redactor unavailable (#93). No advisory rather than a wrong one;
        # the withheld-command log record is what surfaces the problem.
        return retval
    try:
        spans = find_secrets(command)
    except Exception:
        return retval
    if not spans:
        return retval
    found = ", ".join(
        "{} at char {}".format(kind, start) for start, _, kind in spans
    )
    if tool_name:
        retval = SECRET_ADVISORY_HEADER_TOOL.format(tool_name, found)
    else:
        retval = SECRET_ADVISORY_HEADER.format(found)
    return retval


def attach_secret_advisory(response, advisory):
    """Add `advisory` to an already-built hook response, in place.

    `systemMessage` surfaces it to the user; `additionalContext` puts it
    in front of Claude, which is what makes the suggested remediation
    actionable rather than decorative. Neither field affects the
    permission decision, so this is safe to attach to allow, ask and
    deny alike.
    """
    if advisory:
        response["systemMessage"] = advisory
        response["hookSpecificOutput"]["additionalContext"] = advisory
    return response


WITHHELD = "[WITHHELD:redactor-unavailable]"


def _redact_or_withhold(text):
    """Redact `text`, or withhold it entirely if the redactor is missing.

    The fallback is never "write it raw". A log record that says
    `[WITHHELD:redactor-unavailable]` is diagnosable and carries no
    credential; the alternative would quietly reintroduce the exact bug
    issue #84 closed. The record still records the decision, so the log
    remains useful for everything except the command text. See #93.
    """
    if not text:
        retval = text
        return retval
    if redact is None:
        retval = WITHHELD
        return retval
    retval = redact(text)
    return retval


DEFAULT_LOG_PATH = Path.home() / ".claude" / "yolt.log"
DEFAULT_LOG_MAX_BYTES = 5 * 1024 * 1024  # 5 MB


def _resolve_log_path():
    """Resolve the log destination.

    - `YOLT_LOG_FILE` unset -> default to ~/.claude/yolt.log (always-on
      so plugin install gives users a usable log out of the box).
    - `YOLT_LOG_FILE` set to an empty string -> opt out, no logging.
    - Otherwise -> the path the user specified.
    """
    env_value = os.environ.get("YOLT_LOG_FILE")
    if env_value is None:
        return DEFAULT_LOG_PATH
    if env_value == "":
        return None
    return Path(env_value)


def _resolve_log_max_bytes():
    """Maximum log size before rotation. Defaults to 5MB. `YOLT_LOG_MAX_BYTES`
    overrides; set to 0 to disable rotation entirely."""
    raw = os.environ.get("YOLT_LOG_MAX_BYTES")
    if raw is None:
        return DEFAULT_LOG_MAX_BYTES
    try:
        return max(0, int(raw))
    except ValueError:
        return DEFAULT_LOG_MAX_BYTES


def _maybe_rotate_log(log_path, max_bytes):
    """Single-generation rotation. If `log_path` exceeds `max_bytes`,
    rename it to `<log_path>.old` (clobbering any existing .old), so
    the next write starts a fresh file. One previous generation kept.

    No-op if `max_bytes` is 0 (rotation disabled), if the file doesn't
    exist, or if the rename fails for any reason — rotation is
    best-effort and must never break the hook."""
    if max_bytes <= 0:
        return
    try:
        size = log_path.stat().st_size
    except OSError:
        return
    if size < max_bytes:
        return
    try:
        old = log_path.with_suffix(log_path.suffix + ".old")
        os.replace(log_path, old)
    except OSError:
        pass


def _log_hook_decision(command, decision, reason,
                       permission_mode=None, agent_id=None,
                       tool_name="Bash"):
    """Append a JSON-line record of this hook fire to the resolved log
    path. Logs by default to `~/.claude/yolt.log`; the user can override
    with `YOLT_LOG_FILE=<path>` or opt out with `YOLT_LOG_FILE=""`.

    `permission_mode` and `agent_id` come straight from the hook payload
    (`agent_id` is present only when the hook fires inside a subagent
    call). Recording them makes per-agent attribution possible, and the
    live permission mode is not observable anywhere else. Both are
    `null` when the payload omits them. See issue #76.

    Useful for dogfooding / QA: tail the log to see exactly which
    decision YOLT made on every Bash invocation — including the silent
    unknown-fallthrough cases that the Claude Code UI hides.

    Rotates the log when it grows past `YOLT_LOG_MAX_BYTES` (default
    5MB) by renaming it to `<log>.old` — one previous generation
    preserved. Set `YOLT_LOG_MAX_BYTES=0` to disable.

    Credential-shaped substrings in `command` and `reason` are replaced
    with `[REDACTED:<shape>]` markers before the record is written - this
    log is append-only and long-lived, so anything landing in it should
    be assumed permanent. Redaction runs *before* the 500-char truncation
    so a secret straddling that boundary cannot be half-written. See
    `secret_redact.py` and issue #84.

    Failures (unwritable path, full disk, ...) are swallowed: logging
    must never break the hook. The command is truncated to 500 chars to
    avoid pathologically long lines.
    """
    log_path = _resolve_log_path()
    if log_path is None:
        return
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        _maybe_rotate_log(log_path, _resolve_log_max_bytes())
        record = {
            "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "decision": decision,
            "reason": _redact_or_withhold(reason),
            "command": _redact_or_withhold(command)[:500] if command else "",
            "permission_mode": permission_mode,
            "agent_id": agent_id,
            "tool_name": tool_name,
        }
        if REDACTOR_IMPORT_ERROR:
            record["redactor_error"] = REDACTOR_IMPORT_ERROR
        with open(log_path, "a") as f:
            f.write(json.dumps(record) + "\n")
    except Exception:
        # Broader than OSError on purpose. `redact` runs inside this
        # block, so a future bug in a pattern would otherwise take down
        # every PreToolUse fire. Failing here loses one log line and
        # nothing else - and it fails closed, since the record is built
        # before it is written: a redactor that raises writes nothing
        # rather than writing the raw command.
        pass





def run_hook():
    """Run as a Claude Code PreToolUse hook.

    Flow:
      1. Validate this is a Bash invocation.
      2. Parse the command with tree-sitter-bash and walk the AST via
         GrammarClassifier (handles compound forms, substitutions,
         wrappers, interpreters, heredocs uniformly). The classifier
         delegates python3 inline / script analysis to SafetyAnalyzer.
      3. Map classifier decision -> hook response:
           safe    -> exit silently, same as unknown. YOLT does not
                      grant permission; see issue #98. The decision is
                      still recorded in the log, where it is what the
                      classification is measured from.
           unsafe  -> permissionDecision: ask (with explanation), or
                      deny when the payload carries an `agent_id` (the
                      hook fired inside a subagent, where no operator
                      can answer an ask — see issue #76)
           unknown -> exit silently, let Claude Code apply its default.

    If tree-sitter-bash is not importable on the host (broken install,
    unsupported platform), exit silently so Claude Code falls through to
    its default prompt rather than failing the hook.

    Independently of the decision, the command is scanned for
    credential-shaped substrings; a hit attaches an advisory warning
    (`systemMessage` + `additionalContext`) to whatever response was
    already built, including the unknown fallthrough. It never changes
    the decision. See `format_secret_advisory` and issue #85.

    When `YOLT_LOG_FILE` is set, every examined Bash invocation appends
    a JSON-line record there — including the silent-fallthrough cases.
    """
    try:
        hook_input = json.load(sys.stdin)
    except (json.JSONDecodeError, EOFError):
        sys.exit(0)

    tool_name = hook_input.get("tool_name", "")
    tool_input = hook_input.get("tool_input") or {}

    # `agent_id` is present only when the hook fires inside a subagent
    # call; `permission_mode` is always present. Both are logged, and
    # `agent_id` also flips `ask` -> `deny` below. See issue #76.
    permission_mode = hook_input.get("permission_mode")
    agent_id = hook_input.get("agent_id")

    if tool_name != "Bash":
        _run_hook_non_bash(tool_name, tool_input, permission_mode, agent_id)
        return  # unreachable; _run_hook_non_bash always exits

    command = tool_input.get("command", "")
    if not command.strip():
        sys.exit(0)

    yolt_dir = Path(__file__).resolve().parent.parent
    py_rules = load_rules(
        rules_dir=yolt_dir / "rules",
        user_overrides_path=Path.home() / ".claude" / "yolt" / "rules.json",
    )

    try:
        hooks_dir = Path(__file__).resolve().parent
        if str(hooks_dir) not in sys.path:
            sys.path.insert(0, str(hooks_dir))
        from grammar_classifier import build_classifier
        from rule_classifier import (
            DECISION_UNSAFE,
            DECISION_DENY,
            DECISION_REJECT,
            ShellRulesValidationError,
            load_shell_rules,
        )
    except ImportError as e:
        _log_hook_decision(command, "import-error", str(e),
                           permission_mode, agent_id)
        sys.exit(0)

    try:
        shell_rules = load_shell_rules(
            rules_dir=yolt_dir / "rules",
            user_overrides_path=Path.home() / ".claude" / "yolt" / "shell.json",
        )
    except ShellRulesValidationError as e:
        _log_hook_decision(command, "rules-validation-error", str(e),
                           permission_mode, agent_id)
        sys.exit(0)

    def _python_factory():
        # Same seam as the CLI path: a python-free RuleClassifier so a literal
        # `subprocess.run([...])` argv is judged by the shell rules rather than
        # refused for being a subprocess. Cannot recurse -- no python factory.
        from rule_classifier import RuleClassifier
        return SafetyAnalyzer(
            py_rules, argv_classify=RuleClassifier(shell_rules).classify_tokens)

    classifier = build_classifier(
        shell_rules,
        python_analyzer_factory=_python_factory,
        cwd=hook_input.get("cwd"),
    )
    decision, reason = classifier.classify(command)
    _log_hook_decision(command, decision, reason, permission_mode, agent_id)

    # Orthogonal to the safety decision: a command can be entirely safe
    # and still be carrying a credential into argv. Advisory only — it
    # rides along with whatever decision was reached. Issue #85.
    advisory = format_secret_advisory(command)

    if decision == DECISION_REJECT:
        # The line has a shape the grammar misparses, so there is no
        # verdict to ask an operator about. Denied in every mode, with the
        # form to rewrite it into, which the agent can act on by itself.
        response = make_hook_response(
            "deny", "YOLT does not judge this shape: {}".format(reason)
        )
        print(json.dumps(attach_secret_advisory(response, advisory)))
        sys.exit(0)

    if decision == DECISION_DENY:
        # The git policy layer refused this outright. Unlike `unsafe` this
        # does not become `ask` for an operator: the whole point of the
        # non-delegable list is that these are not questions we want
        # answered per-prompt, by a person or by a classifier. Issue #97.
        response = make_hook_response(
            "deny", "YOLT refuses this outright: {}".format(reason)
        )
        print(json.dumps(attach_secret_advisory(response, advisory)))
        sys.exit(0)

    if decision == DECISION_UNSAFE:
        allow_hint = classifier.suggest_allow_pattern(command)
        message = format_unsafe_reason(reason, allow_hint)
        response = make_gated_response(message, permission_mode, agent_id)
        print(json.dumps(attach_secret_advisory(response, advisory)))
        sys.exit(0)

    # decision is DECISION_SAFE or DECISION_UNKNOWN: say nothing and let
    # the host decide. `safe` is still recorded in the log — it is a
    # classification, not a grant — but it no longer produces a
    # `permissionDecision`, so auto mode's classifier is never
    # short-circuited by this hook. Issue #98.
    #
    # Emit a response only when there is an advisory to carry: omitting
    # `permissionDecision` leaves the host's own handling intact, so the
    # warning costs the fallthrough nothing.
    if advisory:
        response = {"hookSpecificOutput": {"hookEventName": "PreToolUse"}}
        print(json.dumps(attach_secret_advisory(response, advisory)))
    sys.exit(0)


def run_cli():
    """Run as a CLI tool for direct analysis."""
    if len(sys.argv) < 2:
        print("Usage: yolt_analyzer.py [--hook | <script.py>]",
              file=sys.stderr)
        sys.exit(1)

    if sys.argv[1] == "--hook":
        # A PreToolUse hook must never exit non-zero, and must never raise.
        # Every failure path inside run_hook already exits 0 deliberately --
        # a guard that cannot classify should cost the host nothing. This
        # catches the ones nobody anticipated.
        #
        # It is not theoretical: a tool_input nested ~1,000 deep raised
        # RecursionError out of the credential walk and the process exited
        # 1. With the matcher widened to `*` that reaches every tool call,
        # including MCP payloads this repo does not author. The depth bound
        # fixes that instance; this stops the next one being a session
        # outage rather than a missing opinion.
        try:
            run_hook()
        except SystemExit:
            raise
        except BaseException:
            sys.exit(0)
        return

    script_path = sys.argv[1]
    with open(script_path, "r") as f:
        source_code = f.read()

    yolt_dir = Path(__file__).resolve().parent.parent
    rules = load_rules(
        rules_dir=yolt_dir / "rules",
        user_overrides_path=Path.home() / ".claude" / "yolt" / "rules.json",
    )

    analyzer = SafetyAnalyzer(rules)
    result = analyzer.analyze(source_code)

    # Like the grammar classifier's CLI, this never vouches for code: no
    # findings is "no objection", reported as unresolved, not as safe.
    if result["safe"]:
        result["safe"] = False
        result["unresolved"] = True
        result["reason"] = "no objection: no findings"

    print(json.dumps(result, indent=2))
    sys.exit(0 if result["safe"] else 1)


if __name__ == "__main__":
    run_cli()
