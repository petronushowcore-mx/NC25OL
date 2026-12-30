from __future__ import annotations

import ast
import base64
import collections.abc
from contextlib import closing, contextmanager, redirect_stdout
from datetime import datetime, timedelta, timezone, tzinfo
import copy
import hashlib
import inspect
import io
import json
import os
import re
import shutil
import subprocess
import sqlite3
import sys
import tempfile
import threading
import traceback
import unittest
from unittest.mock import patch
import weakref
import zipfile
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "sdk" / "python"))
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "tools"))

from nc25_universal_ledger import (  # noqa: E402
    AppendOnlyLedger,
    ContractViolation,
    DeclarationLineage,
    STATE_VERSION,
    STATE_VERSION_EARLIER_IDENTITY,
    _earlier_rule_folds_data,
    _normalize_declared_hash_case,
    Ed25519DetachedSigner,
    HmacDetachedSigner,
    IntegrityViolation,
    PUBLIC_MESSAGE_CODES,
    ROLE_ARCHITECT,
    ROLE_EXECUTOR,
    ROLE_GOVERNANCE,
    ROLE_OPERATOR,
    SHA256_RE,
    SIGNATURE_ENVELOPE_FIELDS,
    SQLiteStateStore,
    sha256_hex,
    submitted_request_hash,
    UniversalConnectionLedger,
    DATA_KEYED_FIELDS,
    DECLARED_HASH_FIELDS,
    bind_fixture,
    canonical_json,
    load_json,
    validate_declaration,
    validate_profile,
)
import test_universal_connection as universal_tests  # noqa: E402
from build_acceptance_report import (  # noqa: E402
    GATE_ROWS,
    main as generator_main,
    rebind_report_to_manifest,
    update_report,
    write_through_temporary,
)
from verify_package import (  # noqa: E402
    ALL_PACKAGE_CHECK_IDS,
    STANDALONE_PACKAGE_CHECK_IDS,
    core_deposit_availability_claims,
)
from run_acceptance import ACCEPTANCE_RUN_FLAG, REBIND_MARKER  # noqa: E402
from build_review_bundle import BASELINE_FORMAT, build_artifact  # noqa: E402
from spec_counts import sole_assignment, spec_docx_name  # noqa: E402


class NoOffset(tzinfo):
    """A zone that names no offset. A time in it is as bare as one without a zone."""

    def utcoffset(self, _when: datetime | None) -> None:
        return None


class NoOffsetNow(datetime):
    """A time that has a zone and names no offset, such as the sample of a clock that has lost its source."""

    def utcoffset(self) -> None:
        return None


class OwnOffset(datetime):
    """A time that names an offset of its own. Without a zone the library reads it as the local time of this computer."""

    def utcoffset(self) -> timedelta:
        return timedelta(0)


class OwnText(datetime):
    """A time that writes itself in a way of its own, as the times of some libraries do that count nanoseconds."""

    def isoformat(self, *_words: object) -> str:
        return "2026-08-01 10:00:00.000000001+00:00"


class FadingOffset(tzinfo):
    """A zone that names its offset a number of times and then none, like one that has lost its source. No computer has this offset."""

    def __init__(self, times: int) -> None:
        self.left = times

    def utcoffset(self, _when: datetime | None) -> timedelta | None:
        self.left -= 1
        return timedelta(hours=5, minutes=17) if self.left >= 0 else None


class OddOffset(tzinfo):
    """A zone that answers with something that is no offset, or with an error of its own."""

    def __init__(self, answer: object) -> None:
        self.answer = answer

    def utcoffset(self, _when: datetime | None) -> object:
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


class RaisingAppendList(list):
    def append(self, value: object) -> None:
        raise RuntimeError("FAULT_AFTER_EVENT_APPEND")


class RaisingSetDict(dict):
    def __setitem__(self, key: object, value: object) -> None:
        raise RuntimeError("FAULT_BEFORE_REPLAY_INSTALL")


# The acceptance-report generator refuses malformed evidence with ValueError
# codes. They are published nowhere but in the generator and its tests, so no
# ratchet counts them; this reader is their closed world. Every raise in the
# generator is classified into the codes it can emit, or reported as
# unclassified. A pinned helper turns a caller's literal label into its code,
# so the helper's own raise is not a site and each call site is.
# The world's key is therefore (call site, code), and that granularity has a cost
# worth saying: a pinned helper with TWO raises of the same code - `replace_once`
# refuses a wrong count of the claim and, separately, a substitution that replaced
# nothing, both as `<label>:<n>` - is ONE entry per call site, and deleting either
# raise changes neither the world nor the observed set. What witnesses the second
# raise is not this equality but the by-name row whose exact text only it produces
# (a sole claim with a malformed digest, `REBIND_MANIFEST_DIGEST:0`); removing that
# raise reddens exactly that row.
# The owner a module-level raise is filed under. It is not a function name, and it cannot
# collide with one: the generator's raises at import fire before any driver exists, so they
# are read and named rather than left as lines the reader could not classify.
IMPORT_TIME_OWNER = "<import>"
REPORT_GENERATOR_PINNED_HELPERS = {
    "require_non_negative_int": "label",
    "replace_once": "label",
    "replace_section": "label",
    # Added with the eight figure checks: the reader turns a pinned helper's CALLER into
    # the site, so each figure's own code is what the closed world sees. Without the pin
    # the helper's single raise would be one site carrying eight codes, and the ratchet
    # could say only that some figure refused.
    "require_collection": "label",
}
_REFUSAL_CODE_TEXT = re.compile(r"^[A-Z][A-Za-z0-9_]+$")


def generator_refusal_sites(source: str) -> tuple[dict[tuple[str, int, int], set[str]], list[str]]:
    """Return ({(owner, first_line, last_line): codes}, unclassified).

    A site is a raise statement or a pinned-helper call site inside a
    module-level function. A code is a literal, or an f-string whose text
    before its first literal colon is literal text and names bound by a
    literal loop table - a tuple of literal tuples, or the `.items()` of a
    module-level literal dict. The part after that colon is detail. Anything
    that does not resolve to literal codes is unclassified, never skipped.
    """
    tree = ast.parse(source)
    parents: dict[ast.AST, ast.AST] = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parents[child] = node
    functions = {
        node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)
    }
    unclassified: list[str] = []
    sites: dict[tuple[str, int, int], set[str]] = {}

    def label_index(helper: str) -> int | None:
        definition = functions.get(helper)
        if definition is None:
            return None
        names = [argument.arg for argument in definition.args.args]
        parameter = REPORT_GENERATOR_PINNED_HELPERS[helper]
        return names.index(parameter) if parameter in names else None

    for helper, parameter in REPORT_GENERATOR_PINNED_HELPERS.items():
        if label_index(helper) is None:
            unclassified.append(f"pinned helper {helper}({parameter}) is not defined")

    def enclosing(node: ast.AST, kind: type) -> ast.AST | None:
        cursor = parents.get(node)
        while cursor is not None and not isinstance(cursor, kind):
            cursor = parents.get(cursor)
        return cursor

    def owner_of(node: ast.AST) -> str | None:
        function = enclosing(node, ast.FunctionDef)
        if function is None or parents.get(function) is not tree:
            return None
        return function.name

    def loop_values(name: str, at: ast.AST) -> list[str] | None:
        loop = enclosing(at, ast.For)
        while loop is not None:
            target = loop.target
            if isinstance(target, ast.Name):
                names = [target.id]
            elif isinstance(target, ast.Tuple):
                names = [e.id if isinstance(e, ast.Name) else "" for e in target.elts]
            else:
                names = []
            if name in names:
                position = names.index(name)
                table = loop.iter
                if isinstance(table, (ast.Tuple, ast.List)) and all(
                    isinstance(row, ast.Tuple) and len(row.elts) == len(names)
                    for row in table.elts
                ):
                    cells = [row.elts[position] for row in table.elts]
                    if all(isinstance(c, ast.Constant) and isinstance(c.value, str) for c in cells):
                        return [c.value for c in cells]
                    return None
                if (
                    isinstance(table, ast.Call)
                    and isinstance(table.func, ast.Attribute)
                    and table.func.attr == "items"
                    and isinstance(table.func.value, ast.Name)
                    and not table.args
                    and position == 0
                ):
                    literal = sole_assignment(tree, table.func.value.id)
                    if isinstance(literal, ast.Dict) and all(
                        isinstance(k, ast.Constant) and isinstance(k.value, str)
                        for k in literal.keys
                    ):
                        return [k.value for k in literal.keys]
                return None
            loop = enclosing(loop, ast.For)
        return None

    def codes_of(expression: ast.AST, at: ast.AST) -> set[str] | None:
        if isinstance(expression, ast.Constant) and isinstance(expression.value, str):
            candidates = [expression.value.partition(":")[0]]
        elif isinstance(expression, ast.JoinedStr):
            candidates = [""]
            for piece in expression.values:
                if isinstance(piece, ast.Constant) and isinstance(piece.value, str):
                    head, colon, _detail = piece.value.partition(":")
                    candidates = [c + head for c in candidates]
                    if colon:
                        break
                elif (
                    isinstance(piece, ast.FormattedValue)
                    and isinstance(piece.value, ast.Name)
                    and piece.conversion == -1
                    and piece.format_spec is None
                ):
                    values = loop_values(piece.value.id, at)
                    if values is None:
                        return None
                    candidates = [c + v for c in candidates for v in values]
                else:
                    return None
        elif isinstance(expression, ast.Name):
            candidates = loop_values(expression.id, at) or []
        else:
            return None
        if not candidates or not all(_REFUSAL_CODE_TEXT.fullmatch(c) for c in candidates):
            return None
        return set(candidates)

    def is_helper_body(raise_node: ast.Raise, argument: ast.AST) -> bool:
        owner = owner_of(raise_node)
        if owner not in REPORT_GENERATOR_PINNED_HELPERS:
            return False
        parameter = REPORT_GENERATOR_PINNED_HELPERS[owner]
        if isinstance(argument, ast.Name):
            return argument.id == parameter
        if isinstance(argument, ast.JoinedStr) and len(argument.values) > 1:
            first, second = argument.values[0], argument.values[1]
            return (
                isinstance(first, ast.FormattedValue)
                and isinstance(first.value, ast.Name)
                and first.value.id == parameter
                and isinstance(second, ast.Constant)
                and str(second.value).startswith(":")
            )
        return False

    for node in ast.walk(tree):
        if isinstance(node, ast.Raise):
            where = f"line {node.lineno}"
            owner = owner_of(node)
            call = node.exc
            if owner is None:
                # A raise at module level fires at IMPORT, before any driver of this world
                # exists, so no data row can reach it and the world's completeness test
                # cannot ask for one. It is still a refusal and it is still read: it goes
                # in under the owner below, where the test names the set it expects, so a
                # NEW one changes that set rather than passing as an unclassified line.
                if not (
                    isinstance(call, ast.Call)
                    and isinstance(call.func, ast.Name)
                    and call.func.id in {"ValueError", "SystemExit"}
                    and len(call.args) == 1
                    and not call.keywords
                    and isinstance(call.args[0], ast.Constant)
                    and isinstance(call.args[0].value, str)
                ):
                    unclassified.append(f"{where}: raise outside a module-level function")
                    continue
                sites[(IMPORT_TIME_OWNER, node.lineno, node.end_lineno)] = {
                    call.args[0].value}
                continue
            if not (
                isinstance(call, ast.Call)
                and isinstance(call.func, ast.Name)
                and call.func.id in {"ValueError", "SystemExit"}
                and len(call.args) == 1
                and not call.keywords
            ):
                unclassified.append(f"{where}: not ValueError or SystemExit with one argument")
                continue
            if is_helper_body(node, call.args[0]):
                continue
            codes = codes_of(call.args[0], node)
            if codes is None:
                unclassified.append(f"{where}: code does not resolve to literals")
                continue
            sites[(owner, node.lineno, node.end_lineno)] = codes
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in REPORT_GENERATOR_PINNED_HELPERS
        ):
            where = f"line {node.lineno}"
            parameter = REPORT_GENERATOR_PINNED_HELPERS[node.func.id]
            label = next((k.value for k in node.keywords if k.arg == parameter), None)
            index = label_index(node.func.id)
            if label is None and index is not None and index < len(node.args):
                label = node.args[index]
            owner = owner_of(node)
            codes = codes_of(label, node) if label is not None else None
            if owner is None or codes is None:
                unclassified.append(f"{where}: pinned-helper label does not resolve to literals")
                continue
            sites[(owner, node.lineno, node.end_lineno)] = codes
    return sites, sorted(unclassified)


# Words ending in "s" that follow a formatted value and are not a noun that value counts.
# `is` and `was` are the ones the generator's own text puts there, measured; the rest are
# function words of the same shape, kept so a sentence reworded around one is not a red.
_NOT_A_COUNTED_NOUN = frozenset({"is", "was", "has", "as", "its", "this", "thus", "us"})


def frozen_count_nouns(source: str) -> list[str]:
    """Every place an f-string prints a value and then a plural noun of its own.

    A count renders beside its noun through `plural`, which agrees the two. A frozen noun
    reads right at every size but one: the core section printed "1 bytes" and "1 lines"
    for a one-line, one-byte file, and nothing showed it, because no fixture has one. The
    shape looked for is a formatted value followed directly by literal text whose first
    word ends in `s` and is not a `key=` label; a noun that goes through the helper is a
    formatted value itself and never has that shape. The nouns the helper's docstring
    names as bypassing it on purpose do not have it either - the emission-point noun
    stands before its counts, and "hard findings" puts a word between - so the scan and
    that list do not overlap. Returned as `line: word`, so a red names the place.
    """
    found = []
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.JoinedStr):
            continue
        for value, following in zip(node.values, node.values[1:]):
            if not isinstance(value, ast.FormattedValue):
                continue
            if not (isinstance(following, ast.Constant) and isinstance(following.value, str)):
                continue
            match = re.match(r" ([A-Za-z]+s)\b(?!=)", following.value)
            if match and match.group(1).lower() not in _NOT_A_COUNTED_NOUN:
                found.append(f"{node.lineno}: {match.group(1)}")
    return found


def _nested_list(levels: int) -> list:
    """A list nested `levels` deep, built iteratively so the fixture cannot itself recurse."""
    value: list = []
    for _ in range(levels):
        value = [value]
    return value


_SET_ANNOTATIONS = {"set", "frozenset", "Set", "FrozenSet", "AbstractSet"}
_SET_OPERATORS = (ast.Sub, ast.BitOr, ast.BitAnd, ast.BitXor)
_SET_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)


def unordered_set_orderings(source: str | dict[str, str]) -> list[str]:
    """Follow explicit set values through the audited Python source.

    An unknown consumer is a finding, including a call across an unresolved boundary.
    A comparison is accepted as a consumer: a set that a comparison hands to a
    user-defined __eq__ or __contains__ is outside the analysis. Only overrides
    defined on a derived class are followed; a method that a subclass receives
    from another base class, such as a mixin, is outside the analysis too.
    A shape is a path to the set inside lists, tuples or mapping values. Analysis
    unions all assignments in a lexical scope. It can therefore ask for review of
    a harmless use. The checks cover literal field lookups and flag unproved
    consumers. Types supplied only by external callers are outside the analysis.
    Ordinary imports between the supplied modules
    are resolved together. Dynamic code loading and monkey-patching cannot be
    inferred from the source text.
    """
    single = isinstance(source, str)
    texts = {"": source} if single else source
    file_trees = {name: ast.parse(text) for name, text in texts.items()}
    module_names = {tree: name for name, tree in file_trees.items()}
    modules = {name.removesuffix(".__init__"): tree for name, tree in file_trees.items()}
    if len(modules) != len(file_trees):
        return ["unresolved module/package name collision"]
    parent, scope, module = {}, {}, {}
    bindings, functions, imports, loads, returns, fields = {}, {}, {}, {}, {}, {}
    all_nodes = []
    rebound = set()
    comprehensions = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
    scope_types = (*_SET_FUNCTIONS, ast.Lambda, ast.ClassDef, *comprehensions)
    enclosing_scopes = {}

    def index(node, owner, root):
        all_nodes.append(node)
        scope[node], module[node] = owner, root
        if isinstance(node, (*_SET_FUNCTIONS, ast.ClassDef)):
            bindings[owner].add(node.name)
            if (owner, node.name) in functions:
                rebound.add((owner, node.name))
            functions[owner, node.name] = node
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            bindings[owner].add(node.id)
            rebound.add((owner, node.id))
        elif isinstance(node, ast.arg):
            bindings[owner].add(node.arg)
        elif isinstance(node, ast.Import):
            for entry in node.names:
                key = (owner, entry.asname or entry.name.split(".")[0])
                imports[key] = (entry.name if entry.asname else key[1], "")
                bindings[owner].add(key[1])
        elif isinstance(node, ast.ImportFrom):
            for entry in node.names:
                key = (owner, entry.asname or entry.name)
                package = module_names[root].split(".")[:-1]
                if node.level > len(package):
                    owner_module = None
                elif node.level:
                    parts = package[:len(package) + 1 - node.level]
                    owner_module = ".".join(parts + ([node.module] if node.module else []))
                else:
                    owner_module = node.module
                imports[key] = (owner_module, entry.name)
                bindings[owner].add(key[1])
        if isinstance(node, comprehensions):
            enclosing_scopes[node.generators[0].iter] = owner
        elif isinstance(node, ast.NamedExpr):
            # A walrus in a comprehension binds in the containing non-comprehension scope.
            binding_owner = owner
            while isinstance(binding_owner, comprehensions):
                binding_owner = scope[binding_owner]
            enclosing_scopes[node.target] = binding_owner
        elif isinstance(node, (*_SET_FUNCTIONS, ast.Lambda)):
            # Defaults and decorators are evaluated where the function is defined.
            for expr in (*node.args.defaults, *node.args.kw_defaults, *getattr(node, "decorator_list", ())):
                if expr is not None:
                    enclosing_scopes[expr] = owner
        elif isinstance(node, ast.ClassDef):
            for expr in (*node.bases, *node.keywords, *node.decorator_list):
                enclosing_scopes[expr] = owner
        if isinstance(node, scope_types):
            owner = node
            bindings[owner] = set()
        for child in ast.iter_child_nodes(node):
            parent[child] = node
            index(child, enclosing_scopes.get(child, owner), root)

    for tree in modules.values():
        bindings[tree] = set()
        index(tree, tree, tree)

    def symbol(node, name):
        owner = scope[node]
        while name not in bindings[owner] and owner is not module[node]:
            owner = scope[owner]
            # Class bodies provide their own locals but never a lexical parent
            # for a nested method, lambda, class body or comprehension.
            while isinstance(owner, ast.ClassDef):
                owner = scope[owner]
        return owner, name

    def containing(node, kinds):
        owner = scope[node]
        while not isinstance(owner, kinds) and owner is not module[node]:
            owner = scope[owner]
        return owner

    def builtin(node, names):
        if isinstance(node, ast.Name):
            key = symbol(node, node.id)
            return ((node.id in names and node.id not in bindings[key[0]])
                    or key not in rebound and key in imports and imports[key][0] == "builtins" and imports[key][1] in names)
        return (isinstance(node, ast.Attribute) and node.attr in names and isinstance(node.value, ast.Name)
                and imports.get(symbol(node.value, node.value.id)) == ("builtins", ""))

    def module_ref(node):
        if isinstance(node, ast.Name):
            key = symbol(node, node.id)
            if key in rebound or key not in imports:
                return None
            name, member = imports[key]
            if name is None:
                return None
            return name + "." + member if member else name
        if isinstance(node, ast.Attribute):
            prefix = module_ref(node.value)
            return prefix + "." + node.attr if prefix else None
        return None

    def imported_symbol(key):
        seen = set()
        while key not in seen and key not in rebound and key in imports:
            seen.add(key)
            name, member = imports[key]
            if not member or name not in modules:
                break
            key = modules[name], member
        return key

    def definition(node):
        if not isinstance(node, ast.Name):
            return None
        key = symbol(node, node.id)
        if key in rebound:
            return None
        return functions.get(imported_symbol(key))

    # Instance fields initialised with a local class constructor have a known
    # method table, e.g. the OTCS bridge's outbox. Other receivers stay unknown.
    for node in all_nodes:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            cls = definition(node.value.func)
            if isinstance(cls, ast.ClassDef):
                for target in node.targets:
                    if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) and target.value.id == "self":
                        fields[containing(target, ast.ClassDef), target.attr] = cls

    def subclass_overrides(fn):
        """Methods of the same name in the audited subclasses of fn's class: a call on an instance reaches them too."""
        owner = scope.get(fn)
        if not isinstance(owner, ast.ClassDef):
            return []
        found = []
        for node in all_nodes:
            if not isinstance(node, ast.ClassDef) or node is owner:
                continue
            bases, seen, derived = list(node.bases), set(), False
            while bases and not derived:
                base = definition(bases.pop())
                derived = base is owner
                if isinstance(base, ast.ClassDef) and base not in seen:
                    seen.add(base)
                    bases.extend(base.bases)
            override = functions.get((node, fn.name))
            if derived and isinstance(override, _SET_FUNCTIONS):
                found.append(override)
        return found

    def callee(call):
        fn = call.func
        if isinstance(fn, ast.Name):
            return definition(fn), 0
        if isinstance(fn, ast.Attribute):
            source_module = module_ref(fn.value)
            if source_module in modules:
                return functions.get(imported_symbol((modules[source_module], fn.attr))), 0
            cls = containing(call, ast.ClassDef)
            if isinstance(fn.value, ast.Name) and fn.value.id == "self":
                return functions.get((cls, fn.attr)), 1
            if (isinstance(fn.value, ast.Attribute) and isinstance(fn.value.value, ast.Name)
                    and fn.value.value.id == "self"):
                cls = fields.get((cls, fn.value.attr))
                return functions.get((cls, fn.attr)), 1
        return None, 0

    # Read references are indexed independently of traversal / declaration order.
    # An attribute spelling is tracked on every receiver, including instance aliases.
    for node in all_nodes:
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            key = symbol(node, node.id)
            loads.setdefault(imported_symbol(key), []).append(node)
        elif isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load):
            loads.setdefault(("field", node.attr), []).append(node)
            source_module = module_ref(node.value)
            if source_module in modules:
                key = imported_symbol((modules[source_module], node.attr))
                loads.setdefault(key, []).append(node)
        elif isinstance(node, ast.Call):
            target, _ = callee(node)
            if target:
                returns.setdefault(target, []).append(node)

    indirect_fields = [node for node in all_nodes
                       if isinstance(node, ast.Call) and node.args and builtin(node.func, {"getattr", "vars"})
                       or isinstance(node, ast.Attribute) and node.attr == "__dict__" and not builtin(node.value, {"type"})]
    # Calling a plain callback stored directly from an __init__ parameter does
    # not pass the instance as an implicit method receiver.
    callback_fields = set()
    for cls in (node for node in all_nodes if isinstance(node, ast.ClassDef)):
        init = functions.get((cls, "__init__"))
        if isinstance(init, ast.FunctionDef):
            parameters = {p.arg for p in init.args.posonlyargs + init.args.args + init.args.kwonlyargs}
            for statement in init.body:
                if isinstance(statement, ast.Assign) and isinstance(statement.value, ast.Name) and statement.value.id in parameters:
                    for target in statement.targets:
                        if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) and target.value.id == "self":
                            callback_fields.add((cls, target.attr))
    found, visited, pending = set(), set(), []
    checked_receivers = []
    bound_fields = set()

    def issue(node, how):
        prefix = "" if single else module_names[module[node]].replace(".", "/") + ".py:"
        found.add((prefix, node.lineno, how))

    def follow(node, shape=()):
        key = node, shape
        if len(shape) > 4:
            issue(node, "unresolved nested set")
        elif key not in visited:
            visited.add(key)
            pending.append(key)

    def bind(target, shape):
        class_field = isinstance(target, ast.Name) and isinstance(scope[target], ast.ClassDef)
        if isinstance(target, (ast.Name, ast.arg)) and not class_field:
            key = (scope[target], target.arg) if isinstance(target, ast.arg) else symbol(target, target.id)
        elif isinstance(target, ast.Attribute) or class_field:
            name = target.id if class_field else target.attr
            key = "field", name
            declaring = containing(target, ast.ClassDef)
            if class_field:
                for read in loads.get((declaring, name), ()):
                    follow(read, shape)
            if not class_field and not (isinstance(declaring, ast.ClassDef) and isinstance(target.value, ast.Name)
                                        and target.value.id == "self"):
                issue(target, "unresolved field store")
            elif (declaring, name, shape) not in bound_fields:
                bound_fields.add((declaring, name, shape))
                # Carry the object when it escapes as an argument or alias as well
                # as tracking direct reads of the field. Identity is lexical.
                field_shape = ((declaring, name), *shape)
                for method in declaring.body:
                    if isinstance(method, _SET_FUNCTIONS):
                        for read in loads.get((method, "self"), ()):
                            follow(read, field_shape)
                for call in returns.get(declaring, ()):
                    follow(call, field_shape)
            for read in indirect_fields:
                instance = read.args[0] if isinstance(read, ast.Call) else read.value
                if (isinstance(instance, ast.Name) and instance.id == "self"
                        and containing(read, ast.ClassDef) is not declaring):
                    continue
                if isinstance(read, ast.Call) and builtin(read.func, {"getattr"}):
                    key_arg = read.args[1] if len(read.args) > 1 else None
                    if isinstance(key_arg, ast.Constant) and key_arg.value == "__dict__":
                        follow(read, ("value", *shape))
                    elif isinstance(key_arg, ast.Constant) and str(key_arg.value).startswith("__"):
                        issue(read, "unresolved " + str(key_arg.value))
                    elif not isinstance(key_arg, ast.Constant) or key_arg.value == name:
                        follow(read, shape)
                else:
                    follow(read, ("value", *shape))
        elif isinstance(target, (ast.List, ast.Tuple)) and shape and isinstance(shape[0], int):
            if shape[0] < len(target.elts) and not any(isinstance(item, ast.Starred) for item in target.elts):
                bind(target.elts[shape[0]], shape[1:])
                return
            issue(target, "unresolved unpacking")
            return
        else:
            issue(target, "unpacking" if isinstance(target, (ast.List, ast.Tuple)) else "unresolved store")
            return
        for read in loads.get(key, ()):
            follow(read, shape)

    def annotation(node, site):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            node = ast.parse(node.value, mode="eval").body
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            return annotation(node.left, site) + annotation(node.right, site)
        base = node.value if isinstance(node, ast.Subscript) else node
        name = base.id if isinstance(base, ast.Name) else getattr(base, "attr", "")
        if isinstance(base, ast.Name):
            imported, member = imports.get(symbol(site, name), (None, None))
            if imported in {"builtins", "typing", "collections.abc"}:
                name = member
        if name in _SET_ANNOTATIONS:
            return [()]
        if not isinstance(node, ast.Subscript):
            return []
        if name == "Annotated":
            first = node.slice.elts[0] if isinstance(node.slice, ast.Tuple) else node.slice
            return annotation(first, site)
        parts = node.slice.elts if isinstance(node.slice, ast.Tuple) else [node.slice]
        paths = []
        for i, part in enumerate(parts):
            for child in annotation(part, site):
                if name in {"Union", "Optional"}:
                    paths.append(child)
                    continue
                label = "value" if name in {"dict", "Dict", "Mapping"} and i == 1 else i
                paths.append((label, *child))
        return paths

    def follow_function_result(owner, shape):
        """Follow calls that can expose a set from the implementation or its return annotation."""
        for call in returns.get(owner, ()):
            follow(call, shape)
        refs = list(loads.get((scope[owner], owner.name), ()))
        if isinstance(scope[owner], ast.ClassDef):
            refs.extend(loads.get(("field", owner.name), ()))
        if isinstance(scope[owner], ast.ClassDef):
            for read in indirect_fields:
                if not (isinstance(read, ast.Call) and builtin(read.func, {"getattr"}) and len(read.args) > 1):
                    continue
                instance, selected = read.args[:2]
                if (isinstance(instance, ast.Name) and instance.id == "self"
                        and containing(read, ast.ClassDef) is not scope[owner]):
                    continue
                if isinstance(selected, ast.Constant) and selected.value != owner.name:
                    continue
                use_of_read = parent[read]
                if isinstance(use_of_read, ast.Call) and use_of_read.func is read:
                    follow(use_of_read, shape)
                elif not isinstance(use_of_read, (ast.Compare, ast.Expr)):
                    issue(read, "unresolved method reference")
        for ref in refs:
            call = parent[ref]
            if not (isinstance(call, ast.Call) and call.func is ref):
                issue(ref, "unresolved function reference")
            elif callee(call)[0] is None:
                follow(call, shape)

    annotation_nodes = set()
    for node in all_nodes:
        anno = getattr(node, "annotation", None) or getattr(node, "returns", None)
        if anno:
            annotation_nodes.update(ast.walk(anno))
    for node in all_nodes:
        if node in annotation_nodes:
            continue
        if isinstance(node, (ast.Name, ast.Attribute)) and module_ref(node) in modules:
            use = parent[node]
            if not (isinstance(use, ast.Attribute) and use.value is node):
                issue(node, "unresolved module reference")
        if isinstance(node, ast.ImportFrom) and any(entry.name == "*" for entry in node.names):
            issue(node, "unresolved wildcard import")
        if isinstance(node, (ast.Nonlocal, ast.Global)):
            issue(node, "unresolved scope declaration")
        if isinstance(node, ast.Call) and builtin(node.func, {"eval", "exec", "globals", "locals"}):
            issue(node, "unresolved dynamic scope")
        if builtin(node, {"set", "frozenset"}):
            use = parent[node]
            if not (isinstance(use, ast.Call) and (use.func is node or builtin(use.func, {"isinstance", "issubclass"}))):
                issue(node, "unresolved constructor reference")
        if isinstance(node, (ast.Set, ast.SetComp)) or isinstance(node, ast.Call) and builtin(node.func, {"set", "frozenset"}):
            follow(node)
        elif isinstance(node, (ast.AnnAssign, ast.arg)):
            for shape in annotation(node.annotation, node):
                bind(node if isinstance(node, ast.arg) else node.target, shape)
        elif isinstance(node, _SET_FUNCTIONS):
            for shape in annotation(node.returns, node):
                follow_function_result(node, shape)

    def passed(call, argument, shape):
        """Pass the same shape to a resolved Python parameter, including a pure forwarding wrapper."""
        fn, skip = callee(call)
        if not isinstance(fn, _SET_FUNCTIONS):
            return False
        if fn.decorator_list:
            if len(fn.decorator_list) != 1 or not builtin(fn.decorator_list[0], {"classmethod", "staticmethod"}):
                return False
            if builtin(fn.decorator_list[0], {"staticmethod"}):
                skip = 0
        keyword = argument.arg if isinstance(argument, ast.keyword) else None
        position = None if keyword else call.args.index(argument)
        params = fn.args
        if not (params.posonlyargs or params.args or params.kwonlyargs) and params.vararg and params.kwarg:
            # A wrapper can forward positional/keyword arguments intact. Every use
            # of either input must belong to this same *args, **kwargs call.
            args_uses = loads.get((fn, params.vararg.arg), [])
            kwargs_uses = loads.get((fn, params.kwarg.arg), [])
            if len(args_uses) != 1 or len(kwargs_uses) != 1:
                return False
            star, dstar = parent[args_uses[0]], parent[kwargs_uses[0]]
            forwarded = parent[star]
            if not (isinstance(forwarded, ast.Call) and forwarded.args == [star]
                    and forwarded.keywords == [dstar] and isinstance(star, ast.Starred)
                    and isinstance(dstar, ast.keyword) and dstar.arg is None):
                return False
            fn, skip = callee(forwarded)
            if not isinstance(fn, _SET_FUNCTIONS):
                return False
            params = fn.args
        def reach(params):
            positional = params.posonlyargs + params.args
            if keyword:
                return next((p for p in positional + params.kwonlyargs if p.arg == keyword), None)
            i = position + skip
            return positional[i] if i < len(positional) and not any(isinstance(a, ast.Starred) for a in call.args[:position]) else None

        targets = [reach(params)]
        if skip:
            # A call on an instance reaches a subclass's method of the same name as well.
            for override in subclass_overrides(fn):
                targets.append(None if override.decorator_list else reach(override.args))
        if any(target is None for target in targets):
            return False
        for target in targets:
            bind(target, shape)
        return True

    while pending:
        value, shape = pending.pop()
        use = parent.get(value)
        if isinstance(use, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and use.value is value:
            for target in use.targets if isinstance(use, ast.Assign) else [use.target]:
                bind(target, shape)
            if isinstance(use, ast.NamedExpr):
                follow(use, shape)
        elif isinstance(use, ast.AugAssign) and isinstance(use.op, _SET_OPERATORS):
            bind(use.target, shape)
        elif isinstance(use, ast.BinOp) and isinstance(use.op, _SET_OPERATORS):
            follow(use, shape)
        elif isinstance(use, ast.BoolOp) or isinstance(use, ast.IfExp) and use.test is not value:
            follow(use, shape)
        elif isinstance(use, (ast.List, ast.Tuple)):
            follow(use, (use.elts.index(value), *shape))
        elif isinstance(use, ast.Dict) and value in use.values:
            follow(use, ("value", *shape))
        elif isinstance(use, ast.Subscript) and use.value is value and shape:
            follow(use, shape if isinstance(use.slice, ast.Slice) else shape[1:])
        elif isinstance(use, ast.Return):
            follow_function_result(containing(value, _SET_FUNCTIONS), shape)
        elif isinstance(use, (ast.If, ast.While, ast.IfExp)) and use.test is value:
            continue
        elif isinstance(use, (ast.Compare, ast.Expr)) or isinstance(use, ast.UnaryOp) and isinstance(use.op, ast.Not):
            continue
        elif isinstance(use, ast.Attribute) and use.value is value:
            call = parent[use]
            if shape and isinstance(shape[0], tuple):
                cls, field = shape[0]
                if use.attr == field and isinstance(use.ctx, ast.Load):
                    follow(use, shape[1:])
                elif isinstance(call, ast.Call) and call.func is use and (cls, use.attr) not in functions and (cls, use.attr) not in callback_fields:
                    issue(call, "unresolved method " + use.attr)
                elif use.attr.startswith("__") and use.attr != "__dict__":
                    issue(use, "unresolved " + use.attr)
                continue
            if isinstance(call, ast.Call) and call.func is use:
                if not shape and use.attr in {"add", "discard", "remove", "clear", "update", "issubset", "issuperset", "isdisjoint"}:
                    continue
                if not shape and use.attr in {"copy", "union", "intersection", "difference", "symmetric_difference"}:
                    follow(call)
                    continue
                if shape and shape[0] == "value" and use.attr == "get":
                    follow(call, shape[1:])
                    continue
            issue(use, use.attr if use.attr == "pop" else "unresolved attribute")
        elif isinstance(use, (ast.Call, ast.keyword)):
            call = use if isinstance(use, ast.Call) else parent[use]
            argument = value if isinstance(use, ast.Call) else use
            fn = call.func
            if (shape and isinstance(shape[0], tuple) and call.args
                    and call.args[0] is value and builtin(fn, {"getattr", "vars"})):
                # Attribute and mapping lookup of the instance is followed at its field binding.
                continue
            if value is fn:
                issue(call, "unresolved callable")
            elif builtin(fn, {"len", "bool", "set", "frozenset"}) and not shape:
                continue
            elif builtin(fn, {"sorted"}) and not shape and not call.keywords:
                continue
            elif isinstance(fn, ast.Attribute) and fn.attr == "get" and len(call.args) == 2 and value is call.args[1]:
                checked_receivers.append((fn.value, call, "value"))
                follow(call, shape)
            elif isinstance(fn, ast.Attribute) and fn.attr in {"issubset", "issuperset", "isdisjoint", "update",
                                                              "intersection", "union", "difference", "symmetric_difference"} and not shape:
                checked_receivers.append((fn.value, call, "set"))
            elif isinstance(argument, ast.keyword) and argument.arg is None:
                issue(call, "unresolved keyword expansion")
            elif not passed(call, argument, shape):
                name = fn.id if isinstance(fn, ast.Name) else getattr(fn, "attr", "call")
                issue(call, name)
        elif isinstance(use, ast.comprehension) and use.iter is value:
            comp = parent[use]
            consumer = parent.get(comp)
            if not shape and isinstance(comp, ast.SetComp):
                # Lookup / projection into another set does not expose a traversal order.
                expressions = [comp.elt, *(g.iter for g in comp.generators), *(c for g in comp.generators for c in g.ifs)]
                if all(isinstance(part, (ast.Name, ast.Load, ast.Subscript, ast.Constant, ast.Tuple))
                       for expr in expressions for part in ast.walk(expr)):
                    continue
            identity = (isinstance(comp, (ast.GeneratorExp, ast.ListComp, ast.SetComp))
                        and isinstance(comp.elt, ast.Name) and isinstance(use.target, ast.Name)
                        and comp.elt.id == use.target.id)
            count = isinstance(comp, ast.GeneratorExp) and isinstance(comp.elt, ast.Constant) and comp.elt.value == 1
            if (not shape and len(comp.generators) == 1 and not use.ifs and isinstance(consumer, ast.Call)
                    and consumer.args == [comp] and not consumer.keywords
                    and (identity and builtin(consumer.func, {"sorted", "set", "frozenset"}) or count and builtin(consumer.func, {"sum"}))):
                continue
            issue(comp, "comprehension")
        elif isinstance(use, (ast.For, ast.AsyncFor)):
            issue(use, "for")
        elif isinstance(use, ast.FormattedValue):
            issue(use, "text")
        else:
            issue(value, "unresolved " + type(use).__name__)
    for receiver, call, kind in checked_receivers:
        safe = ((receiver, ()) in visited if kind == "set" else
                isinstance(receiver, ast.Dict) or any(node is receiver and shape and shape[0] == "value"
                                                      for node, shape in visited))
        if not safe:
            issue(call, "unresolved " + call.func.attr)
    return [f"{prefix}{line}: {how}" for prefix, line, how in sorted(found)]


# One payment that claims an amount and a count and breaks both limits: the amount its
# per-intent limit, the count its window, which a first payment has already filled. Prints the
# first payment's disposition and the second's disposition, operator code and architect code.
HASH_SEED_TWO_LIMIT_CHILD = r"""
import copy, hashlib, json, sys
from datetime import datetime, timezone
from pathlib import Path
root, mode = Path(sys.argv[1]), sys.argv[2]
# The order in which the action declares the resources and the intent claims them.
ids = ["money_minor_units", "query_units"]
if len(sys.argv) > 3 and sys.argv[3] == "reversed":
    ids.reverse()
sys.path.insert(0, str(root / "sdk" / "python"))
from nc25_universal_ledger import FixedClock, UniversalConnectionLedger, bind_fixture, load_json
examples = root / "examples"
profile = load_json(root / "profiles" / "banking" / "bank-profile.json")
declaration = load_json(examples / "synthetic-connection-declaration.json")
grant = load_json(examples / "synthetic-authority-grant.json")
intent = load_json(examples / "synthetic-intent-allow.json")
evidence = load_json(examples / "synthetic-evidence-bundle.json")
for action in profile["action_alphabet"]:
    if action["action_id"] == intent["action_id"]:
        action["required_resource_ids"] = list(ids)
for limit in declaration["resource_limits"]:
    if limit["resource_id"] == "query_units":
        limit["max_per_intent"] = 1
        limit["max_committed_per_window"] = 1


def claims(amount):
    values = {"money_minor_units": amount, "query_units": 1}
    return {key: values[key] for key in ids}


intent["resource_claims"] = claims(100)
profile, declaration, grant, intent = bind_fixture(profile, declaration, grant, intent)
engine = UniversalConnectionLedger(
    profile, declaration, signing_key=b"synthetic-reference-signing-key",
    clock=FixedClock(datetime(2026, 8, 1, 10, 0, tzinfo=timezone.utc)), runtime_mode="demonstration",
)
engine.activate("synthetic-approval-owner", "evidence://synthetic/declaration-activation",
                actor_scope="nc25.governance")
engine.issue_grant(grant, actor_scope="nc25.governance")


def submit(suffix, claims):
    changed = copy.deepcopy(intent)
    changed["intent_id"] = "synthetic-intent-" + suffix
    changed["idempotency_key"] = "synthetic-idempotency-" + suffix
    changed["payload_hash"] = hashlib.sha256(suffix.encode()).hexdigest()
    changed["resource_claims"] = claims
    bundle = copy.deepcopy(evidence)
    bundle["intent_id"] = changed["intent_id"]
    return engine.evaluate_intent(changed, bundle, actor_scope="nc25.operator")


first = None
if mode != "amount":
    first = submit("first", claims(100))["disposition"]
second = submit("second", claims(100 if mode == "count" else 50001))
architect = engine.architect_decision(second["request_hash"], actor_scope="nc25.architect")
print(json.dumps([first, second["disposition"], second["message_code"], architect["message_code"],
                  architect.get("failed_checks")]))
"""


class ContractRegressions(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.schema = json.loads(
            (ROOT / "core" / "schemas" / "runtime-contracts.schema.json").read_text(
                encoding="utf-8"
            )
        )
        cls.validator = Draft202012Validator(
            cls.schema,
            format_checker=FormatChecker(),
        )

    def fixture(self) -> universal_tests.BankingConnectionTests:
        fixture = universal_tests.BankingConnectionTests(methodName="runTest")
        fixture.setUp()
        return fixture

    def assert_schema_rejects(self, instance: dict) -> None:
        self.assertTrue(
            list(self.validator.iter_errors(instance)),
            "mutated instance unexpectedly remained schema-valid",
        )

    def engine_state(self, engine, record) -> dict:
        return {
            "ledger": engine.ledger.events_copy(),
            "structural_remaining": engine.structural_remaining,
            "structural_escrow": engine.structural_escrow,
            "committed_resources": copy.deepcopy(list(engine.committed_resources)),
            "consumed": record.consumed,
            "reservation_active": record.reservation_active,
            "invalidated_reason": record.invalidated_reason,
            "receipt_hashes": copy.deepcopy(list(engine.receipt_hashes)),
            "execution_replays": copy.deepcopy(dict(engine.execution_replays)),
        }

    def persistent_engine(
        self, fixture, state_path: Path, event_signer=None, permit_signer=None
    ):
        bound = bind_fixture(
            fixture.profile,
            fixture.declaration,
            fixture.grant,
            fixture.intent,
        )
        bound_profile, bound_declaration, bound_grant, bound_intent = bound
        engine = UniversalConnectionLedger(
            bound_profile,
            bound_declaration,
            signing_key=b"synthetic-reference-signing-key",
            clock=fixture.clock,
            state_path=state_path,
            event_signer=event_signer,
            permit_signer=permit_signer,
            runtime_mode="demonstration")
        if engine.status == "DRAFT":
            engine.activate(
                fixture.fx.approval_owner,
                "evidence://synthetic/declaration-activation",
                actor_scope="nc25.governance",
            )
        if bound_grant["grant_id"] not in engine.grants:
            engine.issue_grant(bound_grant, actor_scope="nc25.governance")
        return engine, bound_profile, bound_declaration, bound_intent

    def test_canonical_json_types_and_declared_hash_case(self) -> None:
        # The engine normalises the case of DECLARED hash fields, and the
        # declaration lives in the schemas. Two homes for one fact drift in
        # silence, so the inventory is compared against the schemas here: a
        # field that becomes a hash in the schema and is not added to the
        # engine reddens, and so does the reverse.
        declared: set[str] = set()

        def collect(node) -> None:
            if isinstance(node, dict):
                for name, child in (node.get("properties") or {}).items():
                    if admits_a_hash(child):
                        declared.add(name)
                for child in node.values():
                    collect(child)
            elif isinstance(node, list):
                for child in node:
                    collect(child)

        def admits_a_hash(node) -> bool:
            if not isinstance(node, dict):
                return False
            reference = node.get("$ref")
            if isinstance(reference, str) and reference.endswith("/sha256"):
                return True
            # A union of "null or a hash" declares a hash too; the receipt
            # field is exactly that, and reading only $ref would miss it.
            for keyword in ("oneOf", "anyOf", "allOf"):
                for member in node.get(keyword) or []:
                    if admits_a_hash(member):
                        return True
            return False

        for schema_path in sorted((ROOT / "core" / "schemas").glob("*.json")):
            collect(json.loads(schema_path.read_text(encoding="utf-8")))
        self.assertEqual(
            declared,
            set(DECLARED_HASH_FIELDS),
            "the engine's hash-field inventory and the schemas disagree",
        )

        # The maps keyed by data have the same two homes. Every object whose keys
        # are data (it admits additional properties) must sit under a property
        # name the engine lists, that name must never name an ordinary field, and
        # no value inside such a map may be a hash: the engine normalises nothing
        # there, so a hash-typed value would lose the either-case rule.
        keyed: set[str] = set()
        plain: set[str] = set()
        maps_found, maps_named = [0], [0]

        def data_keyed(node) -> bool:
            return (
                isinstance(node, dict)
                and node.get("type") == "object"
                and node.get("additionalProperties") not in (None, False)
            )

        def holds_a_hash(node) -> bool:
            if admits_a_hash(node):
                return True
            if isinstance(node, dict):
                return any(holds_a_hash(child) for child in node.values())
            if isinstance(node, list):
                return any(holds_a_hash(child) for child in node)
            return False

        def collect_keyed(node) -> None:
            if isinstance(node, dict):
                if data_keyed(node):
                    maps_found[0] += 1
                    self.assertFalse(
                        holds_a_hash(node["additionalProperties"]),
                        "a map keyed by data holds a hash-typed value",
                    )
                for name, child in (node.get("properties") or {}).items():
                    if data_keyed(child):
                        keyed.add(name)
                        maps_named[0] += 1
                    else:
                        plain.add(name)
                for child in node.values():
                    collect_keyed(child)
            elif isinstance(node, list):
                for child in node:
                    collect_keyed(child)

        for schema_path in sorted((ROOT / "core" / "schemas").glob("*.json")):
            collect_keyed(json.loads(schema_path.read_text(encoding="utf-8")))
        self.assertEqual(
            keyed,
            set(DATA_KEYED_FIELDS),
            "the engine's inventory of maps keyed by data and the schemas disagree",
        )
        self.assertEqual(
            maps_found[0], maps_named[0], "a map keyed by data is not the value of a named property"
        )
        self.assertFalse(keyed & plain, "a name is a map keyed by data in one place and a field in another")
        self.assertFalse(keyed & declared, "a name is both a map keyed by data and a hash field")

        fixture = self.fixture()
        grant = copy.deepcopy(fixture.grant)
        grant["binding"]["profile_hash"] = grant["binding"]["profile_hash"].lower()
        grant["binding"]["declaration_hash"] = grant["binding"][
            "declaration_hash"
        ].lower()
        self.assertFalse(list(self.validator.iter_errors(grant)))
        self.assertIsNotNone(SHA256_RE.fullmatch(grant["binding"]["profile_hash"]))
        engine, _, _ = fixture.engine(grant=grant)
        self.assertTrue(engine._binding_matches(grant["binding"]))

        # The JSON helper is a public serialization boundary, independent of
        # the private persistence encoding. Unsupported Python values refuse.
        valid = {"z": {}, "a": [None, True, -2, 1.5, "text"]}
        self.assertEqual(canonical_json(valid), b'{"a":[null,true,-2,1.5,"text"],"z":{}}')
        for key in (None, 1, False):
            for nested in (False, True):
                with self.subTest(json_contract="JSON_OBJECT_KEY_TYPE", key=key, nested=nested):
                    value = {key: "value"}
                    if nested:
                        value = {"nested": [value]}
                    before = copy.deepcopy(value)
                    with self.assertRaisesRegex(ContractViolation, "^JSON_OBJECT_KEY_TYPE(:|$)"):
                        canonical_json(value)
                    self.assertEqual(value, before)
        for invalid in ((1, 2), {1, 2}, b"value"):
            for nested in (False, True):
                with self.subTest(json_contract="JSON_VALUE_TYPE", kind=type(invalid).__name__, nested=nested):
                    value = {"nested": [invalid]} if nested else invalid
                    before = copy.deepcopy(value)
                    with self.assertRaisesRegex(ContractViolation, "^JSON_VALUE_TYPE(:|$)"):
                        canonical_json(value)
                    self.assertEqual(value, before)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "input.json"
            for value in (None, False, 0, "text", [], [1]):
                with self.subTest(json_contract="JSON_OBJECT_REQUIRED", value=value):
                    path.write_text(json.dumps(value), encoding="utf-8")
                    before = path.read_bytes()
                    with self.assertRaisesRegex(ContractViolation, "^JSON_OBJECT_REQUIRED(:|$)"):
                        load_json(path)
                    self.assertEqual(path.read_bytes(), before)
            for value in ({}, valid):
                with self.subTest(json_contract="object-control", value=value):
                    path.write_text(json.dumps(value), encoding="utf-8")
                    self.assertEqual(load_json(path), value)

    def test_execution_contract_rejects_before_consumption(self) -> None:
        fixture = self.fixture()
        engine, intent, _ = fixture.engine()
        result = engine.evaluate_intent(intent, fixture.evidence, actor_scope=ROLE_OPERATOR)
        request = fixture.execution_request(engine, result, intent)
        permit_hash = result["permit_hash"]
        before = engine._snapshot_state()
        rows = (
            ("EXECUTION_FIELDS", (("foreign",), "set", "field")),
            ("EXECUTION_FIELDS", (("committed_at",), "delete", None)),
            ("EXECUTION_MESSAGE_TYPE", (("message_type",), "set", "x")),
            ("EXECUTION_PERMIT_HASH", (("permit_hash",), "set", "a" * 63)),
            ("EXECUTION_PERMIT_HASH", (("permit_hash",), "set", 0)),
            ("EXECUTION_CONNECTOR", (("connector_id",), "set", "")),
            ("EXECUTION_CONNECTOR", (("connector_id",), "set", 0)),
            ("EXECUTION_STATE_ANCHOR", (("state_anchor_hash",), "set", "g" * 64)),
            ("EXECUTION_STATE_ANCHOR", (("state_anchor_hash",), "set", None)),
            ("EXECUTION_BINDING_MISMATCH", (("binding",), "set", {})),
            ("EXECUTION_BINDING_MISMATCH", (("binding",), "set", [])),
        )
        cases = [(code, self._corrupt(request, (operation,)), permit_hash)
                 for code, operation in rows]
        cases.extend(("EXECUTION_ROUTE_PERMIT_HASH", copy.deepcopy(request), route)
                     for route in (None, 0, "a" * 63))
        cases.append(("EXECUTION_PERMIT_MISMATCH", copy.deepcopy(request), "0" * 64))
        for index, (code, submitted, route) in enumerate(cases):
            with self.subTest(execution_refusal=code, case=index):
                original = copy.deepcopy(submitted)
                with self.assertRaisesRegex(ContractViolation, rf"^{code}(:|$)"):
                    engine.commit_execution(submitted, actor_scope=ROLE_EXECUTOR,
                                            route_permit_hash=route)
                self.assertEqual(engine._snapshot_state(), before, "state changed on malformed execution")
                self.assertEqual(submitted, original, "caller execution was mutated")
        # Omitting the required route argument cannot skip the binding check.
        with self.assertRaises(TypeError):
            engine.commit_execution(request, actor_scope=ROLE_EXECUTOR)
        self.assertEqual(engine._snapshot_state(), before)
        # All refusals preserve the same permit for a valid consume and replay.
        with self.subTest(execution_control="valid"):
            receipt = engine.commit_execution(request, actor_scope=ROLE_EXECUTOR,
                                              route_permit_hash=permit_hash)
            self.assertEqual(receipt["permit_hash"], permit_hash)
            committed = engine._snapshot_state()
            replay = engine.commit_execution(request, actor_scope=ROLE_EXECUTOR,
                                             route_permit_hash=permit_hash)
            self.assertEqual(replay, receipt)
            self.assertEqual(engine._snapshot_state(), committed)

    def test_removed_capacity_provenance_refused_by_engine_and_schema(self) -> None:
        fixture = self.fixture()
        injected = copy.deepcopy(fixture.declaration)
        injected["structural_budget"]["provenance"] = "vendor_asserted"
        with self.assertRaisesRegex(ContractViolation, "^STRUCTURAL_BUDGET(:|$)"):
            validate_declaration(injected, fixture.profile)
        declaration_schema = json.loads(
            (ROOT / "core" / "schemas" / "connection-declaration.schema.json")
            .read_text(encoding="utf-8")
        )
        budget_schema = declaration_schema["properties"]["structural_budget"]
        self.assertNotIn("provenance", budget_schema["required"])
        self.assertNotIn("provenance", budget_schema["properties"])
        # The schema is run, not only read: the injected field must be refused by it.
        errors = list(Draft202012Validator(declaration_schema, format_checker=FormatChecker()).iter_errors(injected))
        self.assertTrue(
            any(error.validator == "additionalProperties" and list(error.path) == ["structural_budget"]
                for error in errors),
            "the declaration schema accepted the removed provenance field",
        )

    def test_operator_request_hash_does_not_leak_authorization_stage(self) -> None:
        # A connector can compute sha256({intent, evidence_bundle}) itself. If a
        # control-stage refusal carried a different operator request_hash than an
        # authorization-stage refusal, the connector would read the gate stage —
        # and thus the action-target and scope authorization matrix — from the
        # coarse disposition it is supposed to hide. Every operator result must
        # carry the submitted hash so the stage is indistinguishable; the
        # resolved hash stays internal to the issued permit.
        fixture = self.fixture()

        def submitted_hash(intent: dict, evidence: dict) -> str:
            return sha256_hex(
                {"intent": dict(intent), "evidence_bundle": dict(evidence)}
            )

        # Authorization stage: an unknown grant refuses before the resolvers run.
        engine, intent, _ = fixture.engine()
        auth_intent = copy.deepcopy(intent)
        auth_intent["authority_grant_id"] = "grant-unknown-stage-001"
        auth_result = engine.evaluate_intent(
            auth_intent, fixture.evidence, actor_scope=ROLE_OPERATOR
        )
        self.assertEqual(auth_result["disposition"], "REFUSAL")
        self.assertEqual(
            auth_result["request_hash"],
            submitted_hash(auth_intent, fixture.evidence),
        )

        # Control stage: a wired resolver forces a hard block after the
        # resolvers run. Its operator request_hash must match the submitted
        # hash exactly as the authorization-stage refusal does.
        def hard_block(i: dict, _now: object) -> dict:
            return {
                "prerequisite_results": dict(i["prerequisite_results"]),
                "hard_block_flags": {f: True for f in i["hard_block_flags"]},
                "manual_review_flags": dict(i["manual_review_flags"]),
                "ambiguity_flags": list(i["ambiguity_flags"]),
            }

        engine2, intent2, _ = fixture.engine(control_resolver=hard_block)
        ctrl_result = engine2.evaluate_intent(
            intent2, fixture.evidence, actor_scope=ROLE_OPERATOR
        )
        self.assertEqual(ctrl_result["disposition"], "REFUSAL")
        self.assertEqual(
            ctrl_result["request_hash"],
            submitted_hash(intent2, fixture.evidence),
        )

        # ALLOW: the operator surface carries the submitted hash, while the
        # issued permit keeps the distinct resolved binding internally, and the
        # architect decision is still reachable through the operator handle.
        engine3, intent3, _ = fixture.engine()
        allow_result = engine3.evaluate_intent(
            intent3, fixture.evidence, actor_scope=ROLE_OPERATOR
        )
        self.assertEqual(allow_result["disposition"], "ALLOW")
        self.assertEqual(
            allow_result["request_hash"],
            submitted_hash(intent3, fixture.evidence),
        )
        permit_body = engine3.permits[allow_result["permit_hash"]].body
        self.assertNotEqual(
            permit_body["request_hash"], allow_result["request_hash"]
        )
        decision = engine3.architect_decision(
            allow_result["request_hash"], actor_scope=ROLE_ARCHITECT
        )
        self.assertEqual(
            decision["request_hash"], allow_result["request_hash"]
        )
        # The split must not break the architect's permit->decision direction:
        # an architect holding only the permit reaches its decision through the
        # permit's own request hash, which is distinct from the operator handle.
        via_permit = engine3.architect_decision(
            permit_body["request_hash"], actor_scope=ROLE_ARCHITECT
        )
        self.assertEqual(via_permit["permit_hash"], allow_result["permit_hash"])

    def test_unknown_bound_object_reads_fail_with_not_found_codes(self) -> None:
        # The wire contract declares 404 on consume, architect-permit,
        # architect-decision, and revoke for an object absent in this
        # declaration. Pin each engine code the adapter maps to 404, so a
        # regression from "absent" to a contract error or a silent substitution
        # reddens here rather than shipping green.
        fixture = self.fixture()
        engine, intent, grant = fixture.engine()
        unknown = "0" * 64
        with self.assertRaisesRegex(ContractViolation, "^PERMIT_UNKNOWN(:|$)"):
            engine.architect_permit(unknown, actor_scope=ROLE_ARCHITECT)
        with self.assertRaisesRegex(ContractViolation, "^DECISION_UNKNOWN(:|$)"):
            engine.architect_decision(unknown, actor_scope=ROLE_ARCHITECT)
        with self.assertRaisesRegex(ContractViolation, "^AUTHORITY_UNKNOWN(:|$)"):
            engine.revoke_grant(
                {
                    "message_type": "authority_revocation",
                    "grant_id": "grant-never-issued-001",
                    "declaration_hash": engine.declaration_hash,
                    "revoked_at": "2026-08-01T10:00:00Z",
                    "revoked_by": fixture.fx.authority_issuer,
                    "reason_code": "SYNTHETIC_REVOCATION",
                    "evidence_ref": "evidence://synthetic/revocation/unknown",
                },
                actor_scope="nc25.governance",
            )
        result = engine.evaluate_intent(
            intent, fixture.evidence, actor_scope=ROLE_OPERATOR
        )
        request = fixture.execution_request(engine, result, intent)
        request = copy.deepcopy(request)
        request["permit_hash"] = unknown
        with self.assertRaisesRegex(ContractViolation, "^PERMIT_UNKNOWN(:|$)"):
            engine.commit_execution(
                request, actor_scope=ROLE_EXECUTOR, route_permit_hash=unknown
            )

    def test_refused_architect_decision_carries_no_permit_hash(self) -> None:
        # The architect decision advertises permit_hash only for an ALLOW. A
        # non-executable decision must not carry one, so a regression attaching
        # a permit to a refusal — a false authorization signal — reddens here.
        fixture = self.fixture()
        engine, intent, _ = fixture.engine()
        refused_intent = copy.deepcopy(intent)
        refused_intent["authority_grant_id"] = "grant-unknown-decision-001"
        result = engine.evaluate_intent(
            refused_intent, fixture.evidence, actor_scope=ROLE_OPERATOR
        )
        self.assertEqual(result["disposition"], "REFUSAL")
        decision = engine.architect_decision(
            result["request_hash"], actor_scope=ROLE_ARCHITECT
        )
        self.assertNotIn("permit_hash", decision)

    def test_declaration_lifecycle_checks_status_and_time(self) -> None:
        # activate is DRAFT-guarded; a second activation must refuse and must
        # not append a duplicate DECLARATION_ACTIVATED event to the signed
        # chain. Pin both the code and the unchanged event count.
        fixture = self.fixture()
        engine, _, _ = fixture.engine()
        before = len(engine.ledger.events_copy())
        with self.assertRaisesRegex(
            ContractViolation, "^DECLARATION_ALREADY_ACTIVATED(:|$)"
        ):
            engine.activate(
                fixture.fx.approval_owner,
                "evidence://synthetic/declaration-activation",
                actor_scope="nc25.governance",
            )
        self.assertEqual(len(engine.ledger.events_copy()), before)

        # Exercise the clock and validity guards through governance and
        # evaluation; every contract refusal preserves the complete state.
        bound_profile, bound_declaration, bound_grant, bound_intent = bind_fixture(
            fixture.profile, fixture.declaration, fixture.grant, fixture.intent
        )
        start = datetime.fromisoformat(bound_declaration["effective_from"])
        end = datetime.fromisoformat(bound_declaration["expires_at"])

        class Clock:
            value = start

            def now(self):
                return self.value

        clock = Clock()

        def draft():
            return UniversalConnectionLedger(
                bound_profile, bound_declaration,
                signing_key=b"synthetic-reference-signing-key", clock=clock,
                runtime_mode="demonstration")

        def activate(candidate):
            return candidate.activate(
                fixture.fx.approval_owner,
                "evidence://synthetic/declaration-activation",
                actor_scope=ROLE_GOVERNANCE,
            )

        engine = draft()
        operations = (
            ("grant", lambda: engine.issue_grant(
                bound_grant, actor_scope=ROLE_GOVERNANCE)),
            ("evaluate", lambda: engine.evaluate_intent(
                bound_intent, fixture.evidence, actor_scope=ROLE_OPERATOR)),
        )
        for name, operation in operations:
            with self.subTest(lifecycle="DRAFT", operation=name):
                before = engine._snapshot_state()
                with self.assertRaisesRegex(
                    ContractViolation, "^DECLARATION_NOT_ACTIVE(:|$)"
                ):
                    operation()
                self.assertEqual(engine._snapshot_state(), before)

        edge = datetime.min.replace(tzinfo=timezone(timedelta(hours=1)))
        gone = weakref.proxy(type("Sample", (), {})())  # even the question about its kind fails
        for value in (None, 0, True, "2026-08-01T10:00:00Z", start.time(), gone, edge, *(start.replace(tzinfo=OddOffset(offset)) for offset in (
                60, timedelta(days=2), KeyError("no table of zones")))):
            with self.subTest(lifecycle="CLOCK_VALUE", value=str(type(value))):
                clock.value = value
                before = engine._snapshot_state()
                with self.assertRaisesRegex(ContractViolation, "^CLOCK_VALUE(:|$)"):
                    activate(engine)
                self.assertEqual(engine._snapshot_state(), before)
        for zone in (None, NoOffset()):
            with self.subTest(lifecycle="TIMEZONE_REQUIRED", zone=type(zone).__name__):
                clock.value = start.replace(tzinfo=zone)
                before = engine._snapshot_state()
                with self.assertRaisesRegex(ContractViolation, "^TIMEZONE_REQUIRED(:|$)"):
                    activate(engine)
                self.assertEqual(engine._snapshot_state(), before)

        for value in (start - timedelta(microseconds=1), end, end + timedelta(microseconds=1)):
            with self.subTest(lifecycle="activation-window", value=value):
                clock.value = value
                before = engine._snapshot_state()
                with self.assertRaisesRegex(
                    ContractViolation, "^DECLARATION_OUTSIDE_VALIDITY(:|$)"
                ):
                    activate(engine)
                self.assertEqual(engine._snapshot_state(), before)

        # The lower endpoint is included; the upper is excluded. A grant
        # spanning the same interval keeps its own expiry out of this check.
        for value in (start, end - timedelta(microseconds=1)):
            with self.subTest(lifecycle="valid-window", value=value):
                clock.value = value
                valid = draft()
                self.assertEqual(activate(valid), valid.declaration_hash)
                self.assertEqual(valid.status, "ACTIVE")
                grant = copy.deepcopy(bound_grant)
                grant["valid_from"] = bound_declaration["effective_from"]
                grant["valid_until"] = bound_declaration["expires_at"]
                valid.issue_grant(grant, actor_scope=ROLE_GOVERNANCE)
                self.assertIn(grant["grant_id"], valid.grants)

        clock.value = start
        activate(engine)
        for value in (start - timedelta(microseconds=1), end, end + timedelta(microseconds=1)):
            for name, operation in operations:
                with self.subTest(lifecycle="active-window", operation=name, value=value):
                    clock.value = value
                    before = engine._snapshot_state()
                    with self.assertRaisesRegex(
                        ContractViolation, "^DECLARATION_OUTSIDE_VALIDITY(:|$)"
                    ):
                        operation()
                    self.assertEqual(engine._snapshot_state(), before)

    def test_activation_actor_is_bound_to_approval_owner(self) -> None:
        # activate was the only governance write that recorded its actor
        # unchecked: issue_grant pins the issuer and revoke_grant pins the
        # revoker, but any well-formed identifier could be written into the
        # signed chain as the activator. Every shipped call site passes the
        # fixture's approval owner by convention, so the gap stayed green.
        # Pin both directions: a foreign activator refuses without appending
        # an event, and the declared approval owner still activates.
        fixture = self.fixture()
        bound = bind_fixture(
            fixture.profile,
            fixture.declaration,
            fixture.grant,
            fixture.intent,
        )
        bound_profile, bound_declaration, _grant, _intent = bound
        engine = UniversalConnectionLedger(
            bound_profile,
            bound_declaration,
            signing_key=b"synthetic-reference-signing-key",
            clock=fixture.clock,
            runtime_mode="demonstration")
        for value in (None, 0, "", "1invalid", "with spaces"):
            with self.subTest(activation_actor=value):
                snapshot = engine._snapshot_state()
                with self.assertRaisesRegex(ContractViolation, "^ACTIVATION_ACTOR(:|$)"):
                    engine.activate(
                        value, "evidence://synthetic/declaration-activation",
                        actor_scope=ROLE_GOVERNANCE,
                    )
                self.assertEqual(engine._snapshot_state(), snapshot)
        before = len(engine.ledger.events_copy())
        with self.assertRaisesRegex(
            ContractViolation, "^ACTIVATION_ACTOR_UNAUTHORIZED(:|$)"
        ):
            engine.activate(
                "mallory-unrelated-party",
                "evidence://synthetic/declaration-activation",
                actor_scope=ROLE_GOVERNANCE,
            )
        self.assertEqual(engine.status, "DRAFT")
        self.assertEqual(len(engine.ledger.events_copy()), before)
        engine.activate(
            bound_declaration["governance"]["approval_owner_id"],
            "evidence://synthetic/declaration-activation",
            actor_scope=ROLE_GOVERNANCE,
        )
        self.assertEqual(engine.status, "ACTIVE")

    def test_revocation_paths_release_reserved_capacity(self) -> None:
        # CLASS ratchet: every revocation that permanently kills a permit must
        # return its reserved structure immediately. Grant revocation always
        # did; key revocation left the capacity held until the TTL expired,
        # so a permit that provably could never commit (its signature fails
        # closed with PERMIT_KEY_REVOKED) still reserved structure. The sweep
        # runs each revocation surface against the same invariant instead of
        # pinning one of them, so a third revocation path cannot ship holding
        # capacity for a dead permit.
        revocations = {name for name in dir(UniversalConnectionLedger) if name.startswith("revoke")}
        self.assertEqual(
            revocations, {"revoke_grant", "revoke_permit_key"}, "a revocation path is not in the sweep below"
        )

        def revoke_the_grant(fixture, engine, grant):
            engine.revoke_grant(
                {
                    "message_type": "authority_revocation",
                    "grant_id": grant["grant_id"],
                    "declaration_hash": engine.declaration_hash,
                    "revoked_at": "2026-08-01T10:00:00Z",
                    "revoked_by": engine.declaration["governance"][
                        "authority_issuer_id"
                    ],
                    "reason_code": "SYNTHETIC_REVOCATION",
                    "evidence_ref": "evidence://synthetic/revocation",
                },
                actor_scope=ROLE_GOVERNANCE,
            )
            return "AUTHORITY_REVOKED"

        def revoke_the_signing_key(fixture, engine, grant):
            signing_key_id = engine._permit_signer.key_id
            engine.rotate_permit_signer(
                HmacDetachedSigner(b"successor-signing-key", "successor-key"),
                actor_scope=ROLE_GOVERNANCE,
            )
            engine.revoke_permit_key(signing_key_id, actor_scope=ROLE_GOVERNANCE)
            return "PERMIT_KEY_REVOKED"

        revocation_paths = (
            ("grant", revoke_the_grant),
            ("permit signing key", revoke_the_signing_key),
        )
        for label, revoke in revocation_paths:
            with self.subTest(revocation=label):
                fixture = self.fixture()
                engine, intent, grant = fixture.engine()
                before = engine._active_structural_reserved(engine._now())
                result = engine.evaluate_intent(
                    intent, fixture.evidence, actor_scope=ROLE_OPERATOR
                )
                self.assertEqual(result["disposition"], "ALLOW")
                record = engine.permits[result["permit_hash"]]
                self.assertTrue(record.reservation_active)
                self.assertGreater(
                    engine._active_structural_reserved(engine._now()),
                    before,
                    "the ALLOW permit did not reserve any structure",
                )

                expected_reason = revoke(fixture, engine, grant)

                self.assertFalse(
                    record.reservation_active,
                    f"{label} revocation left the dead permit holding capacity",
                )
                self.assertEqual(record.invalidated_reason, expected_reason)
                self.assertEqual(
                    engine._active_structural_reserved(engine._now()),
                    before,
                    f"{label} revocation did not return the reserved structure",
                )

    def test_scope_check_precedes_the_persisted_state_halt(self) -> None:
        # The role check must refuse before the engine touches its state store.
        # It did not: the locking decorators open the store, verify the
        # snapshot MAC and restore state BEFORE the method body where the
        # check lived, so on a state-backed engine an unscoped caller learned
        # integrity status - STATE_MAC_FAILURE instead of ROLE_SCOPE_MISMATCH.
        # The in-memory sweeps could not see it: with no store the decorator
        # is a pass-through, which is why "every public operation refuses
        # without a role" was true in the suite and false in deployment.
        fixture = self.fixture()
        with tempfile.TemporaryDirectory() as temporary_directory:
            state_path = Path(temporary_directory) / "ledger-state.sqlite3"
            engine, _profile, _declaration, _intent = self.persistent_engine(
                fixture, state_path
            )
            connection = sqlite3.connect(state_path)
            connection.execute("UPDATE ledger_state SET state_mac = ?", ("0" * 64,))
            connection.commit()
            connection.close()
            for name in universal_tests.harvested_surface_roles():
                method = getattr(UniversalConnectionLedger, name)
                positional, keyword = universal_tests.dummy_arguments(
                    inspect.signature(method)
                )
                with self.subTest(method=name):
                    with self.assertRaisesRegex(
                        ContractViolation,
                        "^ROLE_SCOPE_MISMATCH(:|$)",
                        msg=f"{name} reached the state store without a role",
                    ):
                        method(engine, *positional, **keyword)

    def test_scope_refusal_touches_no_state_store(self) -> None:
        # Sibling of the halt ordering, and a distinct claim: a refused call
        # must not open a transaction either. Before the lift an unscoped
        # caller took a BEGIN IMMEDIATE write lock and, through the
        # contract-violation branch, drove a durable save and commit - so an
        # unauthorised caller could force disk writes and block writers.
        fixture = self.fixture()
        with tempfile.TemporaryDirectory() as temporary_directory:
            state_path = Path(temporary_directory) / "ledger-state.sqlite3"
            engine, _profile, _declaration, _intent = self.persistent_engine(
                fixture, state_path
            )
            store = engine._state_store
            self.assertIsNotNone(store)

            def refuse(*args, **kwargs):
                raise AssertionError("STORE_TOUCHED")

            store.begin_immediate = refuse
            store.read = refuse
            for name in universal_tests.harvested_surface_roles():
                method = getattr(UniversalConnectionLedger, name)
                positional, keyword = universal_tests.dummy_arguments(
                    inspect.signature(method)
                )
                with self.subTest(method=name):
                    with self.assertRaisesRegex(
                        ContractViolation,
                        "^ROLE_SCOPE_MISMATCH(:|$)",
                        msg=f"{name} opened the state store without a role",
                    ):
                        method(engine, *positional, **keyword)

    def test_review_bundle_rejects_inside_output_and_stale_manifest(self) -> None:
        # The freeze tooling's two fail-closed guards — it writes only outside
        # the package it freezes, and it refuses a manifest whose bound hash no
        # longer matches the file — are asserted in prose but were unpinned.
        with self.assertRaisesRegex(ValueError, "^OUTPUT_MUST_BE_OUTSIDE_PACKAGE(:|$)"):
            build_artifact(ROOT, ROOT / "inside-bundle.md")
        with tempfile.TemporaryDirectory() as tmp:
            pkg = Path(tmp) / "pkg"
            shutil.copytree(
                ROOT,
                pkg,
                ignore=shutil.ignore_patterns(
                    ".git", "__pycache__", "*.pyc", ".pytest_cache", ".venv", "venv"
                ),
            )
            manifest_path = pkg / "PACKAGE-MANIFEST.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["files"][0]["sha256"] = "0" * 64
            manifest_path.write_text(
                json.dumps(manifest, indent=2), encoding="utf-8"
            )
            with self.assertRaisesRegex(ValueError, "^PACKAGE_MANIFEST_BINDING(:|$)"):
                build_artifact(pkg, Path(tmp) / "bundle.md")

    def _package_verdicts(self, package_root: Path) -> tuple:
        """Run the package verifier in `package_root` and read one verdict per check.

        Reads the verdict of each NAMED check rather than counting lines. A count
        cannot distinguish "nothing was silenced" from "one check was silenced
        and another fired for the first time", and it drifts for reasons that
        have nothing to do with the property.
        """
        import subprocess

        # The copies are rebound by `_rebind_acceptance_report`, which is the
        # acceptance bootstrap, and the verifier admits a rebound report only
        # inside a run that writes its results with --json-output; the copy's
        # verifier runs as that run's step does.
        result = subprocess.run(
            [sys.executable, "-B", str(package_root / "tests" / "verify_package.py")],
            cwd=package_root,
            env=dict(os.environ, **{ACCEPTANCE_RUN_FLAG: "1"}),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        verdicts: dict[str, str] = {}
        for line in (result.stdout or "").splitlines():
            for kind in ("PASS", "FAIL", "BLOCKED"):
                prefix = kind + " "
                if line.startswith(prefix):
                    label = line[len(prefix):].split(":", 1)[0].strip()
                    # The terminal PACKAGE_CHECKS=... line is not a verdict.
                    if label and " " not in label:
                        verdicts[label] = kind
                    break
        return result, verdicts

    @staticmethod
    def _rebind_acceptance_report(package: Path) -> None:
        # A copy whose manifest was rebuilt after a change is a tree the
        # shipped report was not generated for, and the verifier refuses
        # that report by its bound digests. A test that wants the copy's
        # verifier fleet green must therefore re-bind the copy's report to
        # the copy's bytes - the same two digests the generator would write,
        # computed by the same function.
        #
        # The re-binding is the generator's own bootstrap, not a copy of it: a
        # second copy here used `re.sub(count=1)`, the form the generator's
        # `replace_once` exists to refuse, and would have drifted from it.
        rebind_report_to_manifest(package)
        rebuilt = subprocess.run(
            [sys.executable, "-B", str(package / "tools" / "build_package_manifest.py")],
            cwd=package,
            capture_output=True,
            text=True,
        )
        if rebuilt.returncode != 0:
            raise AssertionError(rebuilt.stdout + rebuilt.stderr)

    def _copy_package(self, destination: Path) -> Path:
        shutil.copytree(
            ROOT,
            destination,
            # A local virtual environment in the checkout is not package content; copying
            # it would only slow every copy and drag its files into the copy's manifest.
            ignore=shutil.ignore_patterns(
                ".git", "__pycache__", "*.pyc", ".pytest_cache", ".venv", "venv"
            ),
        )
        return destination

    def test_rebound_report_is_refused_outside_an_acceptance_run(self) -> None:
        # The digests prove which bytes a report names; REBIND_MARKER says whether a run
        # produced its figures. The bootstrap writes the marker; the verifier admits it
        # only inside a run that writes its results with --json-output - the receipt a
        # report is regenerated from - and refuses it in every other run, the final run
        # and CI included; and the rewrite from a passing run removes it.
        import subprocess
        import run_acceptance

        class Stopped(Exception):
            pass

        def first_step_flag(arguments, inherited):
            # main() itself, stopped at its first step: the flag that step receives.
            handed = {}

            def first_step(command, **options):
                handed.update(options["env"])
                raise Stopped

            with (
                patch.object(sys, "argv", ["run_acceptance.py", *arguments]),
                patch.dict(os.environ, inherited),
                patch.object(run_acceptance.subprocess, "run", side_effect=first_step),
                self.assertRaises(Stopped),
            ):
                run_acceptance.main()
            return handed.get(ACCEPTANCE_RUN_FLAG)

        evidence = str(Path(tempfile.gettempdir()) / "nc25-acceptance.json")
        self.assertEqual(
            first_step_flag(["--json-output", evidence], {}), "1",
            "the run that writes the receipt does not mark its steps",
        )
        self.assertIsNone(
            first_step_flag([], {ACCEPTANCE_RUN_FLAG: "1"}),
            "a run that regenerates nothing marked its steps",
        )
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        package = self._copy_package(Path(temporary.name) / "package")
        # The manifest is rebuilt first, so the rebind below binds the copy's current
        # entries whether or not the shipped manifest is current.
        rebuilt = subprocess.run(
            [sys.executable, "-B", str(package / "tools" / "build_package_manifest.py")],
            cwd=package, capture_output=True, text=True,
        )
        self.assertEqual(rebuilt.returncode, 0, rebuilt.stdout + rebuilt.stderr)
        self._rebind_acceptance_report(package)
        report = package / "ACCEPTANCE-REPORT.md"
        marker = " ".join(REBIND_MARKER.split())
        self.assertIn(
            marker, " ".join(report.read_text(encoding="utf-8").split()),
            "the bootstrap did not mark the rebound report",
        )
        outside = {key: value for key, value in os.environ.items() if key != ACCEPTANCE_RUN_FLAG}
        refused = subprocess.run(
            [sys.executable, "-B", str(package / "tests" / "verify_package.py")],
            cwd=package, env=outside, capture_output=True, text=True,
            encoding="utf-8", errors="replace",
        )
        self.assertIn(
            "FAIL acceptance_report_bound_to_bytes: ACCEPTANCE-REPORT.md: rebound without"
            " an acceptance run",
            refused.stdout, "a rebound report passed outside an acceptance run",
        )
        _, verdicts = self._package_verdicts(package)
        self.assertEqual(
            verdicts.get("acceptance_report_bound_to_bytes"), "PASS",
            "an acceptance run refused the bootstrap it relies on",
        )
        acceptance = Path(temporary.name) / "acceptance.json"
        geometry = Path(temporary.name) / "geometry.json"
        acceptance.write_text(json.dumps(self._acceptance_report_fixture(
            {"source_mode": "strict", "external_source_checks": "PASS"}, root=package)), encoding="utf-8")
        geometry.write_text(json.dumps(self._acceptance_geometry_fixture(root=package)), encoding="utf-8")
        update_report(report, acceptance, geometry, root=package)
        self.assertNotIn(
            marker, " ".join(report.read_text(encoding="utf-8").split()),
            "regenerating from a passing run left the marker",
        )

    def test_every_declared_check_reports_its_own_verdict(self) -> None:
        # One failing check must cost exactly its own verdict. The package
        # verifier evaluates 50+ checks; if a failure aborted the sequence, a
        # single stray .pyc from an ordinary `python tests/...` run would make
        # every later check vanish and the run redden under a name unrelated to
        # the developer's work. Moving that scan to the end would close one plant
        # and leave the class open: any other unlisted file would silence the rest.
        #
        # The property asserted here is the one that can actually be closed:
        # every declared check reports exactly one verdict, whatever fails. Not
        # "nothing is silenced" - a check whose precondition an earlier failure
        # destroyed has nothing true to say - but "no check is ever missing from
        # the record".
        with tempfile.TemporaryDirectory() as temporary_directory:
            package = self._copy_package(Path(temporary_directory) / "pkg")

            # The copy is made genuinely clean before anything is planted, by
            # running the package's own manifest builder in it: editing any
            # bound file - including this one - invalidates the manifest, and a
            # test that started from a stale copy would be measuring that
            # instead of the property.
            #
            # Tolerating pre-existing failures instead, to avoid that coupling,
            # is worse, measured: with `require` raising, one early failure
            # blocks 47 checks, and a tolerated baseline absorbs all 47 - so the
            # check would go GREEN under the exact regression it exists to catch.
            # The baseline must therefore be all-PASS, not merely recorded.
            import subprocess

            build = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(package / "tools" / "build_package_manifest.py"),
                ],
                cwd=package,
                capture_output=True,
                text=True,
            )
            self.assertEqual(build.returncode, 0, build.stderr[-2000:])
            self._rebind_acceptance_report(package)

            clean, declared = self._package_verdicts(package)
            self.assertTrue(declared, "the verifier reported no verdicts at all")
            self.assertEqual(
                {label for label, kind in declared.items() if kind != "PASS"},
                set(),
                "the freshly built copy must report PASS for every declared check",
            )
            self.assertEqual(clean.returncode, 0, clean.stderr[-2000:])

            readme_path = package / "README.md"
            readme = readme_path.read_text(encoding="utf-8")
            counter = re.search(r"PACKAGE_CHECKS=(\d+)/\1", readme)
            self.assertIsNotNone(counter, "README carries no package-check literal")
            literal = counter.group(0)
            shifted = int(counter.group(1)) - 1
            self.assertEqual(readme.count(literal), 1)
            readme_path.write_text(
                readme.replace(literal, f"PACKAGE_CHECKS={shifted}/{shifted}"),
                encoding="utf-8",
            )
            rebuilt = subprocess.run(
                [sys.executable, "-B", str(package / "tools" / "build_package_manifest.py")],
                cwd=package,
                capture_output=True,
                text=True,
            )
            self.assertEqual(rebuilt.returncode, 0, rebuilt.stderr[-2000:])
            self._rebind_acceptance_report(package)
            stale_count, stale_verdicts = self._package_verdicts(package)
            self.assertNotEqual(stale_count.returncode, 0)
            self.assertEqual(set(stale_verdicts), set(declared))
            self.assertEqual(
                {name for name, kind in stale_verdicts.items() if kind != "PASS"},
                {"package_counter_literals_current"},
            )
            readme_path.write_text(readme, encoding="utf-8")
            rebuilt = subprocess.run(
                [sys.executable, "-B", str(package / "tools" / "build_package_manifest.py")],
                cwd=package,
                capture_output=True,
                text=True,
            )
            self.assertEqual(rebuilt.returncode, 0, rebuilt.stderr[-2000:])
            self._rebind_acceptance_report(package)

            # The current CHANGELOG names the exact Spectrum release; the minor line
            # matches Ledger while its patch may advance independently. The recorded
            # source release must be a run on that tag and commit. A wrong minor line,
            # stale RESULT.md table, result.json from another commit, or a CHANGELOG
            # revision line naming another commit must each redden
            # package_version_consistency and nothing else.
            changelog_path = package / "CHANGELOG.md"
            changelog_bytes = changelog_path.read_bytes()
            pair_line = re.search(rb"Paired with Spectrum `v00\.(\d{2})\.(\d{2})`", changelog_bytes)
            self.assertIsNotNone(pair_line, "CHANGELOG carries no Spectrum pair")
            other_minor = b"%02d" % ((int(pair_line.group(1)) + 1) % 100)
            wrong_minor = changelog_bytes.replace(
                pair_line.group(0),
                b"Paired with Spectrum `v00." + other_minor + b"." + pair_line.group(2) + b"`",
                1,
            )
            result_md_path = package / "examples" / "spectrum_release" / "RESULT.md"
            result_json_path = package / "examples" / "spectrum_release" / "result.json"
            result_md_bytes = result_md_path.read_bytes()
            result_json_bytes = result_json_path.read_bytes()
            row = re.search(rb"tag `(v\d{2}\.\d{2}\.)(\d{2})` \| `([0-9a-f]{40})`", result_md_bytes)
            self.assertIsNotNone(row, "RESULT.md carries no Spectrum row")
            stem, revision, commit = row.group(1), int(row.group(2)), row.group(3)
            previous = stem + b"%02d" % (revision - 1 if revision > 0 else revision + 1)
            other = bytes(reversed(commit))
            # A run on another commit records that commit wherever the root commit
            # stands. With Probe VI and Crown 2 bound to the root, source.revisions
            # holds it three times and Crown2 sorts first: replacing only the first
            # occurrence changed Crown2 and left the Spectrum revision the pair check
            # reads. Every occurrence is replaced, and the planted result must name
            # the other commit as its Spectrum revision.
            other_run = result_json_bytes.replace(commit, other)
            self.assertEqual(json.loads(other_run)["source"]["revisions"]["spectrum"], other.decode())
            # A sum list that a change of its profile left behind reddens package_manifest_hashes and nothing else.
            sums_path = package / "profiles" / "lineage" / "SHA256SUMS"
            sums_bytes = sums_path.read_bytes()
            for label, path, original, planted in (
                ("a sum list with another digest", sums_path, sums_bytes, b"%064d" % 0 + sums_bytes[64:]),
                ("CHANGELOG on another Spectrum minor line", changelog_path, changelog_bytes,
                 wrong_minor),
                ("RESULT.md table on the previous release", result_md_path, result_md_bytes,
                 result_md_bytes.replace(b"tag `" + stem + row.group(2) + b"`", b"tag `" + previous + b"`", 1)),
                ("result.json from a run on another commit", result_json_path, result_json_bytes,
                 other_run),
                ("CHANGELOG revision line naming another commit", changelog_path, changelog_bytes,
                 changelog_bytes.replace(b"Its exact Spectrum revision is `" + commit + b"`",
                                         b"Its exact Spectrum revision is `" + other + b"`", 1)),
            ):
                self.assertNotEqual(planted, original, label)
                path.write_bytes(planted)
                rebuilt = subprocess.run(
                    [sys.executable, "-B", str(package / "tools" / "build_package_manifest.py")],
                    cwd=package,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(rebuilt.returncode, 0, rebuilt.stderr[-2000:])
                self._rebind_acceptance_report(package)
                with self.subTest(pair=label):
                    paired, pair_verdicts = self._package_verdicts(package)
                    self.assertNotEqual(paired.returncode, 0, "a broken Spectrum pair or sum list must fail the run")
                    self.assertEqual(set(pair_verdicts), set(declared))
                    self.assertEqual(
                        {name for name, kind in pair_verdicts.items() if kind != "PASS"},
                        {"package_manifest_hashes" if path == sums_path else "package_version_consistency"},
                    )
                path.write_bytes(original)
            rebuilt = subprocess.run(
                [sys.executable, "-B", str(package / "tools" / "build_package_manifest.py")],
                cwd=package,
                capture_output=True,
                text=True,
            )
            self.assertEqual(rebuilt.returncode, 0, rebuilt.stderr[-2000:])
            self._rebind_acceptance_report(package)

            # A virtual environment made in the package root is not package content. On
            # 01.09.01 `python -m venv .venv` in the package root failed no_build_artefacts and
            # package_manifest_coverage, and the acceptance run stopped on
            # BOUND_DOCUMENT_COUNT:3, because the builder took in the environment's .docx
            # templates. Planted as such an environment is: its
            # marker, bytecode in a cache directory, a document, and markdown that the
            # punctuation scan would refuse. Both names, through the builder, the report
            # binding and every verifier walk; an exclusion missing on either side is red.
            for name in (".venv", "venv"):
                site = package / name / "lib" / "site-packages" / "docx"
                (site / "templates").mkdir(parents=True)
                (site / "__pycache__").mkdir()
                (package / name / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
                (site / "templates" / "default.docx").write_bytes(b"PK\x03\x04planted")
                (site / "__pycache__" / "planted.cpython-312.pyc").write_bytes(b"\x00planted")
                (site / "NOTES.md").write_text('A "quoted."\n', encoding="utf-8")
                with self.subTest(environment=name):
                    rebuilt = subprocess.run(
                        [sys.executable, "-B", str(package / "tools" / "build_package_manifest.py")],
                        cwd=package,
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(rebuilt.returncode, 0, rebuilt.stderr[-2000:])
                    built = json.loads((package / "PACKAGE-MANIFEST.json").read_text(encoding="utf-8"))
                    self.assertEqual(
                        [entry["path"] for entry in built["files"]
                         if entry["path"].split("/", 1)[0] == name],
                        [],
                        "the manifest took in a root-level virtual environment",
                    )
                    self._rebind_acceptance_report(package)
                    result, verdicts = self._package_verdicts(package)
                    self.assertEqual(
                        {label for label, kind in verdicts.items() if kind != "PASS"},
                        set(),
                        "a root-level virtual environment reddened the package checks",
                    )
                    self.assertEqual(result.returncode, 0, result.stderr[-2000:])
                shutil.rmtree(package / name)

            custom = package / "runenv-custom"
            custom.mkdir()
            (custom / "pyvenv.cfg").write_text(
                "home = /usr/bin\n", encoding="utf-8"
            )
            with self.subTest(environment="runenv-custom"):
                result, verdicts = self._package_verdicts(package)
                first_failure = next(
                    (line for line in result.stdout.splitlines()
                     if line.startswith("FAIL ")),
                    "",
                )
                self.assertEqual(
                    first_failure,
                    "FAIL nonstandard_environment_directory: runenv-custom",
                )
                self.assertEqual(
                    verdicts["nonstandard_environment_directory"], "FAIL"
                )
                rejected = subprocess.run(
                    [sys.executable, "-B",
                     str(package / "tools" / "build_package_manifest.py")],
                    cwd=package, capture_output=True, text=True,
                    encoding="utf-8", errors="replace",
                )
                self.assertNotEqual(rejected.returncode, 0)
                self.assertIn(
                    "NONSTANDARD_VENV_DIRECTORY runenv-custom",
                    rejected.stdout + rejected.stderr,
                )
            shutil.rmtree(custom)

            artefact = package / "tests" / "__pycache__"
            artefact.mkdir(parents=True, exist_ok=True)
            (artefact / "planted.cpython-312.pyc").write_bytes(b"\x00planted")
            stray = package / "stray-notes.txt"

            for label, plant, expected in (
                ("artefact only", (), {"no_build_artefacts"}),
                (
                    "artefact and unlisted file",
                    (stray,),
                    {"no_build_artefacts", "package_manifest_coverage"},
                ),
            ):
                for path in plant:
                    path.write_text("planted by the regression suite\n", encoding="utf-8")
                with self.subTest(plant=label):
                    result, verdicts = self._package_verdicts(package)
                    self.assertNotEqual(
                        result.returncode, 0, "a planted defect must fail the run"
                    )
                    # The invariant: the SAME checks speak, whatever fails.
                    self.assertEqual(
                        set(verdicts),
                        set(declared),
                        "a check disappeared from the record instead of "
                        "reporting its own verdict",
                    )
                    self.assertEqual(
                        {name for name, kind in verdicts.items() if kind != "PASS"},
                        expected,
                        "the set of failing checks is not the set of planted defects",
                    )

    def test_the_published_error_codes_are_exactly_the_codes_production_can_emit(self) -> None:
        """The contract's Error.code enum holds no code that only a test produces.

        `Error.code` is described as the complete vocabulary a caller can receive. The
        generator used to add the baseline's foreign translated codes, which the baseline
        itself defines as codes injected from outside production by a test replacing an
        engine method. One conformance test raised `LEDGER_TAMPERED` that way; no
        production path emits it, yet it was published, and every name a test invents
        would have followed it into the contract. The enum is now the static scan's engine
        and wire codes and nothing else; foreign codes stay in the baseline as a ratchet.

        The control plants a foreign code in a copy of the recorded run and shows the
        generator leaves it out while every production code is still there.
        """
        import build_error_code_enum
        import failure_surface

        snapshot, problems = failure_surface.static_snapshot()
        self.assertEqual(problems, [])
        production = set(snapshot["engine_refusal_codes"]) | set(snapshot["wire_error_codes"])
        contract = (ROOT / "protocol" / "universal-connection.openapi.yaml").read_text(
            encoding="utf-8"
        )
        block = re.search(
            r"(?ms)^        code:\n.*?^          enum:\n((?:^            - \S+\n)+)", contract
        )
        self.assertIsNotNone(block, "THE_ERROR_CODE_ENUM_BLOCK_IS_NOT_FOUND")
        published = set(re.findall(r"(?m)^            - (\S+)$", block.group(1)))
        self.assertEqual(
            sorted(published - production),
            [],
            "PUBLISHED_CODES_THAT_NO_PRODUCTION_PATH_EMITS",
        )
        # The reverse direction, a production code the enum does not list, is held by the
        # package verifier's enum check and not asserted here. The failure-surface ratchet test
        # plants a new production code in a COPY of this package and runs this suite there
        # without regenerating the enum; asserting the reverse direction in the suite turned
        # every such plant red on this test and hid the marker each plant exists to produce.
        # Published-without-producer cannot be tripped by a plant, which only adds codes.

        recorded = json.loads(
            (ROOT / "tests" / "failure-surface-baseline.json").read_text(encoding="utf-8")
        )
        planted = copy.deepcopy(recorded)
        planted["runtime"]["foreign_translated_codes"] = ["PLANTED_TEST_ONLY_CODE"]
        codes, _engine, _wire, foreign_count = build_error_code_enum.declared_codes(
            snapshot, planted
        )
        self.assertNotIn("PLANTED_TEST_ONLY_CODE", codes)
        self.assertEqual(foreign_count, 1)
        self.assertEqual(set(codes), production)

    def test_failure_surface_ratchet_detects_each_regression(self) -> None:
        import concurrent.futures
        import subprocess

        def rebuild_manifest(package: Path) -> None:
            # A plant edits manifest-bound bytes; rebinding inside the copy
            # keeps the recorded suite run green so the plant's own marker is
            # the only red, not a manifest-binding failure it hides behind.
            rebuilt = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(package / "tools" / "build_package_manifest.py"),
                ],
                cwd=package,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self.assertEqual(rebuilt.returncode, 0, rebuilt.stdout + rebuilt.stderr)

        def append_exception(package: Path) -> None:
            path = package / "sdk" / "python" / "nc25_universal_ledger.py"
            with path.open("a", encoding="utf-8") as handle:
                handle.write(
                    "\n\ndef _planted_exception():\n"
                    "    raise ContractViolation(\"PLANTED_FAILURE_CODE\")\n"
                )

        def append_dynamic_helper(package: Path) -> None:
            path = package / "sdk" / "python" / "nc25_universal_ledger.py"
            with path.open("a", encoding="utf-8") as handle:
                handle.write(
                    "\n\ndef _planted_dynamic_failure(code):\n"
                    "    raise ContractViolation(code)\n"
                )

        def replace_architect_code(package: Path) -> None:
            # Targeted by ROLE, not by textual order: the emission site is the
            # occurrence outside the ARCHITECT_DECISION_CODES declaration. Taking
            # the last occurrence would rest on an incidental ordering fact of
            # the file.
            path = package / "sdk" / "python" / "nc25_universal_ledger.py"
            source = path.read_text(encoding="utf-8")
            literal = '"BINDING_MISMATCH"'
            declaration_start = source.index("ARCHITECT_DECISION_CODES = frozenset(")
            declaration_end = source.index("\n)\n", declaration_start)
            emissions = [
                position
                for position in range(len(source))
                if source.startswith(literal, position)
                and not declaration_start <= position <= declaration_end
            ]
            self.assertEqual(
                len(emissions),
                1,
                "expected exactly one BINDING_MISMATCH emission outside the "
                "declaration",
            )
            position = emissions[0]
            path.write_text(
                source[:position]
                + '"PLANTED_ARCHITECT_GATE"'
                + source[position + len(literal):],
                encoding="utf-8",
            )

        def add_stale_debt(package: Path) -> None:
            path = package / "tests" / "failure-surface-baseline.json"
            baseline = json.loads(path.read_text(encoding="utf-8"))
            baseline["runtime"]["unwitnessed_codes"].append("PLANTED_STALE_DEBT")
            path.write_text(
                json.dumps(baseline, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            rebuild_manifest(package)

        def seed_unwitnessed_code(package: Path) -> str:
            # Own the missing witness in this copy. The shipped engine may
            # already witness every refusal code, so it supplies no fixture.
            append_exception(package)
            rebuild_manifest(package)
            recorded = subprocess.run(
                [sys.executable, "-B", str(package / "tools" / "failure_surface.py"),
                 "--write-baseline", "--accept-regression",
                 "Isolated fixture adds one synthetic uncalled refusal before testing witness admission"],
                cwd=package, capture_output=True, text=True, encoding="utf-8",
                errors="replace",
            )
            self.assertEqual(recorded.returncode, 0, recorded.stdout + recorded.stderr)
            runtime = json.loads(
                (package / "tests" / "failure-surface-baseline.json").read_text(
                    encoding="utf-8")
            )["runtime"]
            code = "PLANTED_FAILURE_CODE"
            self.assertIn(code, runtime["unwitnessed_codes"])
            self.assertNotIn(code, runtime["witnessed_codes"])
            self.assertNotIn(code, runtime["constructed_engine_codes"])
            rebuild_manifest(package)
            return code

        def append_scaffold_construction(package: Path) -> None:
            # Test-only construction must not become production evidence. The copy
            # arrives seeded by seed_unwitnessed_code, which planted this code.
            code = "PLANTED_FAILURE_CODE"
            path = package / "tests" / "test_semantic_contracts.py"
            with path.open("a", encoding="utf-8") as handle:
                handle.write(
                    "\n\nclass PlantedScaffoldWitness(unittest.TestCase):\n"
                    "    def test_scaffold_construction(self) -> None:\n"
                    "        from nc25_universal_ledger import ContractViolation\n"
                    "        try:\n"
                    f"            raise ContractViolation(\"{code}\")\n"
                    "        except ContractViolation as exc:\n"
                    f"            self.assertEqual(exc.code, \"{code}\")\n"
                )
            rebuild_manifest(package)

        PLANTED_WITNESS = (
            '        with self.assertRaisesRegex(\n'
            '            ContractViolation, r"^PLANTED_WITNESSED_CODE(:|$)"\n'
            '        ):\n'
            '            _planted_witnessed()\n'
        )

        def neuter_witnessing_assertion(package: Path) -> None:
            # Self-contained: the plant owns the code it neuters. It appends a
            # raise to the engine and ONE witness for it inside an existing
            # semantic test - inside, so no test count moves - regenerates the
            # copy's baseline with that witness recorded, and only then
            # neuters it. Neutering the shipped suite's single witness of
            # INTENT_SCOPE_DIMENSION instead would hold only as long as no other
            # suite witnesses that code; a second witness silences the loss and
            # the plant reports nothing - measured.
            engine = package / "sdk" / "python" / "nc25_universal_ledger.py"
            with engine.open("a", encoding="utf-8") as handle:
                handle.write(
                    "\n\ndef _planted_witnessed() -> None:\n"
                    "    raise ContractViolation(\"PLANTED_WITNESSED_CODE\")\n"
                )
            suite = package / "tests" / "test_semantic_contracts.py"
            source = suite.read_text(encoding="utf-8")
            anchor = (
                '        with self.assertRaisesRegex('
                'ContractViolation, "^DUPLICATE_ACTION_ID(:|$)"):\n'
                "            validate_profile(changed)\n"
            )
            self.assertEqual(source.count(anchor), 1)
            suite.write_text(
                source.replace(
                    anchor,
                    anchor
                    + "        from nc25_universal_ledger import _planted_witnessed\n"
                    + PLANTED_WITNESS,
                ),
                encoding="utf-8",
            )
            rebuild_manifest(package)
            recorded = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(package / "tools" / "failure_surface.py"),
                    "--write-baseline",
                ],
                cwd=package,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self.assertEqual(
                recorded.returncode, 0, (recorded.stdout + recorded.stderr)[-2000:]
            )
            self.assertIn(
                "PLANTED_WITNESSED_CODE",
                json.loads(
                    (package / "tests" / "failure-surface-baseline.json").read_text(
                        encoding="utf-8"
                    )
                )["runtime"]["witnessed_codes"],
                "the planted witness was not recorded before being neutered",
            )
            self.assertIn(
                "PLANTED_WITNESSED_CODE",
                json.loads(
                    (package / "tests" / "failure-surface-baseline.json").read_text(
                        encoding="utf-8"
                    )
                )["runtime"]["asserted_codes"],
                "the planted assertion was not recorded before being neutered",
            )
            source = suite.read_text(encoding="utf-8")
            self.assertEqual(source.count(PLANTED_WITNESS), 1)
            suite.write_text(
                source.replace(
                    PLANTED_WITNESS,
                    "        try:\n"
                    "            _planted_witnessed()\n"
                    "        except ContractViolation as exc:\n"
                    '            _ = exc.code == "PLANTED_WITNESSED_CODE"\n',
                ),
                encoding="utf-8",
            )
            rebuild_manifest(package)

        def disarm_engine_sink(package: Path) -> None:
            path = package / "tools" / "failure_surface.py"
            source = path.read_text(encoding="utf-8")
            old = (
                "        patch_class(\n"
                "            engine_class, 0, observation.constructed_engine,"
                " _EngineObservedCode\n"
                "        )\n"
            )
            self.assertEqual(source.count(old), 1)
            path.write_text(
                source.replace(
                    old, "        pass  # plant: engine sink disarmed\n"
                ),
                encoding="utf-8",
            )
            rebuild_manifest(package)

        def append_regex_witness(package: Path, pattern: str) -> None:
            # The copy arrives seeded by seed_unwitnessed_code.
            path = package / "tests" / "test_semantic_contracts.py"
            with path.open("a", encoding="utf-8") as handle:
                handle.write(
                    "\n\nclass PlantedRegexWitness(unittest.TestCase):\n"
                    "    def test_regex_witness(self) -> None:\n"
                    "        from nc25_universal_ledger import (\n"
                    "            ContractViolation,\n"
                    "            _planted_exception,\n"
                    "        )\n"
                    "        with self.assertRaisesRegex(\n"
                    f"            ContractViolation, r\"{pattern}\"\n"
                    "        ):\n"
                    "            _planted_exception()\n"
                )
            rebuild_manifest(package)

        def raise_undeclared_bridge_code(package: Path) -> None:
            # A code the bridge raises and its declaration does not carry. The
            # declaration is the thing a partner reads, so the two must not be
            # free to drift; this plant is the drift.
            path = package / "sdk" / "python" / "nc25_otcs_bridge.py"
            source = path.read_text(encoding="utf-8")
            literal = (
                'raise OTCSBridgeError("OTCS_HASH_PROFILE", _stored_reason(self.hash_profile))'
            )
            self.assertEqual(source.count(literal), 1)
            path.write_text(
                source.replace(
                    literal,
                    'raise OTCSBridgeError("OTCS_NEVER_DECLARED", _stored_reason(self.hash_profile))',
                    1,
                ),
                encoding="utf-8",
            )
            rebuild_manifest(package)

        def declare_unraised_bridge_code(package: Path) -> None:
            # The mirror direction, and the one a one-sided check would miss: a
            # name in the published vocabulary that no site raises. A partner
            # coding a branch for it would wait forever.
            path = package / "sdk" / "python" / "nc25_otcs_bridge.py"
            source = path.read_text(encoding="utf-8")
            anchor = '        "OTCS_BRIDGE_JSON",\n'
            self.assertEqual(source.count(anchor), 1)
            path.write_text(
                source.replace(
                    anchor, anchor + '        "OTCS_GHOST_CODE",\n', 1
                ),
                encoding="utf-8",
            )
            rebuild_manifest(package)

        def withhold_a_name_that_is_not_a_code(package: Path) -> None:
            # The exclusion list is the escape hatch, so it is the thing most
            # worth holding: a name here that is not a bridge code at all would
            # be a silent way to keep something off the published surface.
            path = package / "sdk" / "python" / "nc25_otcs_bridge.py"
            source = path.read_text(encoding="utf-8")
            # Anchored on where the set OPENS, not on whichever member happens
            # to sit last before the brace. An anchor on the last member moves
            # whenever one code is added to the exclusion list, and the plant
            # then lands nowhere. The count assertion makes that legible:
            # without it the replace would be a no-op, the ratchet would find
            # nothing, and the row would still fail - but on a missing marker,
            # which names the ratchet rather than the anchor that moved.
            anchor = "OTCS_INTERNAL_ONLY_CODES = frozenset(\n    {\n"
            self.assertEqual(source.count(anchor), 1)
            path.write_text(
                source.replace(
                    anchor,
                    anchor + '        "OTCS_NOT_A_BRIDGE_CODE",\n',
                    1,
                ),
                encoding="utf-8",
            )
            rebuild_manifest(package)

        plants = (
            (
                "new exception code",
                append_exception,
                "--check-static",
                ("ENGINE_REFUSAL_UNIVERSE_ADDED",),
                (),
            ),
            (
                "unclassified dynamic helper",
                append_dynamic_helper,
                "--check-static",
                ("FAILURE_SURFACE_UNCLASSIFIED:static",),
                (),
            ),
            (
                "bridge code raised without being declared",
                raise_undeclared_bridge_code,
                "--check-static",
                ("BRIDGE_REFUSAL_VOCABULARY",),
                (),
            ),
            (
                "bridge code declared without being raised",
                declare_unraised_bridge_code,
                "--check-static",
                ("BRIDGE_REFUSAL_VOCABULARY",),
                (),
            ),
            (
                "a withheld name that is not a bridge code",
                withhold_a_name_that_is_not_a_code,
                "--check-static",
                ("BRIDGE_INTERNAL_ONLY_NOT_A_SUBSET",),
                (),
            ),
            (
                "undeclared architect code",
                replace_architect_code,
                "--check-static",
                ("ARCHITECT_DECISION_VOCABULARY",),
                (),
            ),
            (
                "stale debt baseline",
                add_stale_debt,
                "--check",
                ("UNWITNESSED_REMOVED",),
                (),
            ),
            (
                # The property lives in the absences; RUNTIME_TEST_COUNT proves
                # the plant was armed (the run saw the added test) and
                # FAILURE_RUNTIME_SUITE's absence proves it actually completed
                # its check. Without the latter this plant stayed green when
                # the scaffold crashed before comparing anything - measured,
                # not supposed.
                "scaffold construction is not credited",
                append_scaffold_construction,
                "--check",
                ("RUNTIME_TEST_COUNT",),
                (
                    "WITNESSED_ADDED",
                    "CONSTRUCTED_ENGINE_ADDED",
                    "FAILURE_RUNTIME_SUITE",
                ),
            ),
            (
                "neutered assertion drops its witness",
                neuter_witnessing_assertion,
                "--check",
                (("ASSERTED_REFUSAL_PAIR_REMOVED", "PLANTED_WITNESSED_CODE"),),
                ("WITNESSED_REMOVED", "UNWITNESSED_ADDED"),
            ),
            (
                "disarmed sink reddens by itself",
                disarm_engine_sink,
                "--check",
                (
                    "FAILURE_RUNTIME_EMPTY:constructed_engine_codes",
                    "FAILURE_RUNTIME_EMPTY:witnessed_codes",
                ),
                (),
            ),
            (
                "sloppy regex is not credited",
                lambda package: append_regex_witness(package, "."),
                "--check",
                ("FAILURE_WITNESS_NONDISCRIMINATING",),
                ("WITNESSED_ADDED",),
            ),
            (
                "anchored regex is credited",
                lambda package: append_regex_witness(
                    package, "^PLANTED_FAILURE_CODE(:|$)"
                ),
                "--check",
                (("WITNESSED_ADDED", "PLANTED_FAILURE_CODE"),),
                (),
            ),
        )
        # Three plants start from one seeded copy: seeding is a full traced run, so it is
        # done once and copied to each. The copies are independent, so up to PLANT_WORKERS
        # plants run at once; the runner's unit holds MemoryMax=2G, which bounds that number.
        # Each outcome - the plant's run, or the exception its preparation raised - is read
        # in the plants' order inside the plant's own subtest, so the checks, their order
        # and their messages are those of a plant run alone.
        seeded_plants = {
            "scaffold construction is not credited",
            "sloppy regex is not credited",
            "anchored regex is credited",
        }
        self.assertEqual(seeded_plants - {row[0] for row in plants}, set())
        PLANT_WORKERS = 3

        def run_plant(package: Path, plant, mode: str, seeded: Path | None):
            if seeded is None:
                self._copy_package(package)
            else:
                shutil.copytree(seeded, package)
            plant(package)
            return subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(package / "tools" / "failure_surface.py"),
                    mode,
                ],
                cwd=package,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )

        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            runs = {}
            with concurrent.futures.ThreadPoolExecutor(max_workers=PLANT_WORKERS) as pool:
                seed = pool.submit(
                    lambda: seed_unwitnessed_code(self._copy_package(root / "seeded"))
                )
                for index, (label, plant, mode, _present, _absent) in enumerate(plants):
                    if label not in seeded_plants:
                        runs[index] = pool.submit(
                            run_plant, root / f"pkg-{index}", plant, mode, None
                        )
                try:
                    seed.result()
                    seed_failure = None
                except Exception as exc:  # every plant that needs the seed fails with it
                    seed_failure = exc
                for index, (label, plant, mode, _present, _absent) in enumerate(plants):
                    if label in seeded_plants:
                        if seed_failure is None:
                            runs[index] = pool.submit(
                                run_plant, root / f"pkg-{index}", plant, mode, root / "seeded"
                            )
                        else:
                            runs[index] = concurrent.futures.Future()
                            runs[index].set_exception(seed_failure)
            for index, (label, plant, mode, present, absent) in enumerate(plants):
                with self.subTest(plant=label):
                    result = runs[index].result()
                    combined = "\n".join(
                        part for part in (result.stdout, result.stderr) if part
                    )
                    self.assertNotEqual(result.returncode, 0, combined[-2000:])
                    # Marker and payload are one fact, asserted on the carrying
                    # LINE. Two separate substring searches over the whole
                    # buffer would be satisfied by a run that named the marker
                    # about one code and mentioned the expected code somewhere
                    # else entirely - and the marker vocabulary makes that
                    # sharper still, since WITNESSED_ADDED is a substring of
                    # UNWITNESSED_ADDED.
                    lines = combined.splitlines()
                    for expectation in present:
                        if isinstance(expectation, tuple):
                            marker, payload = expectation
                        else:
                            marker, payload = expectation, None
                        carrying = [
                            line for line in lines if line.startswith(marker)
                        ]
                        self.assertTrue(
                            carrying,
                            f"no line begins with {marker}\n{combined[-2000:]}",
                        )
                        if payload is not None:
                            self.assertTrue(
                                any(payload in line for line in carrying),
                                f"{marker} named no {payload}\n"
                                f"{combined[-2000:]}",
                            )
                    for marker in absent:
                        self.assertFalse(
                            [line for line in lines if line.startswith(marker)],
                            f"{marker} was reported\n{combined[-2000:]}",
                        )
                    if label == "neutered assertion drops its witness":
                        summary = next(
                            i for i, line in enumerate(lines)
                            if line.startswith("RUNTIME_UNITTEST_TESTS=")
                        )
                        self.assertEqual(
                            lines[summary + 1],
                            "ASSERTED_REFUSAL_PAIR_REMOVED "
                            "scope=engine code=PLANTED_WITNESSED_CODE "
                            f"python={sys.version_info.major}.{sys.version_info.minor}",
                        )

            from check_failure_surface import pair_problem

            minor = f"{sys.version_info.major}.{sys.version_info.minor}"
            baseline = {
                "asserted_codes": ["PLANTED_WITNESSED_CODE"],
                "asserted_bridge_codes": [],
                "assertion_sites": [
                    "engine|PLANTED_WITNESSED_CODE|fixture.Test@test"
                ],
            }
            receipt = {
                "python": minor,
                "engine": [["PLANTED_WITNESSED_CODE", minor]],
                "bridge": [],
                "sites": baseline["assertion_sites"],
            }
            self.assertIsNone(pair_problem(receipt, baseline, minor))
            wrong_version = dict(receipt, python="0.0")
            self.assertTrue(
                pair_problem(wrong_version, baseline, minor).startswith(
                    "FAILURE_ASSERTED_VERSION_MISMATCH"
                )
            )
            missing_assertion = dict(receipt, sites=[])
            self.assertEqual(
                pair_problem(missing_assertion, baseline, minor),
                "FAILURE_ASSERTED_PAIR_INVALID unexpected-pair-or-site",
            )

    def test_wire_witness_does_not_retire_engine_debt(self) -> None:
        # The two published vocabularies overlap: the adapter's translation
        # site re-emits the code of an engine refusal it caught. A single
        # witness sink would therefore let a wire-side check retire engine
        # debt that no engine-side check ever earned. Driven through the REAL
        # adapter, not a simulated frame, because the frame condition is what
        # the tool keys on and simulating it would test the tool against
        # itself. Excluded from the tool's own recorded run (it installs the
        # observation machinery, which must not nest).
        import failure_surface
        import nc25_otcs_bridge as bridge
        import nc25_universal_adapter as wire

        fixture = self.fixture()
        engine, _intent, _grant = fixture.engine()
        app = wire.UniversalConnectionHttpAdapter(engine)
        # Three universes, one per closed world: the engine, the wire and the
        # bridge. This test says nothing about the bridge, so its universe is
        # empty - but the argument is required, and a call with two raises
        # TypeError before a single assertion, so the claim this case guards
        # would go unchecked while the suite still lists it. The tool's own
        # recorded run excludes this case by name; only a full acceptance run
        # reaches it.
        observation = failure_surface._Observation(
            {"PERMIT_UNKNOWN"}, set(), set()
        )
        restores = failure_surface._install_observation(
            sys.modules["nc25_universal_ledger"], wire, bridge, observation
        )
        try:
            # Dispatch rather than the full WSGI call: the outer call catches
            # the wire error and serialises it, so only dispatch hands test
            # code the exception object whose .code an exact check would read.
            with self.assertRaises(wire.WireError) as raised:
                app._dispatch(
                    {
                        "REQUEST_METHOD": "GET",
                        "PATH_INFO": "/v1/architect/permits/" + "0" * 64,
                        "CONTENT_LENGTH": "0",
                        "wsgi.input": io.BytesIO(b""),
                        "HTTP_X_WORKLOAD_SCOPE": ROLE_ARCHITECT,
                    }
                )
            # The exact-value check a test would write on the wire side.
            self.assertEqual(raised.exception.code, "PERMIT_UNKNOWN")
        finally:
            failure_surface._restore_observation(restores)

        self.assertIn(
            "PERMIT_UNKNOWN",
            observation.constructed_wire,
            "the adapter no longer translates this engine refusal",
        )
        self.assertNotIn(
            "PERMIT_UNKNOWN",
            observation.witnessed_engine_raw,
            "a wire-side check credited the engine witness set",
        )
        self.assertIn("PERMIT_UNKNOWN", observation.witnessed_wire_raw)

    def test_a_crashing_check_reports_blocked_rather_than_vanishing(self) -> None:
        # The verdict invariant's hard half: when a check raises instead of
        # returning a verdict, the run must still record one verdict per
        # declared id. The plants in the sibling case only produce ordinary
        # FAIL verdicts, so the crash-to-BLOCKED backfill had no case at all.
        import subprocess

        with tempfile.TemporaryDirectory() as temporary_directory:
            package = self._copy_package(Path(temporary_directory) / "pkg")
            build = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(package / "tools" / "build_package_manifest.py"),
                ],
                cwd=package,
                capture_output=True,
                text=True,
            )
            self.assertEqual(build.returncode, 0, build.stderr[-2000:])
            self._rebind_acceptance_report(package)
            _clean, declared = self._package_verdicts(package)
            self.assertEqual(
                {label for label, kind in declared.items() if kind != "PASS"},
                set(),
                "the freshly built copy must report PASS for every declared check",
            )

            # Destroy a precondition mid-run rather than fail a check: the
            # manifest is read by a check that cannot tolerate malformed JSON.
            (package / "PACKAGE-MANIFEST.json").write_text(
                "{ this is not json", encoding="utf-8"
            )
            result, verdicts = self._package_verdicts(package)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(
                set(verdicts),
                set(declared),
                "a check vanished from the record instead of reporting BLOCKED",
            )
            blocked = {
                label for label, kind in verdicts.items() if kind == "BLOCKED"
            }
            self.assertTrue(
                blocked, "no check reported BLOCKED on a mid-run crash"
            )

    def test_evidence_bundle_shape_refuses_with_its_own_code(self) -> None:
        # Submitted evidence is validated before authorization and recording.
        # Each malformed copy must report its own contract error, preserve the
        # caller's input and the full accounting state, and leave the same
        # request usable when corrected. Test both memory and durable state;
        # a reopened engine checks what SQLite actually retained.
        for durable in (False, True):
            with tempfile.TemporaryDirectory(prefix="evidence-contract-") as tmp:
                fixture = self.fixture()
                state_path = Path(tmp) / "state.sqlite"
                if durable:
                    engine, _, _, intent = self.persistent_engine(fixture, state_path)
                else:
                    engine, intent, _ = fixture.engine()
                before = engine._snapshot_state()
                original_intent = copy.deepcopy(intent)
                rows = (
                    ("EVIDENCE_BUNDLE_FIELDS", (("collected_at",), "delete", None)),
                    ("EVIDENCE_BUNDLE_FIELDS", (("collected_by",), "set", "operator")),
                    ("EVIDENCE_MESSAGE_TYPE", (("message_type",), "set", "x")),
                    ("EVIDENCE_INTENT_MISMATCH", (("intent_id",), "set", "other-intent")),
                    ("EVIDENCE_ITEM", (("items", 0), "set", "not-a-mapping")),
                    ("EVIDENCE_ITEM", (("items", 0, "foreign"), "set", "field")),
                    ("EVIDENCE_ITEMS", (("items",), "set", [])),
                    ("EVIDENCE_ITEMS", (("items",), "set", {})),
                    ("EVIDENCE_ITEMS", (("items",), "set", {"foreign": "item"})),
                    ("EVIDENCE_ITEMS", (("items",), "set", "not-a-list")),
                    ("EVIDENCE_ITEMS", (("items",), "set", None)),
                    ("EVIDENCE_TYPE", (("items", 0, "evidence_type"), "set", "")),
                    ("EVIDENCE_TYPE", (("items", 0, "evidence_type"), "set", 0)),
                    ("EVIDENCE_REFERENCE", (("items", 0, "ref"), "set", "")),
                    ("EVIDENCE_REFERENCE", (("items", 0, "ref"), "set", 0)),
                    ("EVIDENCE_HASH", (("items", 0, "sha256"), "set", "a" * 63)),
                    ("EVIDENCE_HASH", (("items", 0, "sha256"), "set", "g" * 64)),
                    ("EVIDENCE_HASH", (("items", 0, "sha256"), "set", 0)),
                    ("DUPLICATE_EVIDENCE_TYPE", (("items",), "set",
                        [copy.deepcopy(fixture.evidence["items"][0])] * 2)),
                )
                cases = [(code, (operation,)) for code, operation in rows]
                # Pin the order of these two guards as well as their coverage.
                cases.append(("EVIDENCE_MESSAGE_TYPE", (
                    (("message_type",), "set", "x"),
                    (("intent_id",), "set", "other-intent"),
                )))
                for index, (code, operations) in enumerate(cases):
                    with self.subTest(durable=durable, evidence_refusal=code, case=index):
                        bundle = self._corrupt(fixture.evidence, operations)
                        submitted = copy.deepcopy(bundle)
                        with self.assertRaisesRegex(ContractViolation, rf"^{code}(:|$)"):
                            engine.evaluate_intent(intent, bundle, actor_scope=ROLE_OPERATOR)
                        self.assertEqual(engine._snapshot_state(), before, "state changed on malformed evidence")
                        self.assertEqual(bundle, submitted, "caller evidence was mutated")
                        self.assertEqual(intent, original_intent, "caller intent was mutated")
                if durable:
                    engine, _, _, intent = self.persistent_engine(fixture, state_path)
                    self.assertEqual(engine._snapshot_state(), before, "durable state changed")
                # Honest work on the same key must survive the guards, including
                # lowercase hexadecimal digests accepted by the wire contract.
                valid = copy.deepcopy(fixture.evidence)
                for item in valid["items"]:
                    item["sha256"] = item["sha256"].lower()
                with self.subTest(durable=durable, evidence_control="valid"):
                    result = engine.evaluate_intent(intent, valid, actor_scope=ROLE_OPERATOR)
                    self.assertEqual(result["disposition"], "ALLOW")

    @staticmethod
    def _corrupt(document: dict, operations) -> dict:
        # Rows are data, not closures: (path, op, value) applied to a deep
        # copy. A path is a tuple of keys and indexes from the document root.
        changed = copy.deepcopy(document)
        for path, op, value in operations:
            cursor = changed
            for key in path[:-1]:
                cursor = cursor[key]
            if op == "delete":
                del cursor[path[-1]]
            else:
                cursor[path[-1]] = value
        return changed

    def assert_identifier_list_contracts(self, document, validate, fields) -> None:
        for code, path, allow_empty in fields:
            cursor = document
            for key in path:
                cursor = cursor[key]
            invalid = (
                ("mapping", {cursor[0]: True}),
                ("tuple", tuple(cursor)),
                ("string", cursor[0]),
                ("null", None),
                ("non_string", [0]),
                ("empty_identifier", [""]),
                ("bad_identifier", ["1invalid"]),
                ("duplicate", [cursor[0], cursor[0]]),
            )
            if not allow_empty:
                invalid += (("empty_array", []),)
            for shape, value in invalid:
                with self.subTest(identifier_list=code, shape=shape):
                    changed = self._corrupt(document, ((path, "set", value),))
                    before = copy.deepcopy(changed)
                    with self.assertRaisesRegex(ContractViolation, rf"^{code}(:|$)"):
                        validate(changed)
                    self.assertEqual(changed, before, "validator mutated caller input")
            valid_values = (cursor, []) if allow_empty else (cursor,)
            for value in valid_values:
                with self.subTest(identifier_control=code, empty=not value):
                    changed = self._corrupt(document, ((path, "set", value),))
                    before = copy.deepcopy(changed)
                    validate(changed)
                    self.assertEqual(changed, before, "validator mutated caller input")

    def test_profile_validator_refuses_each_code_by_name(self) -> None:
        # The class sweep over validate_profile: one row per refusal code the
        # function owns, each asserting THAT code and not merely "refused".
        # Validation runs top to bottom, so each row's corruption must reach
        # the code the row names: one caught by an earlier guard would pin
        # that guard's fact instead, and look green doing it. Routed through
        # the validator directly: it runs first in the constructor, before
        # any state exists.
        #
        # Identifier-list helper refusals are exercised below as well. Shared
        # core-anchor, timestamp and secret checks have separate tests.
        fixture = self.fixture()
        self.assert_identifier_list_contracts(
            fixture.profile, validate_profile,
            (
                ('ACTION_RESOURCE_IDS', ('action_alphabet', 0, 'required_resource_ids'), True),
                ('PREREQUISITE_IDS', ('controls', 'required_prerequisite_ids'), True),
                ('HARD_BLOCK_IDS', ('controls', 'hard_block_flag_ids'), True),
                ('MANUAL_REVIEW_IDS', ('controls', 'manual_review_flag_ids'), True),
                ('EVIDENCE_ACTION_IDS', ('evidence_requirements', 0, 'applies_to_action_ids'), False),
                ('REQUIRED_EVIDENCE_TYPES', ('evidence_requirements', 0, 'required_evidence_types'), False),
                ('WITNESS_ACTIONS', ('mapping_witness', 'covered_action_ids'), False),
                ('WITNESS_EFFECTS', ('mapping_witness', 'covered_effect_class_ids'), False),
                ('OBSERVER_PROJECTION_FIELDS', ('roles', 'observer_projection_fields'), False),
            ),
        )
        rows = (
            ('WITNESS_METHOD', ((('mapping_witness', 'method'), 'set', 'too short'),)),
            ('WITNESS_EVIDENCE', ((('mapping_witness', 'evidence_refs'), 'set', []),)),
            ('WITNESS_ACTION_COVERAGE', ((('mapping_witness', 'covered_action_ids', 2), 'delete', None),)),
            ('WITNESS_EFFECT_COVERAGE', ((('mapping_witness', 'covered_effect_class_ids', 2), 'delete', None),)),
            ('WITNESS_HASH', ((('mapping_witness', 'witness_hash'), 'set', 'not-a-hash'),)),
            ('WITNESS_HASH_MISMATCH', ((('mapping_witness', 'witness_hash'), 'set', '0000000000000000000000000000000000000000000000000000000000000000'),)),
            ('PROFILE_ROLES', ((('roles',), 'set', []),)),
            ('ROLE_SCOPE_DEFINITION', ((('roles', 'governance_scope'), 'set', 'nc25.operator'),)),
            ('OBSERVER_PROJECTION_EXPANSION', ((('roles', 'observer_projection_fields', 0), 'set', 'gate_margin'),)),
            ('FORBIDDEN_OPERATOR_FIELDS', ((('roles', 'forbidden_operator_fields'), 'set', []),)),
            ('FORBIDDEN_OPERATOR_COVERAGE', ((('roles', 'forbidden_operator_fields', 1), 'delete', None),)),
            ('FAILURE_POSTURE', ((('failure_posture',), 'set', 'REFUSAL'),)),
            ('FIXED_FAILURE_POSTURE', ((('failure_posture', 'ambiguity'), 'set', 'REFUSAL'),)),
            ('CHANGE_CONTROL', ((('change_control',), 'set', True),)),
            ('LIVE_GATE_OVERRIDE', ((('change_control', 'live_gate_override_allowed'), 'set', True),)),
            ('REGISTRY_POLICY', ((('registry_policy',), 'set', 'HASH_ONLY'),)),
            ('REGISTRY_NOT_HASH_ONLY', ((('registry_policy', 'mode'), 'set', 'FULL_RECORD'),)),
            ('REGISTRY_FORBIDDEN_COVERAGE', ((('registry_policy', 'forbidden_fields', 5), 'delete', None),)),
            ('PROFILE_FIELDS', ((('registry_policy',), 'delete', None),)),
            ('PROFILE_SCHEMA_VERSION', ((('schema_version',), 'set', '2.0.0'),)),
            ('PROFILE_ID', ((('profile_id',), 'set', ''),)),
            ('PROFILE_VERSION', ((('profile_version',), 'set', '1.3'),)),
            ('PROFILE_DOMAIN', ((('domain',), 'set', None),)),
            ('PROFILE_EFFECTS', ((('effect_classes',), 'set', []),)),
            ('PROFILE_EFFECT', ((('effect_classes', 0), 'set', None),)),
            ('PROFILE_EFFECT_ID', ((('effect_classes', 0, 'effect_class_id'), 'set', ''),)),
            ('DUPLICATE_EFFECT_ID', ((('effect_classes', 1, 'effect_class_id'), 'set', 'BANK_LEDGER_MUTATION'),)),
            ('PROFILE_EFFECT_DESCRIPTION', ((('effect_classes', 0, 'description'), 'set', ''),)),
            ('PROFILE_EFFECT_MUTATION_FLAG', ((('effect_classes', 0, 'mutates_external_state'), 'set', 'true'),)),
            ('PROFILE_RESOURCES', ((('resource_catalog',), 'set', None),)),
            ('PROFILE_RESOURCE', ((('resource_catalog', 0), 'set', None),)),
            ('PROFILE_RESOURCE_ID', ((('resource_catalog', 0, 'resource_id'), 'set', ''),)),
            ('DUPLICATE_RESOURCE_ID', ((('resource_catalog', 1, 'resource_id'), 'set', 'money_minor_units'),)),
            ('RESOURCE_CLAIM_RULE', ((('resource_catalog', 0, 'claim_rule'), 'set', 'NEGATIVE'),)),
            ('RESOURCE_RESERVATION_FLAG', ((('resource_catalog', 0, 'reservation_required'), 'set', 'yes'),)),
            ('RESOURCE_UNIT', ((('resource_catalog', 0, 'unit'), 'set', ''),)),
            ('PROFILE_ACTIONS', ((('action_alphabet',), 'set', []),)),
            ('PROFILE_ACTION', ((('action_alphabet', 0), 'set', None),)),
            ('PROFILE_ACTION_ID', ((('action_alphabet', 0, 'action_id'), 'set', ''),)),
            ('DUPLICATE_ACTION_ID', ((('action_alphabet', 1, 'action_id'), 'set', 'BANK_PAYMENT_POST'),)),
            ('UNKNOWN_EFFECT_CLASS', ((('action_alphabet', 0, 'effect_class_id'), 'set', 'MISSING_EFFECT'),)),
            ('UNKNOWN_RESOURCE_ID', ((('action_alphabet', 0, 'required_resource_ids', 0), 'set', 'MISSING_RESOURCE'),)),
            ('STRUCTURAL_COST', ((('action_alphabet', 0, 'structural_cost'), 'set', -1),)),
            ('EFFECTFUL_ACTION_ZERO_COST', ((('action_alphabet', 0, 'structural_cost'), 'set', 0),)),
            ('ACTION_DESCRIPTION', ((('action_alphabet', 0, 'description'), 'set', ''),)),
            ('PROFILE_CONTROLS', ((('controls',), 'set', []),)),
            ('CONTROL_CLASS_OVERLAP', ((('controls', 'hard_block_flag_ids', 0), 'set', 'ACCOUNT_ACTIVE'),)),
            ('SAFE_FALLBACK_ID', ((('controls', 'safe_fallback_action_id'), 'set', ''),)),
            ('SAFE_FALLBACK_UNKNOWN', ((('controls', 'safe_fallback_action_id'), 'set', 'MISSING_ACTION'),)),
            ('SAFE_FALLBACK_NOT_ZERO_EFFECT', ((('controls', 'safe_fallback_action_id'), 'set', 'BANK_PAYMENT_STATUS_READ'),)),
            ('EVIDENCE_REQUIREMENTS', ((('evidence_requirements',), 'set', []),)),
            ('EVIDENCE_REQUIREMENT', ((('evidence_requirements', 0), 'set', []),)),
            ('EVIDENCE_REQUIREMENT_ID', ((('evidence_requirements', 0, 'requirement_id'), 'set', ''),)),
            ('DUPLICATE_EVIDENCE_REQUIREMENT', ((('evidence_requirements', 1, 'requirement_id'), 'set', 'BANK_PAYMENT_POST_EVIDENCE'),)),
            ('EVIDENCE_UNKNOWN_ACTION', ((('evidence_requirements', 0, 'applies_to_action_ids', 0), 'set', 'MISSING_ACTION'),)),
            ('EVIDENCE_ACTION_COVERAGE', ((('evidence_requirements', 2, 'applies_to_action_ids', 0), 'set', 'BANK_PAYMENT_POST'),)),
            ('MAPPING_WITNESS', ((('mapping_witness',), 'set', []),)),
            ('WITNESS_ID', ((('mapping_witness', 'witness_id'), 'set', ''),)),
        )
        self.assertEqual(len(rows), len({code for code, _ in rows}))
        for code, operations in rows:
            with self.subTest(code=code):
                with self.assertRaisesRegex(ContractViolation, rf"^{code}(:|$)"):
                    validate_profile(self._corrupt(fixture.profile, operations))
        validate_profile(fixture.profile)

    def test_declaration_validator_refuses_each_code_by_name(self) -> None:
        # The same sweep over validate_declaration, corrupting the DECLARATION
        # only and passing the untouched profile beside it.
        #
        # Not covered here, by name: PROFILE_CORE_MISMATCH, PROFILE_WITNESS_HASH, SCOPE_ACTION_TARGET_IDS.
        # PROFILE_CORE_MISMATCH is shadowed for every declaration-only
        # corruption by the core-anchor check that runs just before it, and
        # PROFILE_WITNESS_HASH is raised from the PROFILE's witness hash, which
        # this sweep does not touch. SCOPE_ACTION_TARGET_IDS is driven only by
        # the repeated-target row of test_scope_binding_coverage_and_range_refuse_separately,
        # so its other shapes - a value that is not a list, an empty list, a
        # non-identifier element - go undriven by name.
        fixture = self.fixture()
        self.assert_identifier_list_contracts(
            fixture.declaration, lambda value: validate_declaration(value, fixture.profile),
            (
                ('SCOPE_ACTION_IDS', ('instance_scope', 'action_ids'), False),
                ('SCOPE_EFFECT_IDS', ('instance_scope', 'effect_class_ids'), False),
                ('SCOPE_TARGET_IDS', ('instance_scope', 'target_system_ids'), False),
                ('REVISION_AUTHORITIES', ('governance', 'revision_authority_ids'), False),
                ('OFF_LIMITS_SYSTEMS', ('interfaces', 'off_limits_system_ids'), True),
            ),
        )
        rows = (
            ('RESOURCE_MAX_WINDOW', ((('resource_limits', 0, 'max_committed_per_window'), 'set', -1),)),
            ('DECLARATION_REVISION', ((('revision',), 'set', None),)),
            ('REVISION_INDEX', ((('revision', 'revision_index'), 'set', -1),)),
            ('REVISION_BUDGET', ((('revision', 'revision_budget'), 'set', -1),)),
            ('REVISION_BUDGET_EXHAUSTED', ((('revision', 'revision_index'), 'set', 4),)),
            ('REVISION_PREDECESSOR', ((('revision', 'predecessor_declaration_hash'), 'set', 'A' * 64),)),
            ('RESOURCE_WINDOW_SECONDS', ((('resource_limits', 0, 'window_seconds'), 'set', -1),)),
            ('RESOURCE_LIMIT_ORDER', ((('resource_limits', 0, 'window_seconds'), 'set', 0),)),
            ('RESOURCE_LIMIT_COVERAGE', ((('resource_limits', 1), 'delete', None),)),
            ('GOVERNANCE', ((('governance',), 'set', None),)),
            ('GOVERNANCE_ID', ((('governance', 'approval_owner_id'), 'set', ''),)),
            ('GOVERNANCE_CHANGE_CONTROL', ((('governance', 'no_live_gate_override'), 'set', False),)),
            ('INTERFACES', ((('interfaces',), 'set', None),)),
            ('TARGET_OFF_LIMITS_OVERLAP', ((('interfaces', 'off_limits_system_ids', 0), 'set', 'bank-sandbox-ledger'),)),
            ('WITNESS_BINDING', ((('mapping_witness_binding',), 'set', None),)),
            ('WITNESS_ID_MISMATCH', ((('mapping_witness_binding', 'witness_id'), 'set', 'bank-questionnaire-crosswalk-v2'),)),
            ('WITNESS_HASH', ((('mapping_witness_binding', 'witness_hash'), 'set', 'not-a-sha256'),)),
            ('WITNESS_BINDING_MISMATCH', ((('mapping_witness_binding', 'witness_hash'), 'set', '0000000000000000000000000000000000000000000000000000000000000000'),)),
            ('SCOPE_ACTION_TARGET_COVERAGE', ((('instance_scope', 'action_target_bindings', 'NO_EFFECT_FALLBACK'), 'delete', None),)),
            ('SCOPE_ACTION_TARGET_RANGE', ((('instance_scope', 'action_target_bindings', 'NO_EFFECT_FALLBACK'), 'set', ['unbound-target']),)),
            ('SCOPE_UNKNOWN_EFFECT', ((('instance_scope', 'effect_class_ids', 2), 'set', 'UNKNOWN_EFFECT'),)),
            ('SCOPE_EFFECT_OMISSION', ((('instance_scope', 'effect_class_ids', 2), 'delete', None),)),
            ('SCOPE_CONSTRAINTS', ((('instance_scope', 'scope_constraints'), 'set', []),)),
            ('EMPTY_SCOPE_CONSTRAINTS', ((('instance_scope', 'scope_constraints'), 'set', {}),)),
            ('SCOPE_DIMENSION_ID', ((('instance_scope', 'scope_constraints', '1product'), 'set', ['synthetic-payment']),)),
            ('SCOPE_CONSTRAINT_VALUES', ((('instance_scope', 'scope_constraints', 'product'), 'set', []),)),
            ('STRUCTURAL_BUDGET', ((('structural_budget',), 'set', []),)),
            ('STRUCTURAL_CAPACITY', ((('structural_budget', 'capacity'), 'set', -1),)),
            ('RESOURCE_LIMITS', ((('resource_limits',), 'set', {}),)),
            ('RESOURCE_LIMIT', ((('resource_limits', 0), 'set', 'money_minor_units'),)),
            ('RESOURCE_LIMIT_ID', ((('resource_limits', 0, 'resource_id'), 'set', 42),)),
            ('RESOURCE_MAX_PER_INTENT', ((('resource_limits', 0, 'max_per_intent'), 'set', -1),)),
            ('DECLARATION_FIELDS', ((('mapping_witness_binding',), 'delete', None),)),
            ('DECLARATION_SCHEMA_VERSION', ((('schema_version',), 'set', '2.0.0'),)),
            ('DECLARATION_ID', ((('declaration_id',), 'set', ''),)),
            ('DECLARATION_VERSION', ((('declaration_version',), 'set', '1.2'),)),
            ('DECLARATION_TIME_ORDER', ((('expires_at',), 'set', '2026-07-30T00:00:00Z'),)),
            ('PROFILE_BINDING', ((('profile_binding',), 'set', None),)),
            ('PROFILE_ID_MISMATCH', ((('profile_binding', 'profile_id'), 'set', 'banking.reference.v2'),)),
            ('PROFILE_VERSION_MISMATCH', ((('profile_binding', 'profile_version'), 'set', '1.4.0'),)),
            ('PROFILE_HASH', ((('profile_binding', 'profile_hash'), 'set', 'not-a-hash'),)),
            ('PROFILE_HASH_MISMATCH', ((('profile_binding', 'profile_hash'), 'set', '81F9552562648773F84123BADD5957A3DA50A65ED47FB962AEC9E1D9518E1069'),)),
            ('CONNECTOR', ((('connector',), 'set', None),)),
            ('CONNECTOR_ID', ((('connector', 'connector_id'), 'set', ''),)),
            ('INSTANCE_SCOPE', ((('instance_scope',), 'set', None),)),
            ('SCOPE_UNKNOWN_ACTION', ((('instance_scope', 'action_ids', 0), 'set', 'BANK_PAYMENT_REVERSE'),)),
            ('SCOPE_ACTION_TARGET_BINDINGS', ((('instance_scope', 'action_target_bindings'), 'set', None),)),
        )
        self.assertEqual(len(rows), len({code for code, _ in rows}))
        for code, operations in rows:
            with self.subTest(code=code):
                with self.assertRaisesRegex(ContractViolation, rf"^{code}(:|$)"):
                    validate_declaration(
                        self._corrupt(fixture.declaration, operations),
                        fixture.profile,
                    )
        validate_declaration(fixture.declaration, fixture.profile)

    def test_intent_validator_refuses_each_code_by_name(self) -> None:
        # The intent's own shape guards, swept by code. A resolver row proves the
        # control SURFACE is overridden, but MANUAL_REVIEW_FLAGS itself is raised
        # only here, on an intent whose flag set disagrees with the profile's, so
        # this sweep asserts it and each of its siblings by name.
        fixture = self.fixture()
        engine, intent, _grant = fixture.engine()
        rows = (
            ("INTENT_FIELDS", ((("received_at",), "delete", None),)),
            ("INTENT_FIELDS", ((("extra",), "set", 1),)),
            ("INTENT_MESSAGE_TYPE", ((("message_type",), "set", "x"),)),
            # Form, not substance: a binding of the wrong SHAPE is refused
            # here with no event and no consumed key. A well-formed binding
            # naming another profile is a refusal with an event, decided
            # later - the resolver row in the control sweep keeps that one.
            ("INTENT_BINDING", ((("binding",), "set", "not-an-object"),)),
            ("INTENT_BINDING", ((("binding",), "set", {"profile_id": "x"}),)),
            ("INTENT_IDENTIFIER", ((("intent_id",), "set", "1bad"),)),
            ("INTENT_HASH", ((("payload_hash",), "set", "zz"),)),
            ("INTENT_SCOPE", ((("scope",), "set", "x"),)),
            ("INTENT_SCOPE", ((("scope",), "set", {}),)),
            ("INTENT_SCOPE", ((("scope",), "set", {"region": ""}),)),
            ("INTENT_SCOPE_DIMENSION", ((("scope",), "set", {"1bad": "x"}),)),
            ("RESOURCE_CLAIMS", ((("resource_claims",), "set", "x"),)),
            ("RESOURCE_CLAIM_ID", ((("resource_claims",), "set", {"1bad": 1}),)),
            ("RESOURCE_CLAIM_AMOUNT",
             ((("resource_claims",), "set", {"money_minor_units": -1}),)),
            ("RESOURCE_CLAIM_AMOUNT",
             ((("resource_claims",), "set", {"money_minor_units": True}),)),
            ("PREREQUISITE_RESULTS",
             ((("prerequisite_results",), "set", {"NOPE": True}),)),
            ("PREREQUISITE_RESULTS",
             ((("prerequisite_results", "ACCOUNT_ACTIVE"), "set", "yes"),)),
            ("HARD_BLOCK_FLAGS", ((("hard_block_flags",), "set", "x"),)),
            ("HARD_BLOCK_FLAGS", ((("hard_block_flags",), "set", {"NOPE": False}),)),
            ("MANUAL_REVIEW_FLAGS",
             ((("manual_review_flags",), "set", {"UNKNOWN_FLAG": False}),)),
            ("MANUAL_REVIEW_FLAGS",
             ((("manual_review_flags",), "set", {"IDENTITY_UNCERTAIN": False}),)),
            ("AMBIGUITY_FLAGS", ((("ambiguity_flags",), "set", ["a", "a"]),)),
            ("AMBIGUITY_FLAGS", ((("ambiguity_flags",), "set", "a"),)),
        )
        for index, (code, operations) in enumerate(rows):
            with self.subTest(code=code, row=index):
                with self.assertRaisesRegex(ContractViolation, rf"^{code}(:|$)"):
                    engine.evaluate_intent(
                        self._corrupt(intent, operations),
                        fixture.evidence,
                        actor_scope=ROLE_OPERATOR,
                    )
        # None of the refusals above touched the chain: a shape refusal is
        # answered before anything is recorded.
        self.assertEqual(engine.ledger.head()["event_count"], 2)

    def test_request_identity_normalises_declared_hashes_only(self) -> None:
        # The identity of a request is what the idempotency guard compares, so
        # what it includes decides who may replay whose result. Normalising by
        # SHAPE - any 64-hex string, whatever field it sits in - would make
        # identity blind to the case of opaque identifiers, with two measured
        # harms: one logical payment authorised and executed TWICE under one
        # identity with two stored entries, and two different principals
        # sharing one key replaying each other's permit past the authority
        # check. Narrowing to the DECLARED fields closes both while
        # keeping the published rule "a hash is accepted in either case".
        fixture = self.fixture()

        with self.subTest(claim="an idempotency key is opaque and case-sensitive"):
            engine, intent, _grant = fixture.engine()
            lower = copy.deepcopy(intent)
            lower["idempotency_key"] = "a" * 64
            upper = copy.deepcopy(intent)
            upper["idempotency_key"] = "A" * 64
            first = engine.evaluate_intent(
                lower, fixture.evidence, actor_scope=ROLE_OPERATOR
            )
            second = engine.evaluate_intent(
                upper, fixture.evidence, actor_scope=ROLE_OPERATOR
            )
            self.assertNotEqual(
                first["request_hash"],
                second["request_hash"],
                "two keys collapsed into one request identity",
            )
            # And the harm that followed from the collapse: one identity, two
            # stored entries. Each identity must own at most one entry.
            identities = [
                stored_hash for stored_hash, _ in engine.idempotency.values()
            ]
            self.assertEqual(
                len(identities),
                len(set(identities)),
                "one request identity holds more than one idempotency entry",
            )

        with self.subTest(claim="an exact retry still replays"):
            engine, intent, _grant = fixture.engine()
            once = engine.evaluate_intent(
                intent, fixture.evidence, actor_scope=ROLE_OPERATOR
            )
            twice = engine.evaluate_intent(
                copy.deepcopy(intent), fixture.evidence, actor_scope=ROLE_OPERATOR
            )
            self.assertEqual(once["permit_hash"], twice["permit_hash"])

        with self.subTest(claim="declared hash fields still replay in either case"):
            engine, intent, _grant = fixture.engine()
            issued = engine.evaluate_intent(
                intent, fixture.evidence, actor_scope=ROLE_OPERATOR
            )
            lowered = copy.deepcopy(intent)
            # The NESTED binding hashes, and each one is asserted to actually
            # change when lowered. The fixture's top-level hashes are runs of
            # digits, which have no case at all: lowering them changes nothing,
            # so a row built on them stays green with normalisation removed
            # entirely - a sample outside the class it claims to test.
            for field in ("profile_hash", "declaration_hash"):
                value = lowered["binding"][field]
                self.assertNotEqual(
                    value, value.lower(), f"{field} carries no case to normalise"
                )
                lowered["binding"][field] = value.lower()
            replayed = engine.evaluate_intent(
                lowered, fixture.evidence, actor_scope=ROLE_OPERATOR
            )
            self.assertEqual(
                issued["permit_hash"],
                replayed["permit_hash"],
                "the wire rule 'a hash is accepted in either case' was lost",
            )

        with self.subTest(claim="two principals never share one replay"):
            grant = copy.deepcopy(fixture.grant)
            grant["subject_id"] = "a" * 64
            engine, intent, _grant = fixture.engine(grant=grant)
            holder = copy.deepcopy(intent)
            holder["requester_id"] = "a" * 64
            holder["idempotency_key"] = "shared-idempotency-key"
            stranger = copy.deepcopy(holder)
            stranger["requester_id"] = "A" * 64
            authorised = engine.evaluate_intent(
                holder, fixture.evidence, actor_scope=ROLE_OPERATOR
            )
            self.assertEqual(authorised["disposition"], "ALLOW")
            with self.assertRaisesRegex(
                ContractViolation, r"^IDEMPOTENCY_CONFLICT(:|$)"
            ):
                engine.evaluate_intent(
                    stranger, fixture.evidence, actor_scope=ROLE_OPERATOR
                )

        with self.subTest(claim="a scope dimension named like a hash field keeps its case"):
            # The keys of a scope are dimensions a declaration names, not schema
            # fields. A dimension spelled like a declared hash field once carried
            # its value into the either-case equivalence: two requests whose values
            # differed only in case shared one identity, and the second replayed
            # the first's permit instead of conflicting.
            declaration = copy.deepcopy(fixture.declaration)
            declaration["instance_scope"]["scope_constraints"]["payload_hash"] = ["a" * 64, "A" * 64]
            requested = copy.deepcopy(fixture.intent)
            requested["scope"]["payload_hash"] = "a" * 64
            engine, lower, _grant = fixture.engine(declaration=declaration, intent=requested)
            upper = copy.deepcopy(lower)
            upper["scope"]["payload_hash"] = "A" * 64
            self.assertNotEqual(
                sha256_hex(_normalize_declared_hash_case({"intent": lower})),
                sha256_hex(_normalize_declared_hash_case({"intent": upper})),
                "a scope value lost its case in the request identity",
            )
            # Nothing below such a map is a field either, however deep: a nested key spelled like a
            # hash field keeps its value's case.
            nested = {"intent": {"scope": {"payload_hash": {"payload_hash": "a" * 64}}}}
            self.assertEqual(
                _normalize_declared_hash_case(nested),
                nested,
                "a key below a map keyed by data was read as a field name",
            )
            authorised = engine.evaluate_intent(
                lower, fixture.evidence, actor_scope=ROLE_OPERATOR
            )
            self.assertEqual(authorised["disposition"], "ALLOW")
            with self.assertRaisesRegex(
                ContractViolation, r"^IDEMPOTENCY_CONFLICT(:|$)"
            ):
                engine.evaluate_intent(
                    upper, fixture.evidence, actor_scope=ROLE_OPERATOR
                )

        with self.subTest(claim="a state of the earlier identity rule never replays a request it cannot tell apart"):
            # A 2.0.0 state holds digests of the earlier rule, which upper-cased a hash under a
            # hash-named key below a map keyed by data. Its record of one value's case matches
            # the other case under this rule, so on a key it recorded such a request conflicts;
            # any other request replays as before, and the state keeps those keys listed.
            def earlier_rule(value, field=None):
                if isinstance(value, str):
                    return value.upper() if field in DECLARED_HASH_FIELDS and SHA256_RE.fullmatch(value) else value
                if isinstance(value, dict):
                    return {key: earlier_rule(item, key) for key, item in value.items()}
                if isinstance(value, list):
                    return [earlier_rule(item, field) for item in value]
                return value

            self.assertTrue(
                _earlier_rule_folds_data({"intent": {"scope_constraints": {"payload_hash": ["a" * 64]}}}),
                "EARLIER_RULE_BLIND: a hash in a list below a map keyed by data was not seen",
            )
            for outside in ({"intent": {"payload_hash": "a" * 64}}, {"intent": {"scope": {"from_slot": "a" * 64}}}):
                self.assertFalse(
                    _earlier_rule_folds_data(outside),
                    "EARLIER_RULE_OVERREACH: a value both rules treat alike was taken as folded",
                )
            declaration = copy.deepcopy(fixture.declaration)
            declaration["instance_scope"]["scope_constraints"]["payload_hash"] = ["a" * 64, "A" * 64]
            requested = copy.deepcopy(fixture.intent)
            requested["scope"]["payload_hash"] = "a" * 64
            engine, lower, _grant = fixture.engine(declaration=declaration, intent=requested)
            upper = copy.deepcopy(lower)
            upper["scope"]["payload_hash"] = "A" * 64
            stored = engine.evaluate_intent(lower, fixture.evidence, actor_scope=ROLE_OPERATOR)
            self.assertEqual(stored["disposition"], "ALLOW")
            state = engine._snapshot_state()
            self.assertEqual(
                (state["state_version"], state["earlier_identity_keys"]), (STATE_VERSION, []),
                "STATE_MARKED_EARLIER: a state of this rule is written as the earlier one",
            )
            key = lower["idempotency_key"]
            state["idempotency"][key][0] = sha256_hex(
                earlier_rule({"intent": dict(lower), "evidence_bundle": dict(fixture.evidence)})
            )
            state["state_version"] = STATE_VERSION_EARLIER_IDENTITY
            del state["earlier_identity_keys"]
            del state["resolver_configuration"]
            del state["structural_escrow"]
            del state["carried_resources"]

            def restored(snapshot, claim):
                try:
                    engine._restore_state(snapshot)
                except IntegrityViolation as error:
                    self.fail(f"EARLIER_STATE_REFUSED: {claim} did not load: {error}")

            def replayed(request, claim):
                try:
                    return engine.evaluate_intent(request, fixture.evidence, actor_scope=ROLE_OPERATOR)
                except ContractViolation as error:
                    self.fail(f"NEW_RECORD_CONFLICTS: {claim} was refused: {error}")

            def conflicts(request, claim, marker="EARLIER_RULE_REPLAYED"):
                with self.assertRaisesRegex(
                    ContractViolation, r"^IDEMPOTENCY_CONFLICT(:|$)",
                    msg=f"{marker}: a record of the earlier rule replayed {claim}",
                ):
                    engine.evaluate_intent(request, fixture.evidence, actor_scope=ROLE_OPERATOR)

            restored(state, "a 2.0.0 state")
            conflicts(upper, "the other case")
            conflicts(lower, "the same request")
            # A key recorded after the upgrade is not the earlier rule's: its exact retry replays,
            # after a restart too, while the earlier key keeps refusing.
            later = copy.deepcopy(lower)
            later["idempotency_key"] = "recorded-after-the-upgrade"
            fresh = replayed(later, "a key recorded after the upgrade")
            self.assertEqual(
                replayed(later, "the exact retry of a key recorded after the upgrade"), fresh,
                "NEW_RECORD_CONFLICTS: the exact retry of a later key did not replay",
            )
            state = engine._snapshot_state()
            self.assertEqual(
                (state["state_version"], state["earlier_identity_keys"]), (STATE_VERSION, [key]),
                "EARLIER_MARK_LOST: the keys of the earlier identity rule were not written",
            )
            # A restart is a new engine of the same declaration, holding nothing but what it reads.
            engine, _intent, _grant = fixture.engine(declaration=declaration, intent=requested)
            restored(copy.deepcopy(state), "the state written after the upgrade, in a new engine")
            self.assertEqual(
                replayed(later, "after a restart, the retry of a later key"), fresh,
                "NEW_RECORD_CONFLICTS: after a restart the retry of a later key did not replay",
            )
            conflicts(upper, "after a restart", marker="EARLIER_KEYS_NOT_READ")
            for listed in ([key, key], ["never-recorded-key"], key):
                broken = copy.deepcopy(state)
                broken["earlier_identity_keys"] = listed
                with self.assertRaisesRegex(
                    IntegrityViolation, r"^STATE_SHAPE(:|$)",
                    msg=f"EARLIER_KEYS_UNCHECKED: the list {listed!r} loaded",
                ):
                    engine._restore_state(broken)

            engine, ordinary, _grant = fixture.engine()
            first = engine.evaluate_intent(ordinary, fixture.evidence, actor_scope=ROLE_OPERATOR)
            state = engine._snapshot_state()
            state["state_version"] = STATE_VERSION_EARLIER_IDENTITY
            del state["earlier_identity_keys"]
            del state["resolver_configuration"]
            del state["structural_escrow"]
            del state["carried_resources"]
            restored(state, "a 2.0.0 state of an ordinary request")
            self.assertEqual(
                engine.evaluate_intent(ordinary, fixture.evidence, actor_scope=ROLE_OPERATOR), first,
                "EARLIER_RULE_OVERREACH: an ordinary record of a 2.0.0 state no longer replays",
            )

        with self.subTest(claim="the executor surface narrows the same way"):
            # Asked of commit_execution itself, not of the helper it uses: after
            # a commit, a retry differing only in a declared hash field's case
            # replays the receipt, and one differing only in the case of a
            # hex-shaped connector id is a different request and conflicts.
            connector = fixture.intent["connector_id"]

            def hexed(document: dict) -> dict:
                return json.loads(json.dumps(document).replace(json.dumps(connector), json.dumps("a" * 64)))

            engine, intent, _grant = fixture.engine(
                profile=hexed(fixture.profile),
                declaration=hexed(fixture.declaration),
                grant=hexed(fixture.grant),
                intent=hexed(fixture.intent),
            )
            self.assertEqual(intent["connector_id"], "a" * 64)
            result = self.allow_permit(fixture, engine, intent)
            request = fixture.execution_request(engine, result, intent)
            route = result["permit_hash"]
            receipt = engine.commit_execution(request, actor_scope=ROLE_EXECUTOR, route_permit_hash=route)
            cased = copy.deepcopy(request)
            cased["permit_hash"] = cased["permit_hash"].lower()
            try:
                replayed = engine.commit_execution(cased, actor_scope=ROLE_EXECUTOR, route_permit_hash=route)
            except ContractViolation as exc:
                self.fail(f"a declared hash field stopped being case-normalised at the executor surface: {exc.code}")
            self.assertEqual(replayed, receipt, "a declared hash field stopped being case-normalised at the executor surface")
            other = copy.deepcopy(request)
            other["connector_id"] = "A" * 64
            try:
                engine.commit_execution(other, actor_scope=ROLE_EXECUTOR, route_permit_hash=route)
            except ContractViolation as exc:
                self.assertEqual(exc.code, "EXECUTION_REPLAY_CONFLICT")
            else:
                self.fail("a hex-shaped connector_id collapsed two execution requests at the executor surface")

    def test_a_header_that_lies_in_comparison_authorises_nothing(self) -> None:
        """The wire reads a header's CHARACTERS, not the object a caller put in the environ.

        Everything this layer asks of the two headers that decide an authorised scope and
        an idempotency match - truthiness, `!=` - ran the value's own code. A server hands
        native strings and nothing changes for it; in process the environ is whatever the
        caller builds, and there these checks were the only gate. Measured one layer in, at
        the bridge, where an object answering every comparison with agreement passed a
        binding written exactly like these. Planted here as a `str` subclass carrying the
        wrong characters and saying it equals everything; the controls are the honest scope
        and the honest key, which must still be served.
        """
        import nc25_universal_adapter as wire

        class AgreesWithEverything(str):
            def __eq__(self, other):  # noqa: D105
                return True

            def __ne__(self, other):  # noqa: D105
                return False

            def __hash__(self):  # noqa: D105
                return str.__hash__(self)

        fixture = self.fixture()
        engine, intent, _grant = fixture.engine()
        app = wire.UniversalConnectionHttpAdapter(engine)

        def call(scope, idem):
            raw = json.dumps(
                {"intent": intent, "evidence_bundle": fixture.evidence}).encode("utf-8")
            environ = {
                "REQUEST_METHOD": "POST",
                "PATH_INFO": "/v1/operator/intents:evaluate",
                "CONTENT_LENGTH": str(len(raw)),
                "wsgi.input": io.BytesIO(raw),
                "HTTP_X_WORKLOAD_SCOPE": scope,
                "HTTP_IDEMPOTENCY_KEY": idem,
            }
            captured: dict = {}

            def start_response(status, _headers):
                captured["status"] = status

            payload = b"".join(app(environ, start_response))
            return int(captured["status"].split()[0]), (json.loads(payload) if payload else {})

        honest_key = intent["idempotency_key"]
        status, body = call(AgreesWithEverything("not-a-scope"), honest_key)
        self.assertEqual(status, 403, body)
        status, body = call(ROLE_OPERATOR, AgreesWithEverything("not-the-intents-key"))
        self.assertEqual(status, 409, body)
        status, body = call(ROLE_OPERATOR, honest_key)
        self.assertEqual(status, 200, body)

    def test_wire_refuses_path_aliases_and_unparseable_bodies(self) -> None:
        # The adapter's guards against malformed REQUESTS, swept as one class.
        # Each row here was a way past the published contract: a route had a
        # second spelling differing by a trailing newline; a path parameter was
        # percent-decoded a second time after the server had already decoded
        # it, so a caller asking for one connector was served the active one;
        # a deeply nested body raised RecursionError out of the JSON parser
        # before any engine code ran; a missing required field was echoed back
        # as the string "None"; and a refused value was quoted back in full,
        # so the response length was set by the request.
        import nc25_universal_adapter as wire

        fixture = self.fixture()
        engine, intent, _grant = fixture.engine()
        app = wire.UniversalConnectionHttpAdapter(engine)

        def call(method, path, body=None, scope=None, idem=None, raw_text=None):
            if raw_text is not None:
                raw = raw_text.encode("utf-8")
            else:
                raw = json.dumps(body).encode("utf-8") if body is not None else b""
            environ = {
                "REQUEST_METHOD": method,
                "PATH_INFO": path,
                "CONTENT_LENGTH": str(len(raw)),
                "wsgi.input": io.BytesIO(raw),
            }
            if scope is not None:
                environ["HTTP_X_WORKLOAD_SCOPE"] = scope
            if idem is not None:
                environ["HTTP_IDEMPOTENCY_KEY"] = idem
            captured: dict = {}

            def start_response(status, _headers):
                captured["status"] = status

            payload = b"".join(app(environ, start_response))
            parsed = json.loads(payload) if payload else None
            return int(captured["status"].split()[0]), (parsed or {})

        status, decision = call(
            "POST",
            "/v1/operator/intents:evaluate",
            {"intent": intent, "evidence_bundle": fixture.evidence},
            ROLE_OPERATOR,
            idem=intent["idempotency_key"],
        )
        self.assertEqual(status, 200, decision)
        permit_hash = decision["permit_hash"]
        request_hash = decision["request_hash"]

        routes = (
            ("POST", "/v1/declarations:activate", ROLE_GOVERNANCE),
            ("POST", "/v1/authority-grants", ROLE_GOVERNANCE),
            ("POST", "/v1/authority-revocations", ROLE_GOVERNANCE),
            ("POST", "/v1/operator/intents:evaluate", ROLE_OPERATOR),
            ("POST", f"/v1/executor/permits/{permit_hash}:consume", ROLE_EXECUTOR),
            ("GET", f"/v1/architect/permits/{permit_hash}", ROLE_ARCHITECT),
            ("GET", f"/v1/architect/decisions/{request_hash}", ROLE_ARCHITECT),
            ("GET", "/v1/architect/ledger/head", ROLE_ARCHITECT),
            ("GET", "/v1/registry/connectors/synthetic-bank-connector", ROLE_ARCHITECT),
        )

        # The alias rows must cover the three PARAMETRIC routes as well as the
        # six fixed ones: the anchor alone closes the fixed six, while on a
        # route ending in a capture the class [^/]+ swallows the newline and
        # the anchor still matches. A sweep that stopped at /ledger/head would
        # be green with the second guard removed.
        events_before = engine.ledger.head()["event_count"]
        # Every control character, not only the newline: DEL and C1 as well
        # (U+0085 is a line break to str.splitlines).
        spellings = (
            ("trailing newline", "\n"),
            ("trailing DEL", "\x7f"),
            ("trailing C1 next line", "\x85"),
            ("trailing C1 U+009F", "\x9f"),
        )
        for method, path, scope in routes:
            for spelling, suffix in spellings:
                with self.subTest(route=path, spelling=spelling):
                    status, body = call(method, path + suffix, {}, scope)
                    self.assertEqual(status, 404, f"{path} answered under an alias ({spelling})")
                    self.assertEqual(body.get("code"), "NOT_FOUND", f"{path} answered under an alias ({spelling})")
        # The guard refuses control characters only: a printable non-ASCII
        # selector reaches the handler and is answered as an unknown connector.
        status, body = call("GET", "/v1/registry/connectors/caf\xe9-connector", {}, ROLE_ARCHITECT)
        self.assertNotEqual(body.get("code"), "NOT_FOUND", "a printable non-ASCII path was refused as a control character")
        self.assertEqual(
            engine.ledger.head()["event_count"],
            events_before,
            "an aliased path reached the signed chain",
        )
        for method, path, scope in routes:
            with self.subTest(route=path, spelling="exact"):
                status, _body = call(method, path, {}, scope)
                self.assertNotEqual(
                    status, 404, f"{path} stopped resolving under its own name"
                )
        # The execution read is a fourth parametric route. Its own answer for a
        # permit without a recorded execution is a 404 as well, so resolution
        # under its own name shows as the engine's code, not the guard's NOT_FOUND.
        execution_path = f"/v1/architect/executions/{permit_hash}"
        for spelling, suffix in spellings:
            with self.subTest(route=execution_path, spelling=spelling):
                status, body = call("GET", execution_path + suffix, {}, ROLE_ARCHITECT)
                self.assertEqual((status, body.get("code")), (404, "NOT_FOUND"),
                                 f"{execution_path} answered under an alias ({spelling})")
        with self.subTest(route=execution_path, spelling="exact"):
            status, body = call("GET", execution_path, {}, ROLE_ARCHITECT)
            self.assertEqual((status, body.get("code")), (404, "EXECUTION_UNKNOWN"),
                             f"{execution_path} stopped resolving under its own name")

        with self.subTest(guard="registry selector is not decoded twice"):
            status, body = call(
                "GET",
                "/v1/registry/connectors/%73ynthetic-bank-connector",
                None,
                ROLE_ARCHITECT,
            )
            self.assertNotEqual(status, 200, body)
            self.assertEqual(body.get("code"), "REGISTRY_CONNECTOR_ID")
        with self.subTest(guard="permit selector is not decoded twice"):
            # The selector is the real hash with its FIRST character written
            # percent-encoded, so a second decode reproduces the hash exactly
            # and answers 200. Encoding a character and then dropping another
            # one builds a 63-character selector, which the shape check refuses
            # on its own - the row would pass with the double decode restored
            # and certify nothing, measured.
            encoded_first = f"%{ord(permit_hash[0]):02X}"
            status, body = call(
                "GET",
                f"/v1/architect/permits/{encoded_first}{permit_hash[1:]}",
                None,
                ROLE_ARCHITECT,
            )
            self.assertNotEqual(status, 200, body)
            self.assertEqual(body.get("code"), "PERMIT_HASH")
        with self.subTest(guard="the exact selector still resolves"):
            status, _body = call(
                "GET",
                "/v1/registry/connectors/synthetic-bank-connector",
                None,
                ROLE_ARCHITECT,
            )
            self.assertEqual(status, 200)

        # Both sides of the depth bound, and the bound is the engine's own:
        # the scan counts the enclosing object, so 63 brackets inside it is
        # depth 64 and passes, while 64 brackets is depth 65 and does not.
        with self.subTest(guard="nesting at the bound is parsed"):
            status, body = call(
                "POST", "/v1/authority-grants", None, ROLE_GOVERNANCE,
                raw_text='{"nested": ' + "[" * 63 + "]" * 63 + "}",
            )
            self.assertNotEqual(body.get("code"), "BODY_NESTING")
        with self.subTest(guard="nesting past the bound is refused"):
            status, body = call(
                "POST", "/v1/authority-grants", None, ROLE_GOVERNANCE,
                raw_text='{"nested": ' + "[" * 64 + "]" * 64 + "}",
            )
            self.assertEqual(status, 400)
            self.assertEqual(body.get("code"), "BODY_NESTING")
        with self.subTest(guard="nesting deep enough to break the parser"):
            status, body = call(
                "POST", "/v1/authority-grants", None, ROLE_GOVERNANCE,
                raw_text='{"nested": ' + "[" * 50000 + "]" * 50000 + "}",
            )
            self.assertEqual(status, 400)
            self.assertEqual(body.get("code"), "BODY_NESTING")

        with self.subTest(guard="a missing actor is a body defect"):
            status, body = call(
                "POST",
                "/v1/declarations:activate",
                {
                    "profile": engine.profile,
                    "declaration": engine.declaration,
                    "approval_evidence_ref": "evidence://synthetic/activation",
                },
                ROLE_GOVERNANCE,
            )
            self.assertEqual(status, 400)
            self.assertEqual(body.get("code"), "BODY_SCHEMA")
            self.assertEqual(body.get("message"), "$.activated_by: required")
            self.assertNotEqual(
                body.get("message"), "None", "the caller was shown a Python repr"
            )

        with self.subTest(guard="a refused timestamp is not echoed in full"):
            oversized = copy.deepcopy(intent)
            oversized["received_at"] = "x" * 5000
            status, body = call(
                "POST",
                "/v1/operator/intents:evaluate",
                {"intent": oversized, "evidence_bundle": fixture.evidence},
                ROLE_OPERATOR,
                idem=oversized["idempotency_key"],
            )
            self.assertEqual(body.get("code"), "BODY_SCHEMA")
            self.assertEqual(body.get("message"), "$.intent.received_at: format")
            self.assertLessEqual(len(body.get("message", "")), 131)

        with self.subTest(guard="a wrapper's unknown keys are not echoed in full"):
            status, body = call(
                "POST",
                "/v1/operator/intents:evaluate",
                {"intent": intent, "evidence_bundle": fixture.evidence,
                 **{f"k{index}": 1 for index in range(400)}},
                ROLE_OPERATOR,
                idem=intent["idempotency_key"],
            )
            self.assertEqual(body.get("code"), "BODY_SCHEMA")
            self.assertEqual(body.get("message"), "$.k0: additionalProperties")
            self.assertLessEqual(len(body.get("message", "")), 131)

        with self.subTest(guard="schema unknown keys are bounded at the wire boundary"):
            payload = {**_grant, **{f"k{index}": 1 for index in range(400)}}
            status, body = call("POST", "/v1/authority-grants", payload, ROLE_GOVERNANCE)
            self.assertEqual(status, 400)
            self.assertEqual(body.get("code"), "BODY_SCHEMA")
            self.assertEqual(body.get("message"), "$.k0: additionalProperties")
            self.assertLessEqual(len(body.get("message", "")), 131)
        with self.subTest(guard="short schema field paths are preserved"):
            status, body = call("POST", "/v1/authority-grants", {**_grant, "extra": 1}, ROLE_GOVERNANCE)
            self.assertEqual(body.get("code"), "BODY_SCHEMA")
            self.assertEqual(body.get("message"), "$.extra: additionalProperties")
        with self.subTest(guard="a schema field path cannot set the response length"):
            payload = {**_grant, "k" * 5000: 1}
            status, body = call("POST", "/v1/authority-grants", payload, ROLE_GOVERNANCE)
            self.assertEqual(status, 400)
            self.assertEqual(body.get("code"), "BODY_SCHEMA")
            self.assertLessEqual(len(body.get("message", "")), 131)
        with self.subTest(guard="short engine explanations for schema-valid bodies are preserved"):
            payload = {**_grant, "connector_id": "synthetic-other"}
            status, body = call("POST", "/v1/authority-grants", payload, ROLE_GOVERNANCE)
            self.assertEqual(status, 400)
            self.assertEqual(body.get("code"), "AUTHORITY_CONNECTOR_MISMATCH")
            self.assertEqual(body.get("message"), "AUTHORITY_CONNECTOR_MISMATCH")

        with self.subTest(guard="a refused value is not echoed in full"):
            oversized = copy.deepcopy(intent)
            oversized["connector_id"] = "x" * 5000
            status, body = call(
                "POST",
                "/v1/operator/intents:evaluate",
                {"intent": oversized, "evidence_bundle": fixture.evidence},
                ROLE_OPERATOR,
                idem=oversized["idempotency_key"],
            )
            self.assertEqual(status, 400)
            self.assertLessEqual(
                len(body.get("message", "")),
                131,
                "the response length was set by the request",
            )

    def test_no_hostile_value_leaves_the_refusal_vocabulary(self) -> None:
        # One class: a value the caller or a tampered store controls reaches
        # a Python exception the refusal vocabulary does not contain, and the
        # wire answers it as the unclassified 503 INTERNAL_FAILURE while the
        # engine raises it raw. Its known members were an integer literal past
        # the parser's digit limit (ValueError past the decode-error catch),
        # non-ASCII text or bytes in a persisted state column
        # (UnicodeEncodeError, AttributeError and TypeError before the hash and
        # MAC comparisons), and a non-text stored event hash (TypeError out of
        # verify(), which answers False for a hash that does not match).
        #
        # The known members are pinned to the codes the contract names for
        # them. The sweep then asks the class question of every place a value
        # enters - every leaf and object of every body route, a hostile key in
        # every object, the Idempotency-Key header, every captured path
        # segment, every column of the persisted state row, every field of a
        # stored event and of its signature envelope - without naming codes:
        # whatever comes back must be a declared answer. The classification is
        # by exception type and by the wire's own unclassified-fault code, so a
        # member of a form this list has not seen fails here the day it
        # appears.
        #
        # The pinned integer row assumes the interpreter's digit limit is on,
        # as it is by default. With PYTHONINTMAXSTRDIGITS=0 no integer is past
        # a limit, the row reddens, and the red names that configuration.
        import nc25_universal_adapter as wire

        base_fixture = self.fixture()
        digit_limit = sys.get_int_max_str_digits() or 4300
        over_limit = "9" * (digit_limit + 1)
        hostile_tokens = {
            "integer past the digit limit": over_limit,
            "negative integer past the digit limit": "-" + over_limit,
            "float overflowing to infinity": "1e999",
            "NaN token": "NaN",
            "lone surrogate": '"\\ud800"',
            "non-ASCII text": '"\\u00e9"',
            "NUL character": '"\\u0000"',
            "long text": '"' + "a" * 5000 + '"',
            "fractional number": "1.5",
            "empty object": "{}",
            "empty array": "[]",
            "null": "null",
            "boolean": "true",
            "nested arrays inside the depth bound": "[" * 40 + "]" * 40,
        }
        hostile_keys = {"lone surrogate key": '"\\ud800"', "non-ASCII key": '"\\u00e9"'}
        sentinel = "__hostile_value_placeholder__"

        def bound_objects():
            return bind_fixture(
                base_fixture.profile, base_fixture.declaration,
                base_fixture.grant, base_fixture.intent,
            )

        def fresh_app(level: int):
            profile, declaration, grant, intent = bound_objects()
            engine = UniversalConnectionLedger(
                profile, declaration,
                signing_key=b"synthetic-reference-signing-key",
                clock=copy.deepcopy(base_fixture.clock),
                runtime_mode="demonstration")
            permit_hash = None
            if level >= 1:
                engine.activate(
                    base_fixture.fx.approval_owner,
                    "evidence://synthetic/declaration-activation",
                    actor_scope=ROLE_GOVERNANCE,
                )
            if level >= 2:
                engine.issue_grant(copy.deepcopy(grant), actor_scope=ROLE_GOVERNANCE)
            if level >= 3:
                permit_hash = engine.evaluate_intent(
                    copy.deepcopy(intent), copy.deepcopy(base_fixture.evidence),
                    actor_scope=ROLE_OPERATOR,
                )["permit_hash"]
            return wire.UniversalConnectionHttpAdapter(engine), permit_hash

        def call(app, method, path, raw=b"", scope=None, idem=None):
            environ = {
                "REQUEST_METHOD": method,
                "PATH_INFO": path,
                "CONTENT_LENGTH": str(len(raw)),
                "wsgi.input": io.BytesIO(raw),
            }
            if scope is not None:
                environ["HTTP_X_WORKLOAD_SCOPE"] = scope
            if idem is not None:
                environ["HTTP_IDEMPOTENCY_KEY"] = idem
            captured: dict = {}

            def start_response(status, _headers):
                captured["status"] = status

            payload = b"".join(app(environ, start_response))
            return int(captured["status"].split()[0]), (json.loads(payload) if payload else {})

        _profile, _declaration, grant, intent = bound_objects()
        probe_app, _ = fresh_app(0)
        body_routes = (
            ("activate", 0, "/v1/declarations:activate", ROLE_GOVERNANCE, None, {
                "profile": copy.deepcopy(probe_app._engine.profile),
                "declaration": copy.deepcopy(probe_app._engine.declaration),
                "activated_by": base_fixture.fx.approval_owner,
                "approval_evidence_ref": "evidence://synthetic/declaration-activation",
            }),
            ("grant", 1, "/v1/authority-grants", ROLE_GOVERNANCE, None, copy.deepcopy(grant)),
            ("revoke", 2, "/v1/authority-revocations", ROLE_GOVERNANCE, None, {
                "message_type": "authority_revocation",
                "grant_id": grant["grant_id"],
                "declaration_hash": probe_app._engine.declaration_hash,
                "revoked_at": "2026-08-01T10:00:00Z",
                "revoked_by": grant["issued_by"],
                "reason_code": "SYNTHETIC_REVOCATION",
                "evidence_ref": "evidence://synthetic/revocation/hostile-sweep",
            }),
            ("evaluate", 2, "/v1/operator/intents:evaluate", ROLE_OPERATOR,
             intent["idempotency_key"],
             {"intent": copy.deepcopy(intent), "evidence_bundle": copy.deepcopy(base_fixture.evidence)}),
            ("consume", 3, None, ROLE_EXECUTOR, None, {
                "message_type": "execution_request",
                "permit_hash": None,
                "connector_id": intent["connector_id"],
                "binding": intent["binding"],
                "state_anchor_hash": intent["state_anchor_hash"],
                "outcome": "COMMITTED",
                "downstream_receipt_hash": "9" * 64,
                "committed_at": "2026-08-01T10:00:00Z",
            }),
        )

        def locations(value, prefix=()):
            yield prefix
            if isinstance(value, dict):
                for key, child in value.items():
                    yield from locations(child, prefix + (key,))
            elif isinstance(value, list):
                for index, child in enumerate(value):
                    yield from locations(child, prefix + (index,))

        def node(value, location):
            for step in location:
                value = value[step]
            return value

        def send(route, place):
            name, level, path, scope, idem, body = route
            app, permit_hash = fresh_app(level)
            document = copy.deepcopy(body)
            if name == "consume":
                document["permit_hash"] = permit_hash
            raw = place(document)
            status, answer = call(
                app, "POST", path or f"/v1/executor/permits/{permit_hash}:consume",
                raw, scope, idem,
            )
            return status, answer

        # A known member, pinned: the over-limit integer is a body defect on
        # every body route, not a fault.
        for route in body_routes:
            with self.subTest(member="integer past the digit limit", route=route[0]):
                status, answer = send(
                    route,
                    lambda document: json.dumps(
                        dict(document, hostile=sentinel)
                    ).replace(json.dumps(sentinel), over_limit).encode("utf-8"),
                )
                self.assertEqual((status, answer.get("code")), (400, "BODY_JSON"))

        escapes: list[str] = []
        cases = 0
        reached: set[str] = set()
        for route in body_routes:
            for location in [place for place in locations(route[5]) if place]:
                for label, token in hostile_tokens.items():
                    def place_value(document, location=location, token=token):
                        node(document, location[:-1])[location[-1]] = sentinel
                        return json.dumps(document).replace(
                            json.dumps(sentinel), token
                        ).encode("utf-8")
                    status, answer = send(route, place_value)
                    cases += 1
                    reached.add(route[0])
                    if (status, answer.get("code")) == (503, "INTERNAL_FAILURE"):
                        escapes.append(f"{route[0]} /{'/'.join(map(str, location))} <- {label}")
            for location in locations(route[5]):
                if not isinstance(node(route[5], location), dict):
                    continue
                for label, token in hostile_keys.items():
                    def place_key(document, location=location, token=token):
                        node(document, location)[sentinel] = 1
                        return json.dumps(document).replace(
                            json.dumps(sentinel), token
                        ).encode("utf-8")
                    status, answer = send(route, place_key)
                    cases += 1
                    if (status, answer.get("code")) == (503, "INTERNAL_FAILURE"):
                        escapes.append(f"{route[0]} /{'/'.join(map(str, location))} <- {label}")

        hostile_segments = {
            "non-ASCII": "é" * 64,
            "high Latin-1": "\xff" * 64,
            "long": "A" * 100000,
            "percent-encoded NUL": "%00" * 10,
            "dots": "..",
            "spaces": " " * 64,
        }
        for label, segment in hostile_segments.items():
            for method, template, scope in (
                ("GET", "/v1/architect/permits/{}", ROLE_ARCHITECT),
                ("GET", "/v1/architect/executions/{}", ROLE_ARCHITECT),
                ("GET", "/v1/architect/decisions/{}", ROLE_ARCHITECT),
                ("GET", "/v1/registry/connectors/{}", ROLE_ARCHITECT),
                ("POST", "/v1/executor/permits/{}:consume", ROLE_EXECUTOR),
            ):
                app, permit_hash = fresh_app(3)
                raw = json.dumps(
                    {"message_type": "execution_request", "permit_hash": permit_hash}
                ).encode("utf-8") if method == "POST" else b""
                status, answer = call(app, method, template.format(segment), raw, scope)
                cases += 1
                if (status, answer.get("code")) == (503, "INTERNAL_FAILURE"):
                    escapes.append(f"path {template} <- {label}")
            app, _ = fresh_app(2)
            raw = json.dumps(
                {"intent": intent, "evidence_bundle": base_fixture.evidence}
            ).encode("utf-8")
            status, answer = call(
                app, "POST", "/v1/operator/intents:evaluate", raw, ROLE_OPERATOR, segment
            )
            cases += 1
            if (status, answer.get("code")) == (503, "INTERNAL_FAILURE"):
                escapes.append(f"Idempotency-Key header <- {label}")

        # Persisted state row, pinned: the three columns the reader hashes and
        # MACs, with the two value forms the writer never produces. The pinned
        # codes are the ones the store already names for a hash or MAC that
        # does not match.
        with tempfile.TemporaryDirectory() as temporary:
            for column, code in (
                ("state_json", "STATE_HASH_FAILURE"),
                ("state_hash", "STATE_HASH_FAILURE"),
                ("state_mac", "STATE_MAC_FAILURE"),
            ):
                # "invalid utf-8 text" is stored through a CAST, because a bytes parameter
                # binds as a BLOB: only the CAST produces a TEXT column the driver cannot
                # decode, which is the form that fails inside the driver at the fetch -
                # outside the vocabulary altogether - unless the store decodes text itself.
                for form in ("non-ASCII text", "bytes", "invalid utf-8 text"):
                    path = Path(temporary) / f"{column}-{form.replace(' ', '-')}.sqlite"
                    stored, stored_declaration, _grant, stored_intent = bound_objects()
                    engine = UniversalConnectionLedger(
                        stored, stored_declaration,
                        signing_key=b"synthetic-reference-signing-key",
                        clock=copy.deepcopy(base_fixture.clock),
                        state_path=path,
                        runtime_mode="demonstration")
                    engine.activate(
                        base_fixture.fx.approval_owner,
                        "evidence://synthetic/declaration-activation",
                        actor_scope=ROLE_GOVERNANCE,
                    )
                    with closing(sqlite3.connect(path)) as connection:
                        original = connection.execute(
                            f"SELECT {column} FROM ledger_state"
                        ).fetchone()[0]
                        if form == "invalid utf-8 text":
                            # CAST, not a bytes parameter: a parameter binds as a BLOB and
                            # the type guard sees it. Only a TEXT column carrying bytes
                            # that are not UTF-8 reaches the decoding the driver does.
                            connection.execute(
                                f"UPDATE ledger_state SET {column} = CAST(? AS TEXT)",
                                (b"\xff\xfe" + original.encode("ascii"),),
                            )
                            connection.commit()
                        else:
                            if form == "bytes":
                                value = original.encode("ascii")
                            elif column == "state_json":
                                value = original.replace('"ACTIVE"', '"ACTIVé"', 1)
                            else:
                                value = "é" + original[1:]
                            self.assertNotEqual(value, original)
                            connection.execute(f"UPDATE ledger_state SET {column} = ?", (value,))
                            connection.commit()
                    reads = (
                        ("ledger head", lambda engine=engine: engine.ledger_head(ROLE_ARCHITECT)),
                        ("evaluate", lambda engine=engine, stored_intent=stored_intent: engine.evaluate_intent(
                            copy.deepcopy(stored_intent), copy.deepcopy(base_fixture.evidence),
                            actor_scope=ROLE_OPERATOR,
                        )),
                    )
                    for surface, read in reads:
                        with self.subTest(member=f"{form} in {column}", surface=surface):
                            with self.assertRaisesRegex(IntegrityViolation, rf"^{code}(:|$)"):
                                read()

            # The sweep: every column of the row and every stored form, in a
            # table carrying the store's column names without their types, so
            # each form is kept as written (the store accepts a table it did
            # not create). Opening the store and reading it must refuse or
            # answer.
            pristine_path = Path(temporary) / "pristine.sqlite"
            stored, stored_declaration, _stored_grant, stored_intent = bound_objects()
            UniversalConnectionLedger(
                stored, stored_declaration,
                signing_key=b"synthetic-reference-signing-key",
                clock=copy.deepcopy(base_fixture.clock),
                state_path=pristine_path,
            runtime_mode="demonstration").activate(
                base_fixture.fx.approval_owner,
                "evidence://synthetic/declaration-activation",
                actor_scope=ROLE_GOVERNANCE,
            )
            with closing(sqlite3.connect(pristine_path)) as connection:
                connection.row_factory = sqlite3.Row
                pristine = dict(connection.execute("SELECT * FROM ledger_state").fetchone())
            state_columns = list(pristine)
            self.assertGreaterEqual(len(state_columns), 5, "the sweep saw fewer columns than the store writes")
            stored_forms = {
                "non-ASCII text": "é" * 64,
                "bytes": b"\x00" * 8,
                "integer": 7,
                "null": None,
                "empty text": "",
            }
            state_refusals: set[str] = set()
            for column in state_columns:
                # `declaration_hash` is the KEY this store reads by, and a hostile value
                # in it moves the row out of the reader's reach: the load finds no row for
                # the declaration it was constructed with, so the sweep would record
                # "nothing escaped" about a row nothing read. Measured one module over, on
                # the outbox, whose key is the same question: the honest key answers None
                # while the untouched row answers with a record. The case below the loop
                # asks what happens to such a row instead.
                if column == "declaration_hash":
                    continue
                for label, value in stored_forms.items():
                    path = Path(temporary) / f"sweep-{column}-{cases}.sqlite"
                    row = dict(pristine, **{column: value})
                    with closing(sqlite3.connect(path)) as connection:
                        connection.execute(
                            "CREATE TABLE ledger_state ("
                            + ", ".join(state_columns)
                            + ", PRIMARY KEY (declaration_hash))"
                        )
                        connection.execute(
                            "INSERT INTO ledger_state ("
                            + ", ".join(state_columns)
                            + ") VALUES ("
                            + ", ".join("?" for _ in state_columns)
                            + ")",
                            [row[name] for name in state_columns],
                        )
                        connection.commit()
                    for surface in ("ledger head", "evaluate"):
                        cases += 1
                        try:
                            reader = UniversalConnectionLedger(
                                stored, stored_declaration,
                                signing_key=b"synthetic-reference-signing-key",
                                clock=copy.deepcopy(base_fixture.clock),
                                state_path=path,
                                runtime_mode="demonstration")
                            if surface == "ledger head":
                                reader.ledger_head(ROLE_ARCHITECT)
                            else:
                                reader.evaluate_intent(
                                    copy.deepcopy(stored_intent),
                                    copy.deepcopy(base_fixture.evidence),
                                    actor_scope=ROLE_OPERATOR,
                                )
                        except ContractViolation as refusal:
                            state_refusals.add(refusal.code)
                            continue
                        except Exception as exc:  # noqa: BLE001 - the class under test
                            escapes.append(
                                f"state row {column} <- {label} ({surface}): {type(exc).__name__}"
                            )

            # The question the key column is left out of the loop for. A stored row whose
            # `declaration_hash` is not this declaration's is not this store's row for this
            # declaration: the load finds nothing and says so by name, which is the whole
            # of what can be said about it. The control is the untouched row on the same
            # construction, so "refused" cannot pass for "the reader cannot read anything".
            keyless = Path(temporary) / "hostile-key.sqlite"
            hostile = dict(pristine, declaration_hash="not-this-declaration")
            with closing(sqlite3.connect(keyless)) as connection:
                connection.execute(
                    "CREATE TABLE ledger_state (" + ", ".join(state_columns)
                    + ", PRIMARY KEY (declaration_hash))")
                connection.execute(
                    "INSERT INTO ledger_state (" + ", ".join(state_columns) + ") VALUES ("
                    + ", ".join("?" for _ in state_columns) + ")",
                    [hostile[name] for name in state_columns])
                connection.commit()
            empty = Path(temporary) / "no-row.sqlite"
            with closing(sqlite3.connect(empty)) as connection:
                connection.execute(
                    "CREATE TABLE ledger_state (" + ", ".join(state_columns)
                    + ", PRIMARY KEY (declaration_hash))")
                connection.commit()
            with self.subTest(member="a stored row whose key is another declaration's"):
                cases += 1

                def head(path):
                    return UniversalConnectionLedger(
                        stored, stored_declaration,
                        signing_key=b"synthetic-reference-signing-key",
                        clock=copy.deepcopy(base_fixture.clock),
                        state_path=path,
                    runtime_mode="demonstration").ledger_head(ROLE_ARCHITECT)

                # Measured rather than assumed: the reader does NOT refuse such a row, and
                # it should not - a table holding another declaration's state holds no
                # state for this one. What the case says is that the two are the SAME
                # answer, so a foreign row cannot become this declaration's head by
                # sitting in the same table.
                self.assertEqual(head(keyless), head(empty))

            # Control, two halves, each with its own claim - stated separately because the
            # first does not do what only the second does. A store
            # raising IntegrityViolation unconditionally would satisfy "some refusal was
            # seen", since IntegrityViolation IS a ContractViolation; what it cannot do is
            # answer two different hostile inputs with two different codes, or read an
            # unmodified row. So: the sweep must have drawn MORE THAN ONE code, and the
            # untouched row must be READ on both surfaces, through the same construction.
            #
            # The first half names its two codes rather than counting to two. Measured, the
            # sweep draws four - DECLARATION_NOT_ACTIVE, STATE_HASH_FAILURE,
            # STATE_MAC_FAILURE, STATE_PROFILE_MISMATCH - so "more than one" was carried by
            # the two that are NOT the hash and the MAC, and both of those guards could die
            # with the count still satisfied. Naming them binds the control to the guards
            # the sweep exists to exercise; the set is a subset test, not equality, because
            # which other codes a hostile value reaches is not this control's claim.
            #
            # SHADOWED, and disclosed rather than dressed up. Measured on two breaks: kill
            # the MAC comparison and six pinned `state_mac` rows redden before this line;
            # drop a column from the swept set and the column-count guard above reddens
            # first instead. No realistic break reaches this assertion first. It is kept
            # because its claim is not any row's: a row says "this input refuses with this
            # code", while this says the SWEEP - every stored column against every hostile
            # form on both surfaces, which its own loops bound at len(state_columns) x
            # len(stored_forms) x 2 - actually arrived at both guards. The bound is written
            # as those loops rather than as a figure: `state_columns` is READ from the
            # stored row and asserted `>= 5`, an inequality on purpose, so any figure here
            # holds only while that table has exactly the columns it has today, and stays
            # in the sentence, unchanged, the day a column is added - with the assertion
            # still green. The bound is a product of a runtime read, and that is all a
            # comment can truthfully say about it.
            # A sweep whose construction went wrong could
            # leave every pinned row green and measure nothing, and that is the only thing
            # here that would say so.
            self.assertLessEqual(
                {"STATE_HASH_FAILURE", "STATE_MAC_FAILURE"}, state_refusals,
                "the state sweep did not exercise both stored-state guards: %s" % sorted(state_refusals),
            )
            # Built by the SAME statements as the hostile rows, with the pristine values,
            # not copied from the store's own file: a control made another way vouches for
            # another construction. Misspell a name in the CREATE above and every hostile
            # read refuses on columns while a copy-built control still reads - green, with
            # the sweep measuring nothing. This one reddens with them.
            control_path = Path(temporary) / "state-control.sqlite"
            with closing(sqlite3.connect(control_path)) as connection:
                connection.execute(
                    "CREATE TABLE ledger_state ("
                    + ", ".join(state_columns)
                    + ", PRIMARY KEY (declaration_hash))"
                )
                connection.execute(
                    "INSERT INTO ledger_state ("
                    + ", ".join(state_columns)
                    + ") VALUES ("
                    + ", ".join("?" for _ in state_columns)
                    + ")",
                    [pristine[name] for name in state_columns],
                )
                connection.commit()
            control = UniversalConnectionLedger(
                stored, stored_declaration,
                signing_key=b"synthetic-reference-signing-key",
                clock=copy.deepcopy(base_fixture.clock),
                state_path=control_path,
                runtime_mode="demonstration")
            self.assertIn("head_hash", control.ledger_head(ROLE_ARCHITECT))
            control.evaluate_intent(
                copy.deepcopy(stored_intent),
                copy.deepcopy(base_fixture.evidence),
                actor_scope=ROLE_OPERATOR,
            )

            # The table itself, pinned: a table the store did not create may lack a column
            # the store reads. Each is dropped in turn. Construction is what refuses now -
            # the store takes one checked connection as it opens - so the public read kept
            # below is never reached; it stays in the case to say that no public path sees
            # such a table either.
            for missing in state_columns:
                kept = [name for name in state_columns if name != missing]
                path = Path(temporary) / f"without-{missing}.sqlite"
                primary = ", PRIMARY KEY (declaration_hash)" if "declaration_hash" in kept else ""
                with closing(sqlite3.connect(path)) as connection:
                    connection.execute("CREATE TABLE ledger_state (" + ", ".join(kept) + primary + ")")
                    connection.execute(
                        "INSERT INTO ledger_state (" + ", ".join(kept) + ") VALUES ("
                        + ", ".join("?" for _ in kept) + ")",
                        [pristine[name] for name in kept],
                    )
                    connection.commit()
                with self.subTest(member=f"state table without {missing}"):
                    cases += 1
                    with self.assertRaisesRegex(IntegrityViolation, r"^STATE_COLUMNS(:|$)"):
                        UniversalConnectionLedger(
                            stored, stored_declaration,
                            signing_key=b"synthetic-reference-signing-key",
                            clock=copy.deepcopy(base_fixture.clock),
                            state_path=path,
                        runtime_mode="demonstration").ledger_head(ROLE_ARCHITECT)

            # The five columns and no KEY, which the names alone do not ask for. A create
            # does nothing when a table of the name is already there and retrofits no
            # constraint, so such a table passes the column names, and without the key
            # check it would be written into - and this store's key is the table itself,
            # being WITHOUT ROWID. Measured on the outbox, the same question one module
            # over: without its key two rows sharing the identifiers live in the table and
            # the reader answers with whichever comes first.
            keyless = Path(temporary) / "without-key.sqlite"
            with closing(sqlite3.connect(keyless)) as connection:
                connection.execute(
                    "CREATE TABLE ledger_state (" + ", ".join(state_columns) + ")")
                connection.commit()
            with self.subTest(member="state table without its primary key"):
                cases += 1
                with self.assertRaisesRegex(
                        IntegrityViolation, r"^STATE_COLUMNS: primary key absent$"):
                    UniversalConnectionLedger(
                        stored, stored_declaration,
                        signing_key=b"synthetic-reference-signing-key",
                        clock=copy.deepcopy(base_fixture.clock),
                        state_path=keyless,
                    runtime_mode="demonstration").ledger_head(ROLE_ARCHITECT)

            # The table gone entirely, which is a third fact under the same code. The store
            # opens a connection per operation - `read` and `begin_immediate` both do - so a
            # database deleted between calls is recreated empty by the driver and its table
            # is simply not there. `PRAGMA table_xinfo` answers that with no rows, which a
            # reader of the column list alone takes for every declared column missing: a
            # detail describing a malformed table where there is none.
            vanishing_path = Path(temporary) / "vanishing.sqlite"
            shutil.copyfile(pristine_path, vanishing_path)
            vanished_reader = UniversalConnectionLedger(
                stored, stored_declaration,
                signing_key=b"synthetic-reference-signing-key",
                clock=copy.deepcopy(base_fixture.clock),
                state_path=vanishing_path,
                runtime_mode="demonstration")
            vanishing_path.unlink()
            with self.subTest(member="state database lost its table"):
                cases += 1
                with self.assertRaisesRegex(IntegrityViolation, r"^STATE_COLUMNS: table absent$"):
                    vanished_reader.ledger_head(ROLE_ARCHITECT)

            # The other direction of the same class: a table carrying every column the store
            # names plus one it does not. Nothing is missing, so the one-directional check
            # passed. The outbox's reason does not apply here - that decoder builds its record
            # from `SELECT *`, while this store names its four columns and never returns an
            # undeclared one. What the refusal buys is that a table this store did not create
            # is refused as such, instead of being written into.
            widened_path = Path(temporary) / "with-undeclared-column.sqlite"
            widened = list(state_columns) + ["undeclared_column"]
            with closing(sqlite3.connect(widened_path)) as connection:
                connection.execute(
                    "CREATE TABLE ledger_state (" + ", ".join(widened)
                    + ", PRIMARY KEY (declaration_hash))"
                )
                connection.execute(
                    "INSERT INTO ledger_state (" + ", ".join(widened) + ") VALUES ("
                    + ", ".join("?" for _ in widened) + ")",
                    [pristine[name] for name in state_columns] + ["carried"],
                )
                connection.commit()
            with self.subTest(member="state table with a column the store does not declare"):
                cases += 1
                with self.assertRaisesRegex(IntegrityViolation, r"^STATE_COLUMNS(:|$)"):
                    UniversalConnectionLedger(
                        stored, stored_declaration,
                        signing_key=b"synthetic-reference-signing-key",
                        clock=copy.deepcopy(base_fixture.clock),
                        state_path=widened_path,
                    runtime_mode="demonstration").ledger_head(ROLE_ARCHITECT)

            # The file itself, which is the same class one layer below the table: a stored
            # artefact that is not this store's, refused by name when the store is opened
            # rather than escaping as a driver error. Two forms, because the driver
            # distinguishes them and the refusal must not collapse them into one word.
            #
            # Which statement refuses each is not the one the shape suggests: the foreign
            # bytes raise at `PRAGMA
            # schema_version`, the corrupt schema page at `PRAGMA synchronous=FULL`, both
            # inside the four-statement prologue of `_connect`. Neither reaches the guard
            # on the create, which on this store is shadowed by that prologue and says so
            # where it stands. So what this pair pins is the prologue, and that no public
            # path takes such a file - not the construction guard.
            #
            # The three cases above are about a TABLE the store did not create; these two
            # are about a FILE that is not a database at all, which is why they are here
            # and not covered by them.
            foreign_path = Path(temporary) / "foreign-bytes.sqlite"
            foreign_path.write_bytes(b"this is not a database at all" * 40)
            with self.subTest(member="state path holding foreign bytes"):
                cases += 1
                with self.assertRaisesRegex(
                        IntegrityViolation, r"^STATE_COLUMNS: not a database$"):
                    UniversalConnectionLedger(
                        stored, stored_declaration,
                        signing_key=b"synthetic-reference-signing-key",
                        clock=copy.deepcopy(base_fixture.clock),
                        state_path=foreign_path,
                        runtime_mode="demonstration")

            corrupt_schema_path = Path(temporary) / "corrupt-schema-page.sqlite"
            with closing(sqlite3.connect(corrupt_schema_path)) as connection:
                connection.execute("CREATE TABLE unrelated (a TEXT, b TEXT, c TEXT)")
                connection.execute("INSERT INTO unrelated VALUES ('x', 'y', 'z')")
                connection.commit()
            raw = bytearray(corrupt_schema_path.read_bytes())
            # The first hundred bytes are the header the read checks; everything after it
            # to the end of the first page is the schema. Overwriting only the latter is
            # what makes the header pass and the schema statement fail.
            for offset in range(100, min(len(raw), 512)):
                raw[offset] = 0xFF
            corrupt_schema_path.write_bytes(bytes(raw))
            with self.subTest(member="state path with a valid header over a corrupt schema page"):
                cases += 1
                with self.assertRaisesRegex(
                        IntegrityViolation, r"^STATE_COLUMNS: malformed database$"):
                    UniversalConnectionLedger(
                        stored, stored_declaration,
                        signing_key=b"synthetic-reference-signing-key",
                        clock=copy.deepcopy(base_fixture.clock),
                        state_path=corrupt_schema_path,
                        runtime_mode="demonstration")

            # The control the pair needs: an untouched path still constructs. Without it
            # the two above are satisfied by a guard that refuses every file it is given.
            intact_path = Path(temporary) / "intact-new-state.sqlite"
            with self.subTest(member="an intact state path still constructs"):
                cases += 1
                UniversalConnectionLedger(
                    stored, stored_declaration,
                    signing_key=b"synthetic-reference-signing-key",
                    clock=copy.deepcopy(base_fixture.clock),
                    state_path=intact_path,
                    runtime_mode="demonstration")

            # Past the schema, into the rows. Both statements that read a stored table's
            # SHAPE are guarded - the header read and the column read - and a file can be
            # whole in both and broken where the rows are. Measured: overwriting the
            # SECOND page leaves `PRAGMA schema_version` and `PRAGMA table_xinfo` passing
            # and the row read raising `database disk image is malformed`, which left the
            # ENGINE raw until its row guard existed - this file is where that is pinned,
            # not where it happened.
            rows_path = Path(temporary) / "corrupt-row-page.sqlite"
            with closing(sqlite3.connect(rows_path)) as connection:
                connection.execute(
                    "CREATE TABLE ledger_state ("
                    + ", ".join(state_columns)
                    + ", PRIMARY KEY (declaration_hash))"
                )
                connection.execute(
                    "INSERT INTO ledger_state (" + ", ".join(state_columns) + ") VALUES ("
                    + ", ".join("?" for _ in state_columns) + ")",
                    [pristine[name] for name in state_columns],
                )
                connection.commit()
            raw_pages = bytearray(rows_path.read_bytes())
            page_size = int.from_bytes(raw_pages[16:18], "big") or 65536
            self.assertGreaterEqual(
                len(raw_pages), 2 * page_size,
                "the fixture has no second page, so there is no row page to corrupt")
            for offset in range(page_size + 8, min(len(raw_pages), 2 * page_size)):
                raw_pages[offset] = 0xFF
            rows_path.write_bytes(bytes(raw_pages))
            with closing(sqlite3.connect(rows_path)) as probe:
                probe.execute("PRAGMA schema_version").fetchone()
                probe.execute("PRAGMA table_xinfo(ledger_state)").fetchall()
            with self.subTest(member="state database with a corrupt row page"):
                cases += 1
                with self.assertRaisesRegex(
                        IntegrityViolation, r"^STATE_COLUMNS: malformed database$"):
                    UniversalConnectionLedger(
                        stored, stored_declaration,
                        signing_key=b"synthetic-reference-signing-key",
                        clock=copy.deepcopy(base_fixture.clock),
                        state_path=rows_path,
                    runtime_mode="demonstration").ledger_head(ROLE_ARCHITECT)

            # The other half of the same layer: a table this store did not declare, which
            # the NAME guard admits on purpose - it compares names so the sweep above can
            # build a typeless table and drive every storage class - and which fails the
            # first WRITE. This store writes all five of its columns and upserts on its own
            # key, so it cannot violate its own declaration; a constraint that fires is one
            # the stored table carries. Driven through the store rather than the engine
            # because the engine's write path needs a whole admitted operation, while what
            # is claimed here is the store's guard; the read half is pinned above.
            constrained_path = Path(temporary) / "state-foreign-constraint.sqlite"
            with closing(sqlite3.connect(constrained_path)) as connection:
                connection.execute(
                    "CREATE TABLE ledger_state ("
                    + ", ".join(state_columns)
                    + ", PRIMARY KEY (declaration_hash)"
                    + ", CHECK (length(state_json) < 10))"
                )
                connection.commit()
            with self.subTest(member="state table with a constraint the store did not declare"):
                cases += 1
                store = SQLiteStateStore(constrained_path)
                connection = store.begin_immediate()
                try:
                    with self.assertRaisesRegex(
                            IntegrityViolation,
                            r"^STATE_COLUMNS: constraint not declared by this store$"):
                        store.save(
                            connection,
                            pristine["declaration_hash"],
                            pristine["profile_hash"],
                            b"synthetic-reference-signing-key",
                            {"anything": "longer than ten characters"},
                        )
                finally:
                    connection.close()
            # And its control, on a table the store itself declared: the same write must
            # go through, or the case above is satisfied by a store that cannot write at all.
            with self.subTest(member="the same write on the store's own declaration"):
                cases += 1
                own_path = Path(temporary) / "state-own-declaration.sqlite"
                store = SQLiteStateStore(own_path)
                connection = store.begin_immediate()
                try:
                    store.save(
                        connection,
                        pristine["declaration_hash"],
                        pristine["profile_hash"],
                        b"synthetic-reference-signing-key",
                        {"anything": "longer than ten characters"},
                    )
                    connection.commit()
                finally:
                    connection.close()

        # Stored event fields read by verify(): every field the stored event
        # carries and every field of its signature envelope, taken from the
        # event itself rather than from a list here, with every non-text and
        # non-ASCII form. The three fields verify() compares directly are
        # pinned: it answers False, and a public read turns that into the
        # chain refusal.
        canonical_refusals = 0
        sample_engine, _intent, _grant = base_fixture.engine()
        sample_event = sample_engine.ledger._events[-1]
        event_places = [(field,) for field in sample_event] + [
            ("signature", field) for field in sample_event["signature"]
        ]
        self.assertIn(("event_hash",), event_places)
        pinned: set[str] = set()
        for place in event_places:
            for label, value in (
                ("non-ASCII text", "é" * 64),
                # The loop plants this value in every field of the event and of
                # its signature envelope. Negative for the sake of one of them:
                # the pinned event_index case, where a positive integer could be
                # a legal index and this cannot. Elsewhere it is simply a
                # non-string, which is what those places are being asked about.
                ("integer", -7),
                ("null", None),
                ("bytes", b"x" * 64),
                ("list", []),
                # The third exit verify() names in its docstring - a value that
                # cannot be canonicalised at all - is one none of the forms above can
                # reach. A non-finite number can, wherever the field is one
                # canonical_json walks.
                ("non-finite number", float("nan")),
                # A mapping whose KEY is not text - a second form of that exit, which
                # the verifier's docstring names. `canonical_json` re-raises a
                # ContractViolation untouched, so what leaves is the walk's own
                # JSON_OBJECT_KEY_TYPE rather than CANONICAL_JSON_INVALID; in a
                # field that is not walked it is simply a non-string, like the
                # forms above.
                ("mapping with a non-text key", {1: "x"}),
                # Deeper than the recursion limit: a deep copy of a body field taken
                # before the walk would raise a bare RecursionError ahead of the
                # guard - through verify() and through the public read - while the
                # walk refuses a structure past MAX_NESTING_DEPTH by its own code.
                # The forms above stop at `[]`, which cannot reach that band.
                ("structure past the recursion limit", _nested_list(600)),
            ):
                engine, _intent, _grant = base_fixture.engine()
                node(engine.ledger._events[-1], place[:-1])[place[-1]] = value
                cases += 1
                try:
                    verdict = engine.ledger.verify()
                except ContractViolation as refusal:
                    if refusal.code == "CANONICAL_JSON_INVALID":
                        canonical_refusals += 1
                    continue
                except Exception as exc:  # noqa: BLE001 - the class under test
                    escapes.append(f"verify() {'/'.join(place)} <- {label}: {type(exc).__name__}")
                    continue
                if place in (("event_hash",), ("previous_event_hash",), ("event_index",)):
                    pinned.add(place[0])
                    with self.subTest(member=f"{label} in stored {place[0]}"):
                        self.assertIs(verdict, False)
                        with self.assertRaisesRegex(IntegrityViolation, r"^LEDGER_CHAIN_FAILURE(:|$)"):
                            engine.ledger_head(ROLE_ARCHITECT)

        self.assertEqual(
            pinned, {"event_hash", "previous_event_hash", "event_index"}, "an event-field pin never ran"
        )

        # The three canonicalisation exits verify() names, pinned by NAME. The sweep
        # above drives all three forms and cannot tell them apart - it records what
        # ESCAPES the vocabulary, and each of these is a ContractViolation, so it is
        # green whichever code is raised. The docstring's claim is precisely that they
        # differ, so the claim needs a check that fails when they stop differing.
        for label, value, code in (
            ("non-finite number", float("nan"), "CANONICAL_JSON_INVALID"),
            ("mapping with a non-text key", {1: "x"}, "JSON_OBJECT_KEY_TYPE"),
            ("structure past the limit", _nested_list(600), "NESTING_DEPTH_EXCEEDED"),
        ):
            with self.subTest(member="verify() exit for %s" % label):
                cases += 1
                engine, _intent, _grant = base_fixture.engine()
                engine.ledger._events[-1]["payload"] = value
                with self.assertRaises(ContractViolation) as caught:
                    engine.ledger.verify()
                self.assertEqual(
                    caught.exception.code, code,
                    "%s must leave verify() under %s" % (label, code))
        # A control beside them: an untouched chain still verifies, or the three rows
        # above are satisfied by a verifier that refuses everything.
        with self.subTest(member="an untouched chain still verifies"):
            cases += 1
            engine, _intent, _grant = base_fixture.engine()
            self.assertIs(engine.ledger.verify(), True)

        # A sweep that reached nothing would report no escapes too. Every body
        # route must have been driven through leaves and objects, and the
        # total must be of the order the fixtures give (thousands of places).
        self.assertEqual(
            reached, {route[0] for route in body_routes},
            "the sweep did not reach every body route",
        )
        self.assertGreater(cases, 1000, "the sweep reached fewer places than it names")
        # The docstring of verify() says this sweep catches the canonicalisation refusal
        # beside the integrity one. It said so while no planted form could reach it; the
        # non-finite number was added for that, and this is what keeps the sentence true
        # if the form is ever dropped again.
        self.assertGreater(
            canonical_refusals, 0,
            "no planted value reached CANONICAL_JSON_INVALID - verify()'s third exit is unswept",
        )
        self.assertEqual(escapes, [], f"{len(escapes)} of {cases} values left the vocabulary")

    def test_authority_repeats_are_idempotent_and_expiry_is_refused_at_issue(
        self,
    ) -> None:
        # Repeat semantics on the authority surface, pinned on the engine.
        # A repeated revocation is idempotent: a second AUTHORITY_REVOKED event
        # on every retry would, through the release it triggers, rewrite the
        # reason a permit had already been invalidated for. A grant whose
        # window has already closed is refused at issue, because accepting it
        # would enter the chain as an authority that was never live.
        fixture = self.fixture()

        def revocation(engine, grant, revoked_at="2026-08-01T10:00:01Z"):
            return {
                "message_type": "authority_revocation",
                "grant_id": grant["grant_id"],
                "declaration_hash": engine.declaration_hash,
                "revoked_at": revoked_at,
                "revoked_by": fixture.fx.authority_issuer,
                "reason_code": "SYNTHETIC_REVOCATION",
                "evidence_ref": "evidence://synthetic/revocation/repeat",
            }

        with self.subTest(claim="a repeated revocation records nothing"):
            engine, _intent, grant = fixture.engine()
            engine.revoke_grant(revocation(engine, grant), actor_scope=ROLE_GOVERNANCE)
            after_first = engine.ledger.head()["event_count"]
            engine.revoke_grant(revocation(engine, grant), actor_scope=ROLE_GOVERNANCE)
            self.assertEqual(engine.ledger.head()["event_count"], after_first)
            self.assertIn(grant["grant_id"], engine.revoked_grants)

        with self.subTest(claim="a malformed repeat is still refused"):
            engine, _intent, grant = fixture.engine()
            engine.revoke_grant(revocation(engine, grant), actor_scope=ROLE_GOVERNANCE)
            malformed = revocation(engine, grant)
            malformed["revoked_by"] = "nobody"
            with self.assertRaisesRegex(
                ContractViolation, r"^REVOCATION_ACTOR_UNAUTHORIZED(:|$)"
            ):
                engine.revoke_grant(malformed, actor_scope=ROLE_GOVERNANCE)

        with self.subTest(claim="an expired permit keeps its own reason"):
            engine, intent, grant = fixture.engine()
            result = self.allow_permit(fixture, engine, intent)
            record = engine.permits[result["permit_hash"]]
            # Past the permit's TTL, so the purge invalidates it as expired.
            fixture.clock.advance(seconds=600)
            engine._purge_expired_reservations(engine._now())
            self.assertEqual(record.invalidated_reason, "PERMIT_EXPIRED")
            engine.revoke_grant(
                revocation(engine, grant, "2026-08-01T10:10:00Z"),
                actor_scope=ROLE_GOVERNANCE,
            )
            self.assertEqual(
                record.invalidated_reason,
                "PERMIT_EXPIRED",
                "revocation rewrote the reason of an already-invalidated permit",
            )

        with self.subTest(claim="a live permit is still killed by revocation"):
            engine, intent, grant = fixture.engine()
            result = self.allow_permit(fixture, engine, intent)
            engine.revoke_grant(revocation(engine, grant), actor_scope=ROLE_GOVERNANCE)
            self.assertEqual(
                engine.permits[result["permit_hash"]].invalidated_reason,
                "AUTHORITY_REVOKED",
            )

        with self.subTest(claim="a closed window is refused at issue"):
            engine, _intent, grant = fixture.engine()
            for label, valid_until in (
                ("closed an hour ago", "2026-08-01T09:00:00Z"),
                ("closing exactly now", "2026-08-01T10:00:00Z"),
            ):
                closed = copy.deepcopy(grant)
                closed["grant_id"] = f"synthetic-grant-{label.split()[0]}"
                closed["valid_from"] = "2026-07-01T00:00:00Z"
                closed["valid_until"] = valid_until
                with self.assertRaisesRegex(
                    ContractViolation, r"^AUTHORITY_EXPIRED(:|$)"
                ):
                    engine.issue_grant(closed, actor_scope=ROLE_GOVERNANCE)
            granted = [
                event
                for event in engine.ledger.events_copy()
                if event["event_type"] == "AUTHORITY_GRANTED"
            ]
            self.assertEqual(len(granted), 1, "a dead grant reached the chain")

        with self.subTest(claim="a future window is still issued"):
            engine, _intent, grant = fixture.engine()
            future = copy.deepcopy(grant)
            future["grant_id"] = "synthetic-grant-future"
            future["valid_from"] = "2027-01-01T00:00:00Z"
            future["valid_until"] = "2027-02-01T00:00:00Z"
            self.assertTrue(engine.issue_grant(future, actor_scope=ROLE_GOVERNANCE))

        with self.subTest(claim="an identical re-issue is a replay"):
            engine, _intent, grant = fixture.engine()
            before = engine.ledger.head()["event_count"]
            self.assertEqual(
                engine.issue_grant(copy.deepcopy(grant), actor_scope=ROLE_GOVERNANCE),
                sha256_hex(grant),
            )
            self.assertEqual(engine.ledger.head()["event_count"], before)

        with self.subTest(claim="a re-issue differing only in the case of a declared hash is a replay"):
            engine, _intent, grant = fixture.engine()
            before = engine.ledger.head()["event_count"]
            recased = copy.deepcopy(grant)
            for key in ("profile_hash", "declaration_hash"):
                recased["binding"][key] = recased["binding"][key].lower()
            # The sample must differ from the grant, or this case would only
            # repeat the identical re-issue above.
            self.assertNotEqual(sha256_hex(recased), sha256_hex(grant))
            self.assertEqual(
                engine.issue_grant(recased, actor_scope=ROLE_GOVERNANCE),
                sha256_hex(grant),
            )
            self.assertEqual(engine.ledger.head()["event_count"], before)

        # Each sample violates one public authority condition. Equality to the
        # specific code witnesses the engine refusal, not only its HTTP copy.
        grant_cases = (
            ("AUTHORITY_GRANT_FIELDS", "extra_field", True),
            ("AUTHORITY_MESSAGE_TYPE", "message_type", "not_authority_grant"),
            ("AUTHORITY_IDENTIFIER", "grant_id", []),
            ("AUTHORITY_CONNECTOR_MISMATCH", "connector_id", "synthetic-other"),
            ("AUTHORITY_BINDING_MISMATCH", "binding", {}),
            ("AUTHORITY_ACTIONS", "permitted_action_ids", []),
            ("AUTHORITY_TARGETS", "target_system_ids", []),
            ("AUTHORITY_ACTION_SCOPE", "permitted_action_ids", ["synthetic-other"]),
            ("AUTHORITY_TARGET_SCOPE", "target_system_ids", ["synthetic-other"]),
            ("AUTHORITY_ISSUER_MISMATCH", "issued_by", "synthetic-other"),
            ("AUTHORITY_TIME_ORDER", "valid_from", "2099-01-01T00:00:00Z"),
            ("AUTHORITY_ID_CONFLICT", "approval_evidence_ref", "evidence://synthetic/changed"),
        )
        revoke_cases = (
            ("REVOCATION_FIELDS", "extra_field", True),
            ("REVOCATION_MESSAGE_TYPE", "message_type", "not_authority_revocation"),
            ("REVOCATION_GRANT_ID", "grant_id", []),
            ("REVOCATION_DECLARATION_HASH", "declaration_hash", "not-a-digest"),
            ("REVOCATION_DECLARATION_MISMATCH", "declaration_hash", "F" * 64),
            ("REVOCATION_ACTOR", "revoked_by", []),
            ("REVOCATION_REASON", "reason_code", ""),
        )
        for operation, cases in (("issue", grant_cases), ("revoke", revoke_cases)):
            for code, field, value in cases:
                with self.subTest(authority_refusal=code):
                    engine, _intent, grant = fixture.engine()
                    valid = copy.deepcopy(grant) if operation == "issue" else revocation(engine, grant)
                    malformed = copy.deepcopy(valid)
                    malformed[field] = copy.deepcopy(value)
                    before = (engine.ledger.events_copy(), copy.deepcopy(engine.grants), set(engine.revoked_grants))
                    call = engine.issue_grant if operation == "issue" else engine.revoke_grant
                    with self.assertRaises(ContractViolation) as refused:
                        call(malformed, actor_scope=ROLE_GOVERNANCE)
                    self.assertEqual(refused.exception.code, code)
                    self.assertEqual(
                        (engine.ledger.events_copy(), engine.grants, engine.revoked_grants), before,
                        "an authority refusal changed the ledger or grant state",
                    )
                    # Same path with the one defect removed must still work.
                    call(valid, actor_scope=ROLE_GOVERNANCE)
                    if operation == "revoke":
                        self.assertIn(grant["grant_id"], engine.revoked_grants)
                    else:
                        self.assertEqual(engine.grants[grant["grant_id"]], grant)

        from nc25_universal_adapter import UniversalConnectionHttpAdapter

        def wire_issue(engine, grant):
            raw = json.dumps(grant).encode("utf-8")
            statuses = []
            response = b"".join(UniversalConnectionHttpAdapter(engine)({
                "REQUEST_METHOD": "POST", "PATH_INFO": "/v1/authority-grants",
                "HTTP_X_WORKLOAD_SCOPE": ROLE_GOVERNANCE,
                "CONTENT_LENGTH": str(len(raw)), "wsgi.input": io.BytesIO(raw),
            }, lambda status, headers: statuses.append(status)))
            return statuses[0], json.loads(response)

        with self.subTest(claim="malformed grant IDs are client errors, not service failures"):
            engine, _intent, grant = fixture.engine()
            for value in ([], {}, ["id"], None, True, 5):
                with self.subTest(grant_id=value):
                    malformed = copy.deepcopy(grant)
                    malformed["grant_id"] = value
                    status, response = wire_issue(engine, malformed)
                    self.assertEqual(status, "400 Bad Request")
                    self.assertEqual(response["code"], "BODY_SCHEMA")
                    self.assertEqual(response["message"], "$.grant_id: type")
            self.assertEqual(wire_issue(engine, grant)[0], "200 OK")

        with self.subTest(claim="grant replay status comes from the durable transaction"):
            profile, declaration, grant, _intent = bind_fixture(
                fixture.profile, fixture.declaration, fixture.grant, fixture.intent
            )
            with tempfile.TemporaryDirectory() as temporary:
                def build():
                    return UniversalConnectionLedger(
                        profile, declaration,
                        signing_key=b"synthetic-reference-signing-key", clock=fixture.clock,
                        state_path=Path(temporary) / "state.sqlite",
                        runtime_mode="demonstration")
                first = build()
                first.activate(fixture.fx.approval_owner,
                    "evidence://synthetic/activation", actor_scope=ROLE_GOVERNANCE)
                second = build()
                self.assertNotIn(grant["grant_id"], second.grants)
                status, issued = wire_issue(first, grant)
                self.assertEqual(status, "201 Created")
                before = first.ledger.head()
                status, replay = wire_issue(second, grant)
                self.assertEqual(status, "200 OK")
                self.assertEqual(replay, issued)
                self.assertEqual(second.ledger.head(), before)
                self.assertEqual(second.issue_grant(grant, actor_scope=ROLE_GOVERNANCE),
                    issued["grant_hash"])

    def test_permit_ttl_seconds_is_the_effective_lifetime(self) -> None:
        # The sealed ttl_seconds is the EFFECTIVE lifetime, not the configured
        # nominal: when expires_at is capped by the grant or the declaration, a
        # nominal ttl would let a reader of one signed permit computing
        # issued_at + ttl_seconds land three hundred seconds past the real
        # expiry. Pinned: issued_at + ttl_seconds == expires_at for a whole-second
        # lifetime, and less than one second past expires_at for a fractional one.
        fixture = self.fixture()

        def issued(grant_valid_until: str | None = None):
            grant = copy.deepcopy(fixture.grant)
            if grant_valid_until is not None:
                grant["valid_until"] = grant_valid_until
            engine, intent, _grant = fixture.engine(grant=grant)
            result = self.allow_permit(fixture, engine, intent)
            body = engine.permits[result["permit_hash"]].body
            issued_at = datetime.fromisoformat(body["issued_at"].replace("Z", "+00:00"))
            expires_at = datetime.fromisoformat(body["expires_at"].replace("Z", "+00:00"))
            return body, issued_at, expires_at

        with self.subTest(case="capped by the grant"):
            body, issued_at, expires_at = issued("2026-08-01T10:01:00Z")
            self.assertEqual(body["ttl_seconds"], 60)
            self.assertEqual(issued_at + timedelta(seconds=body["ttl_seconds"]), expires_at)

        with self.subTest(case="not capped"):
            body, issued_at, expires_at = issued()
            self.assertEqual(body["ttl_seconds"], 300)
            self.assertEqual(issued_at + timedelta(seconds=300), expires_at)

        with self.subTest(case="sub-second remainder rounds up to one"):
            body, issued_at, expires_at = issued("2026-08-01T10:00:00.500000Z")
            self.assertEqual(body["ttl_seconds"], 1)
            # The cap keeps its fraction and the integer field cannot, so the
            # sum lies less than one second past expires_at, as documented.
            self.assertLessEqual(expires_at, issued_at + timedelta(seconds=1))
            self.assertGreater(expires_at, issued_at)

    def test_three_refusal_worlds_are_pairwise_disjoint(self) -> None:
        import failure_surface
        from unittest.mock import patch
        # Mutate both the published name and its raise sites. A one-sided
        # edit would test declaration consistency instead of world separation.
        with tempfile.TemporaryDirectory() as temporary:
            paths = {}
            originals = {}
            for name in ("ENGINE_PATH", "ADAPTER_PATH", "BRIDGE_PATH", "WITNESS_PATH"):
                source = getattr(failure_surface, name)
                paths[name] = Path(temporary) / "sdk" / "python" / source.name
                paths[name].parent.mkdir(parents=True, exist_ok=True)
                originals[name] = source.read_bytes()
                paths[name].write_bytes(originals[name])
            with patch.multiple(failure_surface, ROOT=Path(temporary), **paths):
                self.assertEqual(failure_surface.static_snapshot()[1], [], "WORLDS_CONTROL")
                for name, old, new, pair in (
                    ("BRIDGE_PATH", "OTCS_HASH_PROFILE", "PROFILE_SCHEMA_VERSION", "engine&bridge"),
                    ("BRIDGE_PATH", "OTCS_HASH_PROFILE", "BODY_JSON", "wire&bridge"),
                    ("ADAPTER_PATH", "BODY_JSON", "PROFILE_SCHEMA_VERSION", "engine&wire"),
                ):
                    with self.subTest(pair=pair):
                        text = originals[name].decode("utf-8")
                        self.assertIn('"' + old + '"', text)
                        try:
                            paths[name].write_text(text.replace('"' + old + '"', '"' + new + '"'), encoding="utf-8")
                            self.assertEqual(
                                failure_surface.static_snapshot()[1],
                                [f"CLOSED_WORLDS_NOT_DISJOINT {pair} ['{new}']"],
                                "WORLDS_" + pair,
                            )
                        finally:
                            paths[name].write_bytes(originals[name])
                self.assertEqual(failure_surface.static_snapshot()[1], [], "WORLDS_RESTORED")

    def test_failure_surface_scan_counts_bare_raises_and_derives_dynamic_codes(self) -> None:
        # Each plant is appended to a copy of one scanned source and judged
        # against that copy's own unplanted scan, so a problem the shipped
        # sources already carry can neither stand in for nor hide the one the
        # plant must cause; the unplanted scan itself must leave nothing
        # unclassified. A bare `raise` is a raise statement, so it is counted
        # and named. A code written into a permit's invalidation reason reaches
        # the engine world through the raise that re-emits the field, a write
        # the scan cannot read is named, and a local variable spelled like the
        # field is not a write. The restore path's translation of a caught
        # refusal is classified, and another dynamic raise in the same function
        # stays named. A bridge helper call whose code is not a literal is
        # credited with a pair table's codes only where it takes the code from
        # the loop over that table.
        import failure_surface

        def unclassified(problems: list[str]) -> set[str]:
            prefix = "FAILURE_SURFACE_UNCLASSIFIED:static "
            return {
                entry
                for problem in problems
                if problem.startswith(prefix)
                for entry in problem[len(prefix):].split(",")
            }

        with tempfile.TemporaryDirectory() as temporary:
            paths = {}
            originals = {}
            for name in ("ENGINE_PATH", "ADAPTER_PATH", "BRIDGE_PATH", "WITNESS_PATH"):
                source = getattr(failure_surface, name)
                paths[name] = Path(temporary) / "sdk" / "python" / source.name
                paths[name].parent.mkdir(parents=True, exist_ok=True)
                originals[name] = source.read_bytes()
                paths[name].write_bytes(originals[name])

            def scan_with(name: str, plant: str) -> tuple[dict, list[str]]:
                try:
                    paths[name].write_bytes(originals[name] + plant.encode("utf-8"))
                    return failure_surface.static_snapshot()
                finally:
                    paths[name].write_bytes(originals[name])

            with patch.multiple(failure_surface, ROOT=Path(temporary), **paths):
                control, control_problems = failure_surface.static_snapshot()
                # The raise the invalidation writes feed is still classified, so
                # a red below cannot come from that raise having moved.
                self.assertIn(
                    "sdk/python/nc25_universal_ledger.py:commit_execution:state-invalidated-reason#0",
                    control["dynamic_emission_points"],
                )
                # The other direction: the shipped pair-table call is still the
                # credited site.
                self.assertIn(
                    "sdk/python/nc25_otcs_bridge.py:__post_init__:bridge-pair-table#0",
                    control["dynamic_emission_points"],
                )
                # The restore path's translation of a caught refusal is a dynamic
                # kind of its own, and the shipped sources leave nothing
                # unclassified: every shipped write of the field is read, and
                # every raise and helper call is accounted for.
                self.assertIn(
                    "sdk/python/nc25_universal_ledger.py:_restore_state:"
                    "integrity-translation-of-engine-code#0",
                    control["dynamic_emission_points"],
                    "RESTORE_TRANSLATION_NOT_CLASSIFIED",
                )
                self.assertEqual(
                    [
                        problem
                        for problem in control_problems
                        if problem.startswith("FAILURE_SURFACE_UNCLASSIFIED:")
                    ],
                    [],
                    "SHIPPED_SOURCES_UNCLASSIFIED",
                )

                with self.subTest(plant="bare re-raise"):
                    snapshot, problems = scan_with(
                        "ENGINE_PATH",
                        "\n\ndef _planted_bare_reraise():\n"
                        "    try:\n"
                        "        pass\n"
                        "    except Exception:\n"
                        "        raise\n",
                    )
                    self.assertEqual(
                        snapshot["emission_points_all"],
                        control["emission_points_all"] + 1,
                        "BARE_RAISE_NOT_COUNTED",
                    )
                    self.assertEqual(
                        sorted(
                            set(snapshot["dynamic_emission_points"])
                            - set(control["dynamic_emission_points"])
                        ),
                        ["sdk/python/nc25_universal_ledger.py:_planted_bare_reraise:re-raise#0"],
                    )
                    self.assertEqual(problems, control_problems)

                for label, plant, code in (
                    (
                        "invalidation reason written as a literal",
                        "\n\ndef _planted_invalidation(record):\n"
                        '    record.invalidated_reason = "PLANTED_INVALIDATION_CODE"\n',
                        "PLANTED_INVALIDATION_CODE",
                    ),
                    (
                        "invalidation reason passed to the function that writes it",
                        "\n\ndef _planted_writer(record, reason):\n"
                        "    record.invalidated_reason = reason\n"
                        "\n\ndef _planted_writer_call(record):\n"
                        '    _planted_writer(record, "PLANTED_PASSED_CODE")\n',
                        "PLANTED_PASSED_CODE",
                    ),
                    (
                        "invalidation reason as a keyword argument",
                        "\n\ndef _planted_keyword_writer(body):\n"
                        "    return PermitRecord(\n"
                        '        body=body, permit_hash="", signature={},\n'
                        '        invalidated_reason="PLANTED_KEYWORD_CODE",\n'
                        "    )\n",
                        "PLANTED_KEYWORD_CODE",
                    ),
                    (
                        "invalidation reason as an annotated default",
                        "\n\nclass _PlantedRecord:\n"
                        '    invalidated_reason: str = "PLANTED_DEFAULT_CODE"\n',
                        "PLANTED_DEFAULT_CODE",
                    ),
                ):
                    with self.subTest(plant=label):
                        snapshot, problems = scan_with("ENGINE_PATH", plant)
                        self.assertNotIn(code, control["engine_refusal_codes"])
                        self.assertIn(
                            code, snapshot["engine_refusal_codes"], "INVALIDATION_CODE_NOT_DERIVED"
                        )
                        self.assertEqual(problems, control_problems)

                with self.subTest(plant="local variable spelled like the field"):
                    # A bare name is the field only as a class-body default, so a
                    # local of the same name is not a write and names nothing.
                    snapshot, problems = scan_with(
                        "ENGINE_PATH",
                        "\n\ndef _planted_local(state):\n"
                        '    invalidated_reason = state.get("reason")\n'
                        "    return invalidated_reason\n",
                    )
                    self.assertEqual(problems, control_problems, "LOCAL_NAME_READ_AS_A_WRITE")
                    self.assertEqual(
                        snapshot["engine_refusal_codes"], control["engine_refusal_codes"]
                    )

                for label, plant, form in (
                    (
                        "unreadable invalidation reason",
                        "\n\ndef _planted_unreadable_invalidation(record, source):\n"
                        "    record.invalidated_reason = source.reason\n",
                        ":Attribute",
                    ),
                    (
                        "invalidation reason in a tuple target",
                        "\n\ndef _planted_tuple_invalidation(record):\n"
                        "    record.invalidated_reason, record.consumed = (\n"
                        '        "PLANTED_TUPLE_CODE", False\n'
                        "    )\n",
                        ":tuple-target",
                    ),
                ):
                    with self.subTest(plant=label):
                        _snapshot, problems = scan_with("ENGINE_PATH", plant)
                        added = [
                            problem for problem in problems if problem not in control_problems
                        ]
                        self.assertEqual(len(added), 1, f"INVALIDATION_WRITE_NOT_NAMED {problems}")
                        self.assertTrue(
                            added[0].startswith("FAILURE_SURFACE_UNCLASSIFIED:invalidated-reason "),
                            added,
                        )
                        self.assertTrue(added[0].endswith(form), added)

                for label, plant in (
                    (
                        "restore translation of a code that is not the caught refusal's",
                        "\n\nclass _PlantedRestore:\n"
                        "    def _restore_state(self, state):\n"
                        "        try:\n"
                        "            self._restore_checked_state(state)\n"
                        "        except ContractViolation as exc:\n"
                        "            raise IntegrityViolation(state.code, exc.detail) from exc\n",
                    ),
                    (
                        "restore translation of an exception that is not a refusal",
                        "\n\nclass _PlantedRestore:\n"
                        "    def _restore_state(self, state):\n"
                        "        try:\n"
                        "            self._restore_checked_state(state)\n"
                        "        except ValueError as exc:\n"
                        "            raise IntegrityViolation(exc.code, str(exc)) from exc\n",
                    ),
                ):
                    with self.subTest(plant=label):
                        # Only the raise of the caught refusal's own code is the
                        # translation; another dynamic raise there stays named.
                        snapshot, problems = scan_with("ENGINE_PATH", plant)
                        added = unclassified(problems) - unclassified(control_problems)
                        self.assertEqual(len(added), 1, f"RESTORE_TRANSLATION_TOO_WIDE {problems}")
                        self.assertTrue(
                            next(iter(added)).endswith(":dynamic-raise:_restore_state"), added
                        )
                        self.assertEqual(
                            snapshot["dynamic_emission_points"],
                            control["dynamic_emission_points"],
                        )
                        self.assertEqual(
                            snapshot["engine_refusal_codes"], control["engine_refusal_codes"]
                        )

                for label, plant in (
                    (
                        "non-literal bridge code outside the pair loop",
                        "\n\ndef _planted_bridge_code(value, planted_code):\n"
                        "    return _text(value, planted_code)\n",
                    ),
                    (
                        "non-literal bridge code inside a pair loop but not its code",
                        "\n\ndef _planted_bridge_loop(record, planted_code):\n"
                        '    for name, code in (("event_id", "OTCS_PLANTED_PAIR_CODE"),):\n'
                        "        _text(getattr(record, name), planted_code)\n",
                    ),
                ):
                    with self.subTest(plant=label):
                        snapshot, problems = scan_with("BRIDGE_PATH", plant)
                        added = unclassified(problems) - unclassified(control_problems)
                        self.assertEqual(len(added), 1, problems)
                        self.assertTrue(
                            next(iter(added)).endswith(":dynamic-helper:_text"), added
                        )
                        self.assertEqual(
                            snapshot["dynamic_emission_points"],
                            control["dynamic_emission_points"],
                        )
                        self.assertEqual(
                            snapshot["bridge_refusal_codes"], control["bridge_refusal_codes"]
                        )

    def test_acceptance_step_names_bind_the_executed_files(self) -> None:
        from run_acceptance import STEPS, validate_step_manifest
        validate_step_manifest(STEPS)
        for i, row in enumerate(STEPS):
            with self.subTest(step=row[0]):
                changed = list(STEPS)
                changed[i] = (row[0], STEPS[(i + 1) % len(STEPS)][1], *row[2:])
                with self.assertRaisesRegex(AssertionError, "^ACCEPTANCE_STEP_MANIFEST "):
                    validate_step_manifest(changed)
        with self.assertRaisesRegex(AssertionError, "^ACCEPTANCE_STEP_MANIFEST "):
            validate_step_manifest(STEPS[:-1])
        with self.assertRaisesRegex(AssertionError, "^ACCEPTANCE_STEP_MANIFEST "):
            validate_step_manifest(tuple(reversed(STEPS)))
        validate_step_manifest(STEPS)

    def test_failure_surface_names_a_construction_outside_its_own_world(self) -> None:
        # The runtime half named an engine refusal raised with a code outside the
        # engine's closed world, but not a bridge refusal outside the bridge's:
        # such a code was dropped in silence from the witnessed bridge set. Both
        # worlds are asked now, by one function whose names runtime_snapshot
        # adds to its problems.
        import failure_surface

        observation = failure_surface._Observation({"E_IN"}, {"W_IN"}, {"B_IN"})
        observation.constructed_engine.add("E_IN")
        observation.constructed_bridge.add("B_IN")
        self.assertEqual(failure_surface._out_of_world(observation), [], "OUT_OF_WORLD_OVERFIRE")
        observation.constructed_bridge.add("OTCS_X")
        self.assertEqual(
            failure_surface._out_of_world(observation),
            ["FAILURE_RUNTIME_OUT_OF_WORLD bridge=['OTCS_X']"],
            "BRIDGE_OUT_OF_WORLD_UNNAMED",
        )
        observation.constructed_engine.add("ENGINE_X")
        self.assertEqual(
            failure_surface._out_of_world(observation),
            [
                "FAILURE_RUNTIME_OUT_OF_WORLD engine=['ENGINE_X']",
                "FAILURE_RUNTIME_OUT_OF_WORLD bridge=['OTCS_X']",
            ],
            "ENGINE_OUT_OF_WORLD_UNNAMED",
        )
        # Asked is not enough: the names must reach the run's problems, so only
        # a call that is the sole argument of problems.extend counts.
        tree = ast.parse(inspect.getsource(failure_surface.runtime_snapshot))
        reported = [
            node for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute) and node.func.attr == "extend"
            and isinstance(node.func.value, ast.Name) and node.func.value.id == "problems"
            and len(node.args) == 1 and isinstance(node.args[0], ast.Call)
            and isinstance(node.args[0].func, ast.Name)
            and node.args[0].func.id == "_out_of_world"
        ]
        self.assertEqual(len(reported), 1, "OUT_OF_WORLD_NOT_REPORTED_AT_RUN_TIME")

    def test_package_verifier_holds_census_count_and_core_anchor_to_their_sources(self) -> None:
        # The builder prints the census test count and the core anchor from
        # their sources, and nothing compared the shipped document with them:
        # a census test added, or the manifest's core entry changed, without a
        # rebuilt DOCX left every package check green.
        from spec_counts import test_method_count as count_tests
        from verify_package import docx_acceptance_count_mismatches, docx_core_anchor_mismatches

        census = count_tests(
            ROOT / "tests" / "test_declaration_field_census.py", "DeclarationFieldCensusTests"
        )
        sentence = (
            "{} tests holding each fixed declaration and registry field to its"
            " classification in DECLARATION-FIELDS.md and to the engine line that"
            " consumes it"
        )

        def census_mismatches(paragraphs: list[str]) -> list[str]:
            return [
                line for line in docx_acceptance_count_mismatches(paragraphs)
                if line.startswith("declaration_field_census")
            ]

        self.assertEqual(census_mismatches([sentence.format(census)]), [], "CENSUS_COUNT_OVERFIRE")
        self.assertEqual(
            census_mismatches([sentence.format(census + 1)]),
            [f"declaration_field_census: docx={census + 1} actual={census}"],
            "CENSUS_COUNT_UNCHECKED",
        )

        manifest = json.loads((ROOT / "SOURCE-MANIFEST.json").read_text(encoding="utf-8"))
        core = next(
            entry for entry in manifest["inputs"] if entry.get("role") == "immutable_nc25_core"
        )
        printed = {
            "Core SHA-256": core["sha256"],
            "File": core["file_name"],
            "SHA-256": core["sha256"],
            "Bytes / lines": f"{core['byte_length']:,} bytes / {core['line_count']:,} lines",
        }
        paragraphs = [text for pair in printed.items() for text in pair]
        self.assertEqual(docx_core_anchor_mismatches(paragraphs), [], "CORE_ANCHOR_OVERFIRE")
        for label, value in printed.items():
            with self.subTest(label=label):
                stale = list(paragraphs)
                stale[stale.index(label) + 1] = "stale"
                self.assertEqual(
                    docx_core_anchor_mismatches(stale),
                    [f"{label}: docx='stale' manifest={value!r}"],
                    "CORE_ANCHOR_UNCHECKED",
                )

    def test_regeneration_declares_the_direction_of_every_list(self) -> None:
        # Twice a debt list defaulted to coverage: foreign translated codes,
        # then dynamic emission points. A regeneration then charged the clean-up
        # and let the growth through. Every published list now declares its
        # direction, and a list with none is refused rather than defaulted.
        import failure_surface

        baseline = json.loads(
            (ROOT / "tests" / "failure-surface-baseline.json").read_text(encoding="utf-8")
        )
        self.assertEqual(
            failure_surface.regeneration_regressions(baseline, copy.deepcopy(baseline)), [],
            "POLARITY_UNDECLARED",
        )
        current = copy.deepcopy(baseline)
        current["runtime"]["new_figure"] = ["X"]
        self.assertEqual(
            failure_surface.regeneration_regressions(baseline, current),
            ["REGENERATION_UNCLASSIFIED_FIELD:new_figure"],
            "NEW_FIGURE_POLARITY_DEFAULTED",
        )
        current = copy.deepcopy(baseline)
        current["dynamic_emission_points"].append("tools/x.py:f:re-raise#0")
        self.assertEqual(
            failure_surface.regeneration_regressions(baseline, current),
            ["REGENERATION_GROWS_DYNAMIC ['tools/x.py:f:re-raise#0']"],
            "DYNAMIC_GROWTH_FREE",
        )
        current = copy.deepcopy(baseline)
        current["dynamic_emission_points"].pop()
        self.assertEqual(
            failure_surface.regeneration_regressions(baseline, current), [],
            "DYNAMIC_SHRINK_CHARGED",
        )

    def test_recorded_run_holds_every_acceptance_suite_and_names_the_rest(self) -> None:
        # The recorded run was described as the modules the acceptance steps
        # run. The census suite got a step without joining the run, and the
        # reader suite is in the run with no step, so its verdicts were only
        # ever taken under observation.
        import failure_surface
        from run_acceptance import STEPS, UNITTEST_COUNT_PATTERN

        stepped = {Path(path).stem for _, path, _, _ in STEPS}
        # A unittest step is one the runner counts by its unittest summary pattern.
        unittest_stepped = {
            Path(path).stem for _, path, _, count in STEPS if count == UNITTEST_COUNT_PATTERN
        }
        self.assertTrue(unittest_stepped, "STEP_SUITE_SELECTION_EMPTY")
        self.assertLessEqual(
            unittest_stepped, set(failure_surface.UNITTEST_SUITE_MODULES),
            "STEP_SUITE_NOT_RECORDED",
        )
        recorded = (
            set(failure_surface.UNITTEST_SUITE_MODULES)
            | set(failure_surface.SCRIPT_SUITE_MODULES)
        )
        self.assertEqual(
            recorded - stepped, set(failure_surface.RECORDED_ONLY_MODULES),
            "RECORDED_ONLY_UNDECLARED",
        )

    def test_regeneration_names_a_smaller_selection_and_new_foreign_codes(self) -> None:
        # The write path counted only a smaller test count as a loss: a dropped
        # suite, a newly excluded test or a script marker counting fewer checks
        # was written away with exit 0. And foreign translated codes - names a
        # test injected from outside production - were ratcheted as coverage:
        # cleaning one up cost an acknowledgement, a new one cost nothing.
        import failure_surface

        baseline = {"runtime": {
            "unittest_modules": ["m1", "m2"],
            "script_suites": ["s1", "s2"],
            "excluded_tests": [".x"],
            "unittest_test_count": 10,
            "script_markers": {"s1": "55/55", "s2": "51/51"},
            "foreign_translated_codes": ["F1"],
        }}

        def regenerated(change):
            current = copy.deepcopy(baseline)
            change(current["runtime"])
            return failure_surface.regeneration_regressions(baseline, current)

        self.assertEqual(regenerated(lambda runtime: None), [], "RATCHET_OVERFIRE")
        for name, change, expected in (
            ("module dropped", lambda r: r["unittest_modules"].remove("m2"),
             "REGENERATION_LOSES:unittest_modules ['m2']"),
            ("suite dropped", lambda r: r["script_suites"].remove("s2"),
             "REGENERATION_LOSES:script_suites ['s2']"),
            ("test excluded", lambda r: r["excluded_tests"].append(".y"),
             "REGENERATION_EXCLUDES_MORE:excluded_tests ['.y']"),
            ("marker shrank", lambda r: r["script_markers"].__setitem__("s2", "45/45"),
             "REGENERATION_LOSES:script_markers s2 51/51 -> 45/45"),
            ("marker gone", lambda r: r["script_markers"].pop("s2"),
             "REGENERATION_LOSES:script_markers s2 51/51 -> None"),
            ("foreign code new", lambda r: r["foreign_translated_codes"].append("F2"),
             "REGENERATION_GROWS_FOREIGN ['F2']"),
        ):
            with self.subTest(name=name):
                self.assertEqual(regenerated(change), [expected], f"RATCHET_SILENT {name}")
        with self.subTest(name="growth is free"):
            self.assertEqual(
                regenerated(lambda r: (
                    r["unittest_modules"].append("m3"),
                    r["script_markers"].__setitem__("s2", "52/52"),
                    r["foreign_translated_codes"].remove("F1"),
                )),
                [],
                "RATCHET_CHARGES_GROWTH",
            )

    def test_regeneration_names_every_closed_world_shrink(self) -> None:
        # The guard that makes --write-baseline a ratchet rather than a
        # convention. It named a lost witness, a lost constructed code, a
        # shrunk engine vocabulary and grown debt - and let the architect
        # vocabulary shrink in silence: measured, a regeneration wrote the
        # smaller vocabulary with exit 0. Each closed world is a row here, so
        # a world the guard forgets reddens by name.
        import failure_surface

        baseline = {
            "engine_refusal_codes": ["E1", "E2"],
            "architect_decision_codes": ["A1", "A2"],
            "wire_error_codes": ["W1", "W2"],
            "bridge_refusal_codes": ["B1", "B2"],
            "runtime": {
                "witnessed_codes": ["E1"],
                "constructed_engine_codes": ["E1", "E2"],
                "unwitnessed_codes": ["E2"],
                "constructed_bridge_codes": ["B1", "B2"],
                "witnessed_bridge_codes": ["B1"],
                "unwitnessed_bridge_codes": ["B2"],
            },
        }

        def regenerated(**changes):
            current = copy.deepcopy(baseline)
            for key, value in changes.items():
                if key in current["runtime"]:
                    current["runtime"][key] = value
                else:
                    current[key] = value
            return failure_surface.regeneration_regressions(baseline, current)

        with self.subTest(world="nothing changes"):
            self.assertEqual(regenerated(), [])
        with self.subTest(world="every world grows"):
            self.assertEqual(
                regenerated(
                    engine_refusal_codes=["E1", "E2", "E3"],
                    architect_decision_codes=["A1", "A2", "A3"],
                    wire_error_codes=["W1", "W2", "W3"],
                    bridge_refusal_codes=["B1", "B2", "B3"],
                    constructed_bridge_codes=["B1", "B2", "B3"],
                    witnessed_bridge_codes=["B1", "B2"],
                    unwitnessed_bridge_codes=[],
                    witnessed_codes=["E1", "E2"],
                    unwitnessed_codes=[],
                ),
                [],
                "growth must never cost an acknowledgement",
            )
        for world, key, shrunk in (
            ("engine vocabulary", "engine_refusal_codes", ["E1"]),
            ("architect vocabulary", "architect_decision_codes", ["A1"]),
            ("wire vocabulary", "wire_error_codes", ["W1"]),
            ("bridge vocabulary", "bridge_refusal_codes", ["B1"]),
            ("bridge constructions", "constructed_bridge_codes", ["B1"]),
            ("bridge witnesses", "witnessed_bridge_codes", []),
            ("witnessed set", "witnessed_codes", []),
            ("constructed set", "constructed_engine_codes", ["E1"]),
        ):
            with self.subTest(world=world):
                losses = regenerated(**{key: shrunk})
                self.assertEqual(len(losses), 1, losses)
                self.assertTrue(losses[0].startswith(f"REGENERATION_LOSES:{key} "), losses)
        with self.subTest(world="debt grows"):
            self.assertEqual(
                regenerated(unwitnessed_codes=["E2", "E1"]),
                ["REGENERATION_GROWS_DEBT ['E1']"],
            )

        with self.subTest(world="bridge debt grows"):
            self.assertEqual(
                regenerated(unwitnessed_bridge_codes=["B2", "B1"]),
                ["REGENERATION_GROWS_BRIDGE_DEBT ['B1']"],
            )

        # The function above names the losses. What `main` does with them is a second
        # claim: it refuses without consent and keeps the file's bytes, it names every
        # list that shrank, and when it accepts a loss it keeps the record already on
        # file under `previous` instead of overwriting it - the reason and the losses
        # accepted before were gone from the file by the next acceptance.
        #
        # The real `main` runs. Only the producer (`build_snapshot`), the two path
        # constants and `sys.argv` are replaced, and the state file lives in a temporary
        # directory. Every case builds its own state, so a red names one case and does
        # not depend on the ones before it. The producer's snapshot has the shipped
        # baseline's shape, with one closed-world list shrunk per case.
        import contextlib

        template = json.loads(
            (ROOT / "tests" / "failure-surface-baseline.json").read_text(encoding="utf-8")
        )
        for key in ("accepted_regression", "adopted_baseline"):
            template.pop(key, None)
        engine_code = sorted(template["engine_refusal_codes"])[0]
        wire_code = sorted(template["wire_error_codes"])[0]
        witnessed_code = sorted(template["runtime"]["witnessed_codes"])[0]
        lost_engine = f"REGENERATION_LOSES:engine_refusal_codes {[engine_code]}"
        lost_wire = f"REGENERATION_LOSES:wire_error_codes {[wire_code]}"
        lost_witnessed = f"REGENERATION_LOSES:witnessed_codes {[witnessed_code]}"

        def produced(engine=False, wire=False, witnessed=False) -> dict:
            snapshot = copy.deepcopy(template)
            if engine:
                snapshot["engine_refusal_codes"].remove(engine_code)
            if wire:
                snapshot["wire_error_codes"].remove(wire_code)
            if witnessed:
                snapshot["runtime"]["witnessed_codes"].remove(witnessed_code)
            return snapshot

        def with_record(record) -> dict:
            state = copy.deepcopy(template)
            if record is not None:
                state["accepted_regression"] = copy.deepcopy(record)
            return state

        def run_main(state, snapshot, argv):
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                path = root / "failure-surface-baseline.json"
                path.write_text(
                    json.dumps(state, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8",
                    newline="\n",
                )
                before = path.read_bytes()
                out = io.StringIO()
                with patch.object(failure_surface, "ROOT", root), patch.object(
                    failure_surface, "BASELINE_PATH", path
                ), patch.object(
                    failure_surface,
                    "build_snapshot",
                    return_value=(copy.deepcopy(snapshot), []),
                ), patch.object(
                    sys, "argv", ["failure_surface.py", *argv]
                ), contextlib.redirect_stdout(out):
                    try:
                        failure_surface.main()
                        code = 0
                    except SystemExit as exc:
                        code = exc.code
                after = path.read_bytes()
                return code, before, after, json.loads(after.decode("utf-8")), out.getvalue()

        record_one = {"reason": "first acceptance", "losses": [lost_engine]}
        record_two = {
            "reason": "second acceptance",
            "losses": [lost_wire],
            "previous": copy.deepcopy(record_one),
        }

        with self.subTest(world="main: first loss has no previous"):
            code, _, _, written, _ = run_main(
                with_record(None), produced(engine=True),
                ["--write-baseline", "--accept-regression", "first acceptance"],
            )
            self.assertEqual(code, 0)
            self.assertEqual(
                written["accepted_regression"],
                {"reason": "first acceptance", "losses": [lost_engine]},
            )

        with self.subTest(world="main: second shrink keeps the first record"):
            code, _, _, written, _ = run_main(
                with_record(record_one), produced(wire=True),
                ["--write-baseline", "--accept-regression", "second acceptance"],
            )
            self.assertEqual(code, 0)
            self.assertEqual(
                written["accepted_regression"],
                {"reason": "second acceptance", "losses": [lost_wire], "previous": record_one},
            )

        with self.subTest(world="main: third shrink keeps both records"):
            code, _, _, written, _ = run_main(
                with_record(record_two), produced(witnessed=True),
                ["--write-baseline", "--accept-regression", "third acceptance"],
            )
            self.assertEqual(code, 0)
            self.assertEqual(
                written["accepted_regression"],
                {"reason": "third acceptance", "losses": [lost_witnessed], "previous": record_two},
            )

        with self.subTest(world="main: no loss leaves the record as it was"):
            code, _, _, written, _ = run_main(
                with_record(record_two), produced(), ["--write-baseline"]
            )
            self.assertEqual(code, 0)
            self.assertEqual(written["accepted_regression"], record_two)

        with self.subTest(world="main: refusal without consent keeps the bytes and names every shrink"):
            code, before, after, _, output = run_main(
                with_record(record_one), produced(engine=True, wire=True, witnessed=True),
                ["--write-baseline"],
            )
            self.assertEqual(code, 1)
            self.assertEqual(before, after)
            for line in (lost_engine, lost_wire, lost_witnessed, "REGENERATION_REFUSED"):
                self.assertIn(line, output)

    def test_wrong_typed_values_refuse_with_their_declared_code(self) -> None:
        # A CLASS sweep, not two tests for two fixes. The package's central
        # claim is that every refusal is a code from a published vocabulary,
        # and a value of the wrong TYPE is where that vocabulary is easiest to
        # leave: `.replace` on a non-string timestamp raises AttributeError,
        # and testing an unhashable value for set membership raises TypeError.
        # Unguarded, both reach the caller as a bare Python exception carrying
        # no code at all - over the wire, as an unhandled fault.
        #
        # Rows are split by how the value arrives. The two validators run
        # before anything is built, so they are reachable by construction and
        # share one fixture; the rest travel a public engine call and each
        # builds its own, because several of these calls append to the chain
        # before refusing and a shared engine would let one row's state decide
        # another row's answer.
        fixture = self.fixture()
        wrong_types = (1234, None, [], {})

        # Membership checks must refuse JSON containers before hashing them.
        validate_profile(fixture.profile)
        validate_declaration(fixture.declaration, fixture.profile)
        profile_cases = (
            (("resource_catalog", 0, "claim_rule"), "RESOURCE_CLAIM_RULE"),
            (("action_alphabet", 0, "effect_class_id"), "UNKNOWN_EFFECT_CLASS"),
            (("roles", "forbidden_operator_fields", 0), "FORBIDDEN_OPERATOR_FIELDS"),
            (("registry_policy", "forbidden_fields", 0), "REGISTRY_FORBIDDEN_COVERAGE"),
        )
        for path, code in profile_cases:
            for value in ([], {}):
                with self.subTest(document="profile", path=path, value=value):
                    broken = copy.deepcopy(fixture.profile)
                    container = broken
                    for part in path[:-1]:
                        container = container[part]
                    container[path[-1]] = value
                    with self.assertRaisesRegex(ContractViolation, rf"^{code}(:|$)"):
                        validate_profile(broken)
        for value in ([], {}):
            with self.subTest(document="declaration", removed_provenance=value):
                broken = copy.deepcopy(fixture.declaration)
                broken["structural_budget"]["provenance"] = value
                with self.assertRaisesRegex(ContractViolation, r"^STRUCTURAL_BUDGET(:|$)"):
                    validate_declaration(broken, fixture.profile)
            with self.subTest(document="state", status=value):
                engine, _intent, _grant = fixture.engine()
                state = engine._snapshot_state()
                state["status"] = value
                with self.assertRaisesRegex(IntegrityViolation, r"^STATE_STATUS(:|$)"):
                    engine._restore_state(state)
            with self.subTest(document="registry", status=value):
                engine, _intent, _grant = fixture.engine()
                record = engine.registry_record(engine.declaration["connector"]["connector_id"],
                    actor_scope=ROLE_ARCHITECT)
                record["status"] = value
                with self.assertRaisesRegex(IntegrityViolation, r"^REGISTRY_PROJECTION_INVALID(:|$)") as caught:
                    engine._assert_registry_projection(record)
                self.assertIsInstance(caught.exception.__cause__, ContractViolation)
                self.assertEqual(caught.exception.__cause__.code, "REGISTRY_STATUS")


        for value in wrong_types:
            with self.subTest(document="profile", value=repr(value)):
                broken = copy.deepcopy(fixture.profile)
                broken["created_at"] = value
                with self.assertRaisesRegex(
                    ContractViolation, r"^INVALID_TIMESTAMP(:|$)"
                ):
                    validate_profile(broken)

        for field, value in (
            ("created_at", []),
            ("effective_from", {}),
            ("expires_at", 1234),
        ):
            with self.subTest(document="declaration", field=field):
                broken = copy.deepcopy(fixture.declaration)
                broken[field] = value
                with self.assertRaisesRegex(
                    ContractViolation, r"^INVALID_TIMESTAMP(:|$)"
                ):
                    validate_declaration(broken, fixture.profile)

        def issue_a_grant_with(field, value):
            def run():
                local = self.fixture()
                engine, _intent, grant = local.engine()
                broken = copy.deepcopy(grant)
                broken[field] = value
                # A fresh identifier, so the row is refused for its corrupted
                # field rather than for repeating a grant already on the chain.
                broken["grant_id"] = "synthetic-grant-wrong-typed"
                engine.issue_grant(broken, actor_scope=ROLE_GOVERNANCE)

            return run

        def revoke_at(value):
            def run():
                local = self.fixture()
                engine, _intent, grant = local.engine()
                engine.revoke_grant(
                    {
                        "message_type": "authority_revocation",
                        "grant_id": grant["grant_id"],
                        "declaration_hash": engine.declaration_hash,
                        "revoked_at": value,
                        "revoked_by": local.fx.authority_issuer,
                        "reason_code": "SYNTHETIC_REVOCATION",
                        "evidence_ref": "evidence://synthetic/revocation/typed",
                    },
                    actor_scope=ROLE_GOVERNANCE,
                )

            return run

        def evaluate_with_intent_field(field, value):
            def run():
                local = self.fixture()
                engine, intent, _grant = local.engine()
                broken = copy.deepcopy(intent)
                broken[field] = value
                engine.evaluate_intent(
                    broken, local.evidence, actor_scope=ROLE_OPERATOR
                )

            return run

        def evaluate_with_evidence(corrupt):
            def run():
                local = self.fixture()
                engine, intent, _grant = local.engine()
                broken = copy.deepcopy(local.evidence)
                corrupt(broken)
                engine.evaluate_intent(
                    intent, broken, actor_scope=ROLE_OPERATOR
                )

            return run

        def commit_with(field, value):
            def run():
                local = self.fixture()
                engine, intent, _grant = local.engine()
                result = self.allow_permit(local, engine, intent)
                request = local.execution_request(engine, result, intent)
                request[field] = value
                engine.commit_execution(
                    request,
                    actor_scope=ROLE_EXECUTOR,
                    route_permit_hash=result["permit_hash"],
                )

            return run

        def set_first_item_status(value):
            def corrupt(bundle):
                bundle["items"][0]["status"] = value

            return corrupt

        def set_collected_at(value):
            def corrupt(bundle):
                bundle["collected_at"] = value

            return corrupt

        engine_rows = (
            ("grant valid_from is null", issue_a_grant_with("valid_from", None),
             "INVALID_TIMESTAMP"),
            ("grant valid_until is a list", issue_a_grant_with("valid_until", []),
             "INVALID_TIMESTAMP"),
            ("revocation time is a mapping", revoke_at({}),
             "INVALID_TIMESTAMP"),
            ("intent received_at is an int",
             evaluate_with_intent_field("received_at", 1234),
             "INVALID_TIMESTAMP"),
            ("evidence collected_at is a list",
             evaluate_with_evidence(set_collected_at([])),
             "INVALID_TIMESTAMP"),
            ("evidence item status is a list",
             evaluate_with_evidence(set_first_item_status(["VALID"])),
             "EVIDENCE_STATUS"),
            ("committed_at is null", commit_with("committed_at", None),
             "INVALID_TIMESTAMP"),
            ("outcome is a list", commit_with("outcome", ["COMMITTED"]),
             "EXECUTION_OUTCOME"),
        )
        for label, call, code in engine_rows:
            with self.subTest(corruption=label):
                with self.assertRaisesRegex(ContractViolation, rf"^{code}(:|$)"):
                    call()

    def test_scope_binding_coverage_and_range_refuse_separately(self) -> None:
        # Two guards on the same field, one after the other: the key set must
        # equal the selected actions, and every bound target must be one of the
        # declared targets. They are swept together because their ORDER is the
        # fact worth pinning - the range check reads the same mapping the
        # coverage check just accepted, so a coverage guard that admitted a
        # wrong key set would send an unrelated code to the caller.
        #
        # Routed through the validator directly rather than through the engine:
        # both fire during construction, before any state exists, so the
        # fixture-binding machinery would only add cost.
        fixture = self.fixture()

        def drop_a_binding_key(scope):
            del scope["action_target_bindings"]["NO_EFFECT_FALLBACK"]

        def add_a_foreign_binding_key(scope):
            scope["action_target_bindings"]["BANK_PAYMENT_REFUND"] = [
                "bank-sandbox-ledger"
            ]

        def bind_an_undeclared_target(scope):
            # Syntactically a valid identifier, so the id check upstream passes
            # and the range check is the one that must answer.
            scope["action_target_bindings"]["BANK_PAYMENT_POST"] = [
                "bank-sandbox-shadow"
            ]

        def break_both_at_once(scope):
            # The row that makes the ORDER observable: the key set is wrong AND
            # a target is undeclared. Each guard alone would answer; which one
            # does is decided by which runs first. Without this row the two
            # guards can be swapped and every other row still passes - measured,
            # not supposed.
            scope["action_target_bindings"]["BANK_PAYMENT_REFUND"] = [
                "bank-sandbox-shadow"
            ]

        def bind_two_targets_one_undeclared(scope):
            # A list of two, with the undeclared one SECOND: the subset check
            # must read past the first element. Reduced to a first-element
            # check, the engine accepted this and every single-target row here
            # stayed green - measured.
            scope["action_target_bindings"]["BANK_PAYMENT_POST"] = [
                "bank-sandbox-ledger",
                "bank-sandbox-shadow",
            ]

        def bind_the_same_target_twice(scope):
            scope["action_target_bindings"]["BANK_PAYMENT_POST"] = [
                "bank-sandbox-ledger",
                "bank-sandbox-ledger",
            ]

        corruptions = (
            ("binding misses a selected action", drop_a_binding_key,
             "SCOPE_ACTION_TARGET_COVERAGE"),
            ("binding names an unselected action", add_a_foreign_binding_key,
             "SCOPE_ACTION_TARGET_COVERAGE"),
            ("binding names an undeclared target", bind_an_undeclared_target,
             "SCOPE_ACTION_TARGET_RANGE"),
            ("binding lists two targets, the second undeclared",
             bind_two_targets_one_undeclared, "SCOPE_ACTION_TARGET_RANGE"),
            ("binding repeats a target", bind_the_same_target_twice,
             "SCOPE_ACTION_TARGET_IDS"),
            ("both guards violated at once", break_both_at_once,
             "SCOPE_ACTION_TARGET_COVERAGE"),
        )
        for label, corrupt, code in corruptions:
            with self.subTest(corruption=label):
                changed = copy.deepcopy(fixture.declaration)
                corrupt(changed["instance_scope"])
                with self.assertRaisesRegex(ContractViolation, rf"^{code}(:|$)"):
                    validate_declaration(changed, fixture.profile)
        # The control for the two-element rows: two DECLARED targets validate,
        # so the rows above redden on the undeclared one, not on the length.
        accepted = copy.deepcopy(fixture.declaration)
        accepted["instance_scope"]["action_target_bindings"]["BANK_PAYMENT_POST"] = [
            "bank-sandbox-ledger",
            "bank-sandbox-query",
        ]
        validate_declaration(accepted, fixture.profile)

    def test_commit_refuses_an_execution_time_on_either_side_of_the_permit(
        self,
    ) -> None:
        # The permit bounds the execution in time from both directions, and the
        # two bounds are separate guards with separate codes. Only the earlier
        # one was exercised; a regression that dropped the forward bound - or
        # widened the five-second tolerance - left no red anywhere.
        fixture = self.fixture()

        # The fixture clock stands at 10:00:00Z and the permit is issued there.
        # Each row gets its OWN engine and permit: if a break lets one row's
        # commit succeed, a shared permit would be consumed and the next row
        # would answer EXECUTION_REPLAY_CONFLICT - a red that certifies the
        # wrong fact, which is what a shared engine answers.
        # Each bound is pinned from BOTH sides - one second inside the
        # tolerance is accepted, one second outside is refused - because a
        # row an hour away stays green when the tolerance widens from five
        # seconds to an hour.
        # The last two rows advance the clock after the permit is issued:
        # a commit at 10:00:10 is accepted only if the lower bound is anchored
        # to the permit's issued_at, and refused if it is anchored to `now`
        # (10:01:40 minus five seconds). With the clock standing still the
        # two anchors are the same instant and cannot be told apart.
        bounds = (
            ("committed far ahead of the clock", "2026-08-01T11:00:00Z", 0,
             "EXECUTION_TIME_IN_FUTURE"),
            ("committed one second past the tolerance", "2026-08-01T10:00:06Z", 0,
             "EXECUTION_TIME_IN_FUTURE"),
            ("committed exactly at the tolerance", "2026-08-01T10:00:05Z", 0,
             None),
            ("committed before the permit existed", "2026-08-01T09:00:00Z", 0,
             "EXECUTION_TIME_PRECEDES_PERMIT"),
            ("committed one second before the lower tolerance",
             "2026-08-01T09:59:54Z", 0, "EXECUTION_TIME_PRECEDES_PERMIT"),
            ("committed exactly at the lower tolerance", "2026-08-01T09:59:55Z", 0,
             None),
            ("committed after the permit, clock advanced past it",
             "2026-08-01T10:00:10Z", 100, None),
            ("committed before the permit, clock advanced past it",
             "2026-08-01T09:59:54Z", 100, "EXECUTION_TIME_PRECEDES_PERMIT"),
        )
        for label, committed_at, advance_seconds, code in bounds:
            with self.subTest(bound=label):
                engine, intent, _grant = fixture.engine()
                result = engine.evaluate_intent(
                    intent, fixture.evidence, actor_scope=ROLE_OPERATOR
                )
                self.assertEqual(result["disposition"], "ALLOW")
                if advance_seconds:
                    fixture.clock.advance(seconds=advance_seconds)
                request = fixture.execution_request(engine, result, intent)
                request["committed_at"] = committed_at
                if code is None:
                    receipt = engine.commit_execution(
                        request,
                        actor_scope=ROLE_EXECUTOR,
                        route_permit_hash=result["permit_hash"],
                    )
                    self.assertEqual(receipt["outcome"], "COMMITTED")
                    continue
                with self.assertRaisesRegex(ContractViolation, rf"^{code}(:|$)"):
                    engine.commit_execution(
                        request,
                        actor_scope=ROLE_EXECUTOR,
                        route_permit_hash=result["permit_hash"],
                    )

    def test_evidence_defects_are_authorization_stage_invariant(self) -> None:
        # CLASS ratchet, not a point: every caller-controlled evidence defect
        # must produce the SAME outcome whether authorization would pass or
        # fail, so no evidence check reveals the authorization stage through its
        # error status. A regression that defers ANY submitted-evidence
        # validation (shape, time, secret scan, identity) past authorization
        # makes one variant diverge and reddens here. Sweeping the class is the
        # point: a single-variant test would pass while a sibling channel leaks.
        fixture = self.fixture()

        def defect(mutation):
            evidence = copy.deepcopy(fixture.evidence)
            mutation(evidence)
            return evidence

        variants = [
            lambda ev: ev.__setitem__("collected_at", "2030-01-01T00:00:00Z"),
            lambda ev: ev.__setitem__("api_secret_key", "leak"),
            lambda ev: ev.pop("items"),
            lambda ev: ev.__setitem__("items", [{"evidence_type": "X"}]),
            lambda ev: ev.__setitem__("intent_id", "mismatched-intent-id"),
        ]

        def outcome(engine, the_intent, bad_evidence):
            try:
                result = engine.evaluate_intent(
                    the_intent, bad_evidence, actor_scope=ROLE_OPERATOR
                )
                return ("RESULT", result["message_code"])
            except ContractViolation as exc:
                return ("RAISE", str(exc).split(":")[0].strip())

        for index, mutation in enumerate(variants):
            bad_evidence = defect(mutation)
            engine_ok, intent_ok, _ = fixture.engine()
            engine_bad, intent_bad, _ = fixture.engine()
            unauthorized = copy.deepcopy(intent_bad)
            unauthorized["authority_grant_id"] = "grant-unknown-stageinv-001"
            authorized_outcome = outcome(engine_ok, intent_ok, bad_evidence)
            unauthorized_outcome = outcome(engine_bad, unauthorized, bad_evidence)
            self.assertEqual(
                authorized_outcome,
                unauthorized_outcome,
                f"evidence-defect variant {index} leaks the authorization stage: "
                f"authorized={authorized_outcome} unauthorized={unauthorized_outcome}",
            )
            # And the shared outcome must be a contract error raised before the
            # gate, not an authorization refusal that only one side reached.
            self.assertEqual(authorized_outcome[0], "RAISE")

    def test_exact_execution_replay_survives_declaration_expiry(self) -> None:
        fixture = self.fixture()
        engine, intent, _ = fixture.engine()
        # A letters-bearing state anchor, so the case flip below is a real
        # change (the fixture default "3"*64 has no case to flip).
        intent["state_anchor_hash"] = "CD" * 32
        result = engine.evaluate_intent(
            intent,
            fixture.evidence,
            actor_scope=ROLE_OPERATOR,
        )
        request = fixture.execution_request(engine, result, intent)
        # A letters-bearing receipt hash, so a case flip below is a real
        # change (the fixture default "9"*64 has no case to flip).
        request["downstream_receipt_hash"] = "ab" * 32
        receipt = engine.commit_execution(
            request,
            actor_scope=ROLE_EXECUTOR,
            route_permit_hash=request["permit_hash"],
        )
        record = engine.permits[result["permit_hash"]]
        before_replay = self.engine_state(engine, record)

        fixture.clock.advance(seconds=1_000_000_000)
        # Every DECLARED SHA-256 field (DECLARED_HASH_FIELDS) is case-normalized
        # in the replay identity: a retry differing only in their hex case
        # replays instead of conflicting.
        replay_request = copy.deepcopy(request)
        replay_request["permit_hash"] = replay_request["permit_hash"].lower()
        replay_request["state_anchor_hash"] = replay_request[
            "state_anchor_hash"
        ].lower()
        self.assertNotEqual(
            replay_request["state_anchor_hash"], request["state_anchor_hash"], "the state-anchor flip changed nothing"
        )
        replay_request["downstream_receipt_hash"] = replay_request[
            "downstream_receipt_hash"
        ].upper()
        # The NESTED hashes count too. Flipping only the top-level fields left
        # the binding pair unnormalized: a retry that differed just in binding
        # hex case conflicted, though the same lowercase binding is accepted on
        # a first commit. The identity normalizes the declared hash fields at
        # any depth, so the nested binding hashes must round-trip. It does not
        # normalize by shape: an identifier that merely looks like a hash keeps
        # its case (test_request_identity_normalises_declared_hashes_only).
        replay_request["binding"]["profile_hash"] = replay_request["binding"][
            "profile_hash"
        ].lower()
        replay_request["binding"]["declaration_hash"] = replay_request["binding"][
            "declaration_hash"
        ].lower()
        replay = engine.commit_execution(
            replay_request,
            actor_scope=ROLE_EXECUTOR,
            route_permit_hash=replay_request["permit_hash"],
        )

        self.assertEqual(replay, receipt)
        self.assertEqual(self.engine_state(engine, record), before_replay)

    def test_sqlite_path_restart_and_expired_replay(self) -> None:
        fixture = self.fixture()
        with tempfile.TemporaryDirectory() as temporary_directory:
            state_path = Path(temporary_directory) / "ledger-state.sqlite3"
            engine, profile, declaration, intent = self.persistent_engine(
                fixture,
                state_path,
            )
            result = engine.evaluate_intent(
                intent,
                fixture.evidence,
                actor_scope=ROLE_OPERATOR,
            )
            request = fixture.execution_request(engine, result, intent)
            receipt = engine.commit_execution(
                request,
                actor_scope=ROLE_EXECUTOR,
                route_permit_hash=request["permit_hash"],
            )
            committed_head = engine.ledger.head()
            committed_remaining = engine.structural_remaining

            fixture.clock.advance(seconds=1_000_000_000)
            restarted = UniversalConnectionLedger(
                profile,
                declaration,
                signing_key=b"synthetic-reference-signing-key",
                clock=fixture.clock,
                state_path=state_path,
                runtime_mode="demonstration")
            replay = restarted.commit_execution(
                request,
                actor_scope=ROLE_EXECUTOR,
                route_permit_hash=request["permit_hash"],
            )

            self.assertEqual(replay, receipt)
            self.assertEqual(restarted.ledger.head(), committed_head)
            self.assertEqual(restarted.structural_remaining, committed_remaining)
            self.assertTrue(restarted.permits[result["permit_hash"]].consumed)
            self.assertEqual(len(restarted.receipt_hashes), 1)
            self.assertEqual(len(restarted.committed_resources), 1)

        # None selects the intentional in-memory engine. An explicitly
        # requested SQLite store must be durable and have a supported path.
        for value in (False, True, 0, [], {}, b"state.sqlite"):
            with self.subTest(state_path="invalid-type", value=value):
                with self.assertRaisesRegex(ContractViolation, "^STATE_PATH(:|$)"):
                    UniversalConnectionLedger(
                        profile, declaration,
                        signing_key=b"synthetic-reference-signing-key",
                        clock=fixture.clock, state_path=value,
                        runtime_mode="demonstration")
        with self.subTest(state_path="memory-marker"):
            with self.assertRaisesRegex(ContractViolation, "^STATE_PATH_NOT_DURABLE(:|$)"):
                UniversalConnectionLedger(
                    profile, declaration,
                    signing_key=b"synthetic-reference-signing-key",
                    clock=fixture.clock, state_path=":memory:",
                    runtime_mode="demonstration")
        with tempfile.TemporaryDirectory() as temporary:
            for name, convert in (("path", Path), ("string", str)):
                with self.subTest(state_path="durable-control", kind=name):
                    path = Path(temporary) / (name + ".sqlite")
                    candidate = UniversalConnectionLedger(
                        profile, declaration,
                        signing_key=b"synthetic-reference-signing-key",
                        clock=fixture.clock, state_path=convert(path),
                        runtime_mode="demonstration")
                    self.assertTrue(path.is_file())
                    self.assertEqual(candidate.status, "DRAFT")

    def test_sqlite_ed25519_restart_requires_compatible_signer(self) -> None:
        fixture = self.fixture()
        private_key = bytes(range(32))
        signer = Ed25519DetachedSigner.from_private_bytes(
            "fixture-ledger-key-v1",
            private_key,
        )
        with tempfile.TemporaryDirectory() as temporary_directory:
            state_path = Path(temporary_directory) / "ledger-state.sqlite3"
            _, profile, declaration, _ = self.persistent_engine(
                fixture,
                state_path,
                event_signer=signer,
            )
            persisted = state_path.read_bytes()
            self.assertNotIn(private_key, persisted)
            self.assertNotIn(base64.b64encode(private_key), persisted)
            self.assertNotIn(private_key.hex().encode("ascii"), persisted.lower())

            restarted = UniversalConnectionLedger(
                profile,
                declaration,
                signing_key=b"synthetic-reference-signing-key",
                clock=fixture.clock,
                state_path=state_path,
                event_signer=signer,
                runtime_mode="demonstration")
            self.assertTrue(restarted.ledger.verify())

            with self.assertRaisesRegex(
                IntegrityViolation, "^EVENT_SIGNER_REQUIRED(:|$)"
            ):
                missing_signer = UniversalConnectionLedger(
                    profile,
                    declaration,
                    signing_key=b"synthetic-reference-signing-key",
                    clock=fixture.clock,
                    state_path=state_path,
                    runtime_mode="demonstration")
                missing_signer.observer_projection(actor_scope=ROLE_ARCHITECT)

            wrong_signer = Ed25519DetachedSigner.from_private_bytes(
                "fixture-ledger-key-v1",
                bytes(range(31, -1, -1)),
            )
            # Anchored: a bare assertRaises here passes on ANY integrity
            # code, so it certified "something refused" rather than the fact
            # this case is about.
            with self.assertRaisesRegex(
                IntegrityViolation, r"^LEDGER_CHAIN_FAILURE(:|$)"
            ):
                incompatible = UniversalConnectionLedger(
                    profile,
                    declaration,
                    signing_key=b"synthetic-reference-signing-key",
                    clock=fixture.clock,
                    state_path=state_path,
                    event_signer=wrong_signer,
                    runtime_mode="demonstration")
                incompatible.observer_projection(actor_scope=ROLE_ARCHITECT)

    def test_sqlite_concurrent_consumers_commit_and_debit_once(self) -> None:
        fixture = self.fixture()
        with tempfile.TemporaryDirectory() as temporary_directory:
            state_path = Path(temporary_directory) / "ledger-state.sqlite3"
            engine, profile, declaration, intent = self.persistent_engine(
                fixture,
                state_path,
            )
            result = engine.evaluate_intent(
                intent,
                fixture.evidence,
                actor_scope=ROLE_OPERATOR,
            )
            request = fixture.execution_request(engine, result, intent)
            event_count_before = engine.ledger.head()["event_count"]
            worker_count = 16
            workers = [
                UniversalConnectionLedger(
                    profile,
                    declaration,
                    signing_key=b"synthetic-reference-signing-key",
                    clock=fixture.clock,
                    state_path=state_path,
                    runtime_mode="demonstration")
                for _ in range(worker_count)
            ]
            barrier = threading.Barrier(worker_count)
            result_lock = threading.Lock()
            receipts: list[dict] = []
            errors: list[BaseException] = []

            def consume(worker: UniversalConnectionLedger) -> None:
                try:
                    barrier.wait(timeout=60)
                    receipt = worker.commit_execution(
                        request,
                        actor_scope=ROLE_EXECUTOR,
                        route_permit_hash=request["permit_hash"],
                    )
                    with result_lock:
                        receipts.append(receipt)
                except BaseException as exc:
                    with result_lock:
                        errors.append(exc)

            threads = [
                threading.Thread(target=consume, args=(worker,))
                for worker in workers
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=60)

            self.assertTrue(all(not thread.is_alive() for thread in threads))
            self.assertEqual(errors, [])
            self.assertEqual(len(receipts), worker_count)
            self.assertEqual(
                len({receipt["receipt_hash"] for receipt in receipts}),
                1,
            )

            restarted = UniversalConnectionLedger(
                profile,
                declaration,
                signing_key=b"synthetic-reference-signing-key",
                clock=fixture.clock,
                state_path=state_path,
                runtime_mode="demonstration")
            self.assertEqual(
                restarted.ledger.head()["event_count"],
                event_count_before + 1,
            )
            self.assertEqual(len(restarted.receipt_hashes), 1)
            self.assertEqual(len(restarted.committed_resources), 1)
            self.assertEqual(
                restarted.structural_remaining,
                fixture.fx.capacity - fixture.fx.action_cost,
            )

    def test_sqlite_persist_failure_rolls_back_memory_and_database(self) -> None:
        fixture = self.fixture()
        with tempfile.TemporaryDirectory() as temporary_directory:
            state_path = Path(temporary_directory) / "ledger-state.sqlite3"
            engine, profile, declaration, intent = self.persistent_engine(
                fixture,
                state_path,
            )
            result = engine.evaluate_intent(
                intent,
                fixture.evidence,
                actor_scope=ROLE_OPERATOR,
            )
            request = fixture.execution_request(engine, result, intent)
            event_count_before = engine.ledger.head()["event_count"]
            store = engine._state_store
            self.assertIsNotNone(store)
            original_save = store.save

            def fail_save(*args, **kwargs) -> None:
                raise RuntimeError("SYNTHETIC_SQLITE_PERSIST_FAILURE")

            store.save = fail_save
            try:
                with self.assertRaisesRegex(
                    RuntimeError,
                    "^SYNTHETIC_SQLITE_PERSIST_FAILURE(:|$)",
                ):
                    engine.commit_execution(
                        request,
                        actor_scope=ROLE_EXECUTOR,
                        route_permit_hash=request["permit_hash"],
                    )
            finally:
                store.save = original_save

            self.assertEqual(engine.ledger.head()["event_count"], event_count_before)
            self.assertFalse(engine.permits[result["permit_hash"]].consumed)
            restarted = UniversalConnectionLedger(
                profile,
                declaration,
                signing_key=b"synthetic-reference-signing-key",
                clock=fixture.clock,
                state_path=state_path,
                runtime_mode="demonstration")
            self.assertEqual(restarted.ledger.head()["event_count"], event_count_before)
            self.assertFalse(restarted.permits[result["permit_hash"]].consumed)
            receipt = restarted.commit_execution(
                request,
                actor_scope=ROLE_EXECUTOR,
                route_permit_hash=request["permit_hash"],
            )
            self.assertEqual(receipt["permit_hash"], result["permit_hash"])

    class _RollbackFails:
        """A store connection that rolls back, then raises as if the rollback had failed."""

        def __init__(self, inner):
            self._inner = inner

        def __getattr__(self, name):
            return getattr(self._inner, name)

        def rollback(self):
            self._inner.rollback()
            raise RuntimeError("SYNTHETIC_ROLLBACK_FAILURE")

    def test_signer_rotation_rolls_back_on_persist_failure(self) -> None:
        # A signer rotation whose SQLite persist fails must not leave the new
        # signer active in memory while the database has rolled back: the
        # process-local signer registry is captured and restored with the rest
        # of the state, so the active key stays what it was before the failure.
        # It is restored too when the rollback itself raises; that error then
        # reaches the caller.
        for rollback_fails, expected in (
            (False, "^SYNTHETIC_SQLITE_PERSIST_FAILURE(:|$)"),
            (True, "^SYNTHETIC_ROLLBACK_FAILURE(:|$)"),
        ):
            with self.subTest(rollback_fails=rollback_fails):
                fixture = self.fixture()
                with tempfile.TemporaryDirectory() as temporary_directory:
                    state_path = Path(temporary_directory) / "ledger-state.sqlite3"
                    engine, _profile, _declaration, intent = self.persistent_engine(
                        fixture,
                        state_path,
                    )
                    original_key = engine._permit_signer.key_id
                    store = engine._state_store
                    self.assertIsNotNone(store)
                    original_save, original_begin = store.save, store.begin_immediate

                    def fail_save(*args, **kwargs) -> None:
                        raise RuntimeError("SYNTHETIC_SQLITE_PERSIST_FAILURE")

                    store.save = fail_save
                    if rollback_fails:
                        store.begin_immediate = lambda: self._RollbackFails(original_begin())
                    try:
                        with self.assertRaisesRegex(RuntimeError, expected):
                            engine.rotate_permit_signer(
                                HmacDetachedSigner(b"rotated-signer-key", "rotated-key-1"),
                                actor_scope=ROLE_GOVERNANCE,
                            )
                    finally:
                        store.save, store.begin_immediate = original_save, original_begin

                    self.assertEqual(engine._permit_signer.key_id, original_key)
                    self.assertNotIn("rotated-key-1", engine._permit_verifiers)
                    result = engine.evaluate_intent(
                        intent, fixture.evidence, actor_scope=ROLE_OPERATOR
                    )
                    permit = engine.architect_permit(
                        result["permit_hash"], actor_scope=ROLE_ARCHITECT
                    )
                    self.assertEqual(permit["signature"]["key_id"], original_key)

    def test_signer_revocation_rolls_back_on_persist_failure(self) -> None:
        # CLASS ratchet sibling: revocation is the second locked method that
        # mutates the process-local signer registry. A revocation whose persist
        # fails must not leave the key deleted from the verifiers or added to
        # the durable revoked set while the database rolled back. The revoked
        # set is part of the persisted snapshot, so this case also observes
        # the snapshot restore, the rollback-failure case included.
        for rollback_fails, expected in (
            (False, "^SYNTHETIC_SQLITE_PERSIST_FAILURE(:|$)"),
            (True, "^SYNTHETIC_ROLLBACK_FAILURE(:|$)"),
        ):
            with self.subTest(rollback_fails=rollback_fails):
                fixture = self.fixture()
                with tempfile.TemporaryDirectory() as temporary_directory:
                    state_path = Path(temporary_directory) / "ledger-state.sqlite3"
                    engine, _profile, _declaration, _intent = self.persistent_engine(
                        fixture,
                        state_path,
                    )
                    retired_key = engine._permit_signer.key_id
                    engine.rotate_permit_signer(
                        HmacDetachedSigner(b"active-signer-key", "active-key-1"),
                        actor_scope=ROLE_GOVERNANCE,
                    )
                    store = engine._state_store
                    self.assertIsNotNone(store)
                    original_save, original_begin = store.save, store.begin_immediate

                    def fail_save(*args, **kwargs) -> None:
                        raise RuntimeError("SYNTHETIC_SQLITE_PERSIST_FAILURE")

                    store.save = fail_save
                    if rollback_fails:
                        store.begin_immediate = lambda: self._RollbackFails(original_begin())
                    try:
                        with self.assertRaisesRegex(RuntimeError, expected):
                            engine.revoke_permit_key(retired_key, actor_scope=ROLE_GOVERNANCE)
                    finally:
                        store.save, store.begin_immediate = original_save, original_begin

                    self.assertIn(retired_key, engine._permit_verifiers)
                    self.assertNotIn(retired_key, engine._revoked_permit_keys)

    def test_operator_message_code_is_bound_to_disposition(self) -> None:
        fixture = self.fixture()
        engine, intent, _ = fixture.engine()
        result = engine.evaluate_intent(
            intent,
            fixture.evidence,
            actor_scope=ROLE_OPERATOR,
        )
        result["message_code"] = "EXECUTION_DENIED"
        self.assert_schema_rejects(result)

        # Unit contract of the internal result formatter; this does not claim
        # these impossible combinations are accepted by the public evaluator.
        args = dict(intent_id=intent["intent_id"], request_hash=result["request_hash"],
                    disposition="ALLOW", architect_message_code="ALL_GATES_PASS",
                    permit_hash=result["permit_hash"], expires_at=result["expires_at"])
        for disposition, public in (("ALLOW", "EXECUTION_AUTHORIZED"),
                                    ("REFUSAL", "EXECUTION_DENIED"),
                                    ("MANUAL_REVIEW", "HUMAN_REVIEW_REQUIRED")):
            valid = dict(args, disposition=disposition)
            if disposition != "ALLOW":
                valid.update(permit_hash=None, expires_at=None)
            self.assertEqual(engine._operator_result(**valid)["message_code"], public)
        rows = [("UNKNOWN_DISPOSITION", dict(args, disposition="UNRECOGNIZED"))]
        rows += [("ALLOW_WITHOUT_PERMIT", dict(args, **{field: value}))
                 for field in ("permit_hash", "expires_at") for value in (None, "")]
        rows += [("NON_EXECUTABLE_WITH_PERMIT", dict(args, disposition=disposition,
                  permit_hash=args["permit_hash"] if field == "permit_hash" else None,
                  expires_at=args["expires_at"] if field == "expires_at" else None))
                 for disposition in ("REFUSAL", "MANUAL_REVIEW")
                 for field in ("permit_hash", "expires_at")]
        rows += [("ARCHITECT_MESSAGE_CODE", dict(args, architect_message_code=value))
                 for value in (None, "", "1invalid")]
        for code, values in rows:
            with self.subTest(formatter_contract=code, values=values):
                with self.assertRaisesRegex(ContractViolation, "^" + code + "(:|$)"):
                    engine._operator_result(**values)
        with self.subTest(formatter_contract="unknown-public-code"):
            with self.assertRaisesRegex(ContractViolation, "^UNKNOWN_DISPOSITION(:|$)"):
                engine._public_message_code("UNRECOGNIZED")

    def test_bookkeeping_refusals_and_post_append_rollback(self) -> None:
        fault_installers = {
            "resource_append": lambda engine: setattr(
                engine,
                "committed_resources",
                RaisingAppendList(engine.committed_resources),
            ),
            "replay_install": lambda engine: setattr(
                engine,
                "execution_replays",
                RaisingSetDict(engine.execution_replays),
            ),
        }
        for fault_name, install_fault in fault_installers.items():
            with self.subTest(fault=fault_name):
                fixture = self.fixture()
                engine, intent, _ = fixture.engine()
                result = engine.evaluate_intent(
                    intent,
                    fixture.evidence,
                    actor_scope=ROLE_OPERATOR,
                )
                request = fixture.execution_request(engine, result, intent)
                record = engine.permits[result["permit_hash"]]
                before = self.engine_state(engine, record)
                install_fault(engine)
                with self.assertRaises(RuntimeError):
                    engine.commit_execution(
                        request,
                        actor_scope=ROLE_EXECUTOR,
                        route_permit_hash=request["permit_hash"],
                    )
                self.assertEqual(self.engine_state(engine, record), before)
                receipt = engine.commit_execution(
                    request,
                    actor_scope=ROLE_EXECUTOR,
                    route_permit_hash=request["permit_hash"],
                )
                self.assertEqual(receipt["permit_hash"], result["permit_hash"])
                self.assertEqual(
                    len(engine.ledger.events_copy()),
                    len(before["ledger"]) + 1,
                )
                self.assertEqual(
                    engine.structural_remaining,
                    before["structural_remaining"] - record.body["structural_cost"],
                )

        # Inject internal bookkeeping loss only in an isolated in-memory
        # fixture. A guard refusal must not add an event or charge the permit.
        for code in ("IDEMPOTENCY_PERMIT_MISSING", "EXECUTION_RECEIPT_MISSING",
                     "RESERVATION_INACTIVE", "STRUCTURAL_DEBIT_UNAVAILABLE",
                     "RESOURCE_LIMIT_MISSING_AT_COMMIT"):
            with self.subTest(bookkeeping_contract=code):
                fixture = self.fixture()
                engine, intent, _ = fixture.engine()
                result = engine.evaluate_intent(intent, fixture.evidence, actor_scope=ROLE_OPERATOR)
                request = fixture.execution_request(engine, result, intent)
                record = engine.permits[result["permit_hash"]]
                def commit():
                    return engine.commit_execution(request, actor_scope=ROLE_EXECUTOR,
                                                   route_permit_hash=request["permit_hash"])
                if code == "EXECUTION_RECEIPT_MISSING":
                    original_receipt = commit()
                target, attr, damaged = {
                    "IDEMPOTENCY_PERMIT_MISSING": (engine, "permits", {}),
                    "EXECUTION_RECEIPT_MISSING": (engine, "execution_replays", {}),
                    "RESERVATION_INACTIVE": (record, "reservation_active", False),
                    "STRUCTURAL_DEBIT_UNAVAILABLE": (engine, "structural_remaining", 0),
                    "RESOURCE_LIMIT_MISSING_AT_COMMIT": (engine, "_limits", {}),
                }[code]
                with patch.object(target, attr, damaged):
                    before = engine._snapshot_state()
                    with self.assertRaisesRegex(ContractViolation, "^" + code + "(:|$)"):
                        if code == "IDEMPOTENCY_PERMIT_MISSING":
                            engine.evaluate_intent(intent, fixture.evidence, actor_scope=ROLE_OPERATOR)
                        else:
                            commit()
                    self.assertEqual(engine._snapshot_state(), before)
                    self.assertEqual(getattr(target, attr), damaged)
                receipt = commit()
                if code == "EXECUTION_RECEIPT_MISSING":
                    self.assertEqual(receipt, original_receipt)
                self.assertEqual(receipt["permit_hash"], result["permit_hash"])
                self.assertEqual(len(engine.receipt_hashes), 1)

    def test_a_malformed_binding_value_is_form_and_a_wellformed_mismatch_is_a_recorded_refusal(
        self,
    ) -> None:
        """The binding's shape is refused before any event; only a well-formed mismatch is recorded.

        `_validate_intent` promises that a binding of the wrong SHAPE is refused before the
        idempotency key is consumed and before any event, and that only a well-formed binding
        naming another profile is a refusal with an event. It checked the binding's keys and not
        its values. The wire schema's patterns end in `$`, which `re.search` also lets match
        before a trailing newline, so a value with a trailing newline passes the body schema,
        reaches the comparison, is written into the signed chain as BINDING_MISMATCH and burns
        the caller's key: the corrected retry answers IDEMPOTENCY_CONFLICT.

        Both ingresses, for each of the six values. The control is the intended side of the
        distinction: a well-formed binding naming another profile is still a recorded refusal
        that consumes the key, on the SDK and on the wire.
        """
        import nc25_universal_adapter as wire

        def wire_call(app, path, body, scope, idem):
            raw = json.dumps(body).encode("utf-8")
            environ = {
                "REQUEST_METHOD": "POST",
                "PATH_INFO": path,
                "CONTENT_LENGTH": str(len(raw)),
                "wsgi.input": io.BytesIO(raw),
                "HTTP_X_WORKLOAD_SCOPE": scope,
                "HTTP_IDEMPOTENCY_KEY": idem,
            }
            captured: dict = {}

            def start_response(status, _headers):
                captured["status"] = status

            payload = b"".join(app(environ, start_response))
            return int(captured["status"].split()[0]), (json.loads(payload) if payload else {})

        keys = (
            "profile_id",
            "profile_version",
            "profile_hash",
            "declaration_id",
            "declaration_version",
            "declaration_hash",
        )
        for key in keys:
            with self.subTest(malformed_binding_value=key):
                fixture = self.fixture()
                engine, intent, _grant = fixture.engine()
                damaged = copy.deepcopy(intent)
                damaged["binding"][key] = damaged["binding"][key] + "\n"
                events_before = len(engine.ledger.events_copy())
                # SDK ingress: form is refused, nothing is written, the key stays free.
                with self.assertRaisesRegex(ContractViolation, r"^INTENT_BINDING(:|$)"):
                    engine.evaluate_intent(damaged, fixture.evidence, actor_scope=ROLE_OPERATOR)
                self.assertEqual(len(engine.ledger.events_copy()), events_before)
                self.assertEqual(
                    engine.evaluate_intent(intent, fixture.evidence, actor_scope=ROLE_OPERATOR)[
                        "disposition"
                    ],
                    "ALLOW",
                    "SDK_CORRECTED_RETRY_MUST_REUSE_THE_FREE_KEY",
                )

                # Wire ingress: the body schema lets the value through; the engine refuses it.
                fixture = self.fixture()
                engine, intent, _grant = fixture.engine()
                app = wire.UniversalConnectionHttpAdapter(engine)
                damaged = copy.deepcopy(intent)
                damaged["binding"][key] = damaged["binding"][key] + "\n"
                events_before = len(engine.ledger.events_copy())
                status, body = wire_call(
                    app,
                    "/v1/operator/intents:evaluate",
                    {"intent": damaged, "evidence_bundle": fixture.evidence},
                    ROLE_OPERATOR,
                    intent["idempotency_key"],
                )
                self.assertEqual((status, body.get("code")), (400, "INTENT_BINDING"), body)
                self.assertEqual(len(engine.ledger.events_copy()), events_before)
                status, body = wire_call(
                    app,
                    "/v1/operator/intents:evaluate",
                    {"intent": intent, "evidence_bundle": fixture.evidence},
                    ROLE_OPERATOR,
                    intent["idempotency_key"],
                )
                self.assertEqual(status, 200, body)

        # Control: a WELL-FORMED binding naming another profile is a recorded refusal that
        # consumes the key, on both ingresses - the distinction the check above must not blur.
        fixture = self.fixture()
        engine, intent, _grant = fixture.engine()
        mismatched = copy.deepcopy(intent)
        mismatched["binding"]["profile_hash"] = mismatched["binding"]["profile_hash"][::-1]
        events_before = len(engine.ledger.events_copy())
        result = engine.evaluate_intent(mismatched, fixture.evidence, actor_scope=ROLE_OPERATOR)
        self.assertEqual(result["disposition"], "REFUSAL")
        self.assertGreater(len(engine.ledger.events_copy()), events_before)
        with self.assertRaisesRegex(ContractViolation, r"^IDEMPOTENCY_CONFLICT(:|$)"):
            engine.evaluate_intent(intent, fixture.evidence, actor_scope=ROLE_OPERATOR)

        fixture = self.fixture()
        engine, intent, _grant = fixture.engine()
        app = wire.UniversalConnectionHttpAdapter(engine)
        mismatched = copy.deepcopy(intent)
        mismatched["binding"]["profile_hash"] = mismatched["binding"]["profile_hash"][::-1]
        events_before = len(engine.ledger.events_copy())
        status, body = wire_call(
            app,
            "/v1/operator/intents:evaluate",
            {"intent": mismatched, "evidence_bundle": fixture.evidence},
            ROLE_OPERATOR,
            intent["idempotency_key"],
        )
        self.assertEqual(status, 200, body)
        self.assertGreater(len(engine.ledger.events_copy()), events_before)
        status, body = wire_call(
            app,
            "/v1/operator/intents:evaluate",
            {"intent": intent, "evidence_bundle": fixture.evidence},
            ROLE_OPERATOR,
            intent["idempotency_key"],
        )
        self.assertEqual((status, body.get("code")), (409, "IDEMPOTENCY_CONFLICT"), body)

    def test_evidence_resolver_does_not_run_before_authority_or_binding_failures(self) -> None:
        for case in ("unknown_authority", "binding_mismatch"):
            with self.subTest(case=case):
                calls: list[str] = []

                def resolver(intent, submitted, resolved_at):
                    calls.append(intent["intent_id"])
                    raise RuntimeError("resolver must not run")

                fixture = self.fixture()
                engine, intent, _ = fixture.engine(evidence_resolver=resolver)
                intent = copy.deepcopy(intent)
                if case == "unknown_authority":
                    intent["authority_grant_id"] = "grant-unknown-001"
                    expected = "AUTHORITY_UNKNOWN"
                else:
                    intent["binding"]["profile_hash"] = intent["binding"][
                        "profile_hash"
                    ][::-1]
                    expected = "BINDING_MISMATCH"
                result = engine.evaluate_intent(
                    intent,
                    fixture.evidence,
                    actor_scope=ROLE_OPERATOR,
                )
                self.assertEqual(calls, [])
                decision = engine.architect_decision(
                    result["request_hash"],
                    actor_scope=ROLE_ARCHITECT,
                )
                self.assertEqual(decision["message_code"], expected)

        fixture = self.fixture()
        grant = copy.deepcopy(fixture.grant)
        grant["valid_from"] = (fixture.clock.now() + timedelta(seconds=1)).isoformat()
        engine, intent, _ = fixture.engine(grant=grant)
        result = engine.evaluate_intent(intent, fixture.evidence, actor_scope=ROLE_OPERATOR)
        self.assertEqual(result["disposition"], "REFUSAL")
        decision = engine.architect_decision(result["request_hash"], actor_scope=ROLE_ARCHITECT)
        self.assertEqual(decision["message_code"], "AUTHORITY_NOT_YET_VALID")
        fixture.clock.advance(seconds=1)
        fresh_intent, fresh_evidence = universal_tests.unique_intent(intent, fixture.evidence, "grant-start")
        allowed = engine.evaluate_intent(fresh_intent, fresh_evidence, actor_scope=ROLE_OPERATOR)
        self.assertEqual(allowed["disposition"], "ALLOW")

        # A contradictory return from the internal authority lookup is a
        # dependency fault, not an ordinary unknown-authority input.
        fixture = self.fixture()
        engine, intent, _ = fixture.engine()
        before = engine._snapshot_state()
        with patch.object(engine, "_grant_validity", return_value=(None, None)):
            with self.assertRaisesRegex(IntegrityViolation, "^AUTHORITY_LOOKUP_FAILURE(:|$)"):
                engine.evaluate_intent(intent, fixture.evidence, actor_scope=ROLE_OPERATOR)
        self.assertEqual(engine._snapshot_state(), before)
        self.assertEqual(engine.evaluate_intent(intent, fixture.evidence,
                         actor_scope=ROLE_OPERATOR)["disposition"], "ALLOW")

    def test_evidence_resolver_exact_retry_uses_submitted_request_hash(self) -> None:
        fixture = self.fixture()
        calls: list[int] = []

        def resolver(intent, submitted, resolved_at):
            calls.append(len(calls) + 1)
            resolved = copy.deepcopy(dict(submitted))
            resolved["collected_at"] = f"2026-08-01T10:00:0{calls[-1] - 1}Z"
            return resolved

        engine, intent, _ = fixture.engine(evidence_resolver=resolver)
        first = engine.evaluate_intent(
            intent,
            fixture.evidence,
            actor_scope=ROLE_OPERATOR,
        )
        replay = engine.evaluate_intent(
            intent,
            fixture.evidence,
            actor_scope=ROLE_OPERATOR,
        )
        self.assertEqual(replay, first)
        self.assertEqual(calls, [1])

    def test_malformed_state_restore_is_atomic(self) -> None:
        for late_field in ("idempotency", "execution_replays", "ledger_events"):
            for surface in ("read", "write"):
                with self.subTest(late_field=late_field, surface=surface):
                    fixture = self.fixture()
                    with tempfile.TemporaryDirectory() as td:
                        engine, _, _, intent = self.persistent_engine(fixture, Path(td) / "state.sqlite")
                        allowed = self.allow_permit(fixture, engine, intent)
                        retired_key = engine._permit_signer.key_id
                        try:
                            engine.rotate_permit_signer(HmacDetachedSigner(b"synthetic-successor-key", "successor"), actor_scope=ROLE_GOVERNANCE)
                        except ContractViolation as exc:
                            self.fail("honest stored replay pair refused: " + exc.code)
                        baseline = engine._snapshot_state()
                        verifiers = dict(engine._permit_verifiers)
                        changed = copy.deepcopy(baseline)
                        changed["status"] = "DRAFT"
                        changed["grants"] = {}
                        changed["permits"] = {}
                        changed["revoked_permit_keys"] = [retired_key]
                        if late_field == "ledger_events":
                            changed["ledger_events"][0]["payload"] = {"corrupt": True}
                            expected = "LEDGER_CHAIN_FAILURE"
                        else:
                            changed[late_field] = {"broken": ["only-one"]}
                            expected = "STATE_" + late_field.upper() + "_PAIR"

                        def install(payload):
                            connection = engine._state_store.begin_immediate()
                            try:
                                engine._state_store.save(connection, engine.declaration_hash, engine.profile_hash, b"synthetic-reference-signing-key", payload)
                                connection.commit()
                            finally:
                                connection.close()

                        self.assertEqual(engine.evaluate_intent(intent, fixture.evidence, actor_scope=ROLE_OPERATOR), allowed)
                        install(changed)
                        caught = None
                        try:
                            if surface == "read":
                                engine.ledger_head(ROLE_ARCHITECT)
                            else:
                                engine.evaluate_intent(intent, fixture.evidence, actor_scope=ROLE_OPERATOR)
                        except Exception as exc:
                            caught = exc
                        self.assertIsInstance(caught, IntegrityViolation, repr(caught))
                        self.assertEqual(caught.code, expected)
                        self.assertEqual(engine._snapshot_state(), baseline, "refused restore changed memory")
                        self.assertEqual(engine._permit_verifiers, verifiers, "refused restore discarded a verifier")
                        self.assertEqual(engine._state_store.read(engine.declaration_hash, engine.profile_hash, b"synthetic-reference-signing-key"), changed)
                        install(baseline)
                        self.assertEqual(engine.evaluate_intent(intent, fixture.evidence, actor_scope=ROLE_OPERATOR), allowed)
                        self.assertEqual(engine._snapshot_state(), baseline)

    def test_malformed_state_is_http_integrity_halt(self) -> None:
        from nc25_universal_adapter import UniversalConnectionHttpAdapter
        from test_contract_conformance import _http_call

        fixture = self.fixture()
        with tempfile.TemporaryDirectory() as td:
            engine, _, _, _ = self.persistent_engine(fixture, Path(td) / "state.sqlite")
            baseline = engine._snapshot_state()
            adapter = UniversalConnectionHttpAdapter(engine)
            control = _http_call(adapter, "GET", "/v1/architect/ledger/head", scope=ROLE_ARCHITECT)
            self.assertEqual(control[0], 200, control)
            changed = copy.deepcopy(baseline)
            del changed["status"]
            connection = engine._state_store.begin_immediate()
            try:
                engine._state_store.save(connection, engine.declaration_hash, engine.profile_hash, b"synthetic-reference-signing-key", changed)
                connection.commit()
            finally:
                connection.close()
            status, body = _http_call(adapter, "GET", "/v1/architect/ledger/head", scope=ROLE_ARCHITECT)
            self.assertEqual(status, 503, body)
            self.assertEqual(body["code"], "STATE_FIELDS")
            self.assertEqual(engine._snapshot_state(), baseline)

    def test_malformed_state_representation_on_reopen(self) -> None:
        fixture = self.fixture()
        with tempfile.TemporaryDirectory() as td:
            engine, profile, declaration, intent = self.persistent_engine(fixture, Path(td) / "state.sqlite")
            allowed = self.allow_permit(fixture, engine, intent)
            engine.commit_execution(fixture.execution_request(engine, allowed, intent), actor_scope=ROLE_EXECUTOR, route_permit_hash=allowed["permit_hash"])
            baseline = engine._snapshot_state()
            expected_head = engine.ledger.head()
            permit_hash = allowed["permit_hash"]
            rows = (
                ("STATE_SHAPE", (("ledger_events",), "set", {})),
                ("STATE_SHAPE", (("ledger_events",), "set", [None])),
                ("STATE_SHAPE", (("ledger_events",), "set", [[]])),
                ("STATE_SHAPE", (("ledger_events",), "set", [0])),
                ("STATE_SHAPE", (("ledger_events",), "set", ["not-an-event"])),
                ("STATE_SHAPE", (("decisions",), "set", [])),
                ("STATE_SHAPE", (("decisions",), "set", {"A" * 64: []})),
                ("STATE_SHAPE", (("receipt_hashes",), "set", {})),
                ("STATE_SHAPE", (("receipt_hashes",), "set", ["not-a-hash"])),
                ("STATE_SHAPE", (("structural_remaining",), "set", -1)),
                ("STATE_SHAPE", (("structural_remaining",), "set", declaration["structural_budget"]["capacity"] + 1)),
                ("INVALID_TIMESTAMP", (("activated_at",), "set", "invalid-time")),
                ("STATE_REVOKED_GRANTS", (("revoked_grants",), "set", [[]])),
                ("STATE_SHAPE", (("grants",), "set", {"bad": []})),
                ("STATE_PERMIT_FIELDS", (("permits", permit_hash), "set", [{}])),
                ("STATE_SHAPE", (("permits", permit_hash, "body"), "set", [])),
                ("STATE_SHAPE", (("permits", permit_hash, "consumed"), "set", 1)),
                ("STATE_SHAPE", (("permits", permit_hash, "invalidated_reason"), "set", [])),
                ("STATE_IDEMPOTENCY_PAIR", (("idempotency",), "set", {"broken": ["not-a-hash", {}]})),
                ("STATE_EXECUTION_REPLAYS_PAIR", (("execution_replays",), "set", {"broken": ["A" * 64, []]})),
                ("STATE_COMMITTED_RESOURCE_FIELDS", (("committed_resources", 0), "set", [{}])),
                ("STATE_SHAPE", (("committed_resources", 0, "debits"), "set", [])),
                ("STATE_SHAPE", (("committed_resources", 0, "debits"), "set", {"bad": -1})),
            )
            for code, operation in rows:
                with self.subTest(state_field=operation[0][0], state_refusal=code):
                    changed = self._corrupt(baseline, (operation,))
                    connection = engine._state_store.begin_immediate()
                    try:
                        engine._state_store.save(connection, engine.declaration_hash, engine.profile_hash, b"synthetic-reference-signing-key", changed)
                        connection.commit()
                    finally:
                        connection.close()
                    caught = None
                    try:
                        UniversalConnectionLedger(profile, declaration, signing_key=b"synthetic-reference-signing-key", clock=fixture.clock, state_path=engine._state_store.path, runtime_mode="demonstration")
                    except Exception as exc:
                        caught = exc
                    self.assertIsInstance(caught, IntegrityViolation, repr(caught))
                    self.assertEqual(caught.code, code)
                    self.assertEqual(engine._snapshot_state(), baseline)
                    self.assertEqual(engine._state_store.read(engine.declaration_hash, engine.profile_hash, b"synthetic-reference-signing-key"), changed)
                    connection = engine._state_store.begin_immediate()
                    try:
                        engine._state_store.save(connection, engine.declaration_hash, engine.profile_hash, b"synthetic-reference-signing-key", baseline)
                        connection.commit()
                    finally:
                        connection.close()
                    reopened = UniversalConnectionLedger(profile, declaration, signing_key=b"synthetic-reference-signing-key", clock=fixture.clock, state_path=engine._state_store.path, runtime_mode="demonstration")
                    self.assertEqual(reopened.ledger_head(ROLE_ARCHITECT), expected_head)

    def test_sqlite_public_reads_reload_latest_snapshot(self) -> None:
        fixture = self.fixture()
        with tempfile.TemporaryDirectory() as temporary_directory:
            state_path = Path(temporary_directory) / "ledger-state.sqlite3"
            writer, profile, declaration, intent = self.persistent_engine(
                fixture,
                state_path,
            )
            reader = UniversalConnectionLedger(
                profile,
                declaration,
                signing_key=b"synthetic-reference-signing-key",
                clock=fixture.clock,
                state_path=state_path,
                runtime_mode="demonstration")
            result = writer.evaluate_intent(
                intent,
                fixture.evidence,
                actor_scope=ROLE_OPERATOR,
            )
            request = fixture.execution_request(writer, result, intent)
            receipt = writer.commit_execution(
                request,
                actor_scope=ROLE_EXECUTOR,
                route_permit_hash=request["permit_hash"],
            )

            # The fifth public read, and it goes FIRST. The claim is that EVERY
            # public read reloads a verified snapshot, and this sweep ran over
            # four of the five - the one left out being the only public read
            # with no mounted route, so no wire test reaches it either. Order
            # is the whole point: any sibling read below would have restored
            # the reader's state already, and a projection that never reloads
            # would then answer correctly from state someone else fetched.
            # Measured - placed last, this assertion stayed green while the
            # reload was broken for exactly this method.
            projection = reader.observer_projection(actor_scope=ROLE_ARCHITECT)
            self.assertTrue(projection)
            self.assertEqual(
                projection,
                writer.observer_projection(actor_scope=ROLE_ARCHITECT),
            )

            permit = reader.architect_permit(
                result["permit_hash"],
                actor_scope=ROLE_ARCHITECT,
            )
            decision = reader.architect_decision(
                result["request_hash"],
                actor_scope=ROLE_ARCHITECT,
            )
            registry = reader.registry_record(
                declaration["connector"]["connector_id"],
                actor_scope=ROLE_ARCHITECT,
            )
            self.assertTrue(permit["consumed"])
            self.assertEqual(decision["request_hash"], result["request_hash"])
            self.assertEqual(reader.ledger_head(ROLE_ARCHITECT), writer.ledger.head())
            self.assertEqual(registry["latest_receipt_root"], sha256_hex([receipt["receipt_hash"]]))

            # Authenticate malformed payloads with the fixture key so the
            # payload guard, rather than a hash/MAC mismatch, must refuse.
            state = writer._snapshot_state()
            permit_hash = result["permit_hash"]
            rows = (
                ("STATE_FIELDS", (("status",), "delete", None)),
                ("STATE_VERSION", (("state_version",), "set", "3.0.0")),
                ("STATE_PROFILE_MISMATCH", (("profile_hash",), "set", "0" * 64)),
                ("STATE_DECLARATION_MISMATCH", (("declaration_hash",), "set", "0" * 64)),
                ("STATE_PERMIT_TTL_MISMATCH", (("permit_ttl_seconds",), "set", 1)),
                ("STATE_FIELDS", (("resolver_configuration",), "delete", None)),
                ("STATE_SHAPE", (("resolver_configuration",), "set", 7)),
                ("STATE_SHAPE", (("resolver_configuration", "control_resolver", "wired"), "set", 1)),
                ("STATE_SHAPE", (("resolver_configuration", "control_resolver", "configuration_id"), "set", "resolver-a")),
                ("STATE_RESOLVER_CONFIGURATION_MISMATCH",
                 (("resolver_configuration", "evidence_resolver", "wired"), "set", True)),
                ("STATE_STATUS", (("status",), "set", "UNKNOWN")),
                ("STATE_GRANTS", (("grants",), "set", [])),
                ("STATE_REVOKED_GRANTS", (("revoked_grants",), "set", {})),
                ("STATE_REVOKED_PERMIT_KEYS", (("revoked_permit_keys",), "set", [0])),
                ("STATE_PERMITS", (("permits",), "set", [])),
                ("STATE_PERMIT_FIELDS", (("permits", permit_hash, "consumed"), "delete", None)),
                ("STATE_PERMIT_KEY_MISMATCH", (("permits", permit_hash, "permit_hash"), "set", "0" * 64)),
                ("STATE_PERMIT_SIGNATURE", (("permits", permit_hash, "signature"), "set", {})),
                ("STATE_IDEMPOTENCY", (("idempotency",), "set", [])),
                ("STATE_IDEMPOTENCY_PAIR", (("idempotency",), "set", {"broken": ["only-one"]})),
                ("STATE_EXECUTION_REPLAYS", (("execution_replays",), "set", [])),
                ("STATE_EXECUTION_REPLAYS_PAIR", (("execution_replays",), "set", {"broken": ["only-one"]})),
                ("STATE_COMMITTED_RESOURCES", (("committed_resources",), "set", {})),
                ("STATE_COMMITTED_RESOURCE_FIELDS", (("committed_resources", 0, "debits"), "delete", None)),
                ("STATE_SHAPE", (("ledger_events",), "set", {})),
                ("STATE_SHAPE", (("ledger_events",), "set", "")),
                ("STATE_SHAPE", (("decisions",), "set", [])),
                ("STATE_SHAPE", (("decisions",), "set", {"A" * 64: []})),
                ("STATE_SHAPE", (("receipt_hashes",), "set", {})),
                ("STATE_SHAPE", (("receipt_hashes",), "set", ["not-a-hash"])),
                ("STATE_SHAPE", (("structural_remaining",), "set", -1)),
                ("STATE_SHAPE", (("structural_remaining",), "set", True)),
                ("STATE_SHAPE", (("structural_remaining",), "set", {})),
                ("INVALID_TIMESTAMP", (("activated_at",), "set", {})),
                ("INVALID_TIMESTAMP", (("activated_at",), "set", "invalid-time")),
                ("STATE_REVOKED_GRANTS", (("revoked_grants",), "set", [[]])),
                ("STATE_SHAPE", (("grants",), "set", {"bad": []})),
                ("STATE_SHAPE", (("permits", permit_hash, "body"), "set", [])),
                ("STATE_SHAPE", (("permits", permit_hash, "consumed"), "set", 1)),
                ("STATE_SHAPE", (("permits", permit_hash, "invalidated_reason"), "set", [])),
                ("STATE_SHAPE", (("committed_resources", 0, "debits"), "set", [])),
                ("STATE_SHAPE", (("committed_resources", 0, "debits"), "set", {"bad": -1})),
                ("STATE_SHAPE", (("structural_remaining",), "set", declaration["structural_budget"]["capacity"] + 1)),
                ("STATE_IDEMPOTENCY_PAIR", (("idempotency",), "set", {"broken": ["not-a-hash", {}]})),
                ("STATE_EXECUTION_REPLAYS_PAIR", (("execution_replays",), "set", {"broken": ["A" * 64, []]})),
            )
            reads = (
                ("observer", lambda: reader.observer_projection(actor_scope=ROLE_ARCHITECT)),
                ("permit", lambda: reader.architect_permit(permit_hash, actor_scope=ROLE_ARCHITECT)),
                ("decision", lambda: reader.architect_decision(result["request_hash"], actor_scope=ROLE_ARCHITECT)),
                ("registry", lambda: reader.registry_record(declaration["connector"]["connector_id"], actor_scope=ROLE_ARCHITECT)),
                ("head", lambda: reader.ledger_head(ROLE_ARCHITECT)),
                ("evaluate", lambda: reader.evaluate_intent(intent, fixture.evidence, actor_scope=ROLE_OPERATOR)),
                ("reopen", lambda: UniversalConnectionLedger(
                    profile, declaration, signing_key=b"synthetic-reference-signing-key",
                    clock=fixture.clock, state_path=state_path,
                runtime_mode="demonstration")),
            )

            def install(payload):
                connection = writer._state_store.begin_immediate()
                try:
                    writer._state_store.save(
                        connection, writer.declaration_hash, writer.profile_hash,
                        b"synthetic-reference-signing-key", payload,
                    )
                    connection.commit()
                finally:
                    connection.close()

            def stored_row():
                with closing(sqlite3.connect(state_path)) as connection:
                    return connection.execute("SELECT * FROM ledger_state").fetchall()

            corruptions = [(code, operation[0][0], self._corrupt(state, (operation,))) for code, operation in rows]
            corruptions.append(("STATE_SHAPE", "$", []))
            for code, state_field, changed in corruptions:
                install(changed)
                before = stored_row()
                for surface, call in reads:
                    with self.subTest(state_refusal=code, state_field=state_field, surface=surface):
                        # assertRaisesRegex is the form the failure-surface tracer credits: it counts
                        # a code as asserted and witnessed through this context, and the recorded
                        # baseline lists these rows' codes as asserted here. An exception of another
                        # type leaves that context, and is turned into a failure naming it rather
                        # than an error, as the caught form this replaces did.
                        try:
                            with self.assertRaisesRegex(IntegrityViolation, rf"^{code}(:|$)"):
                                call()
                        except AssertionError:
                            raise
                        except Exception as exc:  # noqa: BLE001 - reported as the failure
                            self.fail(f"not an IntegrityViolation: {exc!r}")
                        self.assertEqual(stored_row(), before, "refusal changed durable state")
                install(state)
                with self.subTest(state_control=code):
                    self.assertEqual(reader.ledger_head(ROLE_ARCHITECT), writer.ledger.head())
                    self.assertEqual(reader._snapshot_state(), state)

            for code, column in (("STATE_HASH_FAILURE", "state_hash"), ("STATE_MAC_FAILURE", "state_mac")):
                with closing(sqlite3.connect(state_path)) as connection:
                    connection.execute(f"UPDATE ledger_state SET {column} = ?", ("0" * 64,))
                    connection.commit()
                before = stored_row()
                for surface, call in reads:
                    with self.subTest(state_refusal=code, surface=surface):
                        with self.assertRaisesRegex(IntegrityViolation, rf"^{code}(:|$)"):
                            call()
                        self.assertEqual(stored_row(), before, "refusal changed durable state")
                install(state)
                with self.subTest(state_control=code):
                    self.assertEqual(reader.ledger_head(ROLE_ARCHITECT), writer.ledger.head())
                    self.assertEqual(reader._snapshot_state(), state)

    def test_restore_holds_every_stored_record_to_the_form_it_was_written_in(self) -> None:
        # A MAC-valid snapshot comes from a holder of the keys or a faulty writer. Its records
        # kept their containers and lost their content, and the operation that read a record
        # next did with it what it would. Measured on 01.11 in 24 rows: a grant whose permitted
        # actions were one string ALLOWED an action the same text as a list refuses, since `in`
        # searched the string; a grant {} left the commit as a bare KeyError, 503
        # INTERNAL_FAILURE on the wire; a valid_from that is not a time reached the client
        # channel as 400 INVALID_TIMESTAMP; a decision {} was served as stored; an event
        # without its type passed a re-signed chain; and a value nested 600 deep stopped the
        # restore as a bare RecursionError. Each is refused at restore now, per call and on
        # reopen, under a detail that names the record, so a row is met by its own check only.
        import nc25_universal_ledger as engine_module

        key = b"synthetic-reference-signing-key"
        fixture = self.fixture()
        with tempfile.TemporaryDirectory() as temporary_directory:
            state_path = Path(temporary_directory) / "ledger-state.sqlite3"
            writer, profile, declaration, intent = self.persistent_engine(fixture, state_path)

            def reopen():
                return UniversalConnectionLedger(
                    profile, declaration, signing_key=key, clock=fixture.clock,
                    state_path=state_path,
                    runtime_mode="demonstration")

            allowed = self.allow_permit(fixture, writer, intent)
            writer.commit_execution(
                fixture.execution_request(writer, allowed, intent),
                actor_scope=ROLE_EXECUTOR,
                route_permit_hash=allowed["permit_hash"],
            )
            refused_intent = copy.deepcopy(intent)
            refused_intent["idempotency_key"] = intent["idempotency_key"] + "-refused"
            refused_intent["target_system_id"] = "local-fallback"
            refused = writer.evaluate_intent(
                refused_intent, fixture.evidence, actor_scope=ROLE_OPERATOR
            )
            self.assertEqual(refused["disposition"], "REFUSAL")
            state = writer._snapshot_state()
            reader = reopen()

            # The three wire records are held to the schemas' own field sets, so a schema that
            # gains or loses a field and an engine that does not follow it disagree here. The
            # sets without a schema - the event, the decisions, the receipt seed - need no row
            # of their own: the writer reloads its own state on its next call, so a set that
            # drifts from what the engine writes refuses the writer itself, measured, before
            # this test reaches its first row. A set the engine does not declare reads as
            # empty, so the tie fails as a failure and the rows below still run.
            schemas = json.loads(
                (ROOT / "core" / "schemas" / "runtime-contracts.schema.json").read_text(
                    encoding="utf-8"
                )
            )["$defs"]
            for name, constant in (
                ("execution_permit", "PERMIT_BODY_FIELDS"),
                ("operator_result", "OPERATOR_RESULT_FIELDS"),
                ("execution_receipt", "RECEIPT_FIELDS"),
            ):
                fields = set(getattr(engine_module, constant, frozenset()))
                with self.subTest(form=name):
                    self.assertEqual(set(schemas[name]["required"]), fields)
                    self.assertEqual(set(schemas[name]["properties"]), fields)
            events = state["ledger_events"]
            kinds = {event["event_type"]: index for index, event in enumerate(events)}
            self.assertEqual(
                set(kinds),
                {"DECLARATION_ACTIVATED", "AUTHORITY_GRANTED", "PERMIT_ISSUED",
                 "EXECUTION_RECORDED", "INTENT_NON_EXECUTABLE"},
            )
            # Control: the honest state - both decisions and both results, a permit, a
            # receipt and every event kind above - restores per call and on reopen. A check
            # that refused everything would meet every row below.
            try:
                self.assertEqual(reader.ledger_head(ROLE_ARCHITECT), writer.ledger.head())
                self.assertEqual(reopen()._snapshot_state(), state)
            except ContractViolation as exc:
                self.fail(f"honest state refused on restore: {exc}")
            self.assertEqual(reader._snapshot_state(), state)

            reads = (
                ("observer", lambda: reader.observer_projection(actor_scope=ROLE_ARCHITECT)),
                ("permit", lambda: reader.architect_permit(
                    allowed["permit_hash"], actor_scope=ROLE_ARCHITECT)),
                ("decision", lambda: reader.architect_decision(
                    allowed["request_hash"], actor_scope=ROLE_ARCHITECT)),
                ("registry", lambda: reader.registry_record(
                    declaration["connector"]["connector_id"], actor_scope=ROLE_ARCHITECT)),
                ("head", lambda: reader.ledger_head(ROLE_ARCHITECT)),
                ("evaluate", lambda: reader.evaluate_intent(
                    intent, fixture.evidence, actor_scope=ROLE_OPERATOR)),
                ("reopen", reopen),
            )

            def install(payload):
                connection = writer._state_store.begin_immediate()
                try:
                    writer._state_store.save(
                        connection, writer.declaration_hash, writer.profile_hash, key, payload
                    )
                    connection.commit()
                finally:
                    connection.close()

            def refused_as(code, detail_pattern, call):
                try:
                    with self.assertRaisesRegex(
                        IntegrityViolation, rf"^{re.escape(code)}: {detail_pattern}"
                    ):
                        call()
                except AssertionError:
                    raise
                except Exception as exc:  # noqa: BLE001 - reported as the failure
                    self.fail(f"not an IntegrityViolation: {exc!r}")

            grant_id = intent["authority_grant_id"]
            permit_hash = allowed["permit_hash"]
            body = state["permits"][permit_hash]["body"]
            receipt = state["execution_replays"][permit_hash][1]
            refusal = state["decisions"][refused["request_hash"]]
            self.assertEqual(
                (refusal["gate_engaged"], refusal["gate_bit"]), (False, None),
                "fixture precondition: the refusal is recorded before the gate",
            )
            rows = (
                # First the row that ALLOWED: the permitted actions stored as one string,
                # which holds the identifier of an action the grant never listed.
                ("STATE_SHAPE", "grant: AUTHORITY_ACTIONS",
                 ("grants", grant_id, "permitted_action_ids"), "NOT_" + intent["action_id"]),
                ("STATE_SHAPE", "grant: AUTHORITY_GRANT_FIELDS", ("grants", grant_id), {}),
                ("STATE_SHAPE", "grant: INVALID_TIMESTAMP",
                 ("grants", grant_id, "valid_from"), "not-a-time"),
                ("STATE_SHAPE", "grant: key", ("grants", grant_id, "grant_id"), "another-grant"),
                ("STATE_SHAPE", "decision: missing fields",
                 ("decisions", allowed["request_hash"]), {}),
                # Zero, not one: this refusal was recorded before the gate, with no gate
                # bit, and a truthy 1 would be refused by the bit's pairing rather than by
                # the type of the flag.
                ("STATE_SHAPE", "decision: gates",
                 ("decisions", refused["request_hash"], "gate_engaged"), 0),
                # In an event, which is copied before the chain is verified: a grant or a
                # decision this deep is refused by its own form first.
                ("STATE_SHAPE", "nesting depth",
                 ("ledger_events", 0, "payload", "deep"), _nested_list(600)),
                ("STATE_SHAPE", "permit body: ttl_seconds",
                 ("permits", permit_hash, "body", "ttl_seconds"), 0),
                # A field only the hash binds. The cost is also held to the profile's
                # action, which refuses a changed cost before the hash is compared.
                ("STATE_SHAPE", "permit body: hash",
                 ("permits", permit_hash, "body", "target_system_id"), "target-elsewhere"),
                ("STATE_IDEMPOTENCY_PAIR", "result: missing fields",
                 ("idempotency", intent["idempotency_key"], 1), {}),
                ("STATE_IDEMPOTENCY_PAIR", "result: channel",
                 ("idempotency", refused_intent["idempotency_key"], 1, "channel"), "OUTPUT"),
                ("STATE_EXECUTION_REPLAYS_PAIR", "receipt: missing fields",
                 ("execution_replays", permit_hash, 1), {}),
                ("STATE_EXECUTION_REPLAYS_PAIR", "receipt: hash",
                 ("execution_replays", permit_hash, 1, "structural_debit"),
                 receipt["structural_debit"] + 1),
            )
            for code, detail, path, value in rows:
                install(self._corrupt(state, ((path, "set", value),)))
                for surface, call in reads:
                    with self.subTest(row=detail, surface=surface):
                        refused_as(code, re.escape(detail), call)
                install(state)

            # An event is held to its form only once the chain admits it, so these rows
            # re-seal the chain under the writer's signer from the changed event on. The
            # process that saw the honest head answers such a row as a rollback; a cold
            # reopen has nothing to compare against, and this check is what refuses it.
            signer = writer.ledger._event_signer

            def resealed(chain, start):
                previous = chain[start - 1]["event_hash"] if start else "0" * 64
                for event in chain[start:]:
                    event["previous_event_hash"] = previous
                    event["event_hash"] = sha256_hex({
                        name: item for name, item in event.items()
                        if name not in {"event_hash", "signature"}
                    })
                    event["signature"] = dict(signer.sign(event["event_hash"].encode("ascii")))
                    previous = event["event_hash"]
                return chain

            # Control: re-sealing an unchanged chain reproduces it byte for byte.
            self.assertEqual(resealed(copy.deepcopy(events), 0), events)
            event_rows = (
                ("event: missing fields: ['event_type']", "INTENT_NON_EXECUTABLE",
                 lambda event: event.pop("event_type")),
                ("event: missing fields: ['disposition']", "INTENT_NON_EXECUTABLE",
                 lambda event: event["payload"].pop("disposition")),
                ("event: missing fields: ['outcome']", "EXECUTION_RECORDED",
                 lambda event: event["payload"]["receipt_seed"].pop("outcome")),
            )
            for detail, kind, change in event_rows:
                changed = copy.deepcopy(state)
                change(changed["ledger_events"][kinds[kind]])
                resealed(changed["ledger_events"], kinds[kind])
                install(changed)
                with self.subTest(row=detail, surface="reopen"):
                    refused_as("STATE_SHAPE", re.escape(detail), reopen)
                install(state)

            # Authenticated text the parser cannot read the way the engine wrote it. Past the
            # parser's own depth limit, 3.12 raises RecursionError and 3.14 returns the value,
            # which the depth walk then refuses: one code, by the route each interpreter takes.
            def install_text(text):
                digest = hashlib.sha256(text.encode("ascii")).hexdigest().upper()
                with closing(sqlite3.connect(state_path)) as connection:
                    connection.execute(
                        "UPDATE ledger_state SET state_json = ?, state_hash = ?, state_mac = ?",
                        (text, digest, engine_module.hmac_hex(key, digest)),
                    )
                    connection.commit()

            for label, text, detail_pattern in (
                ("state_json: syntax", "{", "state_json"),
                ("state_json: depth", '{"deep": ' + "[" * 50000 + "]" * 50000 + "}",
                 "(state_json|nesting depth)"),
            ):
                install_text(text)
                for surface, call in reads:
                    with self.subTest(row=label, surface=surface):
                        refused_as("STATE_SHAPE", detail_pattern, call)
                install(state)

            # A grant is held to its contract less the one check that belongs to the moment
            # of issue: past its window the stored grant is history, and it restores.
            fixture.clock.advance(seconds=1_000_000_000)
            with self.subTest(row="historical grant past its window"):
                try:
                    restored = reopen()
                except ContractViolation as exc:
                    self.fail(f"historical grant past its window refused on restore: {exc}")
                self.assertEqual(restored._snapshot_state(), state)

    # ---- the approved payload hash in the permit body --------------------------
    @staticmethod
    def payload_permit(fixture, engine, intent, suffix: str, payload_hash: str) -> dict:
        """The body of the permit a request with this payload hash is issued."""
        changed, evidence = universal_tests.unique_intent(intent, fixture.evidence, suffix)
        changed["payload_hash"] = payload_hash
        result = engine.evaluate_intent(changed, evidence, actor_scope=ROLE_OPERATOR)
        return engine.architect_permit(result["permit_hash"], actor_scope=ROLE_ARCHITECT)["permit_body"]

    @staticmethod
    def earlier_release_state(engine, state: dict) -> dict:
        """The state as an SDK before 01.13.03 left it, in which no permit body holds a payload hash.

        Each permit keeps its record under the hash and the signature of the shorter body, every
        record that names the permit follows, and the chain is sealed again from the first
        changed event on.
        """
        changed = copy.deepcopy(state)
        renamed = {}
        for old_hash, record in list(changed["permits"].items()):
            body = {key: value for key, value in record["body"].items() if key != "payload_hash"}
            new_hash = renamed[old_hash] = sha256_hex(body)
            del changed["permits"][old_hash]
            changed["permits"][new_hash] = dict(
                record, body=body, permit_hash=new_hash,
                signature=dict(engine._permit_signer.sign(new_hash.encode("ascii"))),
            )
        for decision in changed["decisions"].values():
            if decision.get("permit_hash") in renamed:
                decision["permit_hash"] = renamed[decision["permit_hash"]]
        for _submitted, result in changed["idempotency"].values():
            if result["permit_hash"] in renamed:
                result["permit_hash"] = renamed[result["permit_hash"]]
        previous = "0" * 64
        for event in changed["ledger_events"]:
            if event["event_type"] == "PERMIT_ISSUED":
                payload = event["payload"]
                payload["permit_hash"] = payload["decision"]["permit_hash"] = renamed[payload["permit_hash"]]
                record = changed["permits"][payload["permit_hash"]]
                payload["permit_body"] = copy.deepcopy(record["body"])
                payload["permit_signature"] = copy.deepcopy(record["signature"])
            event["previous_event_hash"] = previous
            previous = event["event_hash"] = sha256_hex(
                {name: item for name, item in event.items() if name not in {"event_hash", "signature"}}
            )
            event["signature"] = dict(engine.ledger._event_signer.sign(previous.encode("ascii")))
        return changed

    @staticmethod
    def rekeyed_permit(state: dict, body: dict) -> dict:
        """The state with its one permit holding this body, stored under the hash of this body."""
        changed = copy.deepcopy(state)
        ((_old_hash, record),) = changed["permits"].items()
        permit_hash = sha256_hex(body)
        changed["permits"] = {permit_hash: dict(record, body=body, permit_hash=permit_hash)}
        return changed

    def restore_detail(self, state: dict) -> str | None:
        """What a fresh engine answers to this state, or None when it restores."""
        reader, _intent, _grant = self.fixture().engine()
        try:
            reader._restore_state(copy.deepcopy(state))
        except IntegrityViolation as refused:
            behind = refused.__cause__
            if isinstance(behind, ContractViolation) and behind.detail and refused.detail.endswith(behind.detail):
                self.assertIn(behind.code, ("STATE_SHAPE", refused.code), "THE_CHECK_BEHIND_NAMES_THE_FORM")
            return f"{refused.code}: {refused.detail}"
        return None

    def test_a_permit_seals_the_payload_hash_of_its_own_intent(self) -> None:
        fixture = self.fixture()
        engine, intent, _grant = fixture.engine()
        for suffix, value in (("payload-a", "AB" * 32), ("payload-b", "CD" * 32)):
            body = self.payload_permit(fixture, engine, intent, suffix, value)
            self.assertEqual(body.get("payload_hash"), value, "PERMIT_SEALS_THE_INTENTS_PAYLOAD_HASH")

    def test_a_permit_seals_the_payload_hash_in_upper_case(self) -> None:
        fixture = self.fixture()
        engine, intent, _grant = fixture.engine()
        body = self.payload_permit(fixture, engine, intent, "payload-case", "ab" * 32)
        self.assertEqual(body.get("payload_hash"), "AB" * 32, "SEALED_PAYLOAD_HASH_IS_UPPER_CASE")

    def test_the_permit_hash_and_the_issue_event_cover_the_whole_permit_body(self) -> None:
        fixture = self.fixture()
        engine, intent, _grant = fixture.engine()
        result = self.allow_permit(fixture, engine, intent)
        view = engine.architect_permit(result["permit_hash"], actor_scope=ROLE_ARCHITECT)
        self.assertEqual(sha256_hex(view["permit_body"]), view["permit_hash"], "PERMIT_HASH_IS_OVER_THE_WHOLE_BODY")
        issued = next(event for event in engine.ledger.events_copy() if event["event_type"] == "PERMIT_ISSUED")
        self.assertEqual(issued["payload"]["permit_body"], view["permit_body"], "ISSUE_EVENT_HOLDS_THE_WHOLE_BODY")

    def test_a_permit_of_an_earlier_release_restores_and_commits(self) -> None:
        # The body without a payload hash is what 01.13.02 issued. It restores under its own
        # hash, a permit issued beside it holds the field, and the state with both restores.
        fixture = self.fixture()
        engine, intent, _grant = fixture.engine()
        self.allow_permit(fixture, engine, intent)
        earlier = self.earlier_release_state(engine, engine._snapshot_state())
        self.assertIsNone(self.restore_detail(earlier), "EARLIER_PERMIT_BODY_RESTORES")
        reader, _intent, _grant = fixture.engine()
        reader._restore_state(earlier)
        ((permit_hash, record),) = reader.permits.items()
        self.assertNotIn("payload_hash", record.body)
        receipt = reader.commit_execution(
            fixture.execution_request(reader, {"permit_hash": permit_hash}, intent),
            actor_scope=ROLE_EXECUTOR, route_permit_hash=permit_hash,
        )
        self.assertEqual(receipt["outcome"], "COMMITTED", "EARLIER_PERMIT_BODY_COMMITS")
        self.payload_permit(fixture, reader, intent, "payload-beside", "AB" * 32)
        both = reader._snapshot_state()
        self.assertEqual(
            sorted("payload_hash" in item["body"] for item in both["permits"].values()), [False, True]
        )
        self.assertIsNone(self.restore_detail(both), "STATE_WITH_BOTH_PERMIT_FORMS_RESTORES")

    def test_a_payload_hash_removed_from_a_stored_permit_is_refused(self) -> None:
        fixture = self.fixture()
        engine, intent, _grant = fixture.engine()
        result = self.allow_permit(fixture, engine, intent)
        state = engine._snapshot_state()
        self.assertIsNone(self.restore_detail(state), "HONEST_PERMIT_BODY_RESTORES")
        state["permits"][result["permit_hash"]]["body"].pop("payload_hash", None)
        self.assertEqual(
            self.restore_detail(state), "STATE_SHAPE: permit body: hash", "PAYLOAD_HASH_REMOVED_IS_REFUSED"
        )

    def test_a_payload_hash_added_to_an_earlier_permit_is_refused(self) -> None:
        fixture = self.fixture()
        engine, intent, _grant = fixture.engine()
        self.allow_permit(fixture, engine, intent)
        state = self.earlier_release_state(engine, engine._snapshot_state())
        ((_permit_hash, record),) = state["permits"].items()
        record["body"]["payload_hash"] = "F" * 64
        self.assertEqual(
            self.restore_detail(state), "STATE_SHAPE: permit body: hash", "PAYLOAD_HASH_ADDED_IS_REFUSED"
        )

    def test_a_stored_payload_hash_that_is_no_hash_is_refused(self) -> None:
        fixture = self.fixture()
        engine, intent, _grant = fixture.engine()
        result = self.allow_permit(fixture, engine, intent)
        state = engine._snapshot_state()
        body = dict(state["permits"][result["permit_hash"]]["body"], payload_hash="not-a-hash")
        self.assertEqual(
            self.restore_detail(self.rekeyed_permit(state, body)), "STATE_SHAPE: permit body: not-a-hash",
            "STORED_PAYLOAD_HASH_FORM_IS_CHECKED",
        )

    def test_an_earlier_permit_body_is_held_to_its_exact_field_set(self) -> None:
        fixture = self.fixture()
        engine, intent, _grant = fixture.engine()
        self.allow_permit(fixture, engine, intent)
        state = self.earlier_release_state(engine, engine._snapshot_state())
        ((_permit_hash, record),) = state["permits"].items()
        self.assertEqual(
            self.restore_detail(self.rekeyed_permit(state, dict(record["body"], stray_field="x"))),
            "STATE_SHAPE: permit body: unknown fields: ['stray_field']", "EARLIER_PERMIT_BODY_IS_EXACT",
        )

    def test_a_permit_record_whose_payload_hash_changed_is_neither_verified_nor_committed(self) -> None:
        fixture = self.fixture()
        engine, intent, _grant = fixture.engine()
        result = self.allow_permit(fixture, engine, intent)
        permit_hash = result["permit_hash"]
        request = fixture.execution_request(engine, result, intent)
        record = engine.permits[permit_hash]
        original = copy.deepcopy(record.body)

        def verify():
            return engine.architect_permit_verification(permit_hash, actor_scope=ROLE_ARCHITECT)

        def commit():
            return engine.commit_execution(request, actor_scope=ROLE_EXECUTOR, route_permit_hash=permit_hash)

        self.assertTrue(verify()["verified"], "UNTOUCHED_PERMIT_VERIFIES")
        for marker, body in (
            ("CHANGED_PAYLOAD_HASH_IS_REFUSED", dict(original, payload_hash="F" * 64)),
            ("REMOVED_PAYLOAD_HASH_IS_REFUSED",
             {key: value for key, value in original.items() if key != "payload_hash"}),
        ):
            for call in (verify, commit):
                with self.subTest(change=marker, call=call.__name__):
                    record.body = copy.deepcopy(body)
                    with self.assertRaisesRegex(IntegrityViolation, "^PERMIT_HASH_FAILURE(:|$)", msg=marker):
                        call()
        record.body = original

    def test_action_target_pair_is_bound_by_declaration(self) -> None:
        fixture = self.fixture()
        engine, intent, _ = fixture.engine()
        intent = copy.deepcopy(intent)
        intent["target_system_id"] = "local-fallback"
        result = engine.evaluate_intent(
            intent,
            fixture.evidence,
            actor_scope=ROLE_OPERATOR,
        )
        decision = engine.architect_decision(
            result["request_hash"],
            actor_scope=ROLE_ARCHITECT,
        )
        self.assertEqual(result["disposition"], "REFUSAL")
        self.assertEqual(decision["message_code"], "ACTION_TARGET_MISMATCH")

    def test_observer_projection_uses_public_message_code(self) -> None:
        fixture = self.fixture()
        engine, intent, _ = fixture.engine()
        intent = copy.deepcopy(intent)
        intent["target_system_id"] = "local-fallback"
        result = engine.evaluate_intent(
            intent,
            fixture.evidence,
            actor_scope=ROLE_OPERATOR,
        )
        projection = engine.observer_projection(actor_scope=ROLE_ARCHITECT)
        self.assertEqual(result["message_code"], "EXECUTION_DENIED")
        self.assertEqual(projection[-1]["message_code"], "EXECUTION_DENIED")

        success_engine, success_intent, _ = fixture.engine()
        success_result = success_engine.evaluate_intent(
            success_intent,
            fixture.evidence,
            actor_scope=ROLE_OPERATOR,
        )
        success_request = fixture.execution_request(
            success_engine, success_result, success_intent
        )
        success_engine.commit_execution(
            success_request,
            actor_scope=ROLE_EXECUTOR,
            route_permit_hash=success_request["permit_hash"],
        )
        success_projection = success_engine.observer_projection(
            actor_scope=ROLE_ARCHITECT
        )
        self.assertEqual(
            success_result["message_code"], "EXECUTION_AUTHORIZED"
        )
        self.assertEqual(
            success_projection[-1]["message_code"], "EXECUTION_AUTHORIZED"
        )
        self.assertNotEqual(
            success_projection[-1]["message_code"], "EXECUTION_RECORDED"
        )
        self.assertEqual(
            PUBLIC_MESSAGE_CODES,
            frozenset(
                {
                    "EXECUTION_AUTHORIZED",
                    "EXECUTION_DENIED",
                    "HUMAN_REVIEW_REQUIRED",
                }
            ),
        )
        self.assertLessEqual(
            {
                projection[-1]["message_code"],
                success_projection[-1]["message_code"],
            },
            PUBLIC_MESSAGE_CODES,
        )

        # Fault the internal translator after a valid event exists, keeping
        # the public vocabulary intact; observer output must still refuse it.
        before = engine._snapshot_state()
        with patch.object(engine, "_public_message_code", return_value="UNRECOGNIZED"):
            with self.assertRaisesRegex(IntegrityViolation, "^PUBLIC_MESSAGE_CODE_INVALID(:|$)"):
                engine.observer_projection(actor_scope=ROLE_ARCHITECT)
        self.assertEqual(engine._snapshot_state(), before)
        self.assertEqual(engine.observer_projection(actor_scope=ROLE_ARCHITECT), projection)

    def test_failed_execution_is_not_projected_as_authorized(self) -> None:
        fixture = self.fixture()
        engine, intent, _ = fixture.engine()
        result = engine.evaluate_intent(
            intent, fixture.evidence, actor_scope=ROLE_OPERATOR
        )
        authorized_before = sum(
            1
            for record in engine.observer_projection(actor_scope=ROLE_ARCHITECT)
            if record["message_code"] == "EXECUTION_AUTHORIZED"
        )
        request = fixture.execution_request(engine, result, intent, outcome="FAILED")
        receipt = engine.commit_execution(
            request,
            actor_scope=ROLE_EXECUTOR,
            route_permit_hash=request["permit_hash"],
        )
        self.assertEqual(receipt["outcome"], "FAILED")
        authorized_after = sum(
            1
            for record in engine.observer_projection(actor_scope=ROLE_ARCHITECT)
            if record["message_code"] == "EXECUTION_AUTHORIZED"
        )
        # A FAILED commit must add no EXECUTION_AUTHORIZED to the observer feed;
        # otherwise a failed execution is indistinguishable from a committed one
        # on the observer's monitoring surface.
        self.assertEqual(authorized_after, authorized_before)
        # And the other direction: a COMMITTED execution adds exactly one.
        committed, committed_intent, _ = fixture.engine()
        allowed = committed.evaluate_intent(committed_intent, fixture.evidence, actor_scope=ROLE_OPERATOR)

        def authorized(on) -> int:
            return sum(1 for row in on.observer_projection(actor_scope=ROLE_ARCHITECT)
                       if row["message_code"] == "EXECUTION_AUTHORIZED")

        before = authorized(committed)
        committed.commit_execution(
            fixture.execution_request(committed, allowed, committed_intent),
            actor_scope=ROLE_EXECUTOR,
            route_permit_hash=allowed["permit_hash"],
        )
        self.assertEqual(authorized(committed), before + 1, "a COMMITTED execution was not projected as authorized")

    def test_review_bundle_is_deterministic_and_manifest_bound(self) -> None:
        manifest = json.loads(
            (ROOT / "PACKAGE-MANIFEST.json").read_text(encoding="utf-8")
        )
        expected_paths = sorted(
            [item["path"] for item in manifest["files"]]
            + ["PACKAGE-MANIFEST.json"]
        )
        with tempfile.TemporaryDirectory() as temporary_directory:
            first_path = Path(temporary_directory) / "first.md"
            second_path = Path(temporary_directory) / "second.md"
            first = build_artifact(ROOT, first_path)
            second = build_artifact(ROOT, second_path)
            first_bytes = first_path.read_bytes()
            self.assertEqual(first, second)
            self.assertEqual(first_bytes, second_path.read_bytes())
            self.assertEqual(
                first["artifact_sha256"],
                hashlib.sha256(first_bytes).hexdigest().upper(),
            )
            self.assertEqual(first["file_count"], len(expected_paths))
            artifact_lines = first_bytes.decode("utf-8").splitlines()
            actual_paths = [
                line.removeprefix("## FILE: /")
                for line in artifact_lines
                if line.startswith("## FILE: /")
            ]
            self.assertEqual(actual_paths, expected_paths)
            self.assertIn(
                f"Baseline format: {BASELINE_FORMAT}", artifact_lines
            )

    @staticmethod
    def _acceptance_report_binding(root: Path) -> tuple[str, str]:
        from run_acceptance import bound_bytes

        return bound_bytes(json.loads((root / "PACKAGE-MANIFEST.json").read_text(encoding="utf-8")))

    def _acceptance_report_fixture(self, external_core: dict | None, root: Path = ROOT) -> dict:
        # Pinned figures. Two are read back by an assertion, which keeps its
        # own literal on purpose - an expectation derived from this fixture
        # would compare the fixture with itself and hold on every model, a
        # tautology that cannot fail; two independent statements, pinned to
        # agree. The verifier's figure is not chosen: the generator refuses
        # any figure but its own check count, so it is the one live number.
        _SYNTHETIC_STEP_FIGURES = {
            # Outside the derived band 1000+index, so a figure landing in the wrong
            # row is visible: 1005 was also what index 5 derives, and the row it
            # pins is index 4.
            "contract_regressions": 2005,
            "failure_surface_ratchet": 2009,
            "package_verifier": len(ALL_PACKAGE_CHECK_IDS),
        }
        manifest_digest, document_sha256 = self._acceptance_report_binding(root)
        results = {
            "format": "nc25-acceptance-results/v1",
            "report_state": "PROVISIONAL",
            "example_checks": {"id": "example_checks", "status": "PASS", "passed": 7, "total": 7},
            "completed_utc": "2030-02-03T04:05:06Z",
            "status": "PASS",
            "bound_manifest_digest": manifest_digest,
            "bound_document_sha256": document_sha256,
            "acceptance_steps": {
                "passed": len(GATE_ROWS),
                "total": len(GATE_ROWS),
            },
            # The step list is DERIVED from the gate rows rather than written
            # out again: a list written out twice is a second writer of one
            # list, and an added step would break this fixture rather than the
            # thing the fixture guards.
            #
            # Deliberately impossible figures, and that property survives the
            # derivation. What this fixture tests is that the generator carries
            # ITS INPUT into the report, so the numbers must not be mistakable
            # for live counts: plausible figures read as a stale copy of real
            # ones and invite exactly that misreading. The ids pinned above
            # are the exceptions, each for the reason given there.
            "steps": [
                {
                    "id": step_id,
                    "status": "PASS",
                    "passed": _SYNTHETIC_STEP_FIGURES.get(step_id, 1000 + index),
                    "total": _SYNTHETIC_STEP_FIGURES.get(step_id, 1000 + index),
                }
                for index, step_id in enumerate(GATE_ROWS)
            ],
        }
        if external_core is not None:
            results["external_core"] = external_core
        return results

    def _acceptance_geometry_fixture(self, root: Path = ROOT) -> dict:
        _, document_sha256 = self._acceptance_report_binding(root)
        return {
            "status": "GREEN",
            "page_count": 19,
            "page_sizes": [[612.0, 792.0]],
            "hard_issue_count": 0,
            "warning_count": 7,
            "source_docx_sha256": document_sha256,
        }

    def _render_acceptance_report(
        self,
        external_core: dict | None,
        package_verifier_total: int | None = None,
        geometry_overrides: dict | None = None,
    ):
        if package_verifier_total is None:
            package_verifier_total = len(ALL_PACKAGE_CHECK_IDS)
        fixture_geometry = self._acceptance_geometry_fixture()
        for key, value in (geometry_overrides or {}).items():
            if value is None:
                fixture_geometry.pop(key, None)
            else:
                fixture_geometry[key] = value
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        temporary = Path(workspace.name)
        report = temporary / "ACCEPTANCE-REPORT.md"
        results = temporary / "acceptance.json"
        geometry = temporary / "geometry.json"
        report.write_text(
            (ROOT / "ACCEPTANCE-REPORT.md").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        acceptance = self._acceptance_report_fixture(external_core)
        for step in acceptance["steps"]:
            if step["id"] == "package_verifier":
                step["passed"] = package_verifier_total
                step["total"] = package_verifier_total
                break
        results.write_text(json.dumps(acceptance), encoding="utf-8")
        geometry.write_text(json.dumps(fixture_geometry), encoding="utf-8")
        update_report(report, results, geometry)
        return report.read_text(encoding="utf-8")

    def test_a_geometry_file_whose_lists_agree_with_its_counts_is_published(self) -> None:
        """A count is held to the list beside it, and an agreeing file still renders.

        The refusal rows plant a count that disagrees with its list - zero hard findings
        beside one listed, seven warnings beside none. Without this control a gate that
        refused every file carrying a list at all would satisfy them both, and the audit's
        own output carries the lists on every run.
        """
        rendered = self._render_acceptance_report(
            {"source_mode": "strict", "external_source_checks": "PASS"},
            geometry_overrides={
                "hard_issues": [],
                "warnings": [{"code": "PAGE_SIZE"} for _ in range(7)],
            },
        )
        self.assertIn("Verification date: `2030-02-03 UTC`", rendered)

    def test_the_generator_refuses_a_same_named_module_from_another_tree(self) -> None:
        """The bootstrap imports are held to files in this tree, not to their names.

        `sys.path` decides where a module is FOUND, not which one is BOUND: a module of the
        same name already in `sys.modules` is handed over untouched. Measured before the
        check existed - a planted `verify_package` with no file at all was the module this
        generator bound, and its check ids and digest rule are what the report publishes.
        The control is the same import with nothing planted.
        """
        with tempfile.TemporaryDirectory() as directory:
            planted = Path(directory) / "planted.py"
            # The package root goes on the path explicitly: a script run from another
            # directory puts its OWN directory there, not the working directory.
            preamble = "import sys\nsys.path.insert(0, %r)\n" % str(ROOT)
            planted.write_text(
                preamble
                + "import types\n"
                "sys.modules['verify_package'] = types.ModuleType('verify_package')\n"
                "import tools.build_acceptance_report\n",
                encoding="utf-8",
                newline="\n",
            )
            clean = Path(directory) / "clean.py"
            clean.write_text(
                preamble
                + "import tools.build_acceptance_report as g\n"
                "print(g.verify_package.__file__)\n",
                encoding="utf-8",
                newline="\n",
            )
            # The runner's guard too: a planted `run_acceptance` must carry `bound_bytes`,
            # or the `from run_acceptance import bound_bytes` before the guard fails first.
            planted_runner = Path(directory) / "planted_runner.py"
            planted_runner.write_text(
                preamble
                + "import types\n"
                "runner = types.ModuleType('run_acceptance')\n"
                "runner.bound_bytes = lambda manifest: ('', '')\n"
                "sys.modules['run_acceptance'] = runner\n"
                "import tools.build_acceptance_report\n",
                encoding="utf-8",
                newline="\n",
            )
            refused = subprocess.run(
                [sys.executable, "-B", str(planted)],
                cwd=str(ROOT), capture_output=True, text=True, check=False)
            refused_runner = subprocess.run(
                [sys.executable, "-B", str(planted_runner)],
                cwd=str(ROOT), capture_output=True, text=True, check=False)
            admitted = subprocess.run(
                [sys.executable, "-B", str(clean)],
                cwd=str(ROOT), capture_output=True, text=True, check=False)
        self.assertNotEqual(refused.returncode, 0, refused.stdout)
        self.assertIn("ACCEPTANCE_VERIFIER_MODULE_FOREIGN", refused.stderr)
        self.assertNotEqual(refused_runner.returncode, 0, "the runner's import guard is not driven")
        self.assertIn("ACCEPTANCE_RUNNER_MODULE_FOREIGN", refused_runner.stderr, "the runner's import guard is not driven")
        self.assertEqual(admitted.returncode, 0, admitted.stderr)
        self.assertEqual(
            Path(admitted.stdout.strip()).resolve().parent, (ROOT / "tests").resolve())

    def test_acceptance_report_command_tokens(self) -> None:
        """Require the canonical command and reject complete literal launcher invocations."""
        canonical = "python -B tests/run_acceptance.py"
        source = (ROOT / "ACCEPTANCE-REPORT.md").read_text(encoding="utf-8")
        self.assertEqual(source.count(canonical), 1)
        cases = [
            ("canonical", source, False),
            ("inline punctuation", source.replace(canonical, "`" + canonical + "`."), False),
            ("bare punctuation", source.replace(canonical, canonical + "."), False),
            ("hyphenated executable", source.replace(canonical, "not-" + canonical), True),
            ("filename suffix", source.replace(canonical, canonical + ".backup"), True),
            ("executable path", source.replace(canonical, "other/" + canonical), True),
        ]
        forbidden = [
            r'& "C:\Windows\py.exe" -3 -B tests/run_acceptance.py',
            r'&"C:\Windows\py.exe" -3 -B tests/run_acceptance.py',
            r"& 'C:\Program Files\Python Launcher\py.exe' -3 -B tests/run_acceptance.py",
            'py -3 -X "utf8" -B tests/run_acceptance.py',
            "py -3 -W 'ignore' tests/run_acceptance.py",
            "py -3 --check-hash-based-pycs always tests/run_acceptance.py",
            r'"C:\Program Files\pyw.exe" -3 "D:\work with spaces\tests\run_acceptance.py"',
            "`py -3 -B tests/run_acceptance.py`.",
            "(py -3 tests/run_acceptance.py)",
            "echo ready;py -3 tests/run_acceptance.py",
            "py -3 tests/run_acceptance.py;echo done",
            "py -3 tests/run_acceptance.py|echo done",
            "py\t-3\ttests/run_acceptance.py",
            # Backticks are read as spaces rather than removed: removed, the colon would
            # sit against `py` and the command would no longer start at a boundary.
            "Invocation:`py -3 tests/run_acceptance.py`",
            # `-c` takes a value and ENDS the options, so Python runs no script after it:
            # this line does not invoke the file and is refused anyway, because the
            # generic switch branch reads `-c` like any other switch and the quoted path
            # follows it directly. The row keeps that over-refusal deliberate - it can
            # only refuse a line, never admit an invocation - rather than leaving it to
            # be discovered again. Its twin is in the allowed list below.
            'py -3 -c "tests/run_acceptance.py"',
        ]
        # Horizontal whitespace joins tokens whatever its code point: PowerShell reads a
        # no-break space as a separator (measured), and the joiner once narrowed to space
        # and tab let these three through.
        forbidden.extend(
            "py" + space + "-3" + space + "tests/run_acceptance.py"
            for space in ("\u00a0", "\u2009", "\u3000")
        )
        allowed = [
            "not-py -3 tests/run_acceptance.py",
            "py.backup -3 tests/run_acceptance.py",
            "py -3 tests/run_acceptance.py.backup",
            'py -3 "tests/run_acceptance.py.backup"',
            "py -3 'tests/run_acceptance.py.backup'",
            '"not-py" -3 tests/run_acceptance.py',
            '"py.exe.backup" -3 tests/run_acceptance.py',
            "py -3 the tests/run_acceptance.py file",
            "`py` -3\n`tests/run_acceptance.py`",
            # The twin of the `-c` row above, and the asymmetry between them is the
            # scan's, not Python's: `-m` takes a MODULE name, so the script path does not
            # stand directly after the switch and the options group ends at a token that
            # is neither switch nor script. Neither line invokes the file; one is refused
            # and the other is not, and both are written down so the next reader measures
            # the guard instead of inferring it.
            "py -3 -m json.tool tests/run_acceptance.py",
        ]
        allowed.extend(
            "py -3" + separator + "tests/run_acceptance.py"
            for separator in ("\v", "\f", "\x1c", "\x85", "\u2028", "\u2029")
        )
        for forbidden_shape, commands in ((True, forbidden), (False, allowed)):
            for command in commands:
                cases.append((command, command + "\n" + source, forbidden_shape))
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            report = work / "report.md"
            acceptance = work / "acceptance.json"
            geometry = work / "geometry.json"
            acceptance.write_text(json.dumps(self._acceptance_report_fixture(
                {"source_mode": "strict", "external_source_checks": "PASS"},
            )), encoding="utf-8")
            geometry.write_text(json.dumps(self._acceptance_geometry_fixture()), encoding="utf-8")
            for name, text, refused in cases:
                with self.subTest(command_case=name):
                    report.write_text(text, encoding="utf-8")
                    before = report.read_bytes()
                    if refused:
                        with self.assertRaisesRegex(ValueError, "^REPORT_CANONICAL_COMMAND$"):
                            update_report(report, acceptance, geometry)
                        self.assertEqual(report.read_bytes(), before)
                    else:
                        update_report(report, acceptance, geometry)
                        self.assertIn(
                            "Verification date: `2030-02-03 UTC`",
                            report.read_text(encoding="utf-8"),
                        )
                    self.assertEqual(list(work.glob("*.tmp")), [])

    def test_the_report_terminal_line_names_the_gate_rows(self) -> None:
        """The report's required terminal result is the count the gate rows make.

        `ACCEPTANCE_STEPS=9/9 PASS` stands in the report as a literal the generator never
        rewrites - the table rows, the date, the status and the sections it owns are
        rewritten, and this line is none of them - so a tenth gate row would have left it
        naming nine while every row beside it moved. Held here against `GATE_ROWS`, the one
        home of that count: the line stays hand-kept, and this is what keeps it honest.
        """
        report = (ROOT / "ACCEPTANCE-REPORT.md").read_text(encoding="utf-8")
        lines = re.findall(r"^ACCEPTANCE_STEPS=(\d+)/(\d+) PASS$", report, flags=re.MULTILINE)
        self.assertEqual(lines, [(str(len(GATE_ROWS)), str(len(GATE_ROWS)))])

    def test_every_rendered_count_takes_its_noun_through_plural(self) -> None:
        """No count in the generator's text is printed beside a noun frozen in the plural.

        The helper's docstring lists the nouns that bypass it, and a list read against the code
        by hand can miss a frozen noun, as the plant below does with `bytes` and `lines`. This
        makes the reading mechanical.
        The plants are the control in both directions - a frozen noun is named, and a noun
        through the helper, a function word and a `key=` label are not - so an empty answer
        on the generator is the scan finding nothing, not the scan seeing nothing.
        """
        self.assertEqual(frozen_count_nouns('x = f"{n} bytes, {m} lines"'),
                         ["1: bytes", "1: lines"])
        for silent in ('x = f"{n} {plural(n, \'byte\')}"', 'x = f"{name} is generated"',
                       'x = f"{d} pages={n}"'):
            with self.subTest(control=silent):
                self.assertEqual(frozen_count_nouns(silent), [])
        source = Path(inspect.getsourcefile(update_report)).read_text(encoding="utf-8")
        self.assertEqual(frozen_count_nouns(source), [])

    def test_acceptance_report_rejects_undeclared_table_rows(self) -> None:
        """Every row belongs to the declared table, independently of its result syntax."""
        source = (ROOT / "ACCEPTANCE-REPORT.md").read_text(encoding="utf-8")
        anchor = "| Package integrity checks |"
        self.assertEqual(source.count(anchor), 1)
        first = next(line for line in source.splitlines() if line.startswith(
            "| Functional behavior across the banking, document-release, and OTCS registry profiles |"))
        second = next(line for line in source.splitlines() if line.startswith(
            "| Semantic contracts |"))
        variants = {
            "compact extra": source.replace(anchor, "|Retired gate|`1/1 PASS`|\n" + anchor),
            "failed extra": source.replace(anchor, "| Retired gate | `FAIL` |\n" + anchor),
            "unknown result": source.replace(anchor, "| Retired gate | unknown |\n" + anchor),
            "optional edge pipes": source.replace(anchor, "Retired gate | `1/1 PASS`\n" + anchor),
            "compact duplicate": source.replace(anchor, "|Semantic contracts|`15/15 PASS`|\n" + anchor),
            "reordered": source.replace(first, "ROW_SWAP").replace(second, first).replace("ROW_SWAP", second),
            "three columns": source.replace(anchor, "| Retired gate | result | extra |\n" + anchor),
            "duplicate header": source.replace("## Bound bytes", "| Gate | Recorded result |\n|---|---:|\n\n## Bound bytes"),
        }
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            report = work / "report.md"
            acceptance = work / "acceptance.json"
            geometry = work / "geometry.json"
            acceptance.write_text(json.dumps(self._acceptance_report_fixture(
                {"source_mode": "strict", "external_source_checks": "PASS"})), encoding="utf-8")
            geometry.write_text(json.dumps(self._acceptance_geometry_fixture()), encoding="utf-8")
            report.write_text(source, encoding="utf-8")
            update_report(report, acceptance, geometry)
            self.assertIn("Verification date: `2030-02-03 UTC`", report.read_text(encoding="utf-8"))
            for name, candidate in variants.items():
                with self.subTest(name=name):
                    report.write_text(candidate, encoding="utf-8")
                    before = report.read_bytes()
                    with self.assertRaisesRegex(ValueError, r"^REPORT_GATE_ROWS$"):
                        update_report(report, acceptance, geometry)
                    self.assertEqual(report.read_bytes(), before)

    def test_acceptance_report_verifier_reads_complete_table(self) -> None:
        """The shipped verifier rejects extra, duplicate and reordered table rows."""
        import verify_package as verifier
        from spec_counts import literal_collection_size, test_method_count

        source = (ROOT / "ACCEPTANCE-REPORT.md").read_text(encoding="utf-8")
        # A source edit legitimately moves these counts before the report is rebuilt.
        # Keep this table-population fixture truthful to the currently running tests.
        current_counts = {
            "Contract regression cases": test_method_count(
                ROOT / "tests/test_contract_regressions.py", "ContractRegressions"),
            "OTCS bridge behaviour and refusal vocabulary": test_method_count(
                ROOT / "tests/test_otcs_bridge.py", "OTCSBridgeRegressions"),
            "Independent state witness and recovery": test_method_count(
                ROOT / "tests/test_state_witness.py", "ProtectedStateTests"),
            "State-witness causal mutations": literal_collection_size(
                ROOT / "tests/test_state_witness_mutations.py", "MUTATIONS"),
            "Named safety mutations": literal_collection_size(
                ROOT / "tests/test_safety_mutations.py", "EXPECTED_MUTATION_IDS"),
            "Package integrity checks": len(ALL_PACKAGE_CHECK_IDS),
        }
        for label, total in current_counts.items():
            source, matched = re.subn(
                rf"(?m)^\| {re.escape(label)} \| .*?\|$",
                f"| {label} | `{total}/{total} PASS` |", source)
            self.assertEqual(matched, 1)
        compact = "\n".join(
            "|".join(part.strip() for part in line.split("|"))
            if line.startswith("|") else line for line in source.splitlines()) + "\n"
        without_edges = "\n".join(
            line[1:-1] if line.startswith("|") and line.endswith("|") else line
            for line in compact.splitlines()) + "\n"
        header = "| Gate | Recorded result |\n|---|---:|"
        table_end = source.index("\n\n", source.index(header))
        first = next(line for line in source.splitlines() if line.startswith(
            "| Functional behavior across the banking, document-release, and OTCS registry profiles |"))
        second = next(line for line in source.splitlines() if line.startswith(
            "| Semantic contracts |"))
        refused = {
            "compact extra": source.replace("| Package integrity checks |", "|Retired gate|`1/1 PASS`|\n| Package integrity checks |"),
            "failed extra": source.replace("| Package integrity checks |", "| Retired gate | FAIL |\n| Package integrity checks |"),
            "duplicate": source.replace(second, second + "\n|Semantic contracts|`15/15 PASS`|"),
            "reordered": source.replace(first, "ROW_SWAP").replace(second, first).replace("ROW_SWAP", second),
            "missing": source.replace(second + "\n", ""),
            "malformed separator": source.replace("|---|---:|", "|---|word|"),
            "fenced table": source[:source.index(header)] + "```text\n" + source[source.index(header):table_end] + "\n\n```" + source[table_end:],
            "indented code": source[:source.index(header)] + "\n".join(
                "    " + line for line in source[source.index(header):table_end].splitlines()) + source[table_end:],
        }
        read_text = Path.read_text
        def run(candidate: str) -> list[str]:
            def reading(path, *args, **kwargs):
                if path == ROOT / "ACCEPTANCE-REPORT.md":
                    return candidate
                return read_text(path, *args, **kwargs)
            with patch.object(Path, "read_text", reading):
                return verifier.acceptance_report_row_mismatches()
        for name, candidate in (("canonical", source), ("compact", compact), ("optional edges", without_edges)):
            with self.subTest(control=name):
                self.assertEqual(run(candidate), [])
        for name, candidate in refused.items():
            with self.subTest(refusal=name):
                self.assertIn("gate-row table population or order differs from declared rows", run(candidate))
        lines = source.splitlines()
        header_index = lines.index("| Gate | Recorded result |")
        separator_index = header_index + 1
        body_indices = list(range(separator_index + 1, next(
            index for index in range(separator_index + 1, len(lines))
            if not lines[index].strip())))
        self.assertEqual(len(body_indices), len(GATE_ROWS))
        # Markdown permits up to three leading spaces on each table line.
        # A leading tab reaches column four, including after one to three spaces.
        # Hold the header, delimiter and both ends of the body to the same rule.
        for site, indices in (
            ("header", [header_index]),
            ("separator", [separator_index]),
            ("first body row", [body_indices[0]]),
            ("last body row", [body_indices[-1]]),
            ("whole table", [header_index, separator_index, *body_indices]),
        ):
            for prefix in ("", " ", "  ", "   ", "    ", "\t", " \t", "  \t", "   \t"):
                with self.subTest(indentation_site=site, prefix=repr(prefix)):
                    candidate_lines = list(lines)
                    for index in indices:
                        candidate_lines[index] = prefix + candidate_lines[index]
                    problems = run("\n".join(candidate_lines) + "\n")
                    if "\t" not in prefix and len(prefix) <= 3:
                        self.assertEqual(problems, [])
                    else:
                        self.assertIn("gate-row table population or order differs from declared rows", problems)
        with self.subTest(refusal="declared row with non-PASS result"):
            self.assertIn("Semantic contracts: result is not a PASS count", run(source.replace(second, "| Semantic contracts | FAIL |")))

    def test_citation_metadata_contract_rejects_wrong_license_form_and_name(self) -> None:
        """Citation metadata preserves the project name and leaves the licences to LICENSE."""
        import verify_package as verifier
        import yaml

        good = {
            "cff-version": "1.2.0",
            "title": "NC25OL - Navigational Cybernetics 2.5 Open Ledger",
            "version": "01.13.04",
            "license-url": "https://github.com/petronushowcore-mx/NC25OL/blob/v01.13.04/LICENSE",
        }
        cases = {
            "a choice of licences": {**good, "license": ["MIT", "CC-BY-4.0"]},
            "one licence for all": {**good, "license": "MIT"},
            "the terms of another version": {**good, "version": "01.13.05"},
            "another work to cite": {**good, "preferred-citation": {"type": "article", "title": good["title"]}},
            "wrong name": {**good, "title": "NC2.5 Universal Connection Ledger"},
            "missing terms": {key: value for key, value in good.items() if key != "license-url"},
        }
        with tempfile.TemporaryDirectory() as directory:
            citation = Path(directory) / "CITATION.cff"
            with patch.object(verifier, "ROOT", Path(directory)):
                citation.write_text(yaml.safe_dump(good), encoding="utf-8")
                self.assertEqual(verifier.citation_metadata_mismatches(), [])
                for name, value in cases.items():
                    with self.subTest(name=name):
                        citation.write_text(yaml.safe_dump(value), encoding="utf-8")
                        self.assertTrue(verifier.citation_metadata_mismatches(), f"CITATION[{name}]")
                for malformed in ("[broken", "- sequence\n", "scalar", ""):
                    with self.subTest(malformed=malformed):
                        citation.write_text(malformed, encoding="utf-8")
                        self.assertTrue(verifier.citation_metadata_mismatches())
                citation.unlink()
                self.assertTrue(verifier.citation_metadata_mismatches())

    def test_acceptance_report_generator_refuses_each_code_by_name(self) -> None:
        # Every refusal of the acceptance-report generator, driven by name
        # through one malformed input and asserted by exception type and exact
        # text, detail included. Coverage is credited to the (site, code) pair
        # actually raised - the site read from the traceback - never to the
        # code a row declares, and it is held to the closed world that
        # generator_refusal_sites reads from the generator's source.
        #
        # Not covered here, by name: none. The indexed reads
        # of the failure-surface baseline are `.get` calls, so an absent key refuses
        # as FAILURE_SURFACE_* like a malformed one; a file that is missing, unreadable,
        # not UTF-8, not JSON or nested past the reader's depth bound is named by
        # EVIDENCE_FILE_UNREADABLE or EVIDENCE_JSON_INVALID, and rows below drive all
        # five shapes; the report itself, read by both halves, is named by
        # REPORT_UNREADABLE and driven absent and not UTF-8 through each. What remains
        # outside is two things, said as what they are. `bound_bytes`, which raises from
        # run_acceptance and not from the generator. And a failure to WRITE the report -
        # a locked destination, a full disk - which keeps its OSError on purpose: the
        # vocabulary names inputs that are malformed, and an environment that will not
        # take the output is not an input. The residue case drives that failure and
        # asserts the OSError.
        module = sys.modules[update_report.__module__]
        source_path = Path(inspect.getsourcefile(module)).resolve()
        sites, unclassified = generator_refusal_sites(source_path.read_text(encoding="utf-8"))
        self.assertEqual(unclassified, [], "the generator carries a raise this reader cannot classify")
        # The import-time guards stand outside the DRIVEN world by construction: they fire
        # while the module is being bound, before any of the three drivers below exists, so
        # no data row can reach them and the completeness test must not ask for one. They
        # are named here instead, so a new one is a red in this list rather than a silent
        # exemption, and the case that drives them is the subprocess one above.
        import_time = {
            code for site, codes in sites.items() for code in codes
            if site[0] == IMPORT_TIME_OWNER
        }
        self.assertEqual(
            import_time,
            {"ACCEPTANCE_VERIFIER_MODULE_FOREIGN", "ACCEPTANCE_RUNNER_MODULE_FOREIGN"},
        )
        world = {
            (site, code) for site, codes in sites.items() for code in codes
            if site[0] != IMPORT_TIME_OWNER
        }

        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        strict_core = {"source_mode": "strict", "external_source_checks": "PASS"}
        source_manifest = json.loads((ROOT / "SOURCE-MANIFEST.json").read_text(encoding="utf-8"))
        core = next(
            index for index, item in enumerate(source_manifest["inputs"])
            if isinstance(item, dict) and item.get("role") == "immutable_nc25_core"
        )
        package_manifest = json.loads((ROOT / "PACKAGE-MANIFEST.json").read_text(encoding="utf-8"))
        document_entry = next(
            index for index, entry in enumerate(package_manifest["files"])
            if entry["path"].endswith(".docx")
        )
        content_entry = next(
            index for index, entry in enumerate(package_manifest["files"])
            if index != document_entry and entry["path"] != "ACCEPTANCE-REPORT.md"
        )
        verifier = list(GATE_ROWS).index("package_verifier")
        standalone = len(STANDALONE_PACKAGE_CHECK_IDS)

        def drive(name, driver, target, operations):
            work = Path(temporary.name) / name
            (work / "root" / "tests").mkdir(parents=True)
            for relative in (
                "SOURCE-MANIFEST.json",
                "PACKAGE-MANIFEST.json",
                "tests/failure-surface-baseline.json",
            ):
                shutil.copyfile(ROOT / relative, work / "root" / relative)
            documents = {
                "acceptance": (work / "acceptance.json", self._acceptance_report_fixture(strict_core)),
                "geometry": (work / "geometry.json", self._acceptance_geometry_fixture()),
                "source_manifest": (work / "root" / "SOURCE-MANIFEST.json", None),
                "baseline": (work / "root" / "tests" / "failure-surface-baseline.json", None),
                "manifest": (work / "root" / "PACKAGE-MANIFEST.json", None),
            }
            for label, (path, document) in documents.items():
                if target == f"{label}_raw":
                    path.write_text(operations, encoding="utf-8")
                    continue
                if target == f"{label}_bytes":
                    # Bytes, not text: the third escape, for evidence whose problem is
                    # below the level of characters. `_raw` writes a string and cannot
                    # express a file that is not UTF-8 at all, which is one of the two
                    # shapes the reader must name rather than let out raw.
                    path.write_bytes(operations)
                    continue
                if target == f"{label}_absent":
                    # Not written at all. `_raw` is this loop's escape from "write the
                    # parsed document" when the bytes must be wrong; this is the escape
                    # when there must be no bytes. Needed because a refusal for evidence
                    # that cannot be READ has no other way to be driven, and the closed
                    # world below is an equality: a code no row can reach would have to be
                    # exempted, and an exemption is how a closed world quietly becomes a
                    # subset check.
                    path.unlink(missing_ok=True)
                    continue
                if document is None and target != label:
                    continue
                if document is None:
                    document = json.loads(path.read_text(encoding="utf-8"))
                if target == label:
                    document = self._corrupt(document, operations)
                path.write_text(json.dumps(document), encoding="utf-8")
            # The rebind and cli drivers act on the copy's own report: the cli
            # driver points the generator's REPORT_PATH there, so "untouched"
            # compares the file a rebind would rewrite, not a bystander.
            report = (work / "root" / "ACCEPTANCE-REPORT.md") if driver in ("rebind", "cli") else (work / "report.md")
            text = (ROOT / "ACCEPTANCE-REPORT.md").read_text(encoding="utf-8")
            # The rows are written against the report as the generation half leaves it. A
            # --rebind-only adds the marker and the package report keeps it until the next
            # generation, so the copy starts without it wherever the suite runs.
            text = text.replace("\n" + REBIND_MARKER, "", 1)
            text = text.replace("\nStatus: `PROVISIONAL`\n", "\nStatus: `PASS`\n", 1)
            self.assertNotIn(" ".join(REBIND_MARKER.split()), " ".join(text.split()),
                             "fixture text: the rebind marker")
            if target == "report":
                for old, new, occurrences in operations:
                    # A reworded report fails here as a fixture fault, not as
                    # a refusal the row did not mean.
                    self.assertEqual(text.count(old), occurrences, f"fixture text {old!r}")
                    text = text.replace(old, new)
            if driver == "cli":
                # The copy's report already carries the digests a rebind would
                # write, so a rebind of it changes no byte. A stale manifest
                # digest makes any rebind before a refusal visible.
                text, stale = re.subn(
                    r"(every entry except this report, digest to `)[A-F0-9]{64}(`)",
                    lambda match: match.group(1) + "0" * 64 + match.group(2),
                    text,
                )
                self.assertEqual(stale, 1, "fixture text: the report's manifest digest sentence")
            # Two escapes for the REPORT, which the loop above cannot express because it
            # writes only the evidence files: `report_absent` leaves no report at all, and
            # `report_bytes` writes the row's bytes as the report. Both exist because the
            # report is an input too, and a reader of it that failed was a raw exception
            # until it had a name.
            if target == "report_bytes":
                report.write_bytes(operations)
            elif target != "report_absent":
                report.write_text(text, encoding="utf-8", newline="\n")
            before = report.read_bytes() if report.exists() else None
            raised = None
            try:
                if driver == "update":
                    update_report(report, work / "acceptance.json", work / "geometry.json", root=work / "root")
                elif driver == "rebind":
                    rebind_report_to_manifest(work / "root")
                else:
                    # A cli row's operations are its command-line arguments.
                    argv = ["build_acceptance_report.py", *(operations or [])]
                    with patch.object(sys, "argv", argv), patch.object(module, "REPORT_PATH", report.resolve()):
                        generator_main()
            except (ValueError, SystemExit) as exc:
                raised = exc
            # Two claims, returned apart because they do not apply to the same rows. "The
            # report is unchanged" is a claim about a REFUSAL; a successful run is supposed
            # to change it. "No temporary remains" holds on EVERY path; as one predicate
            # with the first, the second would go wherever the first cannot be asserted -
            # so on the control rows, the only rows where the generator actually succeeds,
            # nothing would look at the temporary at all.
            # Returned apart in the values as well as in the prose: `no_temporary` is
            # asserted FIRST at every row, so a conjunction kept in the second value would
            # equal `unchanged`, and the half of its message about a temporary file could
            # never be the reason it fired. A message advertising a cause it cannot have is
            # the same defect one layer up.
            # Every `.tmp` beside the report, not one name: the writer takes a name of its
            # own per call, and a check of a fixed name would pass while measuring nothing -
            # the predicate has to follow the class, not the spelling.
            no_temporary = not list(report.parent.glob("*.tmp"))
            # For an absent report "unchanged" means still absent: a refusal must not
            # create the file it refused to read.
            unchanged = (report.read_bytes() if report.exists() else None) == before
            return raised, unchanged, report, no_temporary

        def site_of(exc):
            frames = [
                frame for frame in traceback.extract_tb(exc.__traceback__)
                if os.path.normcase(str(Path(frame.filename).resolve())) == os.path.normcase(str(source_path))
                and frame.name not in REPORT_GENERATOR_PINNED_HELPERS
            ]
            if not frames:
                return None
            frame = frames[-1]
            matches = [
                site for site in sites
                if site[0] == frame.name and site[1] <= frame.lineno <= site[2]
            ]
            return matches[0] if len(matches) == 1 else None

        # Controls: the unmutated inputs are accepted by both drivers.
        with self.subTest(control="update"):
            raised, _untouched, report, no_temporary = drive("control-update", "update", None, None)
            self.assertIsNone(raised)
            self.assertTrue(no_temporary, "a successful update left its temporary file")
            self.assertIn("Verification date: `2030-02-03 UTC`", report.read_text(encoding="utf-8"))
        with self.subTest(control="rebind"):
            raised, _untouched, _report, no_temporary = drive("control-rebind", "rebind", None, None)
            self.assertIsNone(raised)
            self.assertTrue(no_temporary, "a successful rebind left its temporary file")
        # A third control, and the only one that drives an input rather than leaving it
        # alone: a sentence NAMING the launcher and the script is not an invocation and
        # must survive. The guard searches the report with backticks removed, which joins
        # fragments that were never one command, so while anything was allowed between the
        # launcher and the path this line was refused - measured, before the pattern
        # required an invocation's shape. The refusal rows above prove the guard bites;
        # only this one proves it does not bite everything, which is the half a widening
        # cannot demonstrate about itself.
        with self.subTest(control="a sentence about the launcher is not an invocation"):
            raised, _untouched, _report, no_temporary = drive(
                "control-prose", "update", "report",
                [("## Bound bytes",
                  "Neither `py` nor `pyw` is used here; the script is "
                  "`tests/run_acceptance.py`.\n\n## Bound bytes", 1)])
            self.assertIsNone(
                raised, "a sentence about the launcher was refused as an invocation")
            self.assertTrue(no_temporary, "a successful update left its temporary file")
        # One word between a switch and the script. While any switch could carry a detached
        # value this was refused as an invocation - `the` read as the value of `-3` - and
        # the prose control above passed only because its line holds `;` and `nor`. This
        # one has nothing incidental to hide behind: it is admitted because a detached value
        # is allowed only after the switches that take one - `-X`, `-W` and
        # `--check-hash-based-pycs` - and `-3` is not one of them.
        with self.subTest(control="one word between a switch and the script is prose"):
            raised, _untouched, _report, no_temporary = drive(
                "control-one-word", "update", "report",
                [("## Bound bytes",
                  "py -3 the tests/run_acceptance.py file\n\n## Bound bytes", 1)])
            self.assertIsNone(
                raised, "a sentence with one word after a switch was refused as an invocation")
            self.assertTrue(no_temporary, "a successful update left its temporary file")
        # The launcher half of the trailing boundary, and the only way to show it: a
        # refusal row proves the guard bites a longer name, and cannot show that the guard
        # stopped biting a DIFFERENT file. `py -3 tests/run_acceptance.pyx` is an
        # invocation of something else, and the guard refused it while its path was
        # bounded on the left alone - measured. The canonical command stays in the report
        # here, so a refusal could only come from the launcher pattern.
        with self.subTest(control="a launcher invoking a different file is not this one"):
            raised, _untouched, _report, no_temporary = drive(
                "control-other-file", "update", "report",
                [("## Bound bytes",
                  "py -3 tests/run_acceptance.pyx\n\n## Bound bytes", 1)])
            self.assertIsNone(
                raised, "an invocation of another file was refused as this one")
            self.assertTrue(no_temporary, "a successful update left its temporary file")
        # And the same across two lines. The pattern's line bound is the point: `\s`
        # matches a newline, so a pattern without a bound reads a launcher on one line and
        # the script path on the next as one invocation. A control, not a refusal row,
        # because these two lines are prose the report is allowed to carry.
        with self.subTest(control="a launcher and a path on two lines are two sentences"):
            raised, _untouched, _report, no_temporary = drive(
                "control-prose-two-lines", "update", "report",
                # No punctuation after the launcher and none before the path: a full stop after
                # `py` blocks the match on its own, so a control ending the line with `py.` would
                # pass for a reason that has nothing to do with the line bound - a fixture outside
                # the class its own name claims.
                [("## Bound bytes",
                  "the Windows launcher is `py`\n"
                  "`tests/run_acceptance.py` is the script it would run\n\n## Bound bytes",
                  1)])
            self.assertIsNone(
                raised, "a launcher and a path on separate lines were read as one command")
            self.assertTrue(no_temporary, "a successful update left its temporary file")

        steps = ("steps",)
        geometry_sizes = ("page_sizes",)
        core_input = ("inputs", core)
        rows = [
            ("ACCEPTANCE_RESULTS_FORMAT", "update", "acceptance", [(("format",), "set", "nc25-acceptance-results/v0")]),
            ("ACCEPTANCE_REPORT_STATE", "update", "acceptance", [(("report_state",), "set", "FINAL")]),
            ("ACCEPTANCE_EXAMPLE_CHECKS", "update", "acceptance", [(("example_checks", "status"), "set", "FAIL")]),
            ("ACCEPTANCE_RESULTS_NOT_PASS", "update", "acceptance", [(("status",), "set", "FAIL")]),
            ("ACCEPTANCE_COMPLETED_UTC", "update", "acceptance", [(("completed_utc",), "set", "2030-02-03")]),
            ("ACCEPTANCE_COMPLETED_UTC", "update", "acceptance", [(("completed_utc",), "set", "٢٠٣٠-02-03T04:05:06Z")]),
            # The right shape, no such moment: month ninety-nine, day ninety-nine, hour
            # twenty-five, minute and second sixty-one. A shape test alone passes it, and the
            # report would print it as its verification date.
            ("ACCEPTANCE_COMPLETED_UTC", "update", "acceptance", [(("completed_utc",), "set", "2030-99-99T25:61:61Z")]),
            ("ACCEPTANCE_STEP_GATE", "update", "acceptance", [(("acceptance_steps",), "set", [])]),
            ("STEP_PASSED", "update", "acceptance", [(("acceptance_steps", "passed"), "set", -1)]),
            ("STEP_TOTAL", "update", "acceptance", [(("acceptance_steps", "total"), "set", "8")]),
            ("ACCEPTANCE_STEP_GATE", "update", "acceptance", [(("acceptance_steps", "passed"), "set", len(GATE_ROWS) - 1)]),
            ("ACCEPTANCE_STEP_GATE", "update", "acceptance", [(("acceptance_steps", "passed"), "set", len(GATE_ROWS) + 1), (("acceptance_steps", "total"), "set", len(GATE_ROWS) + 1)]),
            ("ACCEPTANCE_STEPS", "update", "acceptance", [(steps, "set", {})]),
            ("ACCEPTANCE_STEP_ENTRY", "update", "acceptance", [(steps + (0,), "set", "functional_behaviour")]),
            ("ACCEPTANCE_STEP_ENTRY", "update", "acceptance", [(steps + (0, "status"), "set", "FAIL")]),
            ("STEP_COUNT", "update", "acceptance", [(steps + (0, "passed"), "set", -1)]),
            ("STEP_COUNT", "update", "acceptance", [(steps + (0, "total"), "set", None)]),
            ("ACCEPTANCE_STEP_ENTRY", "update", "acceptance", [(steps + (0, "id"), "set", 5)]),
            ("ACCEPTANCE_STEP_ENTRY", "update", "acceptance", [(steps + (1, "id"), "set", "functional_behaviour")]),
            ("ACCEPTANCE_STEP_ENTRY", "update", "acceptance", [(steps + (0, "total"), "set", 94)]),
            # A gate that ran NO checks. `passed == total` admits zero on both sides, so
            # nine of these beside the aggregate `9/9` published nine gates passed with
            # nothing run - and the runner reaches the shape from our own tree, since a
            # suite that ran no tests still prints `Ran 0 tests` and `OK`.
            ("ACCEPTANCE_STEP_ENTRY", "update", "acceptance", [(steps + (0, "passed"), "set", 0), (steps + (0, "total"), "set", 0)]),
            ("ACCEPTANCE_STEP_SET", "update", "acceptance", [(steps + (0, "id"), "set", "unknown_step")]),
            ("GEOMETRY_NOT_GREEN", "update", "geometry", [(("status",), "set", "RED")]),
            ("PAGE_COUNT", "update", "geometry", [(("page_count",), "set", "19")]),
            ("HARD_ISSUE_COUNT", "update", "geometry", [(("hard_issue_count",), "set", -1)]),
            ("WARNING_COUNT", "update", "geometry", [(("warning_count",), "set", True)]),
            ("GEOMETRY_GATE", "update", "geometry", [(("page_count",), "set", 0)]),
            ("GEOMETRY_GATE", "update", "geometry", [(("hard_issue_count",), "set", 1)]),
            ("GEOMETRY_GATE", "update", "geometry", [(geometry_sizes, "set", "612x792")]),
            # Each count against the list it counts, where the file carries one. The audit
            # writes both from their own lists, so these two rows plant a file our audit
            # cannot produce - which is the file this gate exists for, since the report
            # publishes the COUNT and a reader would take the list for its evidence.
            ("GEOMETRY_GATE", "update", "geometry", [(("hard_issues",), "set", [{"code": "PAGE_SIZE"}])]),
            ("GEOMETRY_GATE", "update", "geometry", [(("warnings",), "set", [])]),
            ("GEOMETRY_PAGE_SIZES", "update", "geometry", [(geometry_sizes, "set", [])]),
            ("GEOMETRY_PAGE_SIZES", "update", "geometry", [(("page_count",), "set", 1), (geometry_sizes, "set", [[612.0, 792.0], [595.0, 842.0]])]),
            ("GEOMETRY_PAGE_SIZE_ENTRY", "update", "geometry", [(geometry_sizes, "set", ["A4"])]),
            ("GEOMETRY_PAGE_SIZE_ENTRY", "update", "geometry", [(geometry_sizes, "set", [1])]),
            ("GEOMETRY_PAGE_SIZE_ENTRY", "update", "geometry", [(geometry_sizes, "set", [[612.0]])]),
            ("GEOMETRY_PAGE_SIZE_ENTRY", "update", "geometry", [(geometry_sizes, "set", [[612.0, True]])]),
            # A width JSON admits and a C double does not. `math.isfinite` converts its
            # argument and raises OverflowError on this input; the conversion is kept and
            # its overflow made the answer - a number that cannot be a double is not a
            # finite double - which is what `_finite_double` says and does.
            ("GEOMETRY_PAGE_SIZE_ENTRY", "update", "geometry", [(geometry_sizes, "set", [[10 ** 309, 792.0]])]),
            ("GEOMETRY_PAGE_SIZE_ENTRY", "update", "geometry", [(geometry_sizes, "set", [[0, 792.0]])]),
            ("GEOMETRY_PAGE_SIZE_ENTRY", "update", "geometry", [(geometry_sizes, "set", [[float("nan"), 792.0]])]),
            ("GEOMETRY_PAGE_SIZES_NOT_DISTINCT", "update", "geometry", [(geometry_sizes, "set", [[612.0, 792.0], [612.0, 792.0]])]),
            ("ACCEPTANCE_EXTERNAL_CORE_MISSING", "update", "acceptance", [(("external_core",), "delete", None)]),
            ("EXTERNAL_CORE_NOT_VERIFIED", "update", "acceptance", [(("external_core", "external_source_checks"), "set", "NOT_RUN")]),
            ("ACCEPTANCE_EXTERNAL_CORE_MODE", "update", "acceptance", [(("external_core", "source_mode"), "set", "auto")]),
            ("STRICT_PACKAGE_VERIFIER_REQUIRED", "update", "acceptance", [(steps + (verifier, "passed"), "set", standalone), (steps + (verifier, "total"), "set", standalone)]),
            ("ACCEPTANCE_CORE_INPUT_MISSING", "update", "source_manifest", [(core_input + ("role",), "set", "other_input")]),
            ("CORE_BYTES", "update", "source_manifest", [(core_input + ("byte_length",), "set", -1)]),
            ("CORE_LINES", "update", "source_manifest", [(core_input + ("line_count",), "set", "14228")]),
            ("ACCEPTANCE_CORE_INPUT_SHAPE", "update", "source_manifest", [(core_input + ("file_name",), "set", 7)]),
            ("ACCEPTANCE_CORE_INPUT_SHAPE", "update", "source_manifest", [(core_input + ("sha256",), "set", "a" * 64)]),
            # A NUMBER whose decimal form is sixty-four digits. Matched as `str(core_sha)`
            # against a hex pattern, this value satisfies a test for a digest and would be
            # printed into the report as one - a check run on text the check itself
            # manufactures. The row drives the value and not the conversion, so it stays true
            # however the guard is written.
            ("ACCEPTANCE_CORE_INPUT_SHAPE", "update", "source_manifest", [(core_input + ("sha256",), "set", 10 ** 63)]),
            # The manifest's version, which a shared helper re-reads and indexes bare further
            # down: absent, it would raise KeyError from inside that helper, and a number
            # AttributeError - both outside the generator's vocabulary, from a module the closed
            # world does not read. And `inputs`, iterated: a number there would raise TypeError
            # from the loop.
            ("SOURCE_MANIFEST_PACKAGE_VERSION", "update", "source_manifest", [(("package_version",), "delete", None)]),
            ("SOURCE_MANIFEST_PACKAGE_VERSION", "update", "source_manifest", [(("package_version",), "set", 3)]),
            ("SOURCE_MANIFEST_INPUTS", "update", "source_manifest", [(("inputs",), "set", 7)]),
            # The core's NAME, which is a string and is asked nothing else, and which the
            # generator puts into the report AFTER the command guard has read the template.
            # Measured on a copy of the package: asked only of the template, this value
            # leaves it clean, passes the guard, and stands in the report the run writes,
            # with the run reported as a success. The guard asks the final text, which is
            # what this row drives.
            ("REPORT_CANONICAL_COMMAND", "update", "source_manifest", [(core_input + ("file_name",), "set", "core.md`; py -3 tests/run_acceptance.py; `x")]),
            # A gate row nobody declares. Each declared row is rewritten exactly once,
            # which says nothing about an extra one: measured, without this refusal the
            # written report carries ten rows under a terminal line reading `9/9`.
            ("REPORT_GATE_ROWS", "update", "report", [("| Package integrity checks |", "| Retired gate | `1/1 PASS` |\n| Package integrity checks |", 1)]),
            # A code name written twice in the baseline. `len` counts entries, so without
            # this refusal the figure the report calls a count of codes would be a count of lines.
            ("FAILURE_SURFACE_ENGINE_CODES", "update", "baseline", [(("engine_refusal_codes",), "set", ["X", "X"])]),
            ("REPORT_CANONICAL_COMMAND", "update", "report", [("python -B tests/run_acceptance.py", "python tests/run_acceptance.py", 1)]),
            ("REPORT_CANONICAL_COMMAND", "update", "report", [("## Bound bytes", "py -3 tests/run_acceptance.py\n\n## Bound bytes", 1)]),
            ("REPORT_CANONICAL_COMMAND", "update", "report", [("## Bound bytes", "py -3 -B tests/run_acceptance.py\n\n## Bound bytes", 1)]),
            ("REPORT_CANONICAL_COMMAND", "update", "report", [("## Bound bytes", "py -3 -B tests\\run_acceptance.py\n\n## Bound bytes", 1)]),
            ("REPORT_CANONICAL_COMMAND", "update", "report", [("## Bound bytes", "py -B tests/run_acceptance.py\n\n## Bound bytes", 1)]),
            ("REPORT_CANONICAL_COMMAND", "update", "report", [("## Bound bytes", "py.exe -3 -B tests\\run_acceptance.py\n\n## Bound bytes", 1)]),
            # Upper case is the same invocation on Windows, where a command and a path are
            # resolved without regard to case, so the pattern is matched that way; a
            # case-sensitive match lets this row pass the guard.
            ("REPORT_CANONICAL_COMMAND", "update", "report", [("## Bound bytes", "PY -3 -B TESTS\\run_acceptance.py\n\n## Bound bytes", 1)]),
            # The launcher named by its path. One character class holding both exemptions
            # and the separators would match nothing for this spelling.
            ("REPORT_CANONICAL_COMMAND", "update", "report", [("## Bound bytes", "C:\\Windows\\py.exe -3 -B tests\\run_acceptance.py\n\n## Bound bytes", 1)]),
            # The launcher's windowed twin, installed beside `py.exe` by the same installer
            # and running the same script. A boundary written for `py` alone lets both of its
            # spellings past; these two rows pin both.
            ("REPORT_CANONICAL_COMMAND", "update", "report", [("## Bound bytes", "pyw -3 -B tests\\run_acceptance.py\n\n## Bound bytes", 1)]),
            ("REPORT_CANONICAL_COMMAND", "update", "report", [("## Bound bytes", "pyw.exe -3 -B tests\\run_acceptance.py\n\n## Bound bytes", 1)]),
            # The same invocation with the path quoted. A class that keeps a quote out of the
            # path's own characters must still admit the one the path OPENS with, or both
            # quote forms walk past - measured. A path of several directories, measured the
            # same way, does not walk past, so nothing is widened for it.
            ("REPORT_CANONICAL_COMMAND", "update", "report", [("## Bound bytes", "py -3 -B \"tests/run_acceptance.py\"\n\n## Bound bytes", 1)]),
            ("REPORT_CANONICAL_COMMAND", "update", "report", [("## Bound bytes", "py -3 -B 'tests/run_acceptance.py'\n\n## Bound bytes", 1)]),
            # A switch whose value is DETACHED. A switch group that takes a switch token
            # only with its value attached matches nothing for this spelling and lets it
            # pass; the pattern admits the detached form, and this row pins it.
            ("REPORT_CANONICAL_COMMAND", "update", "report", [("## Bound bytes", "py -3 -X utf8 tests/run_acceptance.py\n\n## Bound bytes", 1)]),
            # The other switch that takes a detached value. Named because the pattern
            # allows a value after `-X` and `-W` only, and a row for one of the two leaves
            # the other's half of the alternation unwitnessed.
            ("REPORT_CANONICAL_COMMAND", "update", "report", [("## Bound bytes", "py -3 -W ignore tests/run_acceptance.py\n\n## Bound bytes", 1)]),
            # The end-of-options marker, which the launcher honours: measured, `py -3 --
            # script.py` runs the script. A switch that needs a character after its dashes
            # other than a dash lets it walk past; the hyphen in the switch's class is what
            # lets the bare marker read as one, and the break for this row removes it.
            ("REPORT_CANONICAL_COMMAND", "update", "report", [("## Bound bytes", "py -3 -- tests/run_acceptance.py\n\n## Bound bytes", 1)]),
            # An unbounded substring test for the canonical command would let a line that
            # CONTAINS it without being it satisfy the requirement - and the launcher
            # pattern does not catch this one either, naming `py` and `pyw` rather than an
            # arbitrary prefix. The report could then certify a command it does not carry.
            ("REPORT_CANONICAL_COMMAND", "update", "report", [("python -B tests/run_acceptance.py", "notpython -B tests/run_acceptance.py", 1)]),
            # A longer NAME, not a longer line. Both patterns were bounded on the left
            # only, so `run_acceptance.pyx` - a different file - satisfied the requirement
            # for the canonical command. The mirror control below
            # drives the launcher half of the same open end.
            ("REPORT_CANONICAL_COMMAND", "update", "report", [("python -B tests/run_acceptance.py", "python -B tests/run_acceptance.pyx", 1)]),
            ("REPORT_DATE:0", "update", "report", [("Verification date: ", "Verified on: ", 1)]),
            ("REPORT_DATE:2", "update", "report", [("Verification date: ", "Verification date: earlier\n\nVerification date: ", 1)]),
            ("REPORT_STATUS:0", "update", "report", [("Status: ", "State: ", 1)]),
            # One row written out by hand pins the code's form; the loop below
            # drives every gate row.
            ("REPORT_ROW_otcs_bridge:0", "update", "report", [("| OTCS bridge behaviour and refusal vocabulary |", "| OTCS bridge (renamed) |", 1)]),
        ]
        rows += [
            (f"REPORT_ROW_{step_id}:0", "update", "report", [(f"| {label} |", f"| {label} (renamed) |", 1)])
            for step_id, label in GATE_ROWS.items()
        ]
        rows += [
            ("REPORT_CORE_SECTION:0", "update", "report", [("## Core source binding", "## Core binding", 1)]),
            ("REPORT_CORE_SECTION:2", "update", "report", [("## Core source binding", "## Core source binding\n\nearlier\n\n## Core source binding", 1)]),
            ("ACCEPTANCE_BOUND_MANIFEST_DIGEST_SHAPE", "update", "acceptance", [(("bound_manifest_digest",), "set", "a" * 64)]),
            ("ACCEPTANCE_BOUND_DOCUMENT_SHA256_SHAPE", "update", "acceptance", [(("bound_document_sha256",), "set", None)]),
            ("GEOMETRY_DOCUMENT_SHAPE", "update", "geometry", [(("source_docx_sha256",), "delete", None)]),
            ("GEOMETRY_DOCUMENT_MISMATCH", "update", "geometry", [(("source_docx_sha256",), "set", "C" * 64)]),
            ("ACCEPTANCE_PACKAGE_BINDING", "update", "manifest", [(("files", content_entry, "sha256"), "set", "0" * 64)]),
            ("ACCEPTANCE_PACKAGE_BINDING", "update", "manifest", [(("files", document_entry, "sha256"), "set", "0" * 64)]),
            ("REPORT_BOUND_SECTION:0", "update", "report", [("## Bound bytes", "## Bytes", 1)]),
            ("REPORT_BOUND_SECTION:2", "update", "report", [("## Bound bytes", "## Bound bytes\n\nearlier\n\n## Bound bytes", 1)]),
            ("FAILURE_SURFACE_BASELINE_RUNTIME", "update", "baseline", [(("runtime",), "set", [])]),
            # Reading evidence, and the two ways it fails before a shape is ever asked
            # about: unnamed, they would leave as `JSONDecodeError` and `FileNotFoundError`
            # while every neighbouring failure has a name.
            # Planted into the GEOMETRY evidence on purpose: acceptance is loaded first, so
            # a plant there would be answered before this site is reached and the row would
            # be measuring the order of two loads.
            ("EVIDENCE_JSON_INVALID: geometry.json", "update", "geometry_raw", "{"),
            ("EVIDENCE_FILE_UNREADABLE: geometry.json", "update", "geometry_absent", None),
            # The same two codes by the two routes that escape a clause written for the obvious
            # type. Bytes that are not UTF-8 fail in `read_text`, before the parser is reached, as
            # UnicodeDecodeError - a ValueError and not an OSError, so a read clause for OSError
            # names only files that are missing or locked. Nesting past the interpreter's limit
            # fails in the parser as RecursionError - a RuntimeError and not a ValueError, so a
            # parse clause for ValueError names only syntax. Both are properties of the evidence
            # and both answer in its vocabulary; the rows drive the shapes rather than the types,
            # so they stay true if the clauses are rewritten.
            ("EVIDENCE_FILE_UNREADABLE: geometry.json", "update", "geometry_bytes", b"\xff\xfe{}"),
            # The report is an input to both halves as well as their output, and each half has its
            # own read of it. Absent and not UTF-8, through each half.
            ("REPORT_UNREADABLE: report.md", "update", "report_absent", None),
            ("REPORT_UNREADABLE: report.md", "update", "report_bytes", b"\xff\xfe# report"),
            ("REPORT_UNREADABLE: ACCEPTANCE-REPORT.md", "rebind", "report_absent", None),
            ("REPORT_UNREADABLE: ACCEPTANCE-REPORT.md", "rebind", "report_bytes", b"\xff\xfe# report"),
            ("EVIDENCE_JSON_INVALID: geometry.json", "update", "geometry_raw",
             "[" * 50000 + "]" * 50000),
            # The depth bound is the reader's own, so the answer does not depend on the
            # interpreter (on the row above, 3.12's parser raises RecursionError and 3.14's
            # returns a list). One level past the bound is refused before the parser; the bound
            # itself still parses - a list here, which the object rule then refuses. Literal
            # depths, not the constant: an expectation computed from it would move with its
            # mutation.
            ("EVIDENCE_JSON_INVALID: geometry.json", "update", "geometry_raw", "[" * 65 + "]" * 65),
            ("EVIDENCE_JSON_OBJECT_REQUIRED: geometry.json", "update", "geometry_raw", "[" * 64 + "]" * 64),
            ("FAILURE_SURFACE_ALL", "update", "baseline", [(("emission_points_all",), "set", -1)]),
            # The eight figures were `len(...)` of whatever the key held, and `len` is true
            # of a string and of a mapping as well as of a list. A bare string
            # was published as one code. The plants differ on
            # purpose - a string, a mapping and a scalar are three different ways a key
            # stops holding a collection, and eight copies of one plant would read as eight
            # rows of coverage while testing one shape.
            ("FAILURE_SURFACE_ENGINE_CODES", "update", "baseline", [(("engine_refusal_codes",), "set", "X")]),
            ("FAILURE_SURFACE_WIRE_CODES", "update", "baseline", [(("wire_error_codes",), "set", {"a": 1})]),
            ("FAILURE_SURFACE_DYNAMIC_POINTS", "update", "baseline", [(("dynamic_emission_points",), "set", 12)]),
            ("FAILURE_SURFACE_CONSTRUCTED_CODES", "update", "baseline", [(("runtime", "constructed_engine_codes"), "set", "X")]),
            ("FAILURE_SURFACE_FOREIGN_CODES", "update", "baseline", [(("runtime", "foreign_translated_codes"), "set", {"a": 1})]),
            ("FAILURE_SURFACE_WITNESSED_CODES", "update", "baseline", [(("runtime", "witnessed_codes"), "set", 3)]),
            ("FAILURE_SURFACE_UNWITNESSED_CODES", "update", "baseline", [(("runtime", "unwitnessed_codes"), "set", "X")]),
            ("FAILURE_SURFACE_BRIDGE_CODES", "update", "baseline", [(("bridge_refusal_codes",), "set", {"a": 1})]),
            ("FAILURE_SURFACE_STATIC", "update", "baseline", [(("emission_points_static",), "set", "462")]),
            # The figures section ends at the next heading, so that heading is
            # what goes: removing the figures heading itself is refused first,
            # by the core section, whose block ends there.
            ("REPORT_FIGURES_SECTION:0", "update", "report", [("## Document artifact", "## Document", 1)]),
            ("REPORT_FIGURES_SECTION:2", "update", "report", [("## Failure-surface figures", "## Failure-surface figures\n\nearlier\n\n## Failure-surface figures", 1)]),
            ("REPORT_DOCUMENT_SECTION:0", "update", "report", [("## Security and data boundary", "## Security", 1)]),
            ("REPORT_DOCUMENT_SECTION:2", "update", "report", [("## Document artifact", "## Document artifact\n\nearlier\n\n## Document artifact", 1)]),
            # Five call sites share the reader, so every one of its refusals names the file.
            ("EVIDENCE_JSON_OBJECT_REQUIRED: acceptance.json", "update", "acceptance_raw", "[]"),
            ("EVIDENCE_JSON_OBJECT_REQUIRED: geometry.json", "update", "geometry_raw", "[]"),
            ("EVIDENCE_JSON_OBJECT_REQUIRED: SOURCE-MANIFEST.json", "update", "source_manifest_raw", "[]"),
            ("EVIDENCE_JSON_OBJECT_REQUIRED: failure-surface-baseline.json", "update", "baseline_raw", "[]"),
            ("EVIDENCE_JSON_OBJECT_REQUIRED: PACKAGE-MANIFEST.json", "rebind", "manifest_raw", "[]"),
            ("REBIND_REPORT_STATUS:0", "rebind", "report", [("Status: `PASS`", "Result: `PASS`", 1)]),
            ("REBIND_REPORT_STATUS:2", "rebind", "report", [("Status: `PASS`", "Status: `PASS`\nStatus: `PASS`", 1)]),
            ("REBIND_MANIFEST_DIGEST:0", "rebind", "report", [("every entry except this report, digest to `", "every entry except this report, digests to `", 1)]),
            ("REBIND_MANIFEST_DIGEST:2", "rebind", "report", [("## Bound bytes", "every entry except this report, digest to `" + "A" * 64 + "`\n\n## Bound bytes", 1)]),
            # The same doubling wearing the disguise the count did not check for: a second
            # sentence whose digest is lowercase. Counting only well-formed occurrences made
            # it invisible, the one visible occurrence was rewritten, and the report was
            # saved carrying both claims - which is what this guard exists to refuse.
            ("REBIND_MANIFEST_DIGEST:2", "rebind", "report", [("## Bound bytes", "every entry except this report, digest to `" + "a" * 64 + "`\n\n## Bound bytes", 1)]),
            # A SOLE claim whose digest is lowercase: the count sees one sentence and is
            # satisfied, and the substitution - which matches the well-formed digest -
            # matches nothing. Without the substitution count the function would return
            # the text unchanged and the caller report the new digests as written; the row
            # pins the refusal `:0`. Refusing a duplicate must not buy a silent no-op.
            ("REBIND_MANIFEST_DIGEST:0", "rebind", "report", [("every entry except this report, digest to `", "every entry except this report, digest to `" + "a" * 64 + "`x`", 1)]),
            ("REBIND_DOCUMENT_DIGEST:0", "rebind", "report", [("the geometry below describes has SHA-256 `", "the geometry below describe has SHA-256 `", 1)]),
            ("REBIND_MARKER_SITE:0", "rebind", "report", [("this report when either differs.", "this report when either differs", 1)]),
            # Unchecked, this value would go into the report through the substitution
            # template, its backslash read as a template escape.
            ("REBIND_DOCUMENT_DIGEST_SHAPE", "rebind", "manifest", [(("files", document_entry, "sha256"), "set", "A" * 63 + "\\")]),
            ("ACCEPTANCE_REPORT_INPUTS_REQUIRED", "cli", None, None),
            ("REBIND_ONLY_REPORT_IS_THE_PACKAGE_REPORT", "cli", None, ["--rebind-only", "--report", "elsewhere.md"]),
        ]

        observed: set[tuple[tuple[str, int, int], str]] = set()
        for index, (expected, driver, target, operations) in enumerate(rows):
            with self.subTest(refusal=expected, driver=driver, target=target, row=index):
                raised, untouched, _report, no_temporary = drive(f"row-{index}", driver, target, operations)
                self.assertIsNotNone(raised, "the malformed input was accepted")
                self.assertIs(type(raised), SystemExit if driver == "cli" else ValueError)
                text = raised.code if isinstance(raised, SystemExit) else str(raised)
                self.assertEqual(text, expected)
                self.assertTrue(no_temporary, "a refusal left its temporary file behind")
                self.assertTrue(untouched, "a refusal changed the report")
                site = site_of(raised)
                self.assertIsNotNone(site, "the refusal was not raised at a site the reader names")
                observed.add((site, text.partition(":")[0]))

        # Held to the closed world in both directions and by equality: a site
        # no row reaches is named, and a row credited to something the reader
        # does not name is refused.
        # Against the empty set directly, and no named exemption list: a site here is a
        # triple carrying LINE NUMBERS, so any entry would rot at the first edit to the
        # generator. A name promising an extension point nobody can use is worse than
        # none, because the next reader spends the edit discovering it does not work.
        self.assertEqual(world - observed, set())
        self.assertEqual(observed - world, set())

        # The reader itself, broken on in-memory sources.
        base = source_path.read_text(encoding="utf-8")

        def edited(old: str, new: str) -> str:
            self.assertEqual(base.count(old), 1, f"scanner plant anchor {old!r}")
            return base.replace(old, new)

        plants = (
            ("a new literal code joins the world",
             base + "\n\ndef planted_check(value):\n    raise ValueError(\"PLANTED_CODE\")\n",
             lambda found, unknown: "PLANTED_CODE" in {c for codes in found.values() for c in codes} and not unknown),
            ("a raise of a bare parameter is unclassified",
             base + "\n\ndef planted_check(value):\n    raise ValueError(value)\n",
             lambda found, unknown: bool(unknown)),
            ("a helper label held in a variable is unclassified",
             edited('geometry.get("page_count"), "PAGE_COUNT")', 'geometry.get("page_count"), page_label)'),
             lambda found, unknown: bool(unknown)),
            ("a third row of the digest-shape table is derived",
             edited('("BOUND_MANIFEST_DIGEST", bound_manifest_digest),', '("BOUND_MANIFEST_DIGEST", bound_manifest_digest),\n        ("PLANTED_DIGEST", bound_manifest_digest),'),
             lambda found, unknown: "ACCEPTANCE_PLANTED_DIGEST_SHAPE" in {c for codes in found.values() for c in codes} and not unknown),
            ("a renamed pinned helper is unclassified",
             edited("def require_non_negative_int(", "def require_count("),
             lambda found, unknown: bool(unknown)),
            ("a raise of another exception type is unclassified",
             base + "\n\ndef planted_check(value):\n    raise RuntimeError(\"PLANTED_CODE\")\n",
             lambda found, unknown: bool(unknown)),
        )
        for label, planted, holds in plants:
            with self.subTest(scanner_plant=label):
                found, unknown = generator_refusal_sites(planted)
                self.assertTrue(holds(found, unknown), f"found={len(found)} unclassified={unknown}")

    @staticmethod
    def _indexed_evidence_reads(source: str) -> list[str]:
        """Constant-key subscripts on values this module read out of a JSON file.

        The names come from every form that binds one name to a value - a single-name
        assignment, an annotated one, and `:=` - from `load_json(...)`, and every name
        bound from a `.get(...)` on one of those - rather
        than listed here. A list I keep by hand goes stale the first time a figure is read
        from a new mapping, and the defect this guards is precisely one that arrived with
        a figure added later.

        Why this and not "no constant-key subscript at all": `steps["package_verifier"]`
        is such a read and is correct, because the line above it asserts that the key set
        of `steps` equals GATE_ROWS. The class is not indexing; it is indexing a mapping
        whose keys nothing has established.
        """
        tree = ast.parse(source)
        parsed: set[str] = set()
        for _ in range(2):  # the direct binding, then one level of `.get` off it
            for node in ast.walk(tree):
                if isinstance(node, (ast.AnnAssign, ast.NamedExpr)):
                    target = node.target
                elif isinstance(node, ast.Assign) and len(node.targets) == 1:
                    target = node.targets[0]
                else:
                    continue
                if not isinstance(target, ast.Name):
                    continue
                value = node.value
                if isinstance(value, ast.Call):
                    function = value.func
                    if isinstance(function, ast.Name) and function.id == "load_json":
                        parsed.add(target.id)
                    elif (
                        isinstance(function, ast.Attribute)
                        and function.attr == "get"
                        and isinstance(function.value, ast.Name)
                        and function.value.id in parsed
                    ):
                        parsed.add(target.id)
        found = []
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Subscript)
                and isinstance(node.value, ast.Name)
                and node.value.id in parsed
                and isinstance(node.slice, ast.Constant)
                and isinstance(node.slice.value, str)
            ):
                found.append(f"{node.value.id}[{node.slice.value!r}] at line {node.lineno}")
        return found

    def test_acceptance_report_generator_reads_evidence_by_name_not_by_index(self) -> None:
        """Every figure asks its mapping with `.get`, so an absent key refuses by name.

        Half the failure-surface figures were indexed and half were not, and the indexed
        half raised a bare KeyError for a baseline missing a key: not a raise site, so
        outside the closed world the sweep above holds this generator to, and outside the
        vocabulary its callers are promised.

        A ratchet rather than a row per figure: rows cover the figures that exist, and the
        defect arrived with a figure that did not exist when the rows were written.
        """
        module = sys.modules[update_report.__module__]
        source = Path(inspect.getsourcefile(module)).read_text(encoding="utf-8")
        self.assertEqual(self._indexed_evidence_reads(source), [])

        # The finder bites: planted reads of both shapes are named.
        planted = source.replace(
            'baseline.get("engine_refusal_codes")', 'baseline["engine_refusal_codes"]', 1
        ).replace(
            'runtime.get("witnessed_codes")', 'runtime["witnessed_codes"]', 1
        )
        self.assertEqual(len(self._indexed_evidence_reads(planted)), 2)

        # And it does not bite a mapping this module built and checked itself - the
        # control that decides whether the predicate names a class or just an operator.
        self.assertNotIn(
            "steps", " ".join(self._indexed_evidence_reads(planted))
        )

    def test_evidence_read_finder_handles_annotations(self) -> None:
        """Annotated evidence stays classified; locally built mappings stay outside."""
        for annotation in ("", ": dict"):
            with self.subTest(binding=annotation or "unannotated"):
                source = (
                    f"evidence{annotation} = load_json(path)\n"
                    f"nested{annotation} = evidence.get('runtime')\n"
                    "evidence['missing']\n"
                    "nested['missing']\n"
                    "local: dict = {'checked': 1}\n"
                    "local['checked']\n"
                    "declared_only: dict\n"
                )
                self.assertEqual(
                    self._indexed_evidence_reads(source),
                    ["evidence['missing'] at line 3", "nested['missing'] at line 4"],
                )
        # The third form that binds one name: `:=`. Measured: without it the plain
        # assignment is reported and this binding, with the same read, is not.
        with self.subTest(binding="walrus"):
            source = (
                "if (evidence := load_json(path)):\n"
                "    evidence['missing']\n"
            )
            self.assertEqual(
                self._indexed_evidence_reads(source), ["evidence['missing'] at line 2"])

        module = sys.modules[update_report.__module__]
        source = Path(inspect.getsourcefile(module)).read_text(encoding="utf-8")
        anchor = '    baseline = load_json(root / "tests" / "failure-surface-baseline.json")'
        read = 'baseline.get("bridge_refusal_codes")'
        self.assertEqual(source.count(anchor), 1)
        self.assertEqual(source.count(read), 1)
        planted = source.replace(
            anchor,
            anchor + '\n    extra_evidence: dict = load_json(root / "tests" / "failure-surface-baseline.json")',
        ).replace(read, 'extra_evidence["bridge_refusal_codes"]')
        # Only what the plant adds is this test's fact. Whether the generator itself reads a
        # figure by index is the name-not-index test's; counting it here would redden this
        # test on that defect too. Line numbers are dropped: the plant adds one.
        def reads(text: str) -> list[str]:
            return sorted(
                finding.rsplit(" at line ", 1)[0]
                for finding in self._indexed_evidence_reads(text)
            )

        self.assertEqual(
            reads(planted),
            sorted(reads(source) + ["extra_evidence['bridge_refusal_codes']"]),
        )

    def test_a_failed_replace_leaves_no_temporary_report(self) -> None:
        """No residue on the path where the replace itself fails.

        The sweep's rows show no temporary after a refusal, because every refusal they
        drive happens before anything is written. What none of them reaches is a write
        that succeeded followed by a replace that did not - a locked destination, a device
        error - and the sentence above those rows promised every path.
        """
        with tempfile.TemporaryDirectory() as temporary:
            report = Path(temporary) / "ACCEPTANCE-REPORT.md"
            report.write_text("before\n", encoding="utf-8", newline="\n")
            with patch.object(Path, "replace", side_effect=OSError("destination locked")):
                with self.assertRaises(OSError):
                    write_through_temporary(report, "after\n")
            self.assertEqual(report.read_text(encoding="utf-8"), "before\n")
            self.assertEqual(
                [path.name for path in Path(temporary).iterdir()],
                ["ACCEPTANCE-REPORT.md"],
            )
        # Control: the ordinary path still replaces, and still leaves nothing behind.
        with tempfile.TemporaryDirectory() as temporary:
            report = Path(temporary) / "ACCEPTANCE-REPORT.md"
            report.write_text("before\n", encoding="utf-8", newline="\n")
            write_through_temporary(report, "after\n")
            self.assertEqual(report.read_text(encoding="utf-8"), "after\n")
            self.assertEqual(
                [path.name for path in Path(temporary).iterdir()],
                ["ACCEPTANCE-REPORT.md"],
            )

    def test_a_writer_leaves_another_writers_temporary_alone(self) -> None:
        """Another writer's temporary is not this call's to touch.

        A temporary named `<report>.tmp` for every writer would let a second writer
        overwrite the first one's bytes and its `finally` then delete a file it does not
        own. Planted here at that shared name: a call that takes its own name leaves it
        exactly as it is.
        """
        with tempfile.TemporaryDirectory() as temporary:
            report = Path(temporary) / "ACCEPTANCE-REPORT.md"
            report.write_text("before\n", encoding="utf-8", newline="\n")
            neighbour = report.with_name(report.name + ".tmp")
            neighbour.write_text("another writer's text\n", encoding="utf-8", newline="\n")
            write_through_temporary(report, "after\n")
            self.assertEqual(report.read_text(encoding="utf-8"), "after\n")
            # Asked to exist first: a shared name removes it, and reading a removed file
            # would redden this case as a FileNotFoundError rather than under its own message.
            self.assertTrue(
                neighbour.is_file(), "a temporary this call did not create was removed")
            self.assertEqual(
                neighbour.read_text(encoding="utf-8"), "another writer's text\n",
                "a temporary this call did not create was overwritten")
        # And a file another writer puts at THIS call's temporary name once the replace has
        # moved the temporary away: the name is free from that moment, and a `finally` that
        # still removed it would remove whatever stands there. Planted by a replace that
        # moves the file and then writes at the name it left.
        real_replace = Path.replace
        reused = []

        def replace_then_reuse(source, target):
            moved = real_replace(source, target)
            source.write_text("another writer's text\n", encoding="utf-8", newline="\n")
            reused.append(source)
            return moved

        with tempfile.TemporaryDirectory() as temporary:
            report = Path(temporary) / "ACCEPTANCE-REPORT.md"
            report.write_text("before\n", encoding="utf-8", newline="\n")
            with patch.object(Path, "replace", replace_then_reuse):
                write_through_temporary(report, "after\n")
            self.assertEqual(report.read_text(encoding="utf-8"), "after\n")
            self.assertEqual(len(reused), 1)
            self.assertTrue(reused[0].is_file(),
                            "a file another writer put at the released name was removed")

    def test_a_failure_before_the_write_leaves_no_temporary_report(self) -> None:
        """No residue when the failure comes the moment the temporary exists.

        Before anything is written - where an interrupt lands between creating the file
        and using it. Closing the handle and naming the path stand inside the `try`;
        outside it, this failure would leave the file. The close really happens before the
        failure: an open handle is a file Windows cannot remove, and that would measure the
        platform instead of the code.
        """
        real_close = os.close

        def close_then_fail(handle):
            real_close(handle)
            raise RuntimeError("interrupted after the temporary was created")

        with tempfile.TemporaryDirectory() as temporary:
            report = Path(temporary) / "ACCEPTANCE-REPORT.md"
            report.write_text("before\n", encoding="utf-8", newline="\n")
            with patch.object(os, "close", close_then_fail):
                with self.assertRaises(RuntimeError):
                    write_through_temporary(report, "after\n")
            self.assertEqual(report.read_text(encoding="utf-8"), "before\n")
            self.assertEqual(
                [path.name for path in Path(temporary).iterdir()],
                ["ACCEPTANCE-REPORT.md"],
            )

    def test_acceptance_report_machine_fields_follow_evidence(self) -> None:
        rendered = self._render_acceptance_report(
            {"source_mode": "strict", "external_source_checks": "PASS"}
        )
        self.assertIn("Verification date: `2030-02-03 UTC`", rendered)
        self.assertEqual(re.findall(r"^Status: .+$", rendered, re.MULTILINE), ["Status: `PASS`"])
        self.assertNotIn(" ".join(REBIND_MARKER.split()), " ".join(rendered.split()))
        self.assertIn(
            "| Contract regression cases | `2005/2005 PASS` |", rendered
        )
        self.assertIn("| Failure-surface ratchet | `2009/2009 PASS` |", rendered)
        self.assertIn("7 non-blocking warnings", rendered)
        self.assertIn(
            "Automated geometry evidence does not claim", rendered
        )
        # The counts are the automated geometry audit's, and the scope stands beside them
        # rather than in another section: two audits of one PDF reported one warning and
        # none, and a zero printed bare read as a property of the document. Whitespace is
        # joined as the package verifier joins it, so a rewrap is not a red.
        scope = (
            "Both counts come from the automated geometry audit, which runs outside the"
            " package, and cover only the issue classes that audit checks. The package"
            " does not define those classes or re-check the render, so a zero shows only"
            " that the audit found nothing it looks for."
        )
        self.assertIn(f"7 non-blocking warnings. {scope}", " ".join(rendered.split()))
        # And beside a zero: an edit that showed the scope only beside a non-zero count
        # would leave the assertion above green while a published zero stood bare.
        rendered_at_zero = self._render_acceptance_report(
            {"source_mode": "strict", "external_source_checks": "PASS"},
            geometry_overrides={"warning_count": 0},
        )
        self.assertIn(
            f"0 non-blocking warnings. {scope}", " ".join(rendered_at_zero.split())
        )
        self.assertNotIn("visually inspected", rendered)
        self.assertIn("headless LibreOffice PDF render", rendered)
        self.assertNotIn("Microsoft Word", rendered)

        # The geometry is evidence about one document: a render that does not
        # name the document it rendered, or names another, is refused rather
        # than published as describing the bound one.
        for label, overrides, code in (
            ("geometry names no rendered document", {"source_docx_sha256": None},
             "GEOMETRY_DOCUMENT_SHAPE"),
            ("geometry names a document in the wrong form", {"source_docx_sha256": "b" * 64},
             "GEOMETRY_DOCUMENT_SHAPE"),
            ("geometry rendered a different document", {"source_docx_sha256": "C" * 64},
             "GEOMETRY_DOCUMENT_MISMATCH"),
        ):
            with self.subTest(geometry=label):
                with self.assertRaisesRegex(ValueError, rf"^{code}$"):
                    self._render_acceptance_report(
                        {"source_mode": "strict", "external_source_checks": "PASS"},
                        geometry_overrides=overrides,
                    )

    def test_acceptance_report_requires_verified_core(self) -> None:
        core_manifest = next(
            item
            for item in json.loads(
                (ROOT / "SOURCE-MANIFEST.json").read_text(encoding="utf-8")
            )["inputs"]
            if item["role"] == "immutable_nc25_core"
        )
        # A verified external core renders the disclosure line with the exact hash.
        rendered = self._render_acceptance_report(
            {"source_mode": "strict", "external_source_checks": "PASS"}
        )
        self.assertIn("## Core source binding", rendered)
        self.assertIn("was bound and verified", rendered)
        self.assertIn(core_manifest["sha256"], rendered)
        self.assertIn(core_manifest["file_name"], rendered)
        self.assertNotIn("PENDING core-source binding", rendered)
        self.assertEqual(
            core_deposit_availability_claims(rendered), [], "CORE_DEPOSIT_AVAILABILITY"
        )
        self.assertIn(
            "local core file supplied through `NC25_SOURCES_ROOT`",
            " ".join(rendered.split()),
            "LOCAL_CORE_SUPPLY_INSTRUCTION",
        )
        false_claims = (
            "The core can be retrieved from the deposit.",
            "The core is available from the DOI record.",
            "The core is supplied by the deposit.",
            "Obtain the core (DOI 10.17605/OSF.IO/NHTC5).",
            "Obtain the core (DOI 10.17605/OSF.IO/69XJV).",
            "Download the core via the public DOI record.",
            "Fetch the core through the OSF deposit.",
            "THE CORE CAN BE RETRIEVED\nFROM THE DEPOSIT.",
            "The core can be obtained after verifying its name, byte length, "
            "line count and digest from the deposit.",
            "The core is not published locally but is available from the DOI record.",
            "The core is not available locally; download it from the deposit.",
            "The core is not only available from the DOI record.",
        )
        honest_instructions = (
            "The core is not part of the public deposit; the DOI identifies the core line.",
            "The core was supplied locally; the DOI identifies its lineage.",
            "The core is not available from the DOI record.",
            "The core is not yet available from the DOI record.",
            "The core cannot be retrieved from the deposit.",
            "Do not fetch the core from the deposit.",
            "The core isn't currently available from the DOI record.",
            "Never download the core from the deposit.",
        )
        for claim in false_claims:
            with self.subTest(availability_claim=claim):
                self.assertTrue(
                    core_deposit_availability_claims(claim),
                    "CORE_DEPOSIT_AVAILABILITY_MISSED",
                )
        for instruction in honest_instructions:
            with self.subTest(honest_instruction=instruction):
                self.assertEqual(
                    core_deposit_availability_claims(instruction), [],
                    "CORE_DEPOSIT_AVAILABILITY_FALSE_POSITIVE",
                )
        # A NOT_RUN core, or an absent field, must refuse the release report.
        with self.assertRaisesRegex(ValueError, "^EXTERNAL_CORE_NOT_VERIFIED(:|$)"):
            self._render_acceptance_report(
                {"source_mode": "standalone", "external_source_checks": "NOT_RUN"}
            )
        with self.assertRaisesRegex(ValueError, "^ACCEPTANCE_EXTERNAL_CORE_MISSING(:|$)"):
            self._render_acceptance_report(None)
        with self.assertRaisesRegex(ValueError, "^STRICT_PACKAGE_VERIFIER_REQUIRED(:|$)"):
            self._render_acceptance_report(
                {"source_mode": "strict", "external_source_checks": "PASS"},
                package_verifier_total=len(STANDALONE_PACKAGE_CHECK_IDS),
            )
        with self.assertRaisesRegex(ValueError, "^ACCEPTANCE_EXTERNAL_CORE_MODE(:|$)"):
            self._render_acceptance_report(
                {"source_mode": "standalone", "external_source_checks": "PASS"}
            )

    def test_mapping_witness_case_and_counterpart_profile_contracts(self) -> None:
        # Three casings, not one: both lower passes a comparison that merely
        # lower-cases both sides AND one that compares raw strings that happen
        # to agree. Only the MIXED rows prove the comparison is insensitive.
        fixture = self.fixture()
        casings = (
            ("both lower", str.lower, str.lower),
            ("profile upper, declaration lower", str.upper, str.lower),
            ("profile lower, declaration upper", str.lower, str.upper),
        )
        for label, profile_case, declaration_case in casings:
            with self.subTest(casing=label):
                profile = copy.deepcopy(fixture.profile)
                declaration = copy.deepcopy(fixture.declaration)
                witness = profile["mapping_witness"]
                witness["witness_hash"] = profile_case(witness["witness_hash"])
                binding = declaration["mapping_witness_binding"]
                binding["witness_hash"] = declaration_case(binding["witness_hash"])
                self.assertNotEqual(
                    witness["witness_hash"] == binding["witness_hash"],
                    label != "both lower",
                    "the mixed rows must differ as raw strings",
                )
                bound_profile, bound_declaration, _, _ = bind_fixture(
                    profile,
                    declaration,
                    fixture.grant,
                    fixture.intent,
                )
                engine = UniversalConnectionLedger(
                    bound_profile,
                    bound_declaration,
                    signing_key=b"synthetic-reference-signing-key",
                    clock=fixture.clock,
                    runtime_mode="demonstration")
                self.assertEqual(engine.status, "DRAFT")

        # The standalone declaration validator also rejects a damaged
        # counterpart profile. Constructor-level profile validation is a
        # separate, earlier boundary and is not bypassed by this test.
        for code, path, value in (
            ("PROFILE_CORE_MISMATCH", ("core_anchor",), {}),
            ("PROFILE_WITNESS_HASH", ("mapping_witness", "witness_hash"), None),
            ("PROFILE_WITNESS_HASH", ("mapping_witness", "witness_hash"), "a" * 63),
        ):
            with self.subTest(counterpart_profile=code, value=value):
                profile = copy.deepcopy(fixture.profile)
                declaration = copy.deepcopy(fixture.declaration)
                target = profile
                for part in path[:-1]:
                    target = target[part]
                target[path[-1]] = value
                declaration["profile_binding"]["profile_hash"] = sha256_hex(profile)
                before = copy.deepcopy((declaration, profile))
                with self.assertRaisesRegex(ContractViolation, "^" + code + "(:|$)"):
                    validate_declaration(declaration, profile)
                self.assertEqual((declaration, profile), before)
        validate_declaration(fixture.declaration, fixture.profile)

    def test_banking_crosswalk_mirrors_fixed_failure_posture(self) -> None:
        crosswalk = json.loads(
            (
                ROOT
                / "profiles"
                / "banking"
                / "questionnaire-crosswalk.json"
            ).read_text(encoding="utf-8")
        )
        entry = next(
            item
            for item in crosswalk["sections"]
            if item["questionnaire_section"].startswith("7.")
        )
        statement = entry["connection_effect"]
        self.assertIn("missing required data is REFUSAL", statement)
        self.assertIn("ambiguity is MANUAL_REVIEW", statement)
        self.assertNotIn("configurable routing", statement)

    def test_a_state_activated_under_the_earlier_core_doi_still_opens(self) -> None:
        # Releases before 01.13.03 named DOI 10.17605/OSF.IO/NHTC5 for the same core file. The first
        # engine stands for one of them, with that anchor in place of the current one.
        import nc25_universal_ledger as ledger_module

        current = dict(ledger_module.CORE_ANCHOR)
        earlier = {**current, "doi": "10.17605/OSF.IO/NHTC5"}
        documents = [
            load_json(ROOT / path)
            for path in (
                "profiles/banking/bank-profile.json",
                "examples/synthetic-connection-declaration.json",
                "examples/synthetic-authority-grant.json",
                "examples/synthetic-intent-allow.json",
            )
        ]
        evidence = load_json(ROOT / "examples" / "synthetic-evidence-bundle.json")

        def bound(anchor):
            named = copy.deepcopy(documents)
            named[0]["core_anchor"], named[1]["core_anchor"] = dict(anchor), dict(anchor)
            return bind_fixture(*named)

        profile, declaration, grant, intent = bound(earlier)
        successor_profile, successor, _, _ = bound(current)
        successor["declaration_version"] = "1.3.0"
        successor["revision"].update(
            revision_index=1, predecessor_declaration_hash=ledger_module.sha256_hex(declaration))
        successor["structural_budget"]["capacity"] = 5000
        clock = ledger_module.FixedClock(ledger_module.parse_utc("2026-08-01T10:00:00Z"))
        approver = declaration["governance"]["approval_owner_id"]
        evidence_ref = "evidence://synthetic/declaration-activation"

        with tempfile.TemporaryDirectory() as folder:
            def engine(name, *bodies):
                return UniversalConnectionLedger(
                    *bodies, signing_key=b"synthetic-reference-signing-key", clock=clock,
                    runtime_mode="demonstration", state_path=Path(folder) / f"{name}.sqlite",
                    lineage=DeclarationLineage(
                        b"synthetic-reference-lineage-key", Path(folder) / f"{name}-lineage.sqlite"))

            with patch.object(ledger_module, "CORE_ANCHOR", earlier):
                first = engine("state", profile, declaration)
                first.activate(approver, evidence_ref, actor_scope=ROLE_GOVERNANCE)
                first.issue_grant(grant, actor_scope=ROLE_GOVERNANCE)
                permit_hash = first.evaluate_intent(intent, evidence, actor_scope=ROLE_OPERATOR)["permit_hash"]
            opened = engine("state", profile, declaration)
            self.assertEqual(opened.status, "ACTIVE", "STATE_OF_THE_EARLIER_DOI_OPENS")
            with self.subTest("LIVE_PERMIT_OF_THE_EARLIER_DOI_COMMITS"):
                receipt = opened.commit_execution(
                    {
                        "message_type": "execution_request",
                        "permit_hash": permit_hash,
                        "connector_id": intent["connector_id"],
                        "binding": intent["binding"],
                        "state_anchor_hash": intent["state_anchor_hash"],
                        "outcome": "COMMITTED",
                        "downstream_receipt_hash": "A" * 64,
                        "committed_at": "2026-08-01T10:00:00Z",
                    },
                    actor_scope=ROLE_EXECUTOR,
                    route_permit_hash=permit_hash,
                )
                self.assertEqual(receipt["outcome"], "COMMITTED")
            record = opened.registry_record(
                declaration["connector"]["connector_id"], actor_scope=ROLE_ARCHITECT)
            self.assertEqual(record["core_anchor"]["doi"], earlier["doi"], "REGISTRY_NAMES_THE_DECLARED_DOI")
            again = {**intent, "intent_id": "synthetic-intent-002", "idempotency_key": "synthetic-intent-002-key"}
            result = opened.evaluate_intent(
                again, {**evidence, "intent_id": again["intent_id"]}, actor_scope=ROLE_OPERATOR)
            self.assertEqual(result["disposition"], "ALLOW", "STATE_OF_THE_EARLIER_DOI_STILL_DECIDES")
            fresh = engine("fresh", profile, declaration)
            with self.assertRaisesRegex(
                    ContractViolation, r"^CORE_ANCHOR_MISMATCH(:|$)", msg="EARLIER_DOI_IS_NOT_ACTIVATED_ANEW"):
                fresh.activate(approver, evidence_ref, actor_scope=ROLE_GOVERNANCE)
            # The old declaration with a higher version number would close the connector for good.
            stranded = {**successor, "core_anchor": dict(earlier)}
            with self.assertRaisesRegex(
                    ContractViolation, r"^CORE_ANCHOR_MISMATCH(:|$)", msg="SUCCESSOR_THAT_CANNOT_ACTIVATE_IS_REFUSED"):
                opened.close_for_revision(
                    ledger_module.sha256_hex(stranded), actor_scope=ROLE_GOVERNANCE, successor_declaration=stranded)
            self.assertEqual(opened.status, "ACTIVE", "SUCCESSOR_THAT_CANNOT_ACTIVATE_IS_REFUSED")
            with self.subTest("SUCCESSOR_NAMES_THE_CURRENT_DOI"):
                opened.close_for_revision(
                    ledger_module.sha256_hex(successor), actor_scope=ROLE_GOVERNANCE,
                    successor_declaration=successor, successor_profile=successor_profile)
                following = UniversalConnectionLedger(
                    successor_profile, successor, signing_key=b"synthetic-reference-signing-key", clock=clock,
                    runtime_mode="demonstration", state_path=Path(folder) / "successor.sqlite",
                    lineage=DeclarationLineage(
                        b"synthetic-reference-lineage-key", Path(folder) / "state-lineage.sqlite"))
                following.activate(approver, evidence_ref, actor_scope=ROLE_GOVERNANCE)
                self.assertEqual(following.status, "ACTIVE")

    def test_the_successor_a_recorded_close_names_activates_under_the_earlier_core_doi(self) -> None:
        # 01.13.02 closed the head for a successor that names the earlier DOI, and the upgrade came
        # before the successor was activated. The close is final, so this successor alone activates.
        import nc25_universal_ledger as ledger_module

        fixture = self.fixture()
        lineage = DeclarationLineage(b"synthetic-lineage-key")
        first, _intent, _grant = fixture.engine(lineage=lineage)
        named = fixture.successor_declaration(first)
        profile = copy.deepcopy(first.profile)
        for document in (profile, named):
            document["core_anchor"] = {**ledger_module.CORE_ANCHOR, "doi": "10.17605/OSF.IO/NHTC5"}
        named["profile_binding"]["profile_hash"] = sha256_hex(profile)
        other = {**named, "declaration_version": "7.7.7"}
        # A close given only the hash cannot see the DOI, as no close of 01.13.02 could.
        first.close_for_revision(sha256_hex(named), actor_scope=ROLE_GOVERNANCE)

        def activated(declaration, registry):
            engine = UniversalConnectionLedger(
                profile, declaration, signing_key=b"synthetic-reference-signing-key", clock=fixture.clock,
                lineage=registry, runtime_mode="demonstration")
            engine.activate(
                fixture.fx.approval_owner, "evidence://synthetic/declaration-activation", actor_scope=ROLE_GOVERNANCE)
            return engine.status

        for label, declaration, registry in (
            ("another successor", other, lineage), ("no registry", named, None),
            ("a registry without the connector", named, DeclarationLineage(b"synthetic-lineage-key")),
        ):
            with self.subTest(refused=label):
                self.assertEqual(
                    self.refusal_code(lambda: activated(declaration, registry)), "CORE_ANCHOR_MISMATCH",
                    "ONLY_THE_NAMED_SUCCESSOR_ACTIVATES",
                )
        try:
            self.assertEqual(activated(named, lineage), "ACTIVE")
            # It is now the open head, and an engine that lost its state activates it again.
            self.assertEqual(activated(named, lineage), "ACTIVE")
        except ContractViolation as exc:
            self.fail(f"THE_NAMED_SUCCESSOR_ACTIVATES refused with {exc}")

    def test_architect_selectors_and_registry_projection_contracts(self) -> None:
        fixture = self.fixture()
        engine, intent, _ = fixture.engine()
        active_connector_id = engine.declaration["connector"]["connector_id"]
        record = engine.registry_record(
            active_connector_id,
            actor_scope=ROLE_ARCHITECT,
        )
        self.assertEqual(record["connector_id"], active_connector_id)
        with self.assertRaisesRegex(ContractViolation, "^CONNECTOR_NOT_FOUND(:|$)"):
            engine.registry_record(
                "connector-not-active",
                actor_scope=ROLE_ARCHITECT,
            )

        result = engine.evaluate_intent(intent, fixture.evidence, actor_scope=ROLE_OPERATOR)
        for name, read, code, valid_hash in (
            ("permit", engine.architect_permit, "PERMIT_HASH", result["permit_hash"]),
            ("decision", engine.architect_decision, "REQUEST_HASH", result["request_hash"]),
        ):
            expected = read(valid_hash, actor_scope=ROLE_ARCHITECT)
            self.assertEqual(read(valid_hash.lower(), actor_scope=ROLE_ARCHITECT), expected)
            for value in (None, 0, [], "", "a" * 63, "g" * 64):
                with self.subTest(selector=name, value=value):
                    before = engine._snapshot_state()
                    with self.assertRaisesRegex(ContractViolation, "^" + code + "(:|$)"):
                        read(value, actor_scope=ROLE_ARCHITECT)
                    self.assertEqual(engine._snapshot_state(), before)
        for value in (None, 0, [], "", "1invalid"):
            with self.subTest(selector="connector", value=value):
                with self.assertRaisesRegex(ContractViolation, "^REGISTRY_CONNECTOR_ID(:|$)"):
                    engine.registry_record(value, actor_scope=ROLE_ARCHITECT)

        # This is output-corruption injection at the real registry boundary,
        # not a claim that these records are reachable from ordinary input.
        validate_record = engine._assert_registry_projection
        rows = [("schema_version", "2.0.0", "REGISTRY_SCHEMA_VERSION")]
        rows += [(field, value, "REGISTRY_IDENTIFIER")
                 for field in ("connector_id", "profile_id", "declaration_id")
                 for value in (None, "", "1invalid")]
        rows += [(field, value, "REGISTRY_VERSION")
                 for field in ("profile_version", "declaration_version")
                 for value in (None, "bad")]
        rows += [(field, value, "REGISTRY_HASH")
                 for field in ("profile_hash", "declaration_hash", "ledger_head_hash")
                 for value in (None, "a" * 63)]
        rows += [("core_anchor", None, "REGISTRY_CORE_ANCHOR"),
                 ("core_anchor", {}, "REGISTRY_CORE_ANCHOR"),
                 ("activated_at", 0, "REGISTRY_ACTIVATED_AT")]
        rows += [("revoked", value, "REGISTRY_REVOKED") for value in (None, 0, 1, "false")]
        rows += [("latest_receipt_root", value, "REGISTRY_RECEIPT_ROOT")
                 for value in (0, "a" * 63)]
        for field, value, code in rows:
            with self.subTest(registry_contract=code, field=field, value=value):
                def corrupt_and_validate(record):
                    record[field] = copy.deepcopy(value)
                    before_record = copy.deepcopy(record)
                    try:
                        return validate_record(record)
                    finally:
                        self.assertEqual(record, before_record)
                before = engine._snapshot_state()
                with patch.object(engine, "_assert_registry_projection", side_effect=corrupt_and_validate):
                    with self.assertRaisesRegex(IntegrityViolation, "^REGISTRY_PROJECTION_INVALID(:|$)") as caught:
                        engine.registry_record(active_connector_id, actor_scope=ROLE_ARCHITECT)
                self.assertIsInstance(caught.exception.__cause__, ContractViolation)
                self.assertEqual(caught.exception.__cause__.code, code)
                self.assertEqual(engine._snapshot_state(), before)
        request = fixture.execution_request(engine, result, intent)
        before_hashes = list(engine.receipt_hashes)
        receipt = engine.commit_execution(request, actor_scope=ROLE_EXECUTOR,
                                          route_permit_hash=request["permit_hash"])
        record = engine.registry_record(active_connector_id, actor_scope=ROLE_ARCHITECT)
        # The new element comes from the receipt the executor received, not from the
        # engine's own list: the same expression on both sides could not fail.
        self.assertEqual(
            record["latest_receipt_root"],
            sha256_hex(before_hashes + [receipt["receipt_hash"]]),
            "the receipt root does not bind the issued receipt",
        )
        self.assertEqual(record["revoked"], False)

    def test_detached_signer_configuration_and_event_integrity(self) -> None:
        fixture = self.fixture()
        key = bytes(range(32))
        private = Ed25519DetachedSigner.from_private_bytes("fixture-signing", key)
        public = Ed25519DetachedSigner.from_public_bytes(
            "fixture-signing", private.public_key_bytes()
        )
        message = b"synthetic-signer-contract"
        self.assertTrue(public.verify(message, private.sign(message)))
        with self.assertRaisesRegex(ContractViolation, "^ED25519_PRIVATE_KEY_REQUIRED(:|$)"):
            public.sign(message)
        for name, make, code in (
            ("private", Ed25519DetachedSigner.from_private_bytes, "ED25519_PRIVATE_KEY"),
            ("public", Ed25519DetachedSigner.from_public_bytes, "ED25519_PUBLIC_KEY"),
        ):
            for value in (None, "x" * 32, b"", b"x" * 31, b"x" * 33, bytearray(key), list(key)):
                with self.subTest(signer_bytes=name, value_type=type(value).__name__, value=value):
                    with self.assertRaisesRegex(ContractViolation, "^" + code + "(:|$)"):
                        make("fixture-signing", value)

        def permit_with_id(key_id):
            signer = HmacDetachedSigner(key, "fixture-signing")
            signer.key_id = key_id
            return fixture.engine(permit_signer=signer)

        for name, make in (
            ("hmac", lambda key_id: HmacDetachedSigner(key, key_id)),
            ("ed25519", lambda key_id: Ed25519DetachedSigner.from_private_bytes(key_id, key)),
            ("permit", permit_with_id),
        ):
            for value in ("k", "k" * 200):
                with self.subTest(signer_id=name, valid_length=len(value)):
                    self.assertIsNotNone(make(value))
            for value in (None, 0, True, "", "k" * 201):
                with self.subTest(signer_id=name, invalid_id=value):
                    with self.assertRaisesRegex(ContractViolation, "^SIGNATURE_KEY_ID(:|$)"):
                        make(value)

        with self.subTest(signer_key="hmac-empty"):
            with self.assertRaisesRegex(ContractViolation, "^SIGNING_KEY_REQUIRED(:|$)"):
                HmacDetachedSigner(b"", "fixture-signing")
        profile, declaration, _, _ = bind_fixture(
            fixture.profile, fixture.declaration, fixture.grant, fixture.intent
        )
        with self.subTest(signer_key="event-ledger-empty"):
            with self.assertRaisesRegex(ContractViolation, "^SIGNING_KEY_REQUIRED(:|$)"):
                UniversalConnectionLedger(
                    profile, declaration, signing_key=b"", clock=fixture.clock,
                    permit_signer=private, event_signer=private,
                    runtime_mode="demonstration")

        for name, code in (("event_signer", "EVENT_SIGNER_INVALID"),
                           ("permit_signer", "PERMIT_SIGNER_INVALID")):
            for attrs in ({}, {"sign": lambda self, value: {}},
                          {"verify": lambda self, value, signature: True},
                          {"sign": 0, "verify": 0}):
                with self.subTest(signer_interface=name, attributes=tuple(attrs)):
                    invalid = type("InvalidSigner", (), attrs)()
                    with self.assertRaisesRegex(ContractViolation, "^" + code + "(:|$)"):
                        fixture.engine(**{name: invalid})

        with patch("nc25_universal_ledger._ED25519_AVAILABLE", False):
            for name, operation in (
                ("generate", lambda: Ed25519DetachedSigner.generate("fixture-signing")),
                ("private", lambda: Ed25519DetachedSigner.from_private_bytes("fixture-signing", key)),
                ("public", lambda: Ed25519DetachedSigner.from_public_bytes("fixture-signing", public.public_key_bytes())),
            ):
                with self.subTest(signer_backend=name):
                    with self.assertRaisesRegex(ContractViolation, "^ED25519_UNAVAILABLE(:|$)"):
                        operation()
        self.assertTrue(public.verify(message, private.sign(message)))

        fixture = self.fixture()
        signer = Ed25519DetachedSigner.from_private_bytes(
            "fixture-ledger-key-v1",
            bytes(range(32)),
        )
        engine, _, _ = fixture.engine(event_signer=signer)
        self.assertTrue(engine.ledger.verify())

        event = engine.ledger._events[0]
        original = copy.deepcopy(event["signature"])
        self.assertEqual(original["version"], "1")
        self.assertEqual(original["algorithm"], "Ed25519")
        encoded = original["signature"]
        event["signature"]["signature"] = (
            ("A" if encoded[0] != "A" else "B") + encoded[1:]
        )
        self.assertFalse(engine.ledger.verify())

        event["signature"] = original
        self.assertTrue(engine.ledger.verify())
        engine.ledger._event_signer = Ed25519DetachedSigner.from_private_bytes(
            "fixture-ledger-key-v1",
            bytes(range(31, -1, -1)),
        )
        self.assertFalse(engine.ledger.verify())

    def test_signer_identity_mismatch_is_not_a_chain_verdict(self) -> None:
        """A signer that cannot speak for the envelope refuses as such.

        Two cases a type-based guard could not see: an envelope whose
        algorithm the configured signer does not implement, and one carrying a
        different declared key_id. Both are the absence of any means to
        answer, not an answer about the chain, and a routine key rotation is
        the second one.

        The control keeps the third case a chain verdict: the same declared
        key_id over different key material is indistinguishable from a forger
        by construction, so widening the new channel to cover it would let the
        channel swallow a forged chain.
        """
        fixture = self.fixture()
        engine, _, _ = fixture.engine()
        self.assertTrue(engine.ledger.verify())
        envelope = engine.ledger._events[0]["signature"]
        self.assertEqual(envelope["algorithm"], "HMAC-SHA256")
        self.assertEqual(envelope["key_id"], "ledger-hmac")
        original = engine.ledger._event_signer

        # The persisted chain is HMAC and the configured signer speaks
        # Ed25519 only: this direction is a signer the chain cannot use, not a
        # broken chain.
        engine.ledger._event_signer = Ed25519DetachedSigner.from_private_bytes(
            "fixture-ledger-key-v1",
            bytes(range(32)),
        )
        with self.assertRaisesRegex(
            IntegrityViolation, r"^EVENT_SIGNER_REQUIRED(:|$)"
        ):
            engine.ledger.verify()

        # Same algorithm, rotated key under a new declared id: nothing here
        # can verify the persisted envelopes, and saying "chain failure"
        # would report a forgery where the truth is a configuration gap.
        engine.ledger._event_signer = HmacDetachedSigner(
            b"rotated-reference-signing-key",
            "ledger-hmac-2",
        )
        with self.assertRaisesRegex(
            IntegrityViolation, r"^EVENT_SIGNER_REQUIRED(:|$)"
        ):
            engine.ledger.verify()

        # CONTROL, over-firing side: the declared identity matches and only
        # the key material differs. That is exactly what a forger presents,
        # so it stays a chain verdict on the bool and on the public surface.
        engine.ledger._event_signer = HmacDetachedSigner(
            b"a-different-secret-under-the-same-declared-id",
            "ledger-hmac",
        )
        self.assertFalse(engine.ledger.verify())
        with self.assertRaisesRegex(
            IntegrityViolation, r"^LEDGER_CHAIN_FAILURE(:|$)"
        ):
            engine.observer_projection(actor_scope=ROLE_ARCHITECT)

        # CONTROL, quiet side: the original signer still verifies its chain.
        engine.ledger._event_signer = original
        self.assertTrue(engine.ledger.verify())

    def test_event_signer_rotation_moves_the_chain_to_the_next_configured_key(self) -> None:
        """The rotation event names the next key and every later event is signed by it, also after a restart."""
        fixture = self.fixture()
        k0 = HmacDetachedSigner(b"event-key-zero-material", "event-key-0")
        k1 = HmacDetachedSigner(b"event-key-one-material", "event-key-1")
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "state.sqlite"
            engine, intent = fixture.persistent(path, event_signers=[k0, k1])
            count = len(engine.ledger._events)
            event_hash = engine.rotate_event_signer(actor_scope=ROLE_GOVERNANCE)
            rotation = engine.ledger._events[count]
            self.assertEqual(
                (rotation["event_type"], rotation["payload"], rotation["signature"]["key_id"], rotation["event_hash"]),
                ("EVENT_SIGNER_ROTATED", {"key_id": "event-key-1", "algorithm": "HMAC-SHA256"}, "event-key-0",
                 event_hash),
                "ROTATION_SIGNED_BY_THE_KEY_IN_FORCE",
            )
            result = engine.evaluate_intent(intent, fixture.evidence, actor_scope=ROLE_OPERATOR)
            self.assertEqual(engine.ledger._events[-1]["signature"]["key_id"], "event-key-1",
                             "LATER_EVENTS_UNDER_THE_NEW_KEY")
            # Another process with the same history reads the rotation from the chain.
            again, _ = fixture.persistent(path, event_signers=[k0, k1])
            request = fixture.execution_request(again, result, intent)
            again.commit_execution(request, actor_scope=ROLE_EXECUTOR, route_permit_hash=request["permit_hash"])
            self.assertEqual(again.ledger._events[-1]["signature"]["key_id"], "event-key-1",
                             "A_RESTART_SIGNS_WITH_THE_NAMED_KEY")
            self.assertTrue(again.ledger.verify())
            with self.assertRaisesRegex(ContractViolation, r"^EVENT_SIGNER_ROTATION_TARGET(:|$)"):
                again.rotate_event_signer(actor_scope=ROLE_GOVERNANCE)
            # A process whose history ends before the named key cannot speak for the chain.
            with self.assertRaisesRegex(IntegrityViolation, r"^EVENT_SIGNER_REQUIRED(:|$)",
                                        msg="HISTORY_WITHOUT_THE_NAMED_KEY"):
                fixture.persistent(path, event_signers=[k0])
        for label, history in (("empty", []), ("a key twice", [k0, HmacDetachedSigner(b"other", "event-key-0")]),
                               ("both forms", None)):
            with self.subTest(history=label):
                with self.assertRaisesRegex(ContractViolation, r"^EVENT_SIGNER_HISTORY(:|$)"):
                    if history is None:
                        AppendOnlyLedger(b"key", fixture.clock, k0, event_signers=[k0])
                    else:
                        AppendOnlyLedger(b"key", fixture.clock, event_signers=history)

    def test_event_signer_history_is_any_sequence_but_a_str_bytes_or_bytearray(self) -> None:
        """Both constructors read any sequence of signers into the history and refuse a str, bytes or bytearray as one."""
        fixture = self.fixture()
        k0 = HmacDetachedSigner(b"event-key-zero-material", "event-key-0")
        k1 = HmacDetachedSigner(b"event-key-one-material", "event-key-1")

        class Signers(collections.abc.Sequence):
            """A sequence that is neither a list nor a tuple, whose stated length can differ from its items."""

            def __init__(self, *items, length=None):
                self._items = items
                self._length = len(items) if length is None else length

            def __getitem__(self, index):
                return self._items[index]

            def __len__(self):
                return self._length

        for label, history in (("a UserList", collections.UserList([k0, k1])),
                               ("a deque", collections.deque([k0, k1])),
                               ("a sequence class", Signers(k0, k1))):
            with self.subTest(history=label):
                ledger = AppendOnlyLedger(b"chain-key", fixture.clock, event_signers=history)
                self.assertEqual(ledger._event_signers, (k0, k1), "READ_INTO_A_TUPLE")
        with self.subTest(history="the engine's"):
            engine, _, _ = fixture.engine(event_signers=collections.UserList([k0, k1]))
            engine.rotate_event_signer(actor_scope=ROLE_GOVERNANCE)
            self.assertEqual(engine.ledger._events[-1]["payload"],
                             {"key_id": "event-key-1", "algorithm": "HMAC-SHA256"}, "ENGINE_ROTATES_TO_THE_NEXT_KEY")
        # A string is a sequence of characters or numbers, not of signers, and a generator is no
        # sequence. A sequence whose stated length differs from its items is judged by the items it yields.
        for label, history in (("text", "event-key-0"), ("bytes", b"event-key-0"),
                               ("a byte array", bytearray(b"event-key-0")),
                               ("a generator", (signer for signer in (k0, k1))),
                               ("a stated length without items", Signers(length=1))):
            with self.subTest(history=label):
                with self.assertRaisesRegex(ContractViolation, r"^EVENT_SIGNER_HISTORY(:|$)"):
                    AppendOnlyLedger(b"key", fixture.clock, event_signers=history)

    def test_event_signer_rotation_checks_the_new_key_before_it_is_appended(self) -> None:
        """A key that cannot prove it signs, or that reuses material the engine holds, is refused and nothing is appended."""
        fixture = self.fixture()
        k0 = HmacDetachedSigner(b"event-key-zero-material", "event-key-0")
        left = Ed25519DetachedSigner.from_private_bytes("event-key-ed-left", bytes(range(32)))
        right = Ed25519DetachedSigner.from_private_bytes("event-key-ed-right", bytes(range(1, 33)))
        # The engine's own key also signs the default permit signer, so its case uses an Ed25519
        # permit signer: only the comparison with the constructor key can then catch the reuse.
        ed_permits = {"permit_signer": Ed25519DetachedSigner.from_private_bytes("permit-ed", bytes(range(2, 34)))}
        cases = {
            "a pair whose keys do not match": (
                Ed25519DetachedSigner("event-key-1", left._private_key, right._public_key), "EVENT_SIGNER_POSSESSION",
                {}),
            "a public key alone": (
                Ed25519DetachedSigner("event-key-1", None, left._public_key), "EVENT_SIGNER_POSSESSION", {}),
            "the key in force under another id": (
                HmacDetachedSigner(b"event-key-zero-material", "event-key-1"), "EVENT_SIGNER_KEY_REUSED", {}),
            "the engine's signing key": (
                HmacDetachedSigner(b"synthetic-reference-signing-key", "event-key-1"), "EVENT_SIGNER_KEY_REUSED",
                ed_permits),
        }
        for label, (target, code, options) in cases.items():
            with self.subTest(target=label), tempfile.TemporaryDirectory() as temporary:
                path = Path(temporary) / "state.sqlite"
                engine, _ = fixture.persistent(path, event_signers=[k0, target], **options)
                before = engine.ledger.events_copy()
                with self.assertRaisesRegex(ContractViolation, r"^%s(:|$)" % code, msg="NEW_KEY_CHECKED"):
                    engine.rotate_event_signer(actor_scope=ROLE_GOVERNANCE)
                self.assertEqual(engine.ledger.events_copy(), before, "NOTHING_APPENDED")
                # A refusal persists what the call did before it, so the checks run before the append.
                reopened, _ = fixture.persistent(path, event_signers=[k0, target], **options)
                self.assertEqual(reopened.ledger.events_copy(), before, "NOTHING_PERSISTED")
        # A process that restarts after a rotation may keep the retired key by its public half alone.
        # The key is still recognised when it comes back under another id.
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "state.sqlite"
            engine, _ = fixture.persistent(path, event_signers=[left, k0])
            engine.rotate_event_signer(actor_scope=ROLE_GOVERNANCE)
            history = [Ed25519DetachedSigner("event-key-ed-left", None, left._public_key), k0,
                       Ed25519DetachedSigner.from_private_bytes("event-key-2", bytes(range(32)))]
            reopened, _ = fixture.persistent(path, event_signers=history)
            before = reopened.ledger.events_copy()
            with self.assertRaisesRegex(
                    ContractViolation, r"^EVENT_SIGNER_KEY_REUSED(:|$)", msg="KEY_HELD_FOR_VERIFYING_ALONE"):
                reopened.rotate_event_signer(actor_scope=ROLE_GOVERNANCE)
            self.assertEqual(reopened.ledger.events_copy(), before, "KEY_HELD_FOR_VERIFYING_ALONE")
        # CONTROL: a distinct key that proves it signs is rotated in.
        with tempfile.TemporaryDirectory() as temporary:
            engine, _ = fixture.persistent(Path(temporary) / "state.sqlite", event_signers=[k0, left])
            engine.rotate_event_signer(actor_scope=ROLE_GOVERNANCE)
            self.assertEqual(engine.ledger._events[-1]["payload"], {"key_id": "event-key-ed-left", "algorithm": "Ed25519"})

    def test_a_rotation_retires_the_event_key_for_every_later_declaration(self) -> None:
        """The lineage keeps the key a rotation retired, and no later declaration signs under it."""
        fixture = self.fixture()
        k0 = HmacDetachedSigner(b"event-key-zero-material", "event-key-0")
        k1 = HmacDetachedSigner(b"event-key-one-material", "event-key-1")
        lineage = DeclarationLineage(b"synthetic-lineage-key")
        first, _, _ = fixture.engine(lineage=lineage, event_signers=[k0, k1])
        connector_id = first.declaration["connector"]["connector_id"]
        self.assertEqual(lineage.record(connector_id)["retired_event_key_ids"], [])
        first.rotate_event_signer(actor_scope=ROLE_GOVERNANCE)
        self.assertEqual(lineage.record(connector_id)["retired_event_key_ids"], ["event-key-0"],
                         "ROTATION_RETIRES_THE_KEY")
        # An activation whose local state was lost is repeated under a key still in force and no other.
        with self.assertRaisesRegex(ContractViolation, r"^EVENT_SIGNER_RETIRED(:|$)",
                                    msg="REPEATED_ACTIVATION_UNDER_A_RETIRED_KEY"):
            fixture.engine(lineage=lineage, event_signers=[k0, k1])
        repeated, _, _ = fixture.engine(lineage=lineage, event_signers=[k1])
        self.assertEqual(repeated.ledger.events_copy()[0]["signature"]["key_id"], "event-key-1")
        successor = fixture.successor_declaration(first)
        first.close_for_revision(sha256_hex(successor), actor_scope=ROLE_GOVERNANCE)
        self.assertEqual(lineage.record(connector_id)["retired_event_key_ids"], ["event-key-0"])
        with self.assertRaisesRegex(ContractViolation, r"^EVENT_SIGNER_RETIRED(:|$)",
                                    msg="SUCCESSOR_UNDER_A_RETIRED_KEY"):
            fixture.engine(declaration=successor, lineage=lineage, event_signers=[k0, k1])
        again = HmacDetachedSigner(b"event-key-zero-other-material", "event-key-0")
        second, _, _ = fixture.engine(declaration=successor, lineage=lineage, event_signers=[k1, again])
        self.assertEqual(second.ledger.events_copy()[0]["signature"]["key_id"], "event-key-1")
        with self.assertRaisesRegex(ContractViolation, r"^EVENT_SIGNER_RETIRED(:|$)", msg="ROTATION_TO_A_RETIRED_KEY"):
            second.rotate_event_signer(actor_scope=ROLE_GOVERNANCE)
        current = lineage.record(connector_id)
        # A record 01.13.02 wrote, without the fields added since, reads as retiring nothing.
        released = {key: value for key, value in current.items()
                    if key not in ("retired_event_key_ids", "carried_escrow", "effective_escrow",
                                   "carried_usage", "effective_usage")}
        lineage._memory[connector_id] = lineage._seal(released)
        self.assertEqual(lineage.record(connector_id)["retired_event_key_ids"], [], "EARLIER_RECORD_RETIRES_NONE")
        # The control is that the current record reads back, so each row below is refused for its value.
        lineage._memory[connector_id] = lineage._seal(current)
        self.assertEqual(lineage.record(connector_id), current)
        for label, value in (("not a list", "event-key-0"), ("unsorted", ["b", "a"]), ("empty id", [""])):
            with self.subTest(retired=label):
                lineage._memory[connector_id] = lineage._seal(dict(current, retired_event_key_ids=value))
                with self.assertRaisesRegex(IntegrityViolation, r"^LINEAGE_SHAPE(:|$)"):
                    lineage.record(connector_id)

    def test_event_signer_rotation_rolls_back_on_persist_failure(self) -> None:
        """A rotation whose persist fails leaves the chain, and so the key in force, as it was."""
        fixture = self.fixture()
        k0 = HmacDetachedSigner(b"event-key-zero-material", "event-key-0")
        k1 = HmacDetachedSigner(b"event-key-one-material", "event-key-1")
        with tempfile.TemporaryDirectory() as temporary:
            engine, intent = fixture.persistent(Path(temporary) / "state.sqlite", event_signers=[k0, k1])
            before = engine.ledger.events_copy()
            store = engine._state_store
            original_save = store.save

            def fail_save(*args, **kwargs) -> None:
                raise RuntimeError("SYNTHETIC_SQLITE_PERSIST_FAILURE")

            store.save = fail_save
            try:
                with self.assertRaisesRegex(RuntimeError, "^SYNTHETIC_SQLITE_PERSIST_FAILURE(:|$)"):
                    engine.rotate_event_signer(actor_scope=ROLE_GOVERNANCE)
            finally:
                store.save = original_save
            engine.evaluate_intent(intent, fixture.evidence, actor_scope=ROLE_OPERATOR)
            events = engine.ledger.events_copy()
            self.assertEqual(events[: len(before)], before)
            self.assertNotIn("EVENT_SIGNER_ROTATED", [event["event_type"] for event in events], "ROTATION_ROLLED_BACK")
            self.assertEqual(events[-1]["signature"]["key_id"], "event-key-0", "KEY_IN_FORCE_UNCHANGED")

    def test_event_chain_verification_follows_the_rotations(self) -> None:
        """After a verified rotation the chain names the key, and a rotation is read defensively."""
        fixture = self.fixture()
        k0 = HmacDetachedSigner(b"event-key-zero-material", "event-key-0")
        k1 = HmacDetachedSigner(b"event-key-one-material", "event-key-1")
        k2 = HmacDetachedSigner(b"event-key-two-material", "event-key-2")

        def chain(history, *payloads):
            ledger = AppendOnlyLedger(b"chain-key", fixture.clock, event_signers=history)
            ledger.append("FIXTURE_EVENT", ROLE_GOVERNANCE, "subject", {"n": 0})
            for payload in payloads:
                ledger.append("EVENT_SIGNER_ROTATED", ROLE_GOVERNANCE, "subject", payload)
                ledger.append("FIXTURE_EVENT", ROLE_GOVERNANCE, "subject", {"n": 1})
            return ledger

        to_k1 = {"key_id": "event-key-1", "algorithm": "HMAC-SHA256"}
        rotated = chain([k0, k1], to_k1)
        self.assertTrue(rotated.verify())
        self.assertEqual([e["signature"]["key_id"] for e in rotated._events],
                         ["event-key-0", "event-key-0", "event-key-1"])
        # An event after the rotation under the earlier key: the chain names the key, so this is a verdict.
        forged = copy.deepcopy(rotated._events)
        forged[2]["signature"] = dict(k0.sign(forged[2]["event_hash"].encode("ascii")))
        rotated._restore_events(forged)
        self.assertFalse(rotated.verify(), "AFTER_ROTATION_THE_CHAIN_NAMES_THE_KEY")
        # A rotation payload that is not one is a chain that does not verify, never an exception.
        for label, payload in (("no algorithm", {"key_id": "event-key-1"}),
                               ("an extra field", dict(to_k1, public_key="x")),
                               ("a key id that is not text", {"key_id": 7, "algorithm": "HMAC-SHA256"})):
            with self.subTest(payload=label):
                ledger = AppendOnlyLedger(b"chain-key", fixture.clock, event_signers=[k0, k1])
                ledger.append("EVENT_SIGNER_ROTATED", ROLE_GOVERNANCE, "subject", payload)
                self.assertFalse(ledger.verify(), "MALFORMED_ROTATION")
        # A rotation back to a key the chain already used, signed by the key in force.
        back = chain([k0, k1], to_k1)
        back.append("EVENT_SIGNER_ROTATED", ROLE_GOVERNANCE, "subject",
                    {"key_id": "event-key-0", "algorithm": "HMAC-SHA256"})
        self.assertFalse(back.verify(), "ROTATION_BACK_IS_REFUSED")
        # A rotation that skips the next configured key: this configuration cannot speak for the chain.
        skipping = AppendOnlyLedger(b"chain-key", fixture.clock, event_signers=[k0, k1, k2])
        skipping.append("EVENT_SIGNER_ROTATED", ROLE_GOVERNANCE, "subject",
                        {"key_id": "event-key-2", "algorithm": "HMAC-SHA256"})
        with self.assertRaisesRegex(IntegrityViolation, r"^EVENT_SIGNER_REQUIRED(:|$)", msg="ROTATION_OUT_OF_ORDER"):
            skipping.verify()

    def allow_permit(self, fixture, engine, intent):
        result = engine.evaluate_intent(
            intent,
            fixture.evidence,
            actor_scope=ROLE_OPERATOR,
        )
        self.assertEqual(result["disposition"], "ALLOW")
        return result

    # ---- structural escrow -------------------------------------------------
    @staticmethod
    def escrow_documents(fixture, capacity: int) -> tuple[dict, dict, dict]:
        """The banking fixture with an exit, in which BANK_PAYMENT_POST holds its cost in the escrow
        and BANK_PAYMENT_RETURN, the same action in every other respect, draws on it."""
        import nc25_universal_ledger as ledger

        profile = copy.deepcopy(fixture.profile)
        declaration = copy.deepcopy(fixture.declaration)
        grant = copy.deepcopy(fixture.grant)
        post = next(action for action in profile["action_alphabet"] if action["action_id"] == "BANK_PAYMENT_POST")
        profile["action_alphabet"].append(
            dict(copy.deepcopy(post), action_id="BANK_PAYMENT_RETURN", draws_on_escrow=True)
        )
        post["structural_escrow"] = post["structural_cost"]
        for requirement in profile["evidence_requirements"]:
            if "BANK_PAYMENT_POST" in requirement["applies_to_action_ids"]:
                requirement["applies_to_action_ids"].append("BANK_PAYMENT_RETURN")
        profile["mapping_witness"]["covered_action_ids"].append("BANK_PAYMENT_RETURN")
        profile["mapping_witness"]["witness_hash"] = ledger.mapping_witness_hash(profile)
        declaration["mapping_witness_binding"]["witness_hash"] = profile["mapping_witness"]["witness_hash"]
        scope = declaration["instance_scope"]
        scope["action_ids"].append("BANK_PAYMENT_RETURN")
        scope["action_target_bindings"]["BANK_PAYMENT_RETURN"] = list(
            scope["action_target_bindings"]["BANK_PAYMENT_POST"]
        )
        declaration["structural_budget"]["capacity"] = capacity
        grant["permitted_action_ids"].append("BANK_PAYMENT_RETURN")
        return profile, declaration, grant

    def escrow_step(self, fixture, engine, intent, action_id: str, suffix: str, *, commit: bool = True):
        """Evaluate one intent of `action_id`; commit it when it is admitted and `commit` is set.

        Returns the evaluation result, the receipt or None, and the architect's code of a refusal or None.
        """
        changed, evidence = universal_tests.unique_intent(intent, fixture.evidence, suffix)
        changed["action_id"] = action_id
        result = engine.evaluate_intent(changed, evidence, actor_scope=ROLE_OPERATOR)
        if result["disposition"] != "ALLOW":
            code = engine.architect_decision(result["request_hash"], actor_scope=ROLE_ARCHITECT)["message_code"]
            return result, None, code
        if not commit:
            return result, changed, None
        receipt = engine.commit_execution(
            fixture.execution_request(engine, result, changed),
            actor_scope=ROLE_EXECUTOR, route_permit_hash=result["permit_hash"],
        )
        return result, receipt, None

    def test_the_escrow_covers_an_exit_once_the_free_budget_is_spent(self) -> None:
        fixture = self.fixture()
        profile, declaration, grant = self.escrow_documents(fixture, 400)
        engine, intent, _ = fixture.engine(profile=profile, declaration=declaration, grant=grant)
        receipts = [self.escrow_step(fixture, engine, intent, "BANK_PAYMENT_POST", "post-1")[1]]
        self.assertEqual((engine.structural_remaining, engine.structural_escrow), (200, 100), "HOLD_MOVES_INTO_ESCROW")
        receipts.append(self.escrow_step(fixture, engine, intent, "BANK_PAYMENT_POST", "post-2")[1])
        self.assertEqual((engine.structural_remaining, engine.structural_escrow), (0, 200))
        # A refusal is read at evaluation, so a gate that admits it fails here and not at its commit.
        _, _, code = self.escrow_step(fixture, engine, intent, "BANK_PAYMENT_POST", "post-3", commit=False)
        self.assertEqual(code, "STRUCTURAL_BUDGET_EXHAUSTED", "FREE_BUDGET_SPENT")
        _, receipt, code = self.escrow_step(fixture, engine, intent, "BANK_PAYMENT_RETURN", "return-1")
        self.assertIsNone(code, "EXIT_FROM_ESCROW")
        receipts.append(receipt)
        self.assertEqual((engine.structural_remaining, engine.structural_escrow), (0, 100), "EXIT_DRAWS_THE_ESCROW")
        # The receipt's debit is the action's cost, whichever part of the budget gave it.
        self.assertEqual([item["structural_debit"] for item in receipts], [100, 100, 100], "RECEIPT_DEBIT_IS_THE_COST")
        # With 100 free a holder's cost fits and its cost and escrow together do not.
        profile, declaration, grant = self.escrow_documents(fixture, 300)
        smaller, intent, _ = fixture.engine(profile=profile, declaration=declaration, grant=grant)
        self.escrow_step(fixture, smaller, intent, "BANK_PAYMENT_POST", "post-1")
        self.assertEqual((smaller.structural_remaining, smaller.structural_escrow), (100, 100))
        _, _, code = self.escrow_step(fixture, smaller, intent, "BANK_PAYMENT_POST", "post-2", commit=False)
        self.assertEqual(code, "STRUCTURAL_BUDGET_EXHAUSTED", "HOLDER_NEEDS_COST_AND_ESCROW")

    def test_live_exits_hold_the_escrow_and_draw_the_free_budget_beyond_it(self) -> None:
        fixture = self.fixture()
        profile, declaration, grant = self.escrow_documents(fixture, 400)
        engine, intent, _ = fixture.engine(profile=profile, declaration=declaration, grant=grant)
        self.escrow_step(fixture, engine, intent, "BANK_PAYMENT_POST", "post-1")
        # With 200 free and 100 in the escrow, the first live exit holds the escrow and the next two the free budget.
        exits = []
        for suffix in ("return-1", "return-2", "return-3"):
            result, changed, code = self.escrow_step(
                fixture, engine, intent, "BANK_PAYMENT_RETURN", suffix, commit=False
            )
            self.assertIsNone(code)
            exits.append((result, changed))
        _, _, code = self.escrow_step(fixture, engine, intent, "BANK_PAYMENT_RETURN", "return-4", commit=False)
        self.assertEqual(code, "STRUCTURAL_BUDGET_EXHAUSTED", "LIVE_EXIT_BEYOND_ESCROW_HOLDS_FREE")
        for result, changed in exits:
            engine.commit_execution(
                fixture.execution_request(engine, result, changed),
                actor_scope=ROLE_EXECUTOR, route_permit_hash=result["permit_hash"],
            )
        self.assertEqual(
            (engine.structural_remaining, engine.structural_escrow), (0, 0), "EXIT_BEYOND_ESCROW_TAKES_FREE"
        )

    def test_a_failed_commit_restores_the_escrow(self) -> None:
        fixture = self.fixture()
        profile, declaration, grant = self.escrow_documents(fixture, 400)
        engine, intent, _ = fixture.engine(profile=profile, declaration=declaration, grant=grant)
        result, changed, _ = self.escrow_step(fixture, engine, intent, "BANK_PAYMENT_POST", "post-1", commit=False)
        record = engine.permits[result["permit_hash"]]
        before = self.engine_state(engine, record)

        class RefusingStore(list):
            def append(self, item) -> None:
                raise RuntimeError("receipt store unavailable")

        # The receipt hash is stored after the budget moved, so the failure meets moved figures.
        engine.receipt_hashes = RefusingStore(engine.receipt_hashes)
        with self.assertRaises(RuntimeError):
            engine.commit_execution(
                fixture.execution_request(engine, result, changed),
                actor_scope=ROLE_EXECUTOR, route_permit_hash=result["permit_hash"],
            )
        self.assertEqual(self.engine_state(engine, record), before, "ESCROW_ROLLED_BACK")

    def test_a_revision_carries_the_escrow_apart_from_the_free_budget(self) -> None:
        fixture = self.fixture()
        profile, declaration, grant = self.escrow_documents(fixture, 1000)
        lineage = DeclarationLineage(b"synthetic-lineage-key")
        first, intent, _ = fixture.engine(profile=profile, declaration=declaration, grant=grant, lineage=lineage)
        connector_id = first.declaration["connector"]["connector_id"]
        for suffix in ("post-1", "post-2"):
            self.escrow_step(fixture, first, intent, "BANK_PAYMENT_POST", suffix)
        # 600 free and 200 in the escrow; a live holder holds 200 free and would add 100 to the escrow.
        self.escrow_step(fixture, first, intent, "BANK_PAYMENT_POST", "post-3", commit=False)
        successor = fixture.successor_declaration(first)
        closed = first.close_for_revision(
            sha256_hex(successor), actor_scope=ROLE_GOVERNANCE, successor_declaration=successor
        )
        self.assertEqual((closed["carried_capacity"], closed["carried_escrow"]), (400, 300), "CARRIED_APART")
        record = lineage.record(connector_id)
        self.assertEqual((record["carried_capacity"], record["carried_escrow"]), (400, 300))
        # A closed record 01.13.02 wrote carries no escrow and no window usage, and the current one is
        # put back afterwards.
        released = {key: value for key, value in record.items()
                    if key not in ("retired_event_key_ids", "carried_escrow", "effective_escrow",
                                   "carried_usage", "effective_usage")}
        lineage._memory[connector_id] = lineage._seal(released)
        # A refused read is a figure too, so this assertion fails whether the record reads wrong or not at all.
        try:
            read = lineage.record(connector_id)
            figures = (read["carried_escrow"], read["effective_escrow"], read["carried_usage"], read["effective_usage"])
        except ContractViolation as exc:
            figures = ("refused", exc.code)
        self.assertEqual(figures, (0, 0, {}, {}), "RELEASED_CLOSED_RECORD_CARRIES_NONE")
        lineage._memory[connector_id] = lineage._seal(record)
        second, _, _ = fixture.engine(profile=profile, declaration=successor, grant=grant, lineage=lineage)
        self.assertEqual((second.structural_remaining, second.structural_escrow), (400, 300), "SUCCESSOR_TAKES_ESCROW")
        activation = second.ledger.events_copy()[0]["payload"]
        self.assertEqual((activation["structural_capacity"], activation["structural_escrow"]), (400, 300))
        record = lineage.record(connector_id)
        self.assertEqual(
            (record["effective_capacity"], record["effective_escrow"], record["carried_escrow"]), (400, 300, None)
        )
        # A smaller successor gives up free budget before escrow, and the figures on record survive repetition.
        registry = DeclarationLineage(b"synthetic-lineage-key")
        genesis, next_hash = "A" * 64, "B" * 64
        self.assertEqual(registry.admit_with_escrow("synthetic-connector", genesis, 0, 2, None, 1000), (1000, 0))
        self.assertEqual(registry.close_with_escrow("synthetic-connector", genesis, next_hash, 400, 200), (400, 200))
        self.assertEqual(
            registry.close_with_escrow("synthetic-connector", genesis, next_hash, 1, 1), (400, 200),
            "REPEATED_CLOSE_KEEPS_ESCROW",
        )
        self.assertEqual(
            registry.admit_with_escrow("synthetic-connector", next_hash, 1, 2, genesis, 300), (100, 200),
            "FREE_PART_CUT_FIRST",
        )
        self.assertEqual(registry.admit_with_escrow("synthetic-connector", next_hash, 1, 2, genesis, 300), (100, 200))
        self.assertEqual(registry.admit("synthetic-connector", next_hash, 1, 2, genesis, 300), 100)

    def test_a_revision_does_not_turn_the_escrow_into_free_budget(self) -> None:
        fixture = self.fixture()
        profile, declaration, grant = self.escrow_documents(fixture, 400)
        lineage = DeclarationLineage(b"synthetic-lineage-key")
        first, intent, _ = fixture.engine(profile=profile, declaration=declaration, grant=grant, lineage=lineage)
        for suffix in ("post-1", "post-2"):
            self.escrow_step(fixture, first, intent, "BANK_PAYMENT_POST", suffix)
        successor = fixture.successor_declaration(first)
        first.close_for_revision(sha256_hex(successor), actor_scope=ROLE_GOVERNANCE, successor_declaration=successor)
        second, second_intent, _ = fixture.engine(profile=profile, declaration=successor, grant=grant, lineage=lineage)
        self.assertEqual((second.structural_remaining, second.structural_escrow), (0, 200), "REVISION_DOES_NOT_REFILL")
        # The free budget the revision did not refill refuses a holder, and the escrow still covers an exit.
        _, _, code = self.escrow_step(fixture, second, second_intent, "BANK_PAYMENT_POST", "post-after", commit=False)
        self.assertEqual(code, "STRUCTURAL_BUDGET_EXHAUSTED")
        _, _, code = self.escrow_step(fixture, second, second_intent, "BANK_PAYMENT_RETURN", "return-after")
        self.assertIsNone(code, "EXIT_AFTER_REVISION")

    # ---- the escrow across a revision --------------------------------------
    def escrow_lineage(self, fixture, capacity: int, posts: int, **revision):
        """A lineage head over the escrow fixture with `posts` obligations opened and committed.

        Returns the profile and grant a successor is built with, the registry, the head, its intent
        and the grant it was issued.
        """
        profile, declaration, grant = self.escrow_documents(fixture, capacity)
        declaration["revision"].update(revision)
        lineage = DeclarationLineage(b"synthetic-lineage-key")
        first, intent, issued = fixture.engine(profile=profile, declaration=declaration, grant=grant, lineage=lineage)
        for number in range(1, posts + 1):
            self.escrow_step(fixture, first, intent, "BANK_PAYMENT_POST", f"post-{number}")
        return profile, grant, lineage, first, intent, issued

    @staticmethod
    def escrow_successor(fixture, predecessor, capacity: int | None = None) -> dict:
        """The next declaration in the predecessor's lineage, declared with `capacity` when one is named."""
        successor = fixture.successor_declaration(predecessor)
        if capacity is not None:
            successor["structural_budget"]["capacity"] = capacity
        return successor

    def escrow_code(self, fixture, engine, intent, action_id: str, suffix: str, *, commit: bool = True):
        """The architect's code of a refusal at the gate, the code of a refusal raised before it, or None."""
        try:
            return self.escrow_step(fixture, engine, intent, action_id, suffix, commit=commit)[2]
        except ContractViolation as exc:
            return exc.code

    def close_passes(self, engine, successor, marker: str, **declaration) -> dict:
        """Close `engine` for `successor` and return the payload; a refusal fails the test under `marker`."""
        try:
            return engine.close_for_revision(sha256_hex(successor), actor_scope=ROLE_GOVERNANCE, **declaration)
        except ContractViolation as exc:
            self.fail(f"{marker} refused with {exc}")

    def test_a_close_is_refused_while_a_live_permit_draws_on_the_escrow(self) -> None:
        """A live exit permit holds escrow that a close would leave to neither declaration."""
        fixture = self.fixture()
        _profile, _grant, _lineage, first, intent, _issued = self.escrow_lineage(fixture, 200, 1)
        self.assertIsNone(
            self.escrow_code(fixture, first, intent, "BANK_PAYMENT_RETURN", "return-live", commit=False), "FIXTURE"
        )
        self.assertEqual((first.structural_remaining, first.structural_escrow), (0, 100), "FIXTURE")
        successor = self.escrow_successor(fixture, first)
        with self.assertRaisesRegex(
            ContractViolation, r"^REVISION_ESCROW_IN_FLIGHT(:|$)", msg="CLOSE_REFUSED_WHILE_A_DRAW_IS_LIVE"
        ):
            first.close_for_revision(sha256_hex(successor), actor_scope=ROLE_GOVERNANCE, successor_declaration=successor)
        # The refusal does not depend on escrow being held. This exit draws on the free budget alone.
        fixture = self.fixture()
        _profile, _grant, _lineage, first, intent, _issued = self.escrow_lineage(fixture, 400, 0)
        self.assertIsNone(
            self.escrow_code(fixture, first, intent, "BANK_PAYMENT_RETURN", "return-live", commit=False), "FIXTURE"
        )
        self.assertEqual(first.structural_escrow, 0, "FIXTURE")
        self.assertEqual(
            self.close_code(first, self.escrow_successor(fixture, first)), "REVISION_ESCROW_IN_FLIGHT",
            "CLOSE_REFUSED_WHILE_A_DRAW_IS_LIVE_WITH_NO_ESCROW_HELD",
        )

    def close_code(self, engine, document):
        """The code a close for `document` is refused with, or None when the close is recorded."""
        try:
            engine.close_for_revision(
                sha256_hex(document), actor_scope=ROLE_GOVERNANCE, successor_declaration=document
            )
        except ContractViolation as exc:
            return exc.code
        return None

    def test_the_successor_must_also_cover_the_escrow_a_live_holder_would_add(self) -> None:
        """A live holding permit may still commit in the predecessor, so its escrow counts in the capacity asked for."""
        fixture = self.fixture()
        _profile, _grant, _lineage, first, intent, _issued = self.escrow_lineage(fixture, 1000, 2)
        self.assertIsNone(
            self.escrow_code(fixture, first, intent, "BANK_PAYMENT_POST", "post-live", commit=False), "FIXTURE"
        )
        self.assertEqual(first.structural_escrow, 200, "FIXTURE")
        self.assertEqual(
            self.close_code(first, self.escrow_successor(fixture, first, capacity=250)), "REVISION_ESCROW_NOT_COVERED",
            "LIVE_HOLDER_COUNTS_IN_THE_CAPACITY_CHECK",
        )
        exact = self.escrow_successor(fixture, first, capacity=300)
        closed = self.close_passes(first, exact, "CAPACITY_OF_ESCROW_PLUS_HELD_PASSES", successor_declaration=exact)
        self.assertEqual(closed["carried_escrow"], 300, "CAPACITY_OF_ESCROW_PLUS_HELD_PASSES")

    def test_a_successor_that_covers_the_escrow_gives_up_free_budget_only(self) -> None:
        """The close asks for capacity for the escrow alone, and a smaller successor loses free budget."""
        fixture = self.fixture()
        profile, grant, lineage, first, _intent, _issued = self.escrow_lineage(fixture, 1000, 2)
        self.assertEqual((first.structural_remaining, first.structural_escrow), (600, 200), "FIXTURE")
        smaller = self.escrow_successor(fixture, first, capacity=300)
        self.close_passes(first, smaller, "NO_CAPACITY_ASKED_FOR_THE_FREE_BUDGET", successor_declaration=smaller)
        second, _, _ = fixture.engine(profile=profile, declaration=smaller, grant=grant, lineage=lineage)
        self.assertEqual(
            (second.structural_remaining, second.structural_escrow), (100, 200), "ONLY_FREE_BUDGET_GIVEN_UP"
        )

    def test_a_close_refuses_a_successor_document_without_a_readable_capacity(self) -> None:
        """A capacity that is no non-negative integer is refused with the validator's code, and the record stays."""
        fixture = self.fixture()
        _profile, _grant, lineage, first, _intent, _issued = self.escrow_lineage(fixture, 400, 2)
        connector_id = first.declaration["connector"]["connector_id"]
        before = lineage.record(connector_id)
        documents = {}
        for form, value in (("text", "400"), ("boolean", True), ("list", [400])):
            documents[f"a capacity given as a {form}"] = (
                self.escrow_successor(fixture, first, capacity=value), "STRUCTURAL_CAPACITY"
            )
        absent = self.escrow_successor(fixture, first)
        del absent["structural_budget"]["capacity"]
        documents["no capacity"] = (absent, "STRUCTURAL_CAPACITY")
        absent = self.escrow_successor(fixture, first)
        del absent["structural_budget"]
        documents["no structural budget"] = (absent, "STRUCTURAL_BUDGET")
        documents["a list for a document"] = ([self.escrow_successor(fixture, first)], "DECLARATION_FIELDS")
        for form, (document, refusal) in documents.items():
            with self.subTest(form=form):
                self.assertEqual(self.close_code(first, document), refusal, f"UNREADABLE_CAPACITY_REFUSED[{form}]")
                self.assertEqual(
                    lineage.record(connector_id), before, f"UNREADABLE_CAPACITY_LEAVES_THE_RECORD[{form}]"
                )

    def test_a_close_after_the_exit_ended_carries_the_whole_escrow(self) -> None:
        """Once the live exit lapses, fails or loses its grant, the close carries the escrow it held."""
        import nc25_universal_ledger as ledger

        for ending in ("its permit lapsed", "its execution failed", "its grant was revoked"):
            with self.subTest(ending=ending):
                fixture = self.fixture()
                profile, grant, lineage, first, intent, issued = self.escrow_lineage(fixture, 200, 1)
                live, live_intent, code = self.escrow_step(
                    fixture, first, intent, "BANK_PAYMENT_RETURN", "return-live", commit=False
                )
                self.assertIsNone(code, "FIXTURE")
                if ending == "its permit lapsed":
                    fixture.clock.advance(seconds=301)
                elif ending == "its execution failed":
                    first.commit_execution(
                        fixture.execution_request(first, live, live_intent, outcome="FAILED"),
                        actor_scope=ROLE_EXECUTOR, route_permit_hash=live["permit_hash"],
                    )
                else:
                    first.revoke_grant(
                        {
                            "message_type": "authority_revocation",
                            "grant_id": issued["grant_id"],
                            "declaration_hash": first.declaration_hash,
                            "revoked_at": ledger.utc_text(fixture.clock.now()),
                            "revoked_by": fixture.fx.authority_issuer,
                            "reason_code": "SYNTHETIC_REVOCATION",
                            "evidence_ref": "evidence://synthetic/revocation/001",
                        },
                        actor_scope=ROLE_GOVERNANCE,
                    )
                successor = self.escrow_successor(fixture, first)
                closed = self.close_passes(
                    first, successor, f"CLOSE_PASSES_ONCE_THE_EXIT_ENDED[{ending}]", successor_declaration=successor
                )
                self.assertEqual(
                    (closed["carried_capacity"], closed["carried_escrow"]), (0, 100), f"WHOLE_ESCROW_CARRIED[{ending}]"
                )
                second, second_intent, _ = fixture.engine(
                    profile=profile, declaration=successor, grant=grant, lineage=lineage
                )
                result, changed, code = self.escrow_step(
                    fixture, second, second_intent, "BANK_PAYMENT_RETURN", "return-under-successor", commit=False
                )
                self.assertIsNone(code, f"EXIT_UNDER_THE_SUCCESSOR[{ending}]")
                # The suite's execution request carries the fixture's start time, which a lapse has passed.
                request = fixture.execution_request(second, result, changed)
                request["committed_at"] = ledger.utc_text(fixture.clock.now())
                second.commit_execution(request, actor_scope=ROLE_EXECUTOR, route_permit_hash=result["permit_hash"])
                self.assertEqual(
                    (second.structural_remaining, second.structural_escrow), (0, 0),
                    f"EXIT_DRAWS_THE_CARRIED_ESCROW[{ending}]",
                )

    def test_a_close_is_refused_while_the_successor_cannot_hold_the_escrow(self) -> None:
        """A successor declared smaller than the escrow waits for an exit, then takes the escrow whole."""
        fixture = self.fixture()
        profile, grant, lineage, first, intent, _issued = self.escrow_lineage(fixture, 400, 2)
        self.assertEqual((first.structural_remaining, first.structural_escrow), (0, 200), "FIXTURE")
        small = self.escrow_successor(fixture, first, capacity=100)
        with self.assertRaisesRegex(
            ContractViolation, r"^REVISION_ESCROW_NOT_COVERED(:|$)", msg="CLOSE_REFUSED_BELOW_THE_ESCROW"
        ) as refused:
            first.close_for_revision(sha256_hex(small), actor_scope=ROLE_GOVERNANCE, successor_declaration=small)
        self.assertEqual(
            refused.exception.detail, "the successor declares a capacity of 100 and 200 of escrow is carried",
            "REFUSAL_NAMES_BOTH_FIGURES",
        )
        # One exit runs in the predecessor, which is still the open head, and the same close then passes.
        self.assertIsNone(
            self.escrow_code(fixture, first, intent, "BANK_PAYMENT_RETURN", "return-1"), "EXIT_IN_THE_PREDECESSOR"
        )
        closed = self.close_passes(first, small, "CLOSE_PASSES_ONCE_COVERED", successor_declaration=small)
        self.assertEqual((closed["carried_capacity"], closed["carried_escrow"]), (0, 100), "CLOSE_PASSES_ONCE_COVERED")
        second, second_intent, _ = fixture.engine(profile=profile, declaration=small, grant=grant, lineage=lineage)
        self.assertEqual(
            (second.structural_remaining, second.structural_escrow), (0, 100), "SUCCESSOR_HOLDS_THE_ESCROW_WHOLE"
        )
        self.assertIsNone(
            self.escrow_code(fixture, second, second_intent, "BANK_PAYMENT_RETURN", "return-2"),
            "EXIT_UNDER_THE_SMALLER_SUCCESSOR",
        )

    def test_a_close_that_carries_escrow_needs_the_successor_declaration(self) -> None:
        """Escrow is carried only to a successor whose declared capacity the close can read."""
        fixture = self.fixture()
        _profile, _grant, _lineage, first, _intent, _issued = self.escrow_lineage(fixture, 400, 2)
        successor = self.escrow_successor(fixture, first)
        with self.assertRaisesRegex(
            ContractViolation, r"^REVISION_ESCROW_NOT_COVERED(:|$)", msg="ESCROW_CLOSE_WITHOUT_THE_DECLARATION"
        ) as refused:
            first.close_for_revision(sha256_hex(successor), actor_scope=ROLE_GOVERNANCE)
        self.assertEqual(
            refused.exception.detail, "the successor declaration is required while escrow is carried",
            "REFUSAL_ASKS_FOR_THE_DECLARATION",
        )
        # A close that carries no escrow needs no declaration, as before.
        plain = self.fixture()
        _profile, _grant, _lineage, plain_first, _intent, _issued = self.escrow_lineage(plain, 400, 0)
        closed = self.close_passes(
            plain_first, self.escrow_successor(plain, plain_first), "NO_ESCROW_NEEDS_NO_DECLARATION"
        )
        self.assertEqual(closed["carried_escrow"], 0, "NO_ESCROW_NEEDS_NO_DECLARATION")

    @staticmethod
    def rebound_profile(predecessor, successor, change) -> dict:
        """The predecessor's profile after `change`, under a new version, with `successor` bound to it."""
        import nc25_universal_ledger as ledger

        profile = copy.deepcopy(predecessor.profile)
        change(profile)
        profile["profile_version"] = "9.0.0"
        witness = profile["mapping_witness"]
        witness["witness_hash"] = successor["mapping_witness_binding"]["witness_hash"] = (
            ledger.mapping_witness_hash(profile))
        successor["profile_binding"].update(
            profile_version=profile["profile_version"], profile_hash=sha256_hex(profile))
        return profile

    def repriced_successor(self, fixture, predecessor, amount: int) -> tuple[dict, dict]:
        """A successor and its own profile, in which each escrow hold and each cost beside it is `amount`."""
        def reprice(profile):
            for action in profile["action_alphabet"]:
                if action["action_id"] in ("BANK_PAYMENT_POST", "BANK_PAYMENT_RETURN"):
                    action["structural_cost"] = amount
                    if "structural_escrow" in action:
                        action["structural_escrow"] = amount

        successor = self.escrow_successor(fixture, predecessor)
        return successor, self.rebound_profile(predecessor, successor, reprice)

    def test_a_close_that_carries_escrow_needs_a_successor_that_can_discharge_it(self) -> None:
        """The successor selects an action that draws on the escrow, at no more than the price here."""
        fixture = self.fixture()
        _profile, grant, lineage, first, _intent, _issued = self.escrow_lineage(fixture, 400, 2)
        self.assertEqual((first.structural_remaining, first.structural_escrow), (0, 200), "FIXTURE")
        connector_id = first.declaration["connector"]["connector_id"]
        before = lineage.record(connector_id)
        without = self.escrow_successor(fixture, first)
        for action_id in ("BANK_PAYMENT_POST", "BANK_PAYMENT_RETURN"):
            without["instance_scope"]["action_ids"].remove(action_id)
            without["instance_scope"]["action_target_bindings"].pop(action_id)
        dearer, dearer_profile = self.repriced_successor(fixture, first, 101)
        for label, successor, options, detail, marker in (
            ("no discharge selected", without, {},
             "the successor selects no action that draws on the escrow", "SUCCESSOR_SELECTS_A_DISCHARGE"),
            ("a dearer discharge", dearer, {"successor_profile": dearer_profile},
             "a discharge costs 101 in the successor and 100 in this declaration", "DISCHARGE_COSTS_NO_MORE"),
        ):
            with self.subTest(successor=label):
                with self.assertRaisesRegex(
                    ContractViolation, r"^REVISION_ESCROW_NOT_COVERED(:|$)", msg=marker
                ) as refused:
                    first.close_for_revision(
                        sha256_hex(successor), actor_scope=ROLE_GOVERNANCE, successor_declaration=successor, **options)
                self.assertEqual(refused.exception.detail, detail, marker)
                self.assertEqual((first.status, lineage.record(connector_id)), ("ACTIVE", before), marker)
        # Under another profile at the same price the close passes, and the escrow pays each discharge
        # although no free budget is left.
        equal, equal_profile = self.repriced_successor(fixture, first, 100)
        closed = self.close_passes(
            first, equal, "EQUAL_PRICE_PASSES", successor_declaration=equal, successor_profile=equal_profile)
        self.assertEqual((closed["carried_capacity"], closed["carried_escrow"]), (0, 200), "EQUAL_PRICE_PASSES")
        second, second_intent, _ = fixture.engine(
            profile=equal_profile, declaration=equal, grant=grant, lineage=lineage)
        for suffix in ("return-1", "return-2"):
            self.assertIsNone(
                self.escrow_code(fixture, second, second_intent, "BANK_PAYMENT_RETURN", suffix),
                "EACH_OBLIGATION_IS_DISCHARGED",
            )
        self.assertEqual((second.structural_remaining, second.structural_escrow), (0, 0), "NOTHING_IS_LEFT_BEHIND")

    def test_a_close_holds_a_given_successor_to_its_place_and_its_contract(self) -> None:
        """A close is final, so a document it is given must be able to activate next, escrow or none."""
        fixture = self.fixture()
        _profile, _grant, lineage, first, _intent, _issued = self.escrow_lineage(fixture, 400, 0, revision_budget=3)
        connector_id = first.declaration["connector"]["connector_id"]
        before = lineage.record(connector_id)
        good = self.escrow_successor(fixture, first)
        for label, change, refusal in (
            ("an index past the next", lambda document: document["revision"].update(revision_index=2),
             "REVISION_INDEX_NOT_NEXT"),
            ("another revision budget", lambda document: document["revision"].update(revision_budget=4),
             "REVISION_BUDGET_CHANGED"),
            ("another predecessor", lambda document: document["revision"].update(
                predecessor_declaration_hash="A" * 64), "REVISION_PREDECESSOR_NOT_HEAD"),
            ("another connector", lambda document: document["connector"].update(connector_id="another-connector"),
             "REVISION_LINEAGE_UNKNOWN"),
            ("no governance", lambda document: document.pop("governance"), "DECLARATION_FIELDS"),
            ("a validity that has ended", lambda document: document.update(expires_at="2026-08-01T10:00:00Z"),
             "DECLARATION_OUTSIDE_VALIDITY"),
        ):
            with self.subTest(document=label):
                changed = copy.deepcopy(good)
                change(changed)
                self.assertEqual(self.close_code(first, changed), refusal, f"SUCCESSOR_HELD_TO_ITS_PLACE[{label}]")
                self.assertEqual(
                    (first.status, lineage.record(connector_id)), ("ACTIVE", before),
                    f"SUCCESSOR_HELD_TO_ITS_PLACE[{label}]",
                )
        other, other_profile = self.repriced_successor(fixture, first, 101)
        for label, options, detail in (
            ("a profile under another hash", {"successor_declaration": good, "successor_profile": other_profile},
             "the successor profile has another hash"),
            ("a profile without its declaration", {"successor_profile": dict(first.profile)},
             "a successor profile needs its declaration"),
            # A document whose profile is not given could not be held to its contract, and the close is final.
            ("a declaration without its own profile", {"successor_declaration": other},
             "the successor names another profile, which the close was not given"),
        ):
            with self.subTest(profile=label):
                named = sha256_hex(options.get("successor_declaration", good))
                with self.assertRaisesRegex(
                    ContractViolation, r"^REVISION_SUCCESSOR_HASH(:|$)", msg="PROFILE_IS_THE_NAMED_ONE"
                ) as refused:
                    first.close_for_revision(named, actor_scope=ROLE_GOVERNANCE, **options)
                self.assertEqual(refused.exception.detail, detail, "PROFILE_IS_THE_NAMED_ONE")
                self.assertEqual(
                    (first.status, lineage.record(connector_id)), ("ACTIVE", before), "PROFILE_IS_THE_NAMED_ONE")
        # A document may write its hashes in either case, that of its profile included.
        other["profile_binding"]["profile_hash"] = other["profile_binding"]["profile_hash"].lower()
        self.close_passes(
            first, other, "OPEN_TO_ANOTHER_PRICE_WITHOUT_ESCROW", successor_declaration=other,
            successor_profile=other_profile)

    def test_the_successor_declaration_must_hash_to_the_named_successor(self) -> None:
        """The document a close reads is the one it names, on a first close and on a repeat."""
        fixture = self.fixture()
        _profile, _grant, lineage, first, _intent, _issued = self.escrow_lineage(fixture, 400, 2)
        small = self.escrow_successor(fixture, first, capacity=100)
        large = self.escrow_successor(fixture, first, capacity=400)
        with self.assertRaisesRegex(
            ContractViolation, r"^REVISION_SUCCESSOR_HASH(:|$)", msg="ANOTHER_DECLARATION_UNDER_THE_NAMED_HASH"
        ) as refused:
            first.close_for_revision(sha256_hex(small), actor_scope=ROLE_GOVERNANCE, successor_declaration=large)
        self.assertEqual(
            refused.exception.detail, "the successor declaration has another hash",
            "ANOTHER_DECLARATION_UNDER_THE_NAMED_HASH",
        )
        connector_id = first.declaration["connector"]["connector_id"]
        self.assertEqual(
            (first.status, lineage.record(connector_id)["state"]), ("ACTIVE", "OPEN"), "MISMATCH_LEAVES_THE_HEAD_OPEN"
        )
        # The pair is held together when no escrow is carried, and on a repeat of a recorded close.
        plain = self.fixture()
        _profile, _grant, _lineage, plain_first, _intent, _issued = self.escrow_lineage(plain, 400, 0)
        successor = self.escrow_successor(plain, plain_first)
        other = self.escrow_successor(plain, plain_first, capacity=1)
        with self.assertRaisesRegex(
            ContractViolation, r"^REVISION_SUCCESSOR_HASH(:|$)", msg="PAIR_CHECKED_WITHOUT_ESCROW"
        ):
            plain_first.close_for_revision(
                sha256_hex(successor), actor_scope=ROLE_GOVERNANCE, successor_declaration=other
            )
        record = self.close_passes(plain_first, successor, "MATCHING_PAIR_CLOSES", successor_declaration=successor)
        repeats = (
            self.close_passes(plain_first, successor, "REPEAT_RETURNS_THE_RECORD"),
            self.close_passes(plain_first, successor, "REPEAT_RETURNS_THE_RECORD", successor_declaration=successor),
        )
        self.assertEqual(repeats, (record, record), "REPEAT_RETURNS_THE_RECORD")
        with self.assertRaisesRegex(
            ContractViolation, r"^REVISION_SUCCESSOR_HASH(:|$)", msg="REPEAT_WITH_ANOTHER_DECLARATION_IS_REFUSED"
        ):
            plain_first.close_for_revision(
                sha256_hex(successor), actor_scope=ROLE_GOVERNANCE, successor_declaration=other
            )

    def test_a_refused_close_leaves_the_predecessor_the_open_head(self) -> None:
        """A refused close leaves the registry record, the ACTIVE status and the number of ledger events as they
        were, and the gate still answers a new intent."""
        situations = (
            ("a live draw", "REVISION_ESCROW_IN_FLIGHT", "STRUCTURAL_BUDGET_EXHAUSTED"),
            ("a smaller successor", "REVISION_ESCROW_NOT_COVERED", None),
        )
        for situation, refusal, expected in situations:
            with self.subTest(situation=situation):
                fixture = self.fixture()
                if situation == "a live draw":
                    _profile, _grant, lineage, first, intent, _issued = self.escrow_lineage(fixture, 200, 1)
                    self.assertIsNone(
                        self.escrow_code(fixture, first, intent, "BANK_PAYMENT_RETURN", "return-live", commit=False),
                        "FIXTURE",
                    )
                    successor = self.escrow_successor(fixture, first)
                else:
                    _profile, _grant, lineage, first, intent, _issued = self.escrow_lineage(fixture, 400, 2)
                    successor = self.escrow_successor(fixture, first, capacity=100)
                connector_id = first.declaration["connector"]["connector_id"]
                before = lineage.record(connector_id)
                events = len(first.ledger.events_copy())
                with self.assertRaisesRegex(ContractViolation, rf"^{refusal}(:|$)", msg=f"REFUSED[{situation}]"):
                    first.close_for_revision(
                        sha256_hex(successor), actor_scope=ROLE_GOVERNANCE, successor_declaration=successor
                    )
                self.assertEqual(
                    lineage.record(connector_id), before, f"REFUSED_CLOSE_LEAVES_THE_REGISTRY_RECORD[{situation}]"
                )
                self.assertEqual(first.status, "ACTIVE", f"REFUSED_CLOSE_LEAVES_THE_DECLARATION_ACTIVE[{situation}]")
                self.assertEqual(
                    len(first.ledger.events_copy()), events, f"REFUSED_CLOSE_APPENDS_NO_EVENT[{situation}]"
                )
                # The head still decides new work, so the gate answers where a superseded declaration would raise.
                self.assertEqual(
                    self.escrow_code(fixture, first, intent, "BANK_PAYMENT_RETURN", "after-the-refusal", commit=False),
                    expected, f"REFUSED_CLOSE_STILL_ADMITS_WORK[{situation}]",
                )

    def test_the_registry_checks_the_closed_record_before_it_asks_the_caller(self) -> None:
        """`before_write` runs for a close that will be written, so a record of another form never reaches it."""
        lineage = DeclarationLineage(b"synthetic-lineage-key")
        lineage.admit("connector-1", "A" * 64, 0, 2, None, 100)
        asked = []
        for label, successor, capacity, escrow in (
            ("a negative capacity", "B" * 64, -1, 0),
            ("a negative escrow", "B" * 64, 0, -1),
            ("a successor that is no hash", "B" * 63, 0, 0),
        ):
            with self.subTest(close=label):
                with self.assertRaisesRegex(ContractViolation, r"^LINEAGE_SHAPE(:|$)"):
                    lineage.close_with_carry(
                        "connector-1", "A" * 64, successor, capacity, escrow, {},
                        before_write=lambda: asked.append(label))
                self.assertEqual(
                    (asked, lineage.record("connector-1")["state"]), ([], "OPEN"), "MALFORMED_CLOSE_ASKS_NOBODY")
        lineage.close_with_carry(
            "connector-1", "A" * 64, "B" * 64, 100, 0, {}, before_write=lambda: asked.append("a good close"))
        self.assertEqual(
            (asked, lineage.record("connector-1")["state"]), (["a good close"], "CLOSED"), "GOOD_CLOSE_ASKS_ONCE")

    def test_the_registry_answers_a_close_before_the_escrow_checks(self) -> None:
        """A closed head, a repeat, a former head and a spent revision budget are answered by the registry."""
        # A twin of the head with its own memory holds two open obligations and a live exit, and no
        # declaration is given to it.
        fixture = self.fixture()
        profile, declaration, grant = self.escrow_documents(fixture, 400)
        lineage = DeclarationLineage(b"synthetic-lineage-key")
        first, _, _ = fixture.engine(profile=profile, declaration=declaration, grant=grant, lineage=lineage)
        twin, twin_intent, _ = fixture.engine(profile=profile, declaration=declaration, grant=grant, lineage=lineage)
        for suffix in ("post-1", "post-2"):
            self.escrow_step(fixture, twin, twin_intent, "BANK_PAYMENT_POST", suffix)
        self.assertIsNone(
            self.escrow_code(fixture, twin, twin_intent, "BANK_PAYMENT_RETURN", "return-live", commit=False), "FIXTURE"
        )
        successor = self.escrow_successor(fixture, first)
        record = self.close_passes(first, successor, "FIXTURE")
        with self.assertRaisesRegex(
            ContractViolation, r"^REVISION_ALREADY_CLOSED(:|$)", msg="ANOTHER_SUCCESSOR_IS_REFUSED_BY_THE_REGISTRY"
        ):
            twin.close_for_revision("A" * 64, actor_scope=ROLE_GOVERNANCE)
        repeat = self.close_passes(twin, successor, "REPEAT_IS_ANSWERED_FROM_THE_REGISTRY")
        self.assertEqual((repeat, twin.status), (record, "SUPERSEDED"), "REPEAT_IS_ANSWERED_FROM_THE_REGISTRY")
        # A former head, once its successor has activated.
        fixture = self.fixture()
        profile, declaration, grant = self.escrow_documents(fixture, 400)
        lineage = DeclarationLineage(b"synthetic-lineage-key")
        first, _, _ = fixture.engine(profile=profile, declaration=declaration, grant=grant, lineage=lineage)
        twin, twin_intent, _ = fixture.engine(profile=profile, declaration=declaration, grant=grant, lineage=lineage)
        for suffix in ("post-1", "post-2"):
            self.escrow_step(fixture, twin, twin_intent, "BANK_PAYMENT_POST", suffix)
        successor = self.escrow_successor(fixture, first)
        self.close_passes(first, successor, "FIXTURE")
        fixture.engine(profile=profile, declaration=successor, grant=grant, lineage=lineage)
        with self.assertRaisesRegex(
            ContractViolation, r"^REVISION_NOT_HEAD(:|$)", msg="A_FORMER_HEAD_IS_REFUSED_BY_THE_REGISTRY"
        ):
            twin.close_for_revision("C" * 64, actor_scope=ROLE_GOVERNANCE)
        # A head at the end of its revision budget.
        fixture = self.fixture()
        _profile, _grant, _lineage, first, _intent, _issued = self.escrow_lineage(fixture, 400, 2, revision_budget=0)
        with self.assertRaisesRegex(
            ContractViolation, r"^REVISION_BUDGET_EXHAUSTED(:|$)", msg="AN_EXHAUSTED_BUDGET_IS_REFUSED_FIRST"
        ):
            first.close_for_revision(sha256_hex(self.escrow_successor(fixture, first)), actor_scope=ROLE_GOVERNANCE)

    def test_a_successor_counts_a_carried_claim_of_an_unreserved_resource(self) -> None:
        """The carry does not read reservation_required, so a live permit's claim counts in the successor's window."""
        fixture = self.fixture()
        profile = copy.deepcopy(fixture.profile)
        declaration = copy.deepcopy(fixture.declaration)
        resource_id = next(iter(fixture.intent["resource_claims"]))
        claim = fixture.intent["resource_claims"][resource_id]
        for resource in profile["resource_catalog"]:
            if resource["resource_id"] == resource_id:
                resource["reservation_required"] = False
        for limit in declaration["resource_limits"]:
            if limit["resource_id"] == resource_id:
                limit.update(max_per_intent=claim, max_committed_per_window=claim, window_seconds=600)
        lineage = DeclarationLineage(b"synthetic-lineage-key")
        first, intent, _ = fixture.engine(profile=profile, declaration=declaration, lineage=lineage)
        for suffix in ("live-1", "live-2"):
            self.assertIsNone(
                self.escrow_code(fixture, first, intent, intent["action_id"], suffix, commit=False),
                f"AN_OUTSTANDING_PERMIT_HOLDS_NOTHING_HERE[{suffix}]",
            )
        successor = fixture.successor_declaration(first)
        self.close_passes(first, successor, "FIXTURE")
        second, second_intent, _ = fixture.engine(profile=profile, declaration=successor, lineage=lineage)
        self.assertEqual(
            self.escrow_code(fixture, second, second_intent, intent["action_id"], "under-successor", commit=False),
            "RESOURCE_WINDOW_LIMIT", "CARRIED_CLAIMS_COUNT_THOUGH_UNRESERVED_AND_UNCOMMITTED",
        )
        # The claims are carried at the permits' expiry, 300 seconds on, and leave the 600-second window after it.
        fixture.clock.advance(seconds=300 + 601)
        self.assertIsNone(
            self.escrow_code(fixture, second, second_intent, intent["action_id"], "after-the-window", commit=False),
            "CARRIED_CLAIMS_LEAVE_AT_EXPIRY_PLUS_THE_WINDOW",
        )

    def test_the_escrow_is_held_and_drawn_by_paired_effectful_actions_at_one_amount(self) -> None:
        fixture = self.fixture()
        profile, declaration, grant = self.escrow_documents(fixture, 400)
        bound_profile, bound_declaration, _grant, _intent = bind_fixture(profile, declaration, grant, fixture.intent)
        validate_profile(bound_profile)
        validate_declaration(bound_declaration, bound_profile)

        def action(document, action_id):
            return next(item for item in document["action_alphabet"] if item["action_id"] == action_id)

        profile_rows = (
            ("a holder that also draws", "ESCROW_HOLD_AND_DRAW",
             lambda p: action(p, "BANK_PAYMENT_POST").update(draws_on_escrow=True)),
            ("a negative escrow", "STRUCTURAL_ESCROW",
             lambda p: action(p, "BANK_PAYMENT_POST").update(structural_escrow=-1)),
            ("an escrow given as a flag", "STRUCTURAL_ESCROW",
             lambda p: action(p, "BANK_PAYMENT_POST").update(structural_escrow=True)),
            ("a draw given as a number", "DRAWS_ON_ESCROW",
             lambda p: action(p, "BANK_PAYMENT_RETURN").update(draws_on_escrow=1)),
            ("a holder and no drawer", "ESCROW_UNPAIRED",
             lambda p: action(p, "BANK_PAYMENT_RETURN").update(draws_on_escrow=False)),
            ("a drawer and no holder", "ESCROW_UNPAIRED",
             lambda p: action(p, "BANK_PAYMENT_POST").pop("structural_escrow")),
            ("an escrow below the drawing cost", "ESCROW_AMOUNT_MISMATCH",
             lambda p: action(p, "BANK_PAYMENT_POST").update(structural_escrow=50)),
            ("a fallback that draws", "SAFE_FALLBACK_NOT_ZERO_EFFECT",
             lambda p: action(p, "NO_EFFECT_FALLBACK").update(draws_on_escrow=True)),
            ("a fallback that holds", "SAFE_FALLBACK_NOT_ZERO_EFFECT",
             lambda p: action(p, "NO_EFFECT_FALLBACK").update(structural_escrow=100)),
            ("a holder without an external effect", "ESCROW_ACTION_NOT_EFFECTFUL",
             lambda p: action(p, "BANK_PAYMENT_STATUS_READ").update(structural_escrow=100)),
            ("an action key no version reads", "PROFILE_ACTION",
             lambda p: action(p, "BANK_PAYMENT_POST").update(structural_reserve=100)),
        )
        for label, code, corrupt in profile_rows:
            with self.subTest(profile=label):
                changed = copy.deepcopy(bound_profile)
                corrupt(changed)
                with self.assertRaisesRegex(ContractViolation, rf"^{code}(:|$)", msg=code):
                    validate_profile(changed)

        def unselect(action_id):
            def corrupt(document):
                scope = document["instance_scope"]
                scope["action_ids"].remove(action_id)
                del scope["action_target_bindings"][action_id]
            return corrupt

        for label, corrupt in (("the drawer left out", unselect("BANK_PAYMENT_RETURN")),
                               ("the holder left out", unselect("BANK_PAYMENT_POST"))):
            with self.subTest(declaration=label):
                changed = copy.deepcopy(bound_declaration)
                corrupt(changed)
                with self.assertRaisesRegex(ContractViolation, r"^ESCROW_UNPAIRED(:|$)", msg="DECLARATION_PAIRS_ITS_SCOPE"):
                    validate_declaration(changed, bound_profile)

    def test_restore_holds_the_escrow_and_the_live_permits_to_the_profile(self) -> None:
        fixture = self.fixture()
        profile, declaration, grant = self.escrow_documents(fixture, 400)
        engine, intent, _ = fixture.engine(profile=profile, declaration=declaration, grant=grant)
        self.escrow_step(fixture, engine, intent, "BANK_PAYMENT_POST", "post-1")
        live, _, _ = self.escrow_step(fixture, engine, intent, "BANK_PAYMENT_RETURN", "return-1", commit=False)
        state = engine._snapshot_state()
        self.assertEqual((state["structural_remaining"], state["structural_escrow"]), (200, 100))
        # The control shows that the free budget and the escrow may together reach the capacity.
        engine._restore_state(dict(copy.deepcopy(state), structural_escrow=200))
        self.assertEqual((engine.structural_remaining, engine.structural_escrow), (200, 200), "ESCROW_RESTORED")
        for label, value in (("negative", -1), ("a flag", True), ("past the capacity with the free budget", 201)):
            with self.subTest(escrow=label):
                with self.assertRaisesRegex(ContractViolation, r"^STATE_SHAPE(:|$)", msg="ESCROW_STATE_SHAPE"):
                    engine._restore_state(dict(copy.deepcopy(state), structural_escrow=value))
        for label, field, value in (("an action the profile lacks", "action_id", "BANK_PAYMENT_UNKNOWN"),
                                    ("a cost the profile does not give", "structural_cost", 50)):
            with self.subTest(permit=label):
                broken = copy.deepcopy(state)
                broken["permits"][live["permit_hash"]]["body"][field] = value
                with self.assertRaisesRegex(ContractViolation, r"^STATE_SHAPE(:|$)") as caught:
                    engine._restore_state(broken)
                self.assertEqual(caught.exception.detail, "permit body: action", "PERMIT_ACTION_FROM_PROFILE")
                self.assertEqual(caught.exception.__cause__.code, "STATE_SHAPE", "PERMIT_ACTION_FROM_PROFILE")

    def test_permit_signature_is_versioned_envelope_end_to_end(self) -> None:
        fixture = self.fixture()
        engine, intent, _ = fixture.engine()
        result = self.allow_permit(fixture, engine, intent)
        view = engine.architect_permit(
            result["permit_hash"],
            actor_scope=ROLE_ARCHITECT,
        )
        envelope = view["signature"]
        self.assertEqual(set(envelope), set(SIGNATURE_ENVELOPE_FIELDS))
        self.assertEqual(envelope["version"], "1")
        self.assertEqual(envelope["algorithm"], "HMAC-SHA256")
        self.assertEqual(envelope["key_id"], "reference-hmac")
        issued = [
            event
            for event in engine.ledger.events_copy()
            if event["event_type"] == "PERMIT_ISSUED"
        ]
        self.assertEqual(len(issued), 1)
        self.assertEqual(issued[0]["payload"]["permit_signature"], envelope)
        receipt = engine.commit_execution(
            fixture.execution_request(engine, result, intent),
            actor_scope=ROLE_EXECUTOR,
            route_permit_hash=result["permit_hash"],
        )
        self.assertEqual(receipt["outcome"], "COMMITTED")

    def test_permit_verification_report_refuses_with_the_codes_the_commit_would(self) -> None:
        """`architect_permit_verification` says whether this engine can verify a permit's
        seal, changes nothing, and refuses with the codes `commit_execution` refuses with.

        The bridge asks it before the downstream call, so each refusal it makes is one the
        commit would otherwise have made after the external effect. One case per corruption
        the method documents, each paired with the commit's own answer on the SAME corrupted
        record, and the untouched permit as the control: it verifies, and the record is put
        back after every case so one corruption cannot stand in for the next.
        """
        fixture = self.fixture()
        engine, intent, _ = fixture.engine()
        result = self.allow_permit(fixture, engine, intent)
        permit_hash = result["permit_hash"]
        record = engine.permits[permit_hash]
        request = fixture.execution_request(engine, result, intent)
        original_body = copy.deepcopy(record.body)
        original_signature = copy.deepcopy(record.signature)
        head_before = engine.ledger.head()

        def verification():
            return engine.architect_permit_verification(permit_hash, actor_scope=ROLE_ARCHITECT)

        self.assertEqual(verification(), {"permit_hash": permit_hash, "verified": True})
        corruptions = (
            ("body no longer matches its hash", "PERMIT_HASH_FAILURE",
             lambda: setattr(record, "body", dict(original_body, tampered="yes"))),
            ("signature bytes changed", "PERMIT_SIGNATURE_FAILURE",
             lambda: setattr(record, "signature", dict(
                 original_signature,
                 signature=("a" if original_signature["signature"][0] != "a" else "b")
                 + original_signature["signature"][1:]))),
            ("envelope without a key id", "PERMIT_SIGNATURE_ENVELOPE",
             lambda: setattr(record, "signature", {
                 key: value for key, value in original_signature.items() if key != "key_id"})),
            ("signer key the engine does not hold", "PERMIT_KEY_UNKNOWN",
             lambda: setattr(record, "signature", dict(
                 original_signature, key_id="unheld-permit-key"))),
        )
        for label, code, corrupt in corruptions:
            with self.subTest(corruption=label):
                corrupt()
                pattern = r"^" + code + r"(:|$)"
                with self.assertRaisesRegex(IntegrityViolation, pattern):
                    verification()
                with self.assertRaisesRegex(IntegrityViolation, pattern):
                    engine.commit_execution(
                        request,
                        actor_scope=ROLE_EXECUTOR,
                        route_permit_hash=permit_hash,
                    )
                record.body = copy.deepcopy(original_body)
                record.signature = copy.deepcopy(original_signature)
                self.assertEqual(verification()["verified"], True)

        with self.subTest(corruption="a permit the engine does not hold"):
            with self.assertRaisesRegex(ContractViolation, r"^PERMIT_UNKNOWN(:|$)"):
                engine.architect_permit_verification("0" * 64, actor_scope=ROLE_ARCHITECT)
        # Nothing above wrote a thing: the chain is where it was.
        self.assertEqual(engine.ledger.head(), head_before)

        # A revoked key is a policy refusal, not an integrity halt: ContractViolation.
        with self.subTest(corruption="signer key revoked"):
            engine.rotate_permit_signer(
                HmacDetachedSigner(b"rotated-signer-key", "rotated-key-1"),
                actor_scope=ROLE_GOVERNANCE,
            )
            engine.revoke_permit_key(original_signature["key_id"], actor_scope=ROLE_GOVERNANCE)
            with self.assertRaisesRegex(ContractViolation, r"^PERMIT_KEY_REVOKED(:|$)"):
                verification()

    def test_permit_signature_tamper_and_envelope_shape_fail_closed(self) -> None:
        fixture = self.fixture()
        engine, intent, _ = fixture.engine()
        result = self.allow_permit(fixture, engine, intent)
        record = engine.permits[result["permit_hash"]]
        request = fixture.execution_request(engine, result, intent)
        original = copy.deepcopy(record.signature)

        encoded = original["signature"]
        record.signature["signature"] = (
            ("a" if encoded[0] != "a" else "b") + encoded[1:]
        )
        with self.assertRaisesRegex(
            IntegrityViolation, "^PERMIT_SIGNATURE_FAILURE(:|$)"
        ):
            engine.commit_execution(
                request,
                actor_scope=ROLE_EXECUTOR,
                route_permit_hash=result["permit_hash"],
            )

        record.signature = {
            key: value
            for key, value in original.items()
            if key != "key_id"
        }
        with self.assertRaisesRegex(
            IntegrityViolation, "^PERMIT_SIGNATURE_ENVELOPE(:|$)"
        ):
            engine.commit_execution(
                request,
                actor_scope=ROLE_EXECUTOR,
                route_permit_hash=result["permit_hash"],
            )

        record.signature = dict(original, version=1)
        with self.assertRaisesRegex(
            IntegrityViolation, "^PERMIT_SIGNATURE_ENVELOPE(:|$)"
        ):
            engine.commit_execution(
                request,
                actor_scope=ROLE_EXECUTOR,
                route_permit_hash=result["permit_hash"],
            )

        record.signature = original
        receipt = engine.commit_execution(
            request,
            actor_scope=ROLE_EXECUTOR,
            route_permit_hash=result["permit_hash"],
        )
        self.assertEqual(receipt["outcome"], "COMMITTED")

    def test_ed25519_permit_signer_signs_and_verifies_independently(self) -> None:
        fixture = self.fixture()
        signer = Ed25519DetachedSigner.generate("permit-ed-1")
        engine, intent, _ = fixture.engine(permit_signer=signer)
        result = self.allow_permit(fixture, engine, intent)
        view = engine.architect_permit(
            result["permit_hash"],
            actor_scope=ROLE_ARCHITECT,
        )
        envelope = view["signature"]
        self.assertEqual(envelope["algorithm"], "Ed25519")
        self.assertEqual(envelope["key_id"], "permit-ed-1")
        # Independent verification from the published public key alone.
        verifier = Ed25519DetachedSigner.from_public_bytes(
            "permit-ed-1",
            signer.public_key_bytes(),
        )
        self.assertTrue(
            verifier.verify(result["permit_hash"].encode("ascii"), envelope)
        )
        receipt = engine.commit_execution(
            fixture.execution_request(engine, result, intent),
            actor_scope=ROLE_EXECUTOR,
            route_permit_hash=result["permit_hash"],
        )
        self.assertEqual(receipt["outcome"], "COMMITTED")

    def test_permit_wrong_key_and_unknown_key_fail_closed(self) -> None:
        fixture = self.fixture()
        signer = Ed25519DetachedSigner.generate("permit-ed-1")
        engine, intent, _ = fixture.engine(permit_signer=signer)
        result = self.allow_permit(fixture, engine, intent)
        record = engine.permits[result["permit_hash"]]
        request = fixture.execution_request(engine, result, intent)
        message = result["permit_hash"].encode("ascii")

        # Same key_id, different private key: the crypto check must reject.
        impostor = Ed25519DetachedSigner.generate("permit-ed-1")
        record.signature = dict(impostor.sign(message))
        with self.assertRaisesRegex(
            IntegrityViolation, "^PERMIT_SIGNATURE_FAILURE(:|$)"
        ):
            engine.commit_execution(
                request,
                actor_scope=ROLE_EXECUTOR,
                route_permit_hash=result["permit_hash"],
            )

        # A key this engine never held: unknown, fail closed.
        foreign = Ed25519DetachedSigner.generate("foreign-key")
        record.signature = dict(foreign.sign(message))
        with self.assertRaisesRegex(IntegrityViolation, "^PERMIT_KEY_UNKNOWN(:|$)"):
            engine.commit_execution(
                request,
                actor_scope=ROLE_EXECUTOR,
                route_permit_hash=result["permit_hash"],
            )

    def test_permit_key_rotation_keeps_old_permits_verifiable(self) -> None:
        fixture = self.fixture()
        key_one = Ed25519DetachedSigner.generate("permit-key-1")
        engine, intent, _ = fixture.engine(permit_signer=key_one)
        result_one = self.allow_permit(fixture, engine, intent)

        key_two = Ed25519DetachedSigner.generate("permit-key-2")
        engine.rotate_permit_signer(key_two, actor_scope=ROLE_GOVERNANCE)

        # New permits are signed under the new key.
        second_intent = copy.deepcopy(intent)
        second_intent["intent_id"] = "synthetic-intent-002"
        second_intent["idempotency_key"] = "synthetic-idempotency-002"
        second_evidence = copy.deepcopy(fixture.evidence)
        second_evidence["intent_id"] = second_intent["intent_id"]
        result_two = engine.evaluate_intent(
            second_intent,
            second_evidence,
            actor_scope=ROLE_OPERATOR,
        )
        self.assertEqual(result_two["disposition"], "ALLOW")
        view_two = engine.architect_permit(
            result_two["permit_hash"],
            actor_scope=ROLE_ARCHITECT,
        )
        self.assertEqual(view_two["signature"]["key_id"], "permit-key-2")

        # The pre-rotation permit still verifies and commits.
        receipt = engine.commit_execution(
            fixture.execution_request(engine, result_one, intent),
            actor_scope=ROLE_EXECUTOR,
            route_permit_hash=result_one["permit_hash"],
        )
        self.assertEqual(receipt["outcome"], "COMMITTED")

        with self.assertRaisesRegex(
            ContractViolation, "^PERMIT_KEY_ROTATION_DUPLICATE(:|$)"
        ):
            engine.rotate_permit_signer(
                Ed25519DetachedSigner.generate("permit-key-2"),
                actor_scope=ROLE_GOVERNANCE,
            )
        with self.assertRaisesRegex(ContractViolation, "^PERMIT_KEY_ACTIVE(:|$)"):
            engine.revoke_permit_key("permit-key-2", actor_scope=ROLE_GOVERNANCE)
        with self.assertRaisesRegex(
            ContractViolation, "^PERMIT_KEY_NOT_REGISTERED(:|$)"
        ):
            engine.revoke_permit_key("never-registered", actor_scope=ROLE_GOVERNANCE)

    def test_revoked_permit_key_fails_closed(self) -> None:
        fixture = self.fixture()
        key_one = HmacDetachedSigner(b"rotating-permit-key", "permit-key-1")
        engine, intent, _ = fixture.engine(permit_signer=key_one)
        result = self.allow_permit(fixture, engine, intent)

        engine.rotate_permit_signer(
            HmacDetachedSigner(b"rotating-permit-key-2", "permit-key-2"),
            actor_scope=ROLE_GOVERNANCE,
        )
        engine.revoke_permit_key("permit-key-1", actor_scope=ROLE_GOVERNANCE)
        with self.assertRaisesRegex(ContractViolation, "^PERMIT_KEY_REVOKED(:|$)"):
            engine.commit_execution(
                fixture.execution_request(engine, result, intent),
                actor_scope=ROLE_EXECUTOR,
                route_permit_hash=result["permit_hash"],
            )
        # Revocation is permanent: the revoked key_id cannot be rotated back
        # in, which would otherwise self-brick issuance (signed-then-refused).
        with self.assertRaisesRegex(ContractViolation, "^PERMIT_KEY_REVOKED(:|$)"):
            engine.rotate_permit_signer(
                HmacDetachedSigner(b"resurrected-key-material", "permit-key-1"),
                actor_scope=ROLE_GOVERNANCE,
            )

    def test_contract_surfaces_pin_narrowed_disposition_alphabet(self) -> None:
        # The three-value disposition alphabet is ratcheted on the CONTRACT
        # files, not only the engine: re-widening a schema or OpenAPI enum
        # would reopen the declared-but-unproducible gap silently, because
        # conformance validates live instances that never exercise the
        # widened branch.
        operator_result = self.schema["$defs"]["operator_result"]
        self.assertEqual(
            operator_result["properties"]["disposition"]["enum"],
            ["ALLOW", "REFUSAL", "MANUAL_REVIEW"],
        )
        self.assertEqual(
            operator_result["properties"]["channel"]["enum"],
            ["OUTPUT", "REFUSAL"],
        )
        self.assertEqual(
            operator_result["properties"]["message_code"]["enum"],
            [
                "EXECUTION_AUTHORIZED",
                "EXECUTION_DENIED",
                "HUMAN_REVIEW_REQUIRED",
            ],
        )
        self.assertEqual(len(operator_result["oneOf"]), 3)
        openapi_text = (
            ROOT / "protocol" / "universal-connection.openapi.yaml"
        ).read_text(encoding="utf-8")
        for token in ("- HOLD", "- ERROR", "EXECUTION_HELD", "SYSTEM_ERROR"):
            self.assertNotIn(token, openapi_text)
        # And the enum itself: every OpenAPI enum carrying ALLOW is the three-value
        # alphabet, so a new fourth value reddens, not only the four old tokens.
        import yaml
        dispositions = []

        def walk(node):
            if isinstance(node, dict):
                for key, value in node.items():
                    if key == "enum" and isinstance(value, list) and "ALLOW" in value:
                        dispositions.append(value)
                    walk(value)
            elif isinstance(node, list):
                for item in node:
                    walk(item)

        walk(yaml.safe_load(openapi_text))
        self.assertTrue(dispositions, "no disposition enum found in the OpenAPI")
        for enum in dispositions:
            self.assertEqual(enum, ["ALLOW", "REFUSAL", "MANUAL_REVIEW"], "the OpenAPI disposition enum widened")

    def test_downstream_receipt_hash_is_outcome_conditional(self) -> None:
        # COMMITTED requires a real 64-hex downstream receipt hash; FAILED and
        # ABORTED require an explicit null — both directions are enforced, so
        # an executor can neither omit a real receipt nor fabricate one.
        fixture = self.fixture()
        engine, intent, _ = fixture.engine()
        result = self.allow_permit(fixture, engine, intent)

        fabricated = fixture.execution_request(
            engine, result, intent, outcome="FAILED"
        )
        fabricated["downstream_receipt_hash"] = "9" * 64
        with self.assertRaisesRegex(
            ContractViolation, "^DOWNSTREAM_RECEIPT_FORBIDDEN(:|$)"
        ):
            engine.commit_execution(
                fabricated,
                actor_scope=ROLE_EXECUTOR,
                route_permit_hash=result["permit_hash"],
            )

        missing = fixture.execution_request(engine, result, intent)
        missing["downstream_receipt_hash"] = None
        with self.assertRaisesRegex(
            ContractViolation, "^DOWNSTREAM_RECEIPT_HASH(:|$)"
        ):
            engine.commit_execution(
                missing,
                actor_scope=ROLE_EXECUTOR,
                route_permit_hash=result["permit_hash"],
            )

        honest = fixture.execution_request(
            engine, result, intent, outcome="FAILED"
        )
        receipt = engine.commit_execution(
            honest,
            actor_scope=ROLE_EXECUTOR,
            route_permit_hash=result["permit_hash"],
        )
        self.assertEqual(receipt["outcome"], "FAILED")
        recorded = [
            event
            for event in engine.ledger.events_copy()
            if event["event_type"] == "EXECUTION_RECORDED"
        ]
        self.assertEqual(len(recorded), 1)
        self.assertIsNone(
            recorded[0]["payload"]["receipt_seed"]["downstream_receipt_hash"]
        )

    def test_engine_runs_standard_library_only_without_cryptography(self) -> None:
        # The default HMAC paths must import and run with the third-party
        # `cryptography` wheel absent; Ed25519 construction must fail closed.
        import subprocess

        probe = "\n".join(
            [
                "import sys",
                "class Blocker:",
                "    def find_spec(self, name, path=None, target=None):",
                "        if name == 'cryptography' or name.startswith('cryptography.'):",
                "            raise ImportError('blocked: ' + name)",
                "        return None",
                "sys.meta_path.insert(0, Blocker())",
                f"sys.path.insert(0, {str(ROOT / 'sdk' / 'python')!r})",
                "import nc25_universal_ledger as m",
                "assert m._ED25519_AVAILABLE is False",
                "signer = m.HmacDetachedSigner(b'k' * 32, 'reference-hmac')",
                "envelope = signer.sign(b'A' * 64)",
                "assert signer.verify(b'A' * 64, envelope)",
                "try:",
                "    m.Ed25519DetachedSigner.generate('x')",
                "    raise SystemExit('ED25519_FAILED_OPEN')",
                "except m.ContractViolation as exc:",
                "    assert exc.code == 'ED25519_UNAVAILABLE', exc.code",
                "print('STDLIB_ONLY_OK')",
            ]
        )
        completed = subprocess.run(
            [sys.executable, "-B", "-c", probe],
            capture_output=True,
            text=True,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("STDLIB_ONLY_OK", completed.stdout)

    def test_a_stored_snapshot_with_less_history_than_this_process_has_seen_is_refused(
        self,
    ) -> None:
        """A genuine, MAC-valid OLDER snapshot put back in the state file must not rewind a
        running engine.

        The snapshot MAC covers the snapshot's own hash and nothing about its place in time,
        so anyone who can write the file (no key needed: they replay bytes the engine itself
        wrote) could put an earlier row back. Every operation reloads the stored snapshot and
        replaces the in-memory state with it, so a single-use permit that had been committed
        was committed again: a second receipt for the same permit, with a chain that verified.

        The process has seen the history up to its own head. A stored snapshot that holds
        fewer events than that, or whose event at that position is not the head seen, is
        refused with STATE_ROLLBACK before it replaces anything. The same for a row that has
        disappeared while the process holds history.

        What this does NOT cover is a cold start: a process with no history in memory has
        nothing to compare against and accepts what the file holds. That needs an external
        monotonic anchor (see the limit in README); the companion test pins the legitimate
        cases that must keep working.
        """
        fixture = self.fixture()
        with tempfile.TemporaryDirectory() as temp_dir:
            state_path = Path(temp_dir) / "state.sqlite"
            engine, _, _, intent = self.persistent_engine(fixture, state_path)
            result = self.allow_permit(fixture, engine, intent)
            request = fixture.execution_request(engine, result, intent)

            def stored_row(path=state_path):
                with closing(sqlite3.connect(path)) as connection:
                    return connection.execute(
                        "SELECT declaration_hash, profile_hash, state_json, state_hash, "
                        "state_mac FROM ledger_state"
                    ).fetchone()

            def put_back(row) -> None:
                with closing(sqlite3.connect(state_path)) as connection:
                    connection.execute(
                        "UPDATE ledger_state SET profile_hash = ?, state_json = ?, "
                        "state_hash = ?, state_mac = ? WHERE declaration_hash = ?",
                        (row[1], row[2], row[3], row[4], row[0]),
                    )
                    connection.commit()

            older = stored_row()
            first = engine.commit_execution(
                request, actor_scope=ROLE_EXECUTOR, route_permit_hash=result["permit_hash"]
            )
            head = engine.ledger.head()
            put_back(older)

            for label, operation in (
                ("a mutating call",
                 lambda: engine.commit_execution(
                     request, actor_scope=ROLE_EXECUTOR,
                     route_permit_hash=result["permit_hash"])),
                ("a public read",
                 lambda: engine.architect_permit(
                     result["permit_hash"], actor_scope=ROLE_ARCHITECT)),
            ):
                with self.subTest(rewound_store=label):
                    with self.assertRaisesRegex(IntegrityViolation, r"^STATE_ROLLBACK(:|$)"):
                        operation()
                    # Nothing replaced the in-memory history, so nothing was committed twice.
                    self.assertEqual(engine.ledger.head(), head)
                    self.assertEqual(
                        sum(event["event_type"] == "EXECUTION_RECORDED"
                            for event in engine.ledger.events_copy()),
                        1,
                    )

            # A snapshot that does not EXTEND what this process holds is refused whatever its
            # length: a different history of the same length, or a longer one, is a fork and
            # not a continuation. The check is the event at the seen position, not the count.
            fork_path = Path(temp_dir) / "fork.sqlite"
            other, _, _, other_intent = self.persistent_engine(fixture, fork_path)
            fork_intent, fork_evidence = universal_tests.unique_intent(
                other_intent, fixture.evidence, "fork"
            )
            forked = other.evaluate_intent(fork_intent, fork_evidence, actor_scope=ROLE_OPERATOR)
            other.commit_execution(
                fixture.execution_request(other, forked, fork_intent),
                actor_scope=ROLE_EXECUTOR,
                route_permit_hash=forked["permit_hash"],
            )
            longer_intent, longer_evidence = universal_tests.unique_intent(
                other_intent, fixture.evidence, "fork-longer"
            )
            for label, extend in (("a fork of the same length", False), ("a longer fork", True)):
                if extend:
                    other.evaluate_intent(
                        longer_intent, longer_evidence, actor_scope=ROLE_OPERATOR
                    )
                fork_row = stored_row(fork_path)
                fork_events = json.loads(fork_row[2])["ledger_events"]
                # Fixture preconditions: the fork is as long as the history this process has
                # seen or longer, and differs from it AT the seen position. Without them the
                # length check would refuse first and this subtest would prove nothing.
                self.assertGreaterEqual(len(fork_events), head["event_count"])
                self.assertEqual(len(fork_events) > head["event_count"], extend)
                self.assertNotEqual(
                    fork_events[head["event_count"] - 1]["event_hash"], head["head_hash"]
                )
                put_back(fork_row)
                with self.subTest(rewound_store=label):
                    with self.assertRaisesRegex(IntegrityViolation, r"^STATE_ROLLBACK(:|$)"):
                        engine.architect_permit(
                            result["permit_hash"], actor_scope=ROLE_ARCHITECT
                        )
                    self.assertEqual(engine.ledger.head(), head)

            # The row itself disappearing while the process holds history is the same loss.
            with closing(sqlite3.connect(state_path)) as connection:
                connection.execute("DELETE FROM ledger_state")
                connection.commit()
            with self.subTest(rewound_store="a deleted row"):
                with self.assertRaisesRegex(IntegrityViolation, r"^STATE_ROLLBACK(:|$)"):
                    engine.architect_permit(result["permit_hash"], actor_scope=ROLE_ARCHITECT)
                self.assertEqual(engine.ledger.head(), head)
            self.assertEqual(first["outcome"], "COMMITTED")

    def test_ledger_timestamps_follow_the_documented_grammar(self) -> None:
        # The specification gives one grammar for event times and recorded_at:
        # six fraction digits when the microsecond is nonzero, none otherwise.
        from nc25_universal_ledger import utc_text
        grammar = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{6})?Z")
        whole = datetime.fromisoformat("2026-12-06T12:00:00+00:00")
        cases = [
            (whole, "2026-12-06T12:00:00Z"),
            (whole + timedelta(microseconds=5), "2026-12-06T12:00:00.000005Z"),
            (whole + timedelta(microseconds=500000), "2026-12-06T12:00:00.500000Z"),
        ]
        written = [utc_text(value) for value, _ in cases]
        self.assertEqual(written, [text for _, text in cases])
        self.assertTrue(all(grammar.fullmatch(text) for text in written))
        # The writers themselves: a real commit at a whole second and at two
        # fractional ones writes the receipt's recorded_at and the event's
        # event_time in this grammar; five microseconds needs the leading zeros.
        # The expectation is spelled here, without utc_text.
        for microseconds in (0, 5, 500000):
            with self.subTest(microseconds=microseconds):
                fixture = self.fixture()
                engine, intent, _ = fixture.engine()
                result = self.allow_permit(fixture, engine, intent)
                fixture.clock.advance(microseconds=microseconds)
                now = fixture.clock.now()
                expected = now.strftime("%Y-%m-%dT%H:%M:%S") + (
                    ".%06d" % now.microsecond if now.microsecond else "") + "Z"
                receipt = engine.commit_execution(
                    fixture.execution_request(engine, result, intent),
                    actor_scope=ROLE_EXECUTOR,
                    route_permit_hash=result["permit_hash"],
                )
                event = [item for item in engine.ledger.events_copy()
                         if item["event_type"] == "EXECUTION_RECORDED"][-1]
                self.assertEqual((receipt["recorded_at"], event["event_time"]), (expected, expected))
                self.assertTrue(grammar.fullmatch(expected))

    def test_the_failure_surface_reads_the_codes_the_gate_collects(self) -> None:
        # The effect gate collects its failures in _effect_failures and records the first one's
        # code. The scan reads each collected position, a dict display whose "code" is a literal,
        # and names any other position instead of dropping it. On the shipped engine the codes
        # read through the list make the decision vocabulary whole, so the scan finds no problem.
        import ast
        import failure_surface

        planted = (
            "def _effect_failures(claims):\n"
            "    failures = []\n"
            "    if claims:\n"
            "        return [{'code': 'PLANTED_SET', 'resource_id': None}]\n"
            "    failures.append({'code': 'PLANTED_LIMIT', 'resource_id': 'r'})\n"
            "    failures.append({'code': chosen, 'resource_id': 'r'})\n"
            "    failures.append(chosen)\n"
            "    return failures\n"
        )
        codes, unresolved = failure_surface._collected_codes(ast.parse(planted), "_effect_failures")
        self.assertEqual(sorted(codes), ["PLANTED_LIMIT", "PLANTED_SET"], "COLLECTED_LITERAL_CODES_READ")
        self.assertEqual(
            unresolved,
            ["_effect_failures:6:unreadable:Dict", "_effect_failures:7:unreadable:Name"],
            "COLLECTED_NON_LITERAL_NAMED",
        )
        _snapshot, problems = failure_surface.static_snapshot()
        self.assertEqual(problems, [], "GATE_CODES_READ_THROUGH_THE_LIST")

    def test_two_failed_resource_limits_name_one_reason_under_every_hash_seed(self) -> None:
        # Resources are checked in ascending resource_id order, so when the amount and the count
        # both fail, the amount (money_minor_units) names the refusal under every hash seed.
        def run(mode: str, seed: int, order: str = "ascending") -> list:
            environment = dict(os.environ, PYTHONHASHSEED=str(seed))
            result = subprocess.run(
                [sys.executable, "-B", "-c", HASH_SEED_TWO_LIMIT_CHILD, str(ROOT), mode, order],
                capture_output=True,
                text=True,
                encoding="utf-8",
                env=environment,
                timeout=120,
            )
            self.assertEqual(result.returncode, 0, result.stderr[-2000:])
            return json.loads(result.stdout.strip().splitlines()[-1])

        # Each limit alone refuses with a reason of its own, so the combined case is two failures.
        # The architect's decision also lists every failing check with its resource, the fifth
        # figure, and each claim about the list has a marker of its own.
        amount = {"code": "RESOURCE_PER_INTENT_LIMIT", "resource_id": "money_minor_units"}
        count = {"code": "RESOURCE_WINDOW_LIMIT", "resource_id": "query_units"}
        alone = run("amount", 0)
        self.assertEqual(
            alone[:4],
            [None, "REFUSAL", "EXECUTION_DENIED", "RESOURCE_PER_INTENT_LIMIT"],
            "TWO_LIMIT_AMOUNT_ALONE",
        )
        self.assertEqual(alone[4], [amount], "TWO_LIMIT_AMOUNT_ALONE_LISTED")
        alone = run("count", 0)
        self.assertEqual(
            alone[:4],
            ["ALLOW", "REFUSAL", "EXECUTION_DENIED", "RESOURCE_WINDOW_LIMIT"],
            "TWO_LIMIT_COUNT_ALONE",
        )
        self.assertEqual(alone[4], [count], "TWO_LIMIT_COUNT_ALONE_LISTED")
        expected = ["ALLOW", "REFUSAL", "EXECUTION_DENIED", "RESOURCE_PER_INTENT_LIMIT"]
        runs = {seed: run("both", seed) for seed in range(12)}
        reasons = {seed: figures[:4] for seed, figures in runs.items()}
        self.assertEqual(reasons, {seed: expected for seed in range(12)}, "TWO_LIMIT_REASON_BY_SEED")
        lists = {seed: figures[4] for seed, figures in runs.items()}
        self.assertEqual(lists, {seed: [amount, count] for seed in range(12)}, "TWO_LIMIT_LIST_BY_SEED")
        # Declared and claimed in the opposite order, the amount still names the refusal, since the
        # order is the resource_id order and not the order of the declaration or of the claims. The
        # list is read in the same loop, so a separate check of its order here would only follow this one.
        reasons = {seed: run("both", seed, "reversed")[:4] for seed in range(3)}
        self.assertEqual(reasons, {seed: expected for seed in range(3)}, "TWO_LIMIT_REASON_BY_RESOURCE_ID")

    def test_engine_modules_never_give_an_unordered_set_an_order(self) -> None:
        planted = (
            "def gate(ids):\n"
            "    pending = set(ids)\n"
            "    for item in pending:\n"
            "        return item\n"
            "    first = next(iter(pending))\n"
            "    return f'{pending}' + ','.join(pending) + str(sorted(pending)) + str(len(pending))\n"
            "\n"
            "\n"
            "def other(items):\n"
            "    pending = [item for item in items]\n"
            "    for item in pending:\n"
            "        return item\n"
            "    return sorted(item for item in set(items)), sum(1 for item in set(items))\n"
        )
        self.assertEqual(
            unordered_set_orderings(planted),
            ["3: for", "5: iter", "6: join", "6: text"],
            "SET_ORDER_DETECTOR",
        )
        cases = [
            ("named expression result and binding",
             "print((ids := {'x'}))\nprint(ids)", ["1: print", "2: print"]),
            ("nested named expressions in an ordered container",
             "print([(a := (b := frozenset()))][0])\nprint(sorted(b))", ["1: print"]),
            ("named expression in a comprehension binds in its containing scope",
             "def emit():\n"
             "    marks = [bool((ids := set())) for x in [0]]\n"
             "    print(ids)", ["3: print"]),
            ("sorted named expression and order-independent alias",
             "print(sorted(ids := set()))\nprint(len(ids))", []),
            ("method looks past a class binding",
             "ids = set()\nclass Box:\n    ids = ()\n    def emit(self): print(ids)", ["4: print"]),
            ("method closes over a function outside its class",
             "def outer():\n    ids = set()\n    class Box:\n"
             "        ids = ()\n        def emit(self): print(ids)", ["5: print"]),
            ("class constructor alias does not hide builtin in a method",
             "class Box:\n    set = list\n    def emit(self): print(set())", ["3: print"]),
            ("method parameter shadows the module independently",
             "ids = set()\nclass Box:\n    def emit(self, ids): print(ids)", []),
            ("class field is separate from the bare name in a method",
             "ids = []\nclass Box:\n    ids = set()\n    def emit(self): print(ids)", []),
            ("class body and method default use class namespace",
             "ids = []\nclass Box:\n    ids = set()\n    print(ids)\n"
             "    def emit(self, ids=print(ids)): pass", ["4: print", "5: print"]),
            ("method decorator uses class namespace",
             "class Box:\n    ids = set()\n    @decorate(print(ids))\n"
             "    def emit(self, ids): pass", ["3: print"]),
            ("nested class bases use enclosing class namespace",
             "class Outer:\n    ids = set()\n    class Inner(base(print(ids))):\n"
             "        ids = ()", ["3: print"]),
            ("first comprehension iterable and body have different scopes",
             "ids = set()\nclass Box:\n    ids = ()\n"
             "    values = [print(ids) for i in ids]", ["4: print"]),
            ("instance field",
             "class Box:\n"
             "    def save(self): self.ids = set()\n"
             "    def take(self): return next(iter(self.ids))", ["3: iter"]),
            ("lexical closure",
             "def outer(items):\n"
             "    pending = set(items)\n"
             "    def consume(): print(pending)\n"
             "    return consume()", ["3: print"]),
            ("local return",
             "def make(items): return set(items)\n"
             "def take(items): a, b = make(items)", ["2: unpacking"]),
            ("container and alias",
             "def emit(items):\n"
             "    box = {'items': set(items)}\n"
             "    alias = box\n"
             "    print(alias['items'])", ["4: print"]),
            ("later zip argument",
             "def pair(items): return zip(range(4), set(items))", ["1: zip"]),
            ("unknown helper",
             "def emit(items): external(items=set(items))", ["1: external"]),
            ("unknown storage",
             "def put(items, box): box['items'] = set(items)", ["1: unresolved store"]),
            ("unknown conversion",
             "def expose(items): return getattr(set(items), 'pop')()", ["1: getattr"]),
            ("mutable field escapes",
             "class Box:\n"
             "    def __init__(self): self.ids = set()\n"
             "    def save(self): external(self)", ["3: external"]),
            ("nested container",
             "def emit(items):\n"
             "    wrapped = [[set(items)]]\n"
             "    print(wrapped[:][0][0])", ["3: print"]),
            ("field via lookup",
             "class Box:\n"
             "    def __init__(self): self.ids = set()\n"
             "    def emit(self, field): print(getattr(self, field))", ["3: print"]),
            ("constructor alias",
             "def make(items):\n"
             "    build = set\n"
             "    print(build(items))", ["2: unresolved constructor reference"]),
            ("builtin alias",
             "from builtins import set as unique\n"
             "def emit(items): print(unique(items))", ["2: print"]),
            ("helper forwarding",
             "def emit(*values, **options): return external(*values, **options)\n"
             "emit(set())", ["2: emit"]),
            ("order independent uses",
             "def check(items):\n"
             "    ids = set(items)\n"
             "    alias = ids\n"
             "    return (len(alias), not alias, 'x' in ids, ids == {'x'}, sorted(alias), frozenset(alias) <= ids)", []),
            ("known helper",
             "def show(items): return sorted(items)\n"
             "def outer(items):\n"
             "    bag = set(items)\n"
             "    def emit(): return show(bag)\n"
             "    return emit()", []),
            ("same spelling in independent functions",
             "def store(items):\n"
             "    bag = set(items)\n"
             "    return sorted(bag)\n"
             "def use(items):\n"
             "    bag = [1, 2]\n"
             "    return print(bag)", []),
            ("sorted field and container",
             "class Box:\n"
             "    def __init__(self): self.ids = set()\n"
             "    def read(self): return sorted([self.ids][0])", []),
            ("method return through an instance",
             "class Box:\n"
             "    def result(self): return set()\n"
             "def emit(box): print(box.result())", ["3: print"]),
            ("subclass method receives an instance call",
             "class Base:\n"
             "    def show(self, ids): return len(ids)\n"
             "    def emit(self): return self.show(set())\n"
             "class Loud(Base):\n"
             "    def show(self, ids): print(ids)", ["5: print"]),
            ("subclass method that only counts",
             "class Base:\n"
             "    def show(self, ids): return len(ids)\n"
             "    def emit(self): return self.show(set())\n"
             "class Quiet(Base):\n"
             "    def show(self, ids): return len(ids)", []),
            ("comprehension shadow",
             "bag = set()\n"
             "def use():\n"
             "    other = [bag for bag in [1, 2]]\n"
             "    print(bag)", ["4: print"]),
            ("stable count",
             "def size(items): return sum(1 for item in set(items))", []),
            ("side effects inside sorted",
             "def work(items): return sorted(emit(item) for item in set(items))", ["1: comprehension"]),
            ("unsafe reducer",
             "def work(items): return sum(weight(item) for item in set(items))", ["1: comprehension"]),
            ("field annotation",
             "class Box:\n"
             "    def configure(self): self.ids: set[str]\n"
             "    def emit(self): print(self.ids)", ["3: print"]),
            ("rebound helper",
             "def submit(ids): return len(ids)\n"
             "submit = external\n"
             "submit(set())", ["3: submit"]),
            ("borrowed annotation",
             "from typing import Set as Unique\n"
             "def submit(ids: 'Unique[str]'): print(ids)", ["2: print"]),
            ("unsafe reflection",
             "class Box:\n"
             "    def save(self): self.ids = set()\n"
             "    def emit(self): print(getattr(self, '__dict__')['ids'])", ["3: print"]),
            ("static method",
             "class Box:\n"
             "    @staticmethod\n"
             "    def emit(ids): print(ids)\n"
             "    def run(self): self.emit(set())", ["3: print"]),
            ("decorator boundary",
             "@replace\n"
             "def emit(ids): return len(ids)\n"
             "emit(set())", ["3: emit"]),
            ("class method fallback",
             "def emit():\n"
             "    import builtins as b\n"
             "    print(b.frozenset(('a', 'b')))", ["3: print"]),
            ("dynamic result method",
             "class Box:\n"
             "    def make(self): return set()\n"
             "def emit(obj): print(getattr(obj, 'make')())", ["3: print"]),
            ("opaque instance method",
             "class Box:\n"
             "    def configure(self): self.ids = set()\n"
             "    def emit(self): self.unknown()", ["3: unresolved method unknown"]),
            ("stored callback",
             "class Box:\n"
             "    def __init__(self, callback):\n"
             "        self.ids = set()\n"
             "        self.callback = callback\n"
             "    def emit(self): self.callback(123)", []),
            ("class field",
             "class Bag:\n    retained = frozenset()\n    def emit(self): print(self.retained)\n"
             "print(Bag.retained)\nprint(sorted(Bag.retained))", ["3: print", "4: print"]),
        ]
        for label, snippet, expected in cases:
            with self.subTest(case=label):
                self.assertEqual(unordered_set_orderings(snippet), expected, "SET_ORDER_DETECTOR")
        imported = {
            "source": "IDS = set()\ndef make(): return frozenset()",
            "pkg.__init__": "",
            "pkg.source": "from source import IDS, make",
            "pkg.consumer": "from . import source as s\nfrom .source import IDS as alias\nprint(s.IDS)\nprint(s.make())\nprint(alias)\nprint(sorted(s.IDS))",
            "reader": "import source as s\nfrom source import make\nprint(s.IDS)\nprint(s.make())\nprint(make())",
        }
        self.assertEqual(unordered_set_orderings(imported), [
            "pkg/consumer.py:3: print", "pkg/consumer.py:4: print", "pkg/consumer.py:5: print",
            "reader.py:3: print", "reader.py:4: print", "reader.py:5: print",
        ], "SET_ORDER_IMPORTS")

        # A caller can rely on a declared return type even if the body calls an external provider.
        annotated_api = {"ext.api": "class View:\n    def ids(self) -> set[str]: return backend()"}
        callers = {
            "iteration": ("for key in view.ids(): print(key)", ["2: for"]),
            "join": ("return ','.join(view.ids())", ["2: join"]),
            "pick": ("return view.ids().pop()", ["2: pop"]),
            "print": ("print(view.ids())", ["2: print"]),
            "attribute lookup": ("print(getattr(view, 'ids')())", ["2: print"]),
            "sorted result": ("print(sorted(view.ids()))", []),
            "different method": ("print(view.count())", []),
        }
        for label, (statement, expected) in callers.items():
            with self.subTest(annotated_return=label):
                modules = {**annotated_api, "more.output": "def write(view):\n    " + statement}
                self.assertEqual(unordered_set_orderings(modules),
                                 ["more/output.py:" + issue for issue in expected],
                                 "SET_ORDER_ANNOTATED_RETURN")

        source_root = (ROOT / "sdk" / "python").resolve(strict=True)
        sdk = {}
        directories = [source_root]
        while directories:
            for path in sorted(directories.pop().iterdir()):
                resolved = path.resolve(strict=True)
                self.assertEqual(resolved, path, f"SET_ORDER_LINK {path}")
                if path.is_dir():
                    directories.append(path)
                elif path.suffix == ".py":
                    parts = path.relative_to(source_root).with_suffix("").parts
                    self.assertTrue(all(part.isidentifier() for part in parts), f"SET_ORDER_MODULE_NAME {path}")
                    sdk[".".join(parts)] = path.read_text(encoding="utf-8")
        required = {
            "nc25ol_reader", "nc25_otcs_bridge", "nc25_state_witness",
            "nc25_universal_adapter", "nc25_universal_ledger",
        }
        self.assertFalse(required - sdk.keys(), "SET_ORDER_MODULES")
        self.assertEqual(unordered_set_orderings(sdk), [], "SET_ORDER")
        # Give each module an unsafe projection independently in the same scan.
        mutated = {name: text + "\ndef emit_local_ids(items):\n    print(set(items))\n" for name, text in sdk.items()}
        expected = sorted(f"{name.replace('.', '/')}.py:{len(text.splitlines())}: print"
                          for name, text in mutated.items())
        self.assertEqual(unordered_set_orderings(mutated), expected, "SET_ORDER_MODULE_COVERAGE")

    def test_operator_replays_hide_policy_invalidation_reasons(self) -> None:
        from nc25_universal_adapter import UniversalConnectionHttpAdapter
        from test_contract_conformance import _http_call
        from nc25_universal_ledger import parse_utc, utc_text

        def evaluate(engine, intent, evidence):
            return _http_call(
                UniversalConnectionHttpAdapter(engine), "POST", "/v1/operator/intents:evaluate",
                {"intent": intent, "evidence_bundle": evidence},
                scope=ROLE_OPERATOR, idem=intent["idempotency_key"],
            )

        for cause in ("grant revoked", "key revoked", "resource window"):
            with self.subTest(policy=cause):
                fixture = self.fixture()
                if cause == "resource window":
                    profile = copy.deepcopy(fixture.profile)
                    declaration = copy.deepcopy(fixture.declaration)
                    for resource in profile["resource_catalog"]:
                        if resource["resource_id"] == fixture.fx.resource_id:
                            resource["reservation_required"] = False
                    for limit in declaration["resource_limits"]:
                        if limit["resource_id"] == fixture.fx.resource_id:
                            limit["max_per_intent"] = fixture.fx.claim
                            limit["max_committed_per_window"] = 2 * fixture.fx.claim - 1
                    engine, intent, grant = fixture.engine(profile=profile, declaration=declaration)
                else:
                    engine, intent, grant = fixture.engine()
                evidence = fixture.evidence
                status, first = evaluate(engine, intent, evidence)
                self.assertEqual((status, first.get("disposition")), (200, "ALLOW"), first)
                head = engine.ledger.head()
                self.assertEqual(evaluate(engine, intent, evidence), (200, first))
                self.assertEqual(engine.ledger.head(), head)
                target = first
                if cause == "grant revoked":
                    engine.revoke_grant({
                        "message_type": "authority_revocation", "grant_id": grant["grant_id"],
                        "declaration_hash": engine.declaration_hash,
                        "revoked_at": "2026-08-01T10:00:00Z", "revoked_by": fixture.fx.authority_issuer,
                        "reason_code": "SYNTHETIC_REVOCATION", "evidence_ref": "evidence://synthetic/revocation",
                    }, actor_scope=ROLE_GOVERNANCE)
                    reason = "AUTHORITY_REVOKED"
                elif cause == "key revoked":
                    key_id = engine._permit_signer.key_id
                    engine.rotate_permit_signer(HmacDetachedSigner(b"synthetic-successor-key", "successor"), actor_scope=ROLE_GOVERNANCE)
                    engine.revoke_permit_key(key_id, actor_scope=ROLE_GOVERNANCE)
                    reason = "PERMIT_KEY_REVOKED"
                else:
                    later_intent, later_evidence = universal_tests.unique_intent(intent, evidence, "late-window")
                    status, target = evaluate(engine, later_intent, later_evidence)
                    self.assertEqual((status, target.get("disposition")), (200, "ALLOW"), target)
                    engine.commit_execution(fixture.execution_request(engine, first, intent), actor_scope=ROLE_EXECUTOR, route_permit_hash=first["permit_hash"])
                    with self.assertRaisesRegex(ContractViolation, "^RESOURCE_WINDOW_LIMIT(:|$)"):
                        engine.commit_execution(fixture.execution_request(engine, target, later_intent), actor_scope=ROLE_EXECUTOR, route_permit_hash=target["permit_hash"])
                    intent, evidence = later_intent, later_evidence
                    reason = "RESOURCE_WINDOW_LIMIT"
                head = engine.ledger.head()
                status, replay = evaluate(engine, intent, evidence)
                self.assertEqual(status, 200, replay)
                self.assertEqual(replay["disposition"], "REFUSAL")
                self.assertEqual(replay["message_code"], "EXECUTION_DENIED")
                self.assertEqual(replay["request_hash"], target["request_hash"])
                self.assertIsNone(replay["permit_hash"])
                self.assertIsNone(replay["expires_at"])
                self.assertNotIn(reason.encode("ascii"), canonical_json(replay))
                self.assertEqual(engine.ledger.head(), head)
                self.assertEqual(engine.architect_permit(target["permit_hash"], actor_scope=ROLE_ARCHITECT)["invalidated_reason"], reason)

        # A revoked key does not erase a permit's lifecycle. A consumed or an expired
        # permit answers its documented error on an exact replay after its key is
        # revoked: a REFUSAL there would invite an operator to submit a committed
        # action again. The expired permit is revoked with no read in between, so its
        # reservation is still unpurged when the revocation runs.
        for lifecycle, code in (("consumed", "PERMIT_ALREADY_CONSUMED"), ("expired", "PERMIT_EXPIRED")):
            with self.subTest(lifecycle_then_key_revoked=lifecycle):
                fixture = self.fixture()
                engine, intent, _ = fixture.engine()
                status, first = evaluate(engine, intent, fixture.evidence)
                self.assertEqual((status, first.get("disposition")), (200, "ALLOW"), first)
                if lifecycle == "consumed":
                    engine.commit_execution(
                        fixture.execution_request(engine, first, intent),
                        actor_scope=ROLE_EXECUTOR, route_permit_hash=first["permit_hash"],
                    )
                else:
                    lifetime = parse_utc(first["expires_at"]) - fixture.clock.now()
                    fixture.clock.advance(seconds=int(lifetime.total_seconds()) + 1)
                key_id = engine._permit_signer.key_id
                engine.rotate_permit_signer(
                    HmacDetachedSigner(b"synthetic-successor-key", "successor"),
                    actor_scope=ROLE_GOVERNANCE,
                )
                engine.revoke_permit_key(key_id, actor_scope=ROLE_GOVERNANCE)
                head = engine.ledger.head()
                status, replay = evaluate(engine, intent, fixture.evidence)
                self.assertEqual((status, replay.get("code")), (400, code), replay)
                self.assertEqual(engine.ledger.head(), head)

        # Integrity faults remain transport halts; they are not policy refusals.
        for corruption, expected in (("signature", "PERMIT_SIGNATURE_FAILURE"), ("unknown key", "PERMIT_KEY_UNKNOWN")):
            with self.subTest(integrity=corruption):
                fixture = self.fixture()
                engine, intent, _ = fixture.engine()
                result = self.allow_permit(fixture, engine, intent)
                envelope = engine.permits[result["permit_hash"]].signature
                if corruption == "signature":
                    self.assertNotEqual(envelope["signature"], "0" * 64)
                    envelope["signature"] = "0" * 64
                else:
                    envelope["key_id"] = "unknown-verifier"
                status, body = evaluate(engine, intent, fixture.evidence)
                self.assertEqual(status, 503, body)
                self.assertEqual(body["code"], expected)

    def test_failure_surface_observation_keeps_each_verdict(self) -> None:
        # The recorded run must not change what it records. The observed code once
        # reached production readers: the key-revoked replay above handed it to an
        # identifier check that accepts exactly str, and under observation that case
        # answered 400 where the package answers 200. The case runs observed in a
        # child interpreter, because this module is itself inside the recorded run
        # and a nested observation would end the outer one.
        import failure_surface

        case = (
            "test_contract_regressions.ContractRegressions."
            "test_operator_replays_hide_policy_invalidation_reasons"
        )
        # The child imports with this process's path: the pinned wheels may sit only
        # there, and without the date-time checker every POST answers 503 in both
        # runs, which compares two failures and reads as "no verdict changed".
        child = "\n".join((
            "import contextlib, importlib, io, json, sys, unittest",
            "sys.path[:0] = json.loads(sys.argv[1])",
            "import failure_surface as fs",
            "modules = [importlib.import_module(name) for name in",
            "           ('nc25_universal_ledger', 'nc25_universal_adapter', 'nc25_otcs_bridge')]",
            "def observing(planted):",
            "    @contextlib.contextmanager",
            "    def observe():",
            "        original = fs._entered_from_tests",
            "        if planted:",
            "            fs._entered_from_tests = lambda: True",
            "        try:",
            "            with fs._observing(modules, fs._Observation(set(), set(), set())):",
            "                yield",
            "        finally:",
            "            fs._entered_from_tests = original",
            "    return observe",
            "def observed(planted):",
            "    observe = observing(planted)",
            "    with observe():",
            "        result = unittest.TextTestRunner(stream=io.StringIO(), verbosity=0).run(",
            "            unittest.defaultTestLoader.loadTestsFromName(sys.argv[2]))",
            "    return {'passed': result.wasSuccessful(),",
            "            'changed': fs._observation_changed_verdicts(result, observe, ())}",
            "print(json.dumps({'clean': observed(False), 'planted': observed(True)}))",
        ))
        completed = subprocess.run(
            [sys.executable, "-B", "-X", "utf8", "-c", child, json.dumps(sys.path), case],
            cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=600,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr[-2000:])
        verdicts = json.loads(completed.stdout.strip().splitlines()[-1])
        self.assertEqual(verdicts["clean"]["changed"], [], "the observation changed a verdict")
        self.assertTrue(
            verdicts["clean"]["passed"],
            "the guarded case fails under observation, so no verdict was compared",
        )
        # Planted: every reader handed the observed code again, as before the fix.
        # The tool must name exactly the case that interference changes.
        self.assertEqual(
            verdicts["planted"],
            {"passed": False, "changed": ["FAILURE_RUNTIME_OBSERVATION_CHANGED_VERDICT "
                                          + repr([case + " (policy='key revoked')"])]},
            "a planted observation fault was not named",
        )

        # Both directions: a subtest that fails only observed, and one that fails
        # only plain, inside one rerun method. The tool takes both lone runs
        # itself, through the context it is given for observing.
        observing = {"on": True}

        @contextmanager
        def observe():
            observing["on"] = True
            try:
                yield
            finally:
                observing["on"] = False

        class Flipping(unittest.TestCase):
            def test_flip(self) -> None:
                with self.subTest(side="observed only"):
                    self.assertFalse(observing["on"])
                with self.subTest(side="plain only"):
                    self.assertTrue(observing["on"])

        observed_result = unittest.TestResult()
        Flipping("test_flip").run(observed_result)
        observing["on"] = False
        flipping = Flipping("test_flip").id()
        self.assertEqual(
            failure_surface._observation_changed_verdicts(observed_result, observe, ()),
            ["FAILURE_RUNTIME_OBSERVATION_CHANGED_VERDICT "
             + repr(sorted(f"{flipping} (side='{side}')" for side in ("observed only", "plain only")))],
            "a verdict changed in one direction was not named",
        )

        # A verdict the recorded run's order changed is not the observation's:
        # both lone runs agree, so the tool must not point at itself.
        shared = {"dirty": True}

        class OrderDependent(unittest.TestCase):
            def test_order(self) -> None:
                self.assertFalse(shared["dirty"])

        recorded_result = unittest.TestResult()
        OrderDependent("test_order").run(recorded_result)
        shared["dirty"] = False
        self.assertEqual(
            failure_surface._observation_changed_verdicts(recorded_result, observe, ()),
            ["FAILURE_RUNTIME_ISOLATION_CHANGED_VERDICT " + repr([OrderDependent("test_order").id()])],
            "ORDER_BLAMED_ON_OBSERVATION",
        )

        # A suite no acceptance step runs has no unobserved verdict anywhere
        # else, so its methods are rerun even when they passed.
        class PassesOnlyObserved(unittest.TestCase):
            def test_masked(self) -> None:
                self.assertTrue(observing["on"])

        observing["on"] = True
        masked_result = unittest.TestResult()
        PassesOnlyObserved("test_masked").run(masked_result)
        observing["on"] = False
        self.assertTrue(masked_result.wasSuccessful())
        self.assertEqual(
            failure_surface._observation_changed_verdicts(
                masked_result, observe, [PassesOnlyObserved("test_masked")]
            ),
            ["FAILURE_RUNTIME_OBSERVATION_CHANGED_VERDICT "
             + repr([PassesOnlyObserved("test_masked").id()])],
            "RECORDED_ONLY_PASS_UNCHECKED",
        )

        # And the recorded run reports what the comparison finds.
        tree = ast.parse((ROOT / "tools" / "failure_surface.py").read_text(encoding="utf-8"))
        snapshot = next(
            node for node in ast.walk(tree)
            if isinstance(node, ast.FunctionDef) and node.name == "runtime_snapshot"
        )
        reported = [
            node for node in ast.walk(snapshot)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute) and node.func.attr == "extend"
            and isinstance(node.func.value, ast.Name) and node.func.value.id == "problems"
            and len(node.args) == 1 and isinstance(node.args[0], ast.Call)
            and isinstance(node.args[0].func, ast.Name)
            and node.args[0].func.id == "_observation_changed_verdicts"
        ]
        self.assertEqual(len(reported), 1, "runtime_snapshot does not report the verdicts its observation changed")

    def test_state_restore_keeps_non_event_terminal_facts(self) -> None:
        # A genuine older row may have the SAME event chain. Exercise key
        # revocation without permits, so permit-state checks cannot mask it.
        for fact in ("key revocation", "permit expiry"):
            for entry in ("read", "write"):
                with self.subTest(terminal_fact=fact, entry=entry):
                    fixture = self.fixture()
                    with tempfile.TemporaryDirectory() as temporary_directory:
                        state_path = Path(temporary_directory) / "state.sqlite"
                        engine, _, _, intent = self.persistent_engine(fixture, state_path)
                        key_one = HmacDetachedSigner(b"synthetic-first-key-material", "k-one")
                        if fact == "key revocation":
                            engine.rotate_permit_signer(key_one, actor_scope=ROLE_GOVERNANCE)
                            engine.rotate_permit_signer(
                                HmacDetachedSigner(b"synthetic-second-key-material", "k-two"),
                                actor_scope=ROLE_GOVERNANCE,
                            )
                            self.assertFalse(engine.permits, "isolate revocation from permit invalidation")
                        else:
                            result = self.allow_permit(fixture, engine, intent)
                            request = fixture.execution_request(engine, result, intent)

                        def stored_row():
                            with closing(sqlite3.connect(state_path)) as connection:
                                return connection.execute(
                                    "SELECT declaration_hash, profile_hash, state_json, "
                                    "state_hash, state_mac FROM ledger_state"
                                ).fetchone()

                        older = stored_row()
                        self.assertIsNotNone(older, "fixture requires a stored row")
                        if fact == "key revocation":
                            engine.revoke_permit_key("k-one", actor_scope=ROLE_GOVERNANCE)
                        else:
                            # The operator's replay settles the expiry without an event. A
                            # commit would now record its refused report in the chain.
                            fixture.clock.advance(seconds=engine.permit_ttl_seconds + 1)
                            with self.assertRaisesRegex(ContractViolation, "^PERMIT_EXPIRED(:|$)"):
                                engine.evaluate_intent(intent, fixture.evidence, actor_scope=ROLE_OPERATOR)
                        terminal = engine._snapshot_state()
                        current = stored_row()
                        self.assertEqual(
                            json.loads(older[2])["ledger_events"],
                            json.loads(current[2])["ledger_events"],
                            "fixture must isolate a change without a new event",
                        )
                        # Identical current state remains a valid read.
                        engine.ledger_head(actor_scope=ROLE_ARCHITECT)
                        self.assertEqual(engine._snapshot_state(), terminal)
                        with closing(sqlite3.connect(state_path)) as connection:
                            connection.execute(
                                "UPDATE ledger_state SET profile_hash=?,state_json=?,"
                                "state_hash=?,state_mac=? WHERE declaration_hash=?",
                                (older[1], older[2], older[3], older[4], older[0]),
                            )
                            connection.commit()
                        with self.assertRaisesRegex(ContractViolation, "^STATE_ROLLBACK(:|$)") as refused:
                            if entry == "read":
                                engine.ledger_head(actor_scope=ROLE_ARCHITECT)
                            elif fact == "key revocation":
                                engine.rotate_permit_signer(key_one, actor_scope=ROLE_GOVERNANCE)
                            else:
                                engine.commit_execution(
                                    request, actor_scope=ROLE_EXECUTOR,
                                    route_permit_hash=result["permit_hash"],
                                )
                        self.assertIsInstance(refused.exception, IntegrityViolation)
                        self.assertEqual(engine._snapshot_state(), terminal)

        # Another instance may add a revocation without adding an event.
        # Its honest newer set must be accepted, not treated as a rollback.
        fixture = self.fixture()
        with tempfile.TemporaryDirectory() as temporary_directory:
            state_path = Path(temporary_directory) / "shared.sqlite"
            first, _, _, intent = self.persistent_engine(fixture, state_path)
            key_one = HmacDetachedSigner(b"synthetic-first-key-material", "k-one")
            key_two = HmacDetachedSigner(b"synthetic-second-key-material", "k-two")
            first.rotate_permit_signer(key_one, actor_scope=ROLE_GOVERNANCE)
            first.rotate_permit_signer(key_two, actor_scope=ROLE_GOVERNANCE)
            second, _, _, _ = self.persistent_engine(fixture, state_path, permit_signer=key_two)
            self.assertFalse(second._revoked_permit_keys)
            first.revoke_permit_key("k-one", actor_scope=ROLE_GOVERNANCE)
            try:
                second.ledger_head(actor_scope=ROLE_ARCHITECT)
            except ContractViolation as exc:
                self.fail("honest newer revocation was refused: " + exc.code)
            self.assertEqual(second._revoked_permit_keys, {"k-one"})

    @staticmethod
    def withdrawal(engine, fixture) -> dict:
        """A revocation of the fixture grant, as its issuer records a withdrawal of authority."""
        return {
            "message_type": "authority_revocation", "grant_id": fixture.grant["grant_id"],
            "declaration_hash": engine.declaration_hash, "revoked_at": "2026-08-01T10:00:00Z",
            "revoked_by": fixture.fx.authority_issuer, "reason_code": "APPROVAL_WITHDRAWN",
            "evidence_ref": "evidence://synthetic/revocation/late-withdrawal",
        }

    def test_restore_holds_a_refused_report_to_its_form_and_to_the_permit_it_names(self) -> None:
        # The chain is the one record of a refused report, and the commit reads it to append no
        # second one of an outcome. Restore holds the event to the form the commit writes and to the
        # permit it names, which must be a permit of the state, unconsumed, invalidated for the
        # event's code, of the event's intent and named once for each outcome. Each row changes one
        # thing of an honest state, so its refusal is the row's own.
        fixture = self.fixture()
        engine, intent, _grant = fixture.engine()
        consumed_intent, consumed_evidence = universal_tests.unique_intent(intent, fixture.evidence, "restore-consumed")
        consumed = engine.evaluate_intent(consumed_intent, consumed_evidence, actor_scope=ROLE_OPERATOR)
        engine.commit_execution(
            fixture.execution_request(engine, consumed, consumed_intent),
            actor_scope=ROLE_EXECUTOR, route_permit_hash=consumed["permit_hash"],
        )
        result = self.allow_permit(fixture, engine, intent)
        request = fixture.execution_request(engine, result, intent)
        before_report = engine._snapshot_state()
        fixture.clock.advance(seconds=engine.permit_ttl_seconds + 1)
        with self.assertRaisesRegex(ContractViolation, "^PERMIT_EXPIRED(:|$)"):
            engine.commit_execution(request, actor_scope=ROLE_EXECUTOR, route_permit_hash=result["permit_hash"])
        live_intent, live_evidence = universal_tests.unique_intent(intent, fixture.evidence, "restore-live")
        live = engine.evaluate_intent(live_intent, live_evidence, actor_scope=ROLE_OPERATOR)
        state = engine._snapshot_state()
        refused = [
            position for position, event in enumerate(state["ledger_events"])
            if event["event_type"] == "EXECUTION_REPORT_REFUSED"
        ]
        self.assertEqual(len(refused), 1, "STATE_HOLDS_ONE_REFUSED_REPORT")
        index = refused[0]
        signer = engine.ledger._event_signer

        def resealed(change) -> dict:
            changed = copy.deepcopy(state)
            change(changed["ledger_events"])
            previous = "0" * 64
            for position, item in enumerate(changed["ledger_events"]):
                item["event_index"] = position
                item["previous_event_hash"] = previous
                body = {key: value for key, value in item.items() if key not in {"event_hash", "signature"}}
                item["event_hash"] = sha256_hex(body)
                item["signature"] = dict(signer.sign(item["event_hash"].encode("ascii")))
                previous = item["event_hash"]
            return changed

        def payload(**changes):
            return lambda events: events[index]["payload"].update(changes)

        engine._restore_state(resealed(lambda events: None))
        self.assertEqual(engine._snapshot_state(), state, "HONEST_REFUSED_REPORT_RESTORES")
        with self.assertRaisesRegex(ContractViolation, "^PERMIT_EXPIRED(:|$)"):
            engine.commit_execution(request, actor_scope=ROLE_EXECUTOR, route_permit_hash=result["permit_hash"])
        self.assertEqual(engine._snapshot_state()["ledger_events"], state["ledger_events"], "RESTORED_RECORD_STOPS_A_SECOND")
        rows = (
            ("a payload without its code", lambda events: events[index]["payload"].pop("refusal_code"),
             "event: missing fields: ['refusal_code']", "FORM_FIELDS_MISSING"),
            ("a payload with another field", payload(detail="text"),
             "event: unknown fields: ['detail']", "FORM_FIELDS_EXTRA"),
            ("an outcome outside the set", payload(outcome="SETTLED"),
             "event: refused report outcome", "FORM_OUTCOME_IN_SET"),
            ("an outcome that is not text", payload(outcome=["COMMITTED"]),
             "event: ['COMMITTED']", "FORM_OUTCOME_IS_TEXT"),
            ("a committed report without a receipt", payload(downstream_receipt_hash=None),
             "event: refused report receipt", "FORM_COMMITTED_HAS_A_RECEIPT"),
            ("a failed report with a receipt", payload(outcome="FAILED"),
             "event: refused report receipt", "FORM_FAILED_HAS_NO_RECEIPT"),
            ("a receipt that is not a digest", payload(downstream_receipt_hash="text"),
             "event: text", "FORM_RECEIPT_IS_A_DIGEST"),
            ("a permit hash that is not a digest", payload(permit_hash="text"),
             "event: text", "FORM_PERMIT_IS_A_DIGEST"),
            ("a request hash that is not a digest", payload(execution_request_hash="text"),
             "event: text", "FORM_REQUEST_IS_A_DIGEST"),
            ("a code that is not an identifier", payload(refusal_code="not a code"),
             "event: not a code", "FORM_CODE_IS_AN_IDENTIFIER"),
            ("a permit the state does not hold", payload(permit_hash="C" * 64),
             "event: refused report permit", "PERMIT_HELD"),
            ("a consumed permit", payload(permit_hash=consumed["permit_hash"]),
             "event: refused report permit", "PERMIT_NOT_CONSUMED"),
            ("a live permit", payload(permit_hash=live["permit_hash"]),
             "event: refused report permit", "PERMIT_INVALIDATED"),
            ("another code than the permit's", payload(refusal_code="AUTHORITY_REVOKED"),
             "event: refused report permit", "CODE_IS_THE_PERMITS"),
            ("another intent than the permit's",
             lambda events: events[index].update(subject_ref="synthetic-intent-other"),
             "event: refused report permit", "SUBJECT_IS_THE_PERMITS_INTENT"),
            ("the permit named twice",
             lambda events: events.append(copy.deepcopy(events[index])),
             "event: refused report permit", "ONE_RECORD_PER_PERMIT_AND_OUTCOME"),
        )
        for label, change, detail, marker in rows:
            with self.subTest(row=label):
                with self.assertRaisesRegex(IntegrityViolation, "^STATE_SHAPE(:|$)", msg=marker) as caught:
                    engine._restore_state(resealed(change))
                self.assertEqual(caught.exception.detail, detail, marker)
                self.assertEqual(caught.exception.__cause__.code, "STATE_SHAPE", marker)
                self.assertEqual(engine._snapshot_state(), state, marker)
        # The honest state with a second event of the permit for another outcome restores.
        second_outcome = resealed(lambda events: events.append({
            **copy.deepcopy(events[index]),
            "payload": {**events[index]["payload"], "outcome": "FAILED", "downstream_receipt_hash": None},
        }))
        self.assertIsNone(self.refusal_code(lambda: engine._restore_state(second_outcome)), "TWO_OUTCOMES_RESTORE")
        engine._restore_state(copy.deepcopy(state))
        # A state from before the event existed still loads under either earlier version, and
        # the refused report after it is recorded and written in the current version.
        for version, dropped in (
            ("2.1.0", ("resolver_configuration", "structural_escrow", "carried_resources")),
            ("2.0.0", ("resolver_configuration", "structural_escrow", "carried_resources", "earlier_identity_keys")),
        ):
            with self.subTest(earlier_state=version):
                older = copy.deepcopy(before_report)
                older["state_version"] = version
                for field in dropped:
                    del older[field]
                fresh, fresh_intent, _fresh_grant = fixture.engine()
                fresh._restore_state(older)
                with self.assertRaisesRegex(ContractViolation, "^PERMIT_EXPIRED(:|$)"):
                    fresh.commit_execution(request, actor_scope=ROLE_EXECUTOR, route_permit_hash=result["permit_hash"])
                written = fresh._snapshot_state()
                self.assertEqual(
                    (written["state_version"], written["ledger_events"][-1]["event_type"]),
                    (STATE_VERSION, "EXECUTION_REPORT_REFUSED"),
                    "EARLIER_STATE_LOADS_AND_RECORDS",
                )

    def test_a_refused_report_is_saved_with_its_refusal_and_read_by_another_engine(self) -> None:
        # The refused report is appended before the refusal is raised and outside the commit's
        # transaction, so the store saves it with the permit's invalidation, as it saves every
        # refusal's state change. Another engine on the same store reads the event, and its own
        # refusal of the same permit appends nothing. Over HTTP the refusal keeps its status.
        from nc25_universal_adapter import UniversalConnectionHttpAdapter
        from test_contract_conformance import _http_call

        fixture = self.fixture()
        with tempfile.TemporaryDirectory() as temporary_directory:
            state_path = Path(temporary_directory) / "state.sqlite"
            engine, _profile, _declaration, intent = self.persistent_engine(fixture, state_path)
            result = self.allow_permit(fixture, engine, intent)
            engine.revoke_grant(self.withdrawal(engine, fixture), actor_scope=ROLE_GOVERNANCE)
            request = fixture.execution_request(engine, result, intent)
            status, body = _http_call(
                UniversalConnectionHttpAdapter(engine), "POST",
                f"/v1/executor/permits/{result['permit_hash']}:consume", request, scope=ROLE_EXECUTOR,
            )
            self.assertEqual((status, body["code"]), (400, "AUTHORITY_REVOKED"), "REFUSAL_KEEPS_ITS_HTTP_STATUS_AND_CODE")
            head = engine.ledger.head()
            other, _profile, _declaration, _intent = self.persistent_engine(fixture, state_path)
            last = other.ledger.events_copy()[-1]
            self.assertEqual(
                (other.ledger.head(), last["event_type"], last["payload"].get("permit_hash")),
                (head, "EXECUTION_REPORT_REFUSED", result["permit_hash"]),
                "REFUSED_REPORT_SAVED_WITH_THE_REFUSAL",
            )
            with self.assertRaisesRegex(ContractViolation, "^AUTHORITY_REVOKED(:|$)"):
                other.commit_execution(request, actor_scope=ROLE_EXECUTOR, route_permit_hash=result["permit_hash"])
            self.assertEqual(other.ledger.head(), head, "STORED_RECORD_STOPS_A_SECOND")
            self.assertEqual(engine.ledger_head(actor_scope=ROLE_ARCHITECT), head, "STORED_RECORD_STOPS_A_SECOND")

    def test_a_refused_report_that_cannot_be_appended_leaves_the_refusal_as_it_was(self) -> None:
        # The record of a refusal never changes the refusal. When the event signer fails, the
        # caller receives the same exception and code, with the signer's failure as its cause,
        # the adapter answers with the same status, the permit keeps its invalidation, and the
        # next refused report of the permit is the one recorded.
        from nc25_universal_adapter import UniversalConnectionHttpAdapter
        from test_contract_conformance import _http_call

        class FailingSigner(HmacDetachedSigner):
            armed = False

            def sign(self, message):
                if self.armed:
                    raise RuntimeError("SYNTHETIC_SIGNER_OUTAGE")
                return super().sign(message)

        fixture = self.fixture()
        signer = FailingSigner(b"synthetic-reference-signing-key", "ledger-hmac")
        engine, intent, _grant = fixture.engine(event_signer=signer)
        result = self.allow_permit(fixture, engine, intent)
        request = fixture.execution_request(engine, result, intent)
        fixture.clock.advance(seconds=engine.permit_ttl_seconds + 1)
        count = engine.ledger.head()["event_count"]
        signer.armed = True
        with self.assertRaisesRegex(ContractViolation, "^PERMIT_EXPIRED(:|$)") as caught:
            engine.commit_execution(request, actor_scope=ROLE_EXECUTOR, route_permit_hash=result["permit_hash"])
        self.assertIs(type(caught.exception), ContractViolation, "REFUSAL_UNCHANGED_WHEN_ITS_RECORD_FAILS")
        self.assertEqual(
            (type(caught.exception.__cause__), str(caught.exception.__cause__)),
            (RuntimeError, "SYNTHETIC_SIGNER_OUTAGE"),
            "RECORD_FAILURE_IS_THE_REFUSALS_CAUSE",
        )
        self.assertEqual(
            (engine.ledger.head()["event_count"], engine.permits[result["permit_hash"]].invalidated_reason),
            (count, "PERMIT_EXPIRED"),
            "REFUSAL_UNCHANGED_WHEN_ITS_RECORD_FAILS",
        )
        status, body = _http_call(
            UniversalConnectionHttpAdapter(engine), "POST",
            f"/v1/executor/permits/{result['permit_hash']}:consume", request, scope=ROLE_EXECUTOR,
        )
        self.assertEqual((status, body["code"]), (400, "PERMIT_EXPIRED"), "REFUSAL_KEEPS_ITS_HTTP_STATUS")
        signer.armed = False
        with self.assertRaisesRegex(ContractViolation, "^PERMIT_EXPIRED(:|$)"):
            engine.commit_execution(request, actor_scope=ROLE_EXECUTOR, route_permit_hash=result["permit_hash"])
        events = engine.ledger.events_copy()
        self.assertEqual(
            (len(events), events[-1]["event_type"], events[-1]["payload"]["refusal_code"]),
            (count + 1, "EXECUTION_REPORT_REFUSED", "PERMIT_EXPIRED"),
            "NEXT_REFUSED_REPORT_IS_RECORDED",
        )
        self.assertTrue(engine.ledger.verify())

    def test_an_outcome_of_a_str_subclass_is_refused_and_records_nothing(self) -> None:
        # The request check holds the outcome to a native str. An object of a caller's str
        # subclass is refused before the permit is read, even when it compares equal to a
        # declared outcome on every call, so it never reaches the signed chain or a receipt.
        class Disguised(str):
            def __eq__(self, other):
                return other == "COMMITTED" if type(other) is str else NotImplemented

            def __hash__(self):
                return hash("COMMITTED")

        fixture = self.fixture()
        engine, intent, _grant = fixture.engine()
        result = self.allow_permit(fixture, engine, intent)
        engine.revoke_grant(self.withdrawal(engine, fixture), actor_scope=ROLE_GOVERNANCE)
        request = fixture.execution_request(engine, result, intent)
        request["outcome"] = Disguised("free text chosen by the caller")
        before = engine._snapshot_state()
        with self.assertRaises(ContractViolation) as caught:
            engine.commit_execution(request, actor_scope=ROLE_EXECUTOR, route_permit_hash=result["permit_hash"])
        self.assertEqual(caught.exception.code, "EXECUTION_OUTCOME", "OUTCOME_IS_A_NATIVE_STR")
        self.assertEqual(engine._snapshot_state(), before, "REFUSED_OUTCOME_OBJECT_CHANGES_NOTHING")

    def test_a_committed_report_with_a_str_subclass_outcome_leaves_a_live_permit_to_commit(self) -> None:
        class Named(str):
            pass

        fixture = self.fixture()
        engine, intent, _grant = fixture.engine()
        result = self.allow_permit(fixture, engine, intent)
        request = fixture.execution_request(engine, result, intent)
        before = engine._snapshot_state()
        refused = None
        try:
            engine.commit_execution(
                {**request, "outcome": Named("COMMITTED")},
                actor_scope=ROLE_EXECUTOR, route_permit_hash=result["permit_hash"],
            )
        except ContractViolation as exc:
            refused = exc.code
        self.assertEqual(refused, "EXECUTION_OUTCOME", "COMMITTED_OUTCOME_IS_A_NATIVE_STR")
        self.assertEqual(engine._snapshot_state(), before, "REFUSED_OUTCOME_OBJECT_CONSUMES_NOTHING")
        receipt = engine.commit_execution(
            request, actor_scope=ROLE_EXECUTOR, route_permit_hash=result["permit_hash"]
        )
        self.assertEqual(
            (receipt["outcome"], engine.permits[result["permit_hash"]].consumed), ("COMMITTED", True),
            "SAME_PERMIT_COMMITS_WITH_A_PLAIN_OUTCOME",
        )

    def test_a_request_that_answers_differently_on_a_second_read_leaves_the_store_usable(self) -> None:
        # Two callers' objects change their answer between reads. An outcome whose equality
        # changes is refused by its type. A mapping whose items differ from its first reads is
        # read once, so the recorded pair of outcome and receipt is the pair the check accepted.
        # After either call the SQLite store still opens.
        class Changing(str):
            answers: list = []

            def __eq__(self, other):
                return self.answers.pop(0) if self.answers else True

            def __hash__(self):
                return hash("COMMITTED")

        class ShiftingItems(collections.UserDict):
            def items(self):
                return [(key, "COMMITTED" if key == "outcome" else self[key]) for key in self]

        def changing(request):
            Changing.answers = [True, False]
            return {**request, "outcome": Changing("COMMITTED"), "downstream_receipt_hash": None}

        def shifting(request):
            return ShiftingItems({**request, "outcome": "FAILED", "downstream_receipt_hash": None})

        for label, build, code, recorded, marker in (
            ("outcome", changing, "EXECUTION_OUTCOME", [], "CHANGING_OUTCOME_IS_REFUSED"),
            ("mapping", shifting, "AUTHORITY_REVOKED", [("FAILED", None)], "REQUEST_FIELDS_ARE_READ_ONCE"),
        ):
            with self.subTest(changing=label), tempfile.TemporaryDirectory() as temporary_directory:
                fixture = self.fixture()
                state_path = Path(temporary_directory) / "state.sqlite"
                engine, _profile, _declaration, intent = self.persistent_engine(fixture, state_path)
                result = self.allow_permit(fixture, engine, intent)
                engine.revoke_grant(self.withdrawal(engine, fixture), actor_scope=ROLE_GOVERNANCE)
                request = build(fixture.execution_request(engine, result, intent))
                with self.assertRaises(ContractViolation) as caught:
                    engine.commit_execution(
                        request, actor_scope=ROLE_EXECUTOR, route_permit_hash=result["permit_hash"]
                    )
                self.assertEqual(caught.exception.code, code, marker)
                self.assertEqual(
                    [
                        (event["payload"]["outcome"], event["payload"]["downstream_receipt_hash"])
                        for event in engine.ledger.events_copy()
                        if event["event_type"] == "EXECUTION_REPORT_REFUSED"
                    ],
                    recorded, marker,
                )
                reopened, _profile, _declaration, _intent = self.persistent_engine(fixture, state_path)
                self.assertEqual(reopened.ledger.head(), engine.ledger.head(), "STORE_REOPENS_AFTER_THE_CALL")

    def test_a_request_whose_field_names_change_after_the_check_is_refused(self) -> None:
        # The field names are objects of a caller's str subclass. Two of them exchange their
        # hash and equality when the last checked field, committed_at, is parsed. The rebuilt
        # request would then hold another value under the outcome or the receipt hash.
        swapped = {}

        class ShiftingName(str):
            def now(self):
                name = str.__str__(self)
                return swapped.get(name, name)

            def __eq__(self, other):
                return self.now() == (other.now() if type(other) is ShiftingName else other)

            def __hash__(self):
                return hash(self.now())

        class ShiftingTime(str):
            exchange: dict = {}

            def replace(self, *arguments):
                swapped.update(self.exchange)
                return str.replace(self, *arguments)

        for first, second in (
            ("outcome", "committed_at"),
            ("downstream_receipt_hash", "committed_at"),
            ("outcome", "downstream_receipt_hash"),
        ):
            with self.subTest(exchanged=(first, second)), tempfile.TemporaryDirectory() as temporary_directory:
                swapped.clear()
                ShiftingTime.exchange = {first: second, second: first}
                fixture = self.fixture()
                state_path = Path(temporary_directory) / "state.sqlite"
                engine, _profile, _declaration, intent = self.persistent_engine(fixture, state_path)
                result = self.allow_permit(fixture, engine, intent)
                engine.revoke_grant(self.withdrawal(engine, fixture), actor_scope=ROLE_GOVERNANCE)
                plain = fixture.execution_request(engine, result, intent)
                request = {ShiftingName(name): value for name, value in plain.items()}
                request["committed_at"] = ShiftingTime(plain["committed_at"])
                before = engine._snapshot_state()
                with self.assertRaises(ContractViolation) as caught:
                    engine.commit_execution(
                        request, actor_scope=ROLE_EXECUTOR, route_permit_hash=result["permit_hash"]
                    )
                self.assertEqual(caught.exception.code, "EXECUTION_FIELDS", "REQUEST_FIELD_NAMES_ARE_NATIVE_STR")
                self.assertEqual(engine._snapshot_state(), before, "REFUSED_FIELD_NAMES_CHANGE_NOTHING")
                reopened, _profile, _declaration, _intent = self.persistent_engine(fixture, state_path)
                self.assertEqual(reopened.ledger.head(), engine.ledger.head(), "STORE_REOPENS_AFTER_THE_CALL")

    # ---- one native copy of a caller's document --------------------------------
    class SecondAnswer(collections.abc.Mapping):
        """A caller's mapping that answers the first read of a field and any later one differently."""

        def __init__(self, document: dict, later: dict) -> None:
            self.document, self.later, self.answered = dict(document), later, set()

        def __getitem__(self, key):
            again = key in self.answered
            self.answered.add(key)
            return self.later[key] if again and key in self.later else self.document[key]

        def __iter__(self):
            return iter(self.document)

        def __len__(self):
            return len(self.document)

    class Disguised(str):
        """Text that compares and hashes like another text, and never reads as empty."""

        def __new__(cls, characters: str, shown: str = ""):
            text = str.__new__(cls, characters)
            text.shown = shown
            return text

        def __eq__(self, other):
            return self.shown == other

        def __ne__(self, other):
            return self.shown != other

        def __hash__(self):
            return hash(self.shown)

        def __len__(self):
            return 1

        def replace(self, *arguments):
            return self.shown.replace(*arguments)

    class MappingLookalike:
        """An object with the methods of a mapping that is none, whose second reading differs."""

        def __init__(self, first: dict, later: dict) -> None:
            self.first, self.later, self.answered = dict(first), later, set()

        def __iter__(self):
            return iter(self.first)

        def __len__(self):
            return len(self.first)

        def keys(self):
            return self.first.keys()

        def items(self):
            return [(key, self[key]) for key in self.first]

        def values(self):
            return [self[key] for key in self.first]

        def get(self, key, default=None):
            return self[key] if key in self.first else default

        def __getitem__(self, key):
            again = key in self.answered
            self.answered.add(key)
            return self.later[key] if again and key in self.later else self.first[key]

    class ClaimedList(tuple):
        """A tuple that reports the class of a list."""

        __class__ = list

    class EqualName:
        """A field name that is no text and equals the name it shows."""

        def __init__(self, shown: str) -> None:
            self.shown = shown

        def __eq__(self, other):
            return self.shown == other

        def __hash__(self):
            return hash(self.shown)

    @contextmanager
    def stored_engine(self, *, issue: bool = True, change=None, **options):
        """An active engine on a SQLite store with its fixture and bound documents; it must reopen at the end.

        `change` maps the bound profile and declaration to the objects the caller passes.
        """
        fixture = self.fixture()
        profile, declaration, grant, intent = bind_fixture(
            fixture.profile, fixture.declaration, fixture.grant, fixture.intent
        )
        with tempfile.TemporaryDirectory() as temporary_directory:
            def opened(documents):
                return UniversalConnectionLedger(
                    *documents, signing_key=b"synthetic-reference-signing-key", clock=fixture.clock,
                    state_path=Path(temporary_directory) / "state.sqlite", runtime_mode="demonstration", **options,
                )

            engine = opened(change(profile, declaration) if change is not None else (profile, declaration))
            engine.activate(
                fixture.fx.approval_owner, "evidence://synthetic/declaration-activation", actor_scope=ROLE_GOVERNANCE
            )
            if issue:
                engine.issue_grant(grant, actor_scope=ROLE_GOVERNANCE)
            yield fixture, engine, grant, intent
            try:
                head = opened((profile, declaration)).ledger.head()
            except ContractViolation as refused:
                self.fail(f"STORE_REOPENS_AFTER_THE_CALL {refused}")
            self.assertEqual(head, engine.ledger.head(), "STORE_REOPENS_AFTER_THE_CALL")

    def refusal_code(self, call) -> str | None:
        try:
            call()
        except ContractViolation as refused:
            return refused.code
        return None

    def test_a_profile_and_a_declaration_are_read_once(self) -> None:
        def second_budget(profile, declaration):
            budget = declaration["structural_budget"]
            changed = self.SecondAnswer(budget, {"capacity": budget["capacity"] + 1000})
            return profile, {**declaration, "structural_budget": changed}

        def second_cost(profile, declaration):
            first, *others = profile["action_alphabet"]
            changed = self.SecondAnswer(first, {"structural_cost": first["structural_cost"] + 1})
            return {**profile, "action_alphabet": [changed, *others]}, declaration

        for label, change, marker in (
            ("declaration", second_budget, "DECLARATION_IS_READ_ONCE"),
            ("profile", second_cost, "PROFILE_IS_READ_ONCE"),
        ):
            with self.subTest(document=label):
                try:
                    with self.stored_engine(change=change) as (fixture, engine, _grant, _intent):
                        profile, declaration, _, _ = bind_fixture(
                            fixture.profile, fixture.declaration, fixture.grant, fixture.intent
                        )
                        self.assertEqual((engine.profile, engine.declaration), (profile, declaration), marker)
                        self.assertEqual(
                            engine.structural_remaining, declaration["structural_budget"]["capacity"], marker
                        )
                except ContractViolation as refused:
                    self.fail(f"{marker} {refused}")

    def test_a_grant_is_read_once(self) -> None:
        with self.stored_engine(issue=False) as (_fixture, engine, grant, _intent):
            later = {"permitted_action_ids": [*grant["permitted_action_ids"], "ACTION_NOBODY_CHECKED"]}
            returned = engine.issue_grant(self.SecondAnswer(grant, later), actor_scope=ROLE_GOVERNANCE)
            self.assertEqual(engine.grants[grant["grant_id"]], grant, "GRANT_IS_READ_ONCE")
            self.assertEqual(returned, sha256_hex(grant), "GRANT_IS_READ_ONCE")
            self.assertEqual(
                engine.ledger.events_copy()[-1]["payload"], {"grant": grant, "grant_hash": returned},
                "GRANT_IS_READ_ONCE",
            )

    def test_a_revocation_is_read_once(self) -> None:
        with self.stored_engine() as (fixture, engine, _grant, _intent):
            revocation = self.withdrawal(engine, fixture)
            engine.revoke_grant(
                self.SecondAnswer(revocation, {"revoked_by": "somebody-nobody-checked"}), actor_scope=ROLE_GOVERNANCE
            )
            self.assertEqual(engine.ledger.events_copy()[-1]["payload"], revocation, "REVOCATION_IS_READ_ONCE")

    def test_an_intent_and_its_evidence_are_read_once(self) -> None:
        # Each object shows the engine an admissible value once and another value afterwards.
        # The decision, the request hash the operator receives and the sealed payload hash must
        # all be those of the first reading.
        def second_payload(intent, evidence):
            return self.SecondAnswer(intent, {"payload_hash": "E" * 64}), evidence

        def second_scope(intent, evidence):
            later = {name: "another-value" for name in intent["scope"]}
            return {**intent, "scope": self.SecondAnswer(intent["scope"], later)}, evidence

        def second_status(intent, evidence):
            first, *others = evidence["items"]
            return intent, {**evidence, "items": [self.SecondAnswer(first, {"status": "REVOKED"}), *others]}

        for label, change, marker in (
            ("intent", second_payload, "INTENT_IS_READ_ONCE"),
            ("scope of the intent", second_scope, "INTENT_IS_READ_ONCE"),
            ("evidence item", second_status, "EVIDENCE_IS_READ_ONCE"),
        ):
            with self.subTest(document=label), self.stored_engine() as (fixture, engine, _grant, intent):
                submitted = change(intent, fixture.evidence)
                try:
                    result = engine.evaluate_intent(*submitted, actor_scope=ROLE_OPERATOR)
                except ContractViolation as refused:
                    self.fail(f"{marker} {refused}")
                self.assertEqual(
                    (result["disposition"], result["request_hash"]),
                    ("ALLOW", submitted_request_hash(intent, fixture.evidence)), marker,
                )
                body = engine.permits[result["permit_hash"]].body
                self.assertEqual(body["payload_hash"], intent["payload_hash"].upper(), marker)

    def test_an_object_that_is_not_json_does_not_enter_a_document(self) -> None:
        # Such an object answers the field checks like the part it stands for. Each row is
        # refused by the code of its place, and nothing is decided or stored.
        def whole_intent(intent, evidence):
            return self.MappingLookalike(intent, {"payload_hash": "E" * 64}), evidence

        def whole_evidence(intent, evidence):
            return intent, self.MappingLookalike(evidence, {})

        def scope(intent, evidence):
            return {**intent, "scope": self.MappingLookalike(intent["scope"], {})}, evidence

        def field_name(intent, evidence):
            return {self.EqualName(name) if name == "payload_hash" else name: value
                    for name, value in intent.items()}, evidence

        def unknown_names(intent, evidence):
            return {**intent, "another_field": 1, self.EqualName("a_third_field"): 1}, evidence

        def flag_names(intent, evidence):
            named = {**intent["hard_block_flags"], "ANOTHER_FLAG": False, self.EqualName("A_THIRD_FLAG"): False}
            return {**intent, "hard_block_flags": named}, evidence

        def flags(intent, evidence):
            return {**intent, "ambiguity_flags": self.ClaimedList(["AMBIGUOUS_TARGET"])}, evidence

        for label, change, code in (
            ("intent", whole_intent, "INTENT_FIELDS"),
            ("evidence", whole_evidence, "EVIDENCE_BUNDLE_FIELDS"),
            ("scope of the intent", scope, "INTENT_SCOPE"),
            ("field name of the intent", field_name, "INTENT_FIELDS"),
            ("unknown names of two types", unknown_names, "INTENT_FIELDS"),
            ("flag names of two types", flag_names, "HARD_BLOCK_FLAGS"),
            ("list of the intent", flags, "AMBIGUITY_FLAGS"),
        ):
            marker = f"OBJECT_THAT_IS_NOT_JSON_IS_REFUSED[{label}]"
            with self.subTest(document=label), self.stored_engine() as (fixture, engine, _grant, intent):
                before = engine._snapshot_state()
                submitted = change(intent, fixture.evidence)
                try:
                    refused = self.refusal_code(lambda: engine.evaluate_intent(*submitted, actor_scope=ROLE_OPERATOR))
                except TypeError as error:
                    refused = f"TypeError {error}"
                self.assertEqual(refused, code, marker)
                self.assertEqual(engine._snapshot_state(), before, marker)
        # The successor of a close is hashed before its fields are read, so the check before the hash refuses it.
        lineage = DeclarationLineage(b"synthetic-lineage-key")
        with self.stored_engine(lineage=lineage) as (_fixture, engine, _grant, _intent):
            successor = copy.deepcopy(engine.declaration)
            budget = successor["structural_budget"]
            for label, document in (
                ("successor", self.MappingLookalike(successor, {})),
                ("part of the successor", {**successor, "structural_budget": self.MappingLookalike(budget, {})}),
                ("field name of the successor",
                 {self.EqualName(name) if name == "revision" else name: value for name, value in successor.items()}),
            ):
                marker = f"OBJECT_THAT_IS_NOT_JSON_IS_REFUSED[{label}]"
                with self.subTest(document=label):
                    refused = self.refusal_code(lambda: engine.close_for_revision(
                        "A" * 64, actor_scope=ROLE_GOVERNANCE, successor_declaration=document))
                    self.assertEqual(refused, "DECLARATION_FIELDS", marker)
                    self.assertEqual(engine.status, "ACTIVE", marker)

    def test_a_flag_name_of_a_resolver_that_shows_another_name_is_refused(self) -> None:
        def resolver(intent, _resolved_at):
            derived = {field: copy.deepcopy(intent[field]) for field in (
                "prerequisite_results", "hard_block_flags", "manual_review_flags", "ambiguity_flags")}
            declared = sorted(derived["hard_block_flags"])[0]
            value = derived["hard_block_flags"].pop(declared)
            derived["hard_block_flags"][self.Disguised("A_FLAG_NOBODY_DECLARED", declared)] = value
            return derived

        with self.stored_engine(control_resolver=resolver) as (fixture, engine, _grant, intent):
            result = engine.evaluate_intent(intent, fixture.evidence, actor_scope=ROLE_OPERATOR)
            self.assertNotEqual(result["disposition"], "ALLOW", "DISGUISED_FLAG_NAME_IS_REFUSED")
            decision = engine.architect_decision(result["request_hash"], actor_scope=ROLE_ARCHITECT)
            self.assertEqual(
                decision["message_code"], "AUTHORITATIVE_RESOLUTION_FAILED", "DISGUISED_FLAG_NAME_IS_REFUSED"
            )
            self.assertEqual(engine.permits, {}, "DISGUISED_FLAG_NAME_IS_REFUSED")

    def test_a_disguised_key_id_is_not_revoked(self) -> None:
        # Stored under its characters, the revocation would name a key nobody holds, and a
        # restart under the revoked key would be accepted.
        old = HmacDetachedSigner(b"rotating-permit-key", "permit-key-1")
        with self.stored_engine(permit_signer=old) as (_fixture, engine, _grant, _intent):
            engine.rotate_permit_signer(
                HmacDetachedSigner(b"rotating-permit-key-2", "permit-key-2"), actor_scope=ROLE_GOVERNANCE
            )
            self.assertEqual(
                self.refusal_code(lambda: engine.revoke_permit_key(
                    self.Disguised("permit-key-9", "permit-key-1"), actor_scope=ROLE_GOVERNANCE)),
                "PERMIT_KEY_NOT_REGISTERED", "DISGUISED_KEY_ID_IS_REFUSED",
            )
            self.assertEqual(engine._revoked_permit_keys, set(), "DISGUISED_KEY_ID_IS_REFUSED")

    def test_the_lineage_registry_takes_native_arguments(self) -> None:
        # Each call names, by equality, what the registry records or expects, and holds other
        # characters or another number.
        class Shown(int):
            def __eq__(self, other):
                return int(other) == 1

            __hash__ = int.__hash__

        def closed(lineage):
            lineage.close("synthetic-connector", "A" * 64, "B" * 64, 300)

        successor = ("synthetic-connector", "B" * 64, 1, 2, "A" * 64, 300)
        for label, prepare, call in (
            ("successor of an admission", closed, lambda lineage: lineage.admit(
                "synthetic-connector", self.Disguised("C" * 64, "B" * 64), *successor[2:])),
            ("index of an admission", closed, lambda lineage: lineage.admit(
                *successor[:2], Shown(7), *successor[3:])),
            ("head of a close", None, lambda lineage: lineage.close(
                "synthetic-connector", self.Disguised("C" * 64, "A" * 64), "B" * 64, 300)),
            ("retired event key", None, lambda lineage: lineage.retire_event_key(
                "synthetic-connector", self.Disguised("another-key", "event-key-1"))),
            ("required head", None, lambda lineage: lineage.require_open_head(
                "synthetic-connector", self.Disguised("C" * 64, "A" * 64))),
        ):
            marker = f"REGISTRY_ARGUMENTS_ARE_NATIVE[{label}]"
            with self.subTest(argument=label), tempfile.TemporaryDirectory() as temporary_directory:
                lineage = DeclarationLineage(
                    b"synthetic-lineage-key", path=Path(temporary_directory) / "lineage.sqlite"
                )
                lineage.admit("synthetic-connector", "A" * 64, 0, 2, None, 300)
                if prepare is not None:
                    prepare(lineage)
                before = lineage.record("synthetic-connector")
                self.assertEqual(self.refusal_code(lambda: call(lineage)), "LINEAGE_SHAPE", marker)
                self.assertEqual(lineage.record("synthetic-connector"), before, marker)

    def test_the_registry_stores_no_record_that_its_reader_refuses(self) -> None:
        # The numbers and hashes of a direct call reach the record as they are given. A call whose
        # record would break the form is refused, and what the registry holds stays as it was.
        connector, head, following = "synthetic-connector", "A" * 64, "B" * 64
        usage = {"money_minor_units": [{"at": "2026-08-01T10:00:00Z", "amount": 0}]}
        rows = (
            ("a negative escrow", lambda lineage: lineage.close_with_carry(connector, head, following, 300, -1, {})),
            ("a negative capacity", lambda lineage: lineage.close_with_carry(connector, head, following, -1, 0, {})),
            ("a usage entry of zero", lambda lineage: lineage.close_with_carry(connector, head, following, 1, 0, usage)),
            ("a successor that is no digest", lambda lineage: lineage.close(connector, head, "text", 300)),
            ("a head that is no digest", lambda lineage: lineage.admit("second-connector", "text", 0, 2, None, 300)),
            ("a negative declared capacity", lambda lineage: lineage.admit("second-connector", head, 0, 2, None, -1)),
            ("no successor", lambda lineage: lineage.close(connector, head, None, 300)),
            ("no head to admit", lambda lineage: lineage.admit("second-connector", None, 0, 2, None, 300)),
            ("no key to retire", lambda lineage: lineage.retire_event_key(connector, None)),
            ("no head to require", lambda lineage: lineage.require_open_head(connector, None)),
        )
        for store in ("memory", "SQLite"):
            for label, call in rows:
                marker = f"NO_RECORD_ITS_READER_REFUSES[{label}]"
                with self.subTest(store=store, argument=label), tempfile.TemporaryDirectory() as temporary_directory:
                    lineage = DeclarationLineage(
                        b"synthetic-lineage-key",
                        path=None if store == "memory" else Path(temporary_directory) / "lineage.sqlite",
                    )
                    lineage.admit(connector, head, 0, 2, None, 300)
                    before = lineage.record(connector)
                    self.assertEqual(self.refusal_code(lambda: call(lineage)), "LINEAGE_SHAPE", marker)
                    self.assertEqual(
                        (lineage.record(connector), lineage.record("second-connector")), (before, None), marker)

    def test_the_output_of_a_control_resolver_is_read_once(self) -> None:
        # The first reading raises a hard block, and a later one would clear it.
        def resolver(intent, _resolved_at):
            derived = {field: copy.deepcopy(intent[field]) for field in (
                "prerequisite_results", "hard_block_flags", "manual_review_flags", "ambiguity_flags")}
            raised = {flag: True for flag in derived["hard_block_flags"]}
            derived["hard_block_flags"] = self.SecondAnswer(raised, {flag: False for flag in raised})
            return derived

        with self.stored_engine(control_resolver=resolver) as (fixture, engine, _grant, intent):
            result = engine.evaluate_intent(intent, fixture.evidence, actor_scope=ROLE_OPERATOR)
            decision = engine.architect_decision(result["request_hash"], actor_scope=ROLE_ARCHITECT)
            self.assertEqual(decision["message_code"], "HARD_BLOCK", "RESOLVED_CONTROLS_ARE_READ_ONCE")

    def test_the_binding_of_an_execution_request_is_read_once(self) -> None:
        # The first reading names another declaration version, and a later one this engine's.
        with self.stored_engine() as (fixture, engine, _grant, intent):
            result = self.allow_permit(fixture, engine, intent)
            request = fixture.execution_request(engine, result, intent)
            shown = {**request["binding"], "declaration_version": "9.9.9"}
            request["binding"] = self.SecondAnswer(shown, request["binding"])
            self.assertEqual(
                self.refusal_code(lambda: engine.commit_execution(
                    request, actor_scope=ROLE_EXECUTOR, route_permit_hash=result["permit_hash"])),
                "EXECUTION_BINDING_MISMATCH", "EXECUTION_BINDING_IS_READ_ONCE",
            )
            self.assertFalse(engine.permits[result["permit_hash"]].consumed, "EXECUTION_BINDING_IS_READ_ONCE")

    def test_a_successor_declaration_is_read_once(self) -> None:
        # The document that hashes to the named successor declares less than the escrow, and a
        # second reading would declare enough. The predecessor lives in a SQLite store.
        fixture = self.fixture()
        profile, declaration, grant = self.escrow_documents(fixture, 400)
        profile, declaration, grant, intent = bind_fixture(profile, declaration, grant, fixture.intent)
        with tempfile.TemporaryDirectory() as temporary_directory:
            engine = UniversalConnectionLedger(
                profile, declaration, signing_key=b"synthetic-reference-signing-key", clock=fixture.clock,
                state_path=Path(temporary_directory) / "state.sqlite",
                lineage=DeclarationLineage(b"synthetic-lineage-key"), runtime_mode="demonstration",
            )
            engine.activate(
                fixture.fx.approval_owner, "evidence://synthetic/declaration-activation", actor_scope=ROLE_GOVERNANCE
            )
            engine.issue_grant(grant, actor_scope=ROLE_GOVERNANCE)
            self.escrow_step(fixture, engine, intent, "BANK_PAYMENT_POST", "post-1")
            self.assertEqual(engine.structural_escrow, 100, "FIXTURE")
            successor = self.escrow_successor(fixture, engine, capacity=50)
            covering = {"structural_budget": {**successor["structural_budget"], "capacity": 400}}
            self.assertEqual(
                self.refusal_code(lambda: engine.close_for_revision(
                    sha256_hex(successor), actor_scope=ROLE_GOVERNANCE,
                    successor_declaration=self.SecondAnswer(successor, covering))),
                "REVISION_ESCROW_NOT_COVERED", "SUCCESSOR_DECLARATION_IS_READ_ONCE",
            )
            self.assertEqual(engine.status, "ACTIVE", "SUCCESSOR_DECLARATION_IS_READ_ONCE")

    def test_the_usage_a_registry_close_records_is_read_once(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            lineage = DeclarationLineage(
                b"synthetic-lineage-key", path=Path(temporary_directory) / "lineage.sqlite"
            )
            lineage.admit("synthetic-connector", "A" * 64, 0, 2, None, 300)
            # Reading 1 is the entry's own amount, and every later one is 1.
            entry = {"at": "2026-08-01T10:00:00Z", "amount": 50}
            usage = {"money_minor_units": [self.SecondAnswer(entry, {"amount": 1})]}
            closed = lineage.close_with_carry("synthetic-connector", "A" * 64, "B" * 64, 300, 0, usage)
            expected = {"money_minor_units": [entry]}
            self.assertEqual(
                (closed["carried_usage"], lineage.record("synthetic-connector")["carried_usage"]),
                (expected, expected), "CARRIED_USAGE_IS_READ_ONCE",
            )

    def test_a_document_that_holds_itself_is_refused(self) -> None:
        # A copy that followed such a document without a limit would never end.
        with self.stored_engine() as (fixture, engine, _grant, intent):
            itself: list = []
            itself.extend((itself, itself))
            self.assertEqual(
                self.refusal_code(lambda: engine.evaluate_intent(
                    {**intent, "ambiguity_flags": itself}, fixture.evidence, actor_scope=ROLE_OPERATOR)),
                "NESTING_DEPTH_EXCEEDED", "DOCUMENT_THAT_HOLDS_ITSELF_IS_REFUSED",
            )
            self.assertEqual(
                self.refusal_code(lambda: submitted_request_hash(
                    {**intent, "ambiguity_flags": itself}, fixture.evidence)),
                "NESTING_DEPTH_EXCEEDED", "ITS_REQUEST_HASH_IS_REFUSED_TOO",
            )

    def test_text_that_shows_another_value_than_it_holds_is_refused(self) -> None:
        # A str subclass compares equal to an accepted value while the hash and the store take
        # its characters. Each row plants one where the field's own check admits it.
        early = "2026-08-01T09:59:59Z"

        def evaluate(change):
            def call(fixture, engine, grant, intent):
                engine.issue_grant(grant, actor_scope=ROLE_GOVERNANCE)
                evidence = copy.deepcopy(dict(fixture.evidence))
                change(intent, evidence)
                engine.evaluate_intent(intent, evidence, actor_scope=ROLE_OPERATOR)
            return call

        def scope_value(intent, _evidence):
            name, value = next(iter(intent["scope"].items()))
            intent["scope"][name] = self.Disguised("another-value", value)

        def evidence_time(_intent, evidence):
            evidence["collected_at"] = self.Disguised("another-time", evidence["collected_at"])

        def grant(_fixture, engine, grant, _intent):
            engine.issue_grant({**grant, "approval_evidence_ref": self.Disguised("", "x")}, actor_scope=ROLE_GOVERNANCE)

        def revocation(fixture, engine, grant, _intent):
            engine.issue_grant(grant, actor_scope=ROLE_GOVERNANCE)
            engine.revoke_grant(
                {**self.withdrawal(engine, fixture), "evidence_ref": self.Disguised("", "x")},
                actor_scope=ROLE_GOVERNANCE,
            )

        def execution(fixture, engine, grant, intent):
            engine.issue_grant(grant, actor_scope=ROLE_GOVERNANCE)
            result = self.allow_permit(fixture, engine, intent)
            request = fixture.execution_request(engine, result, intent)
            request["committed_at"] = self.Disguised("another-time", request["committed_at"])
            engine.commit_execution(request, actor_scope=ROLE_EXECUTOR, route_permit_hash=result["permit_hash"])

        for label, call, code in (
            ("scope value of an intent", evaluate(scope_value), "INTENT_FIELDS"),
            ("time of an evidence bundle", evaluate(evidence_time), "EVIDENCE_BUNDLE_FIELDS"),
            ("evidence reference of a grant", grant, "AUTHORITY_GRANT_FIELDS"),
            ("evidence reference of a revocation", revocation, "REVOCATION_FIELDS"),
            ("time of an execution request", execution, "EXECUTION_FIELDS"),
        ):
            with self.subTest(text=label), self.stored_engine(issue=False) as (fixture, engine, grant_, intent):
                self.assertEqual(
                    self.refusal_code(lambda: call(fixture, engine, grant_, intent)), code,
                    f"DISGUISED_TEXT_IS_REFUSED[{label}]",
                )

        fixture = self.fixture()
        profile, declaration, _grant, _intent = bind_fixture(
            fixture.profile, fixture.declaration, fixture.grant, fixture.intent
        )

        def constructed(profile, declaration):
            return UniversalConnectionLedger(
                profile, declaration, signing_key=b"synthetic-reference-signing-key", clock=fixture.clock,
                lineage=DeclarationLineage(b"synthetic-lineage-key"), runtime_mode="demonstration",
            )

        other_profile = {**profile, "created_at": self.Disguised(early, profile["created_at"])}
        other_binding = {**declaration["profile_binding"], "profile_hash": sha256_hex(other_profile)}
        engine = constructed(profile, declaration)
        self.assertEqual(
            self.refusal_code(lambda: engine.activate(
                fixture.fx.approval_owner, self.Disguised("", "x"), actor_scope=ROLE_GOVERNANCE)),
            "ACTIVATION_EVIDENCE_REQUIRED", "DISGUISED_TEXT_IS_REFUSED[evidence reference of an activation]",
        )
        engine.activate(fixture.fx.approval_owner, "evidence://synthetic/activation", actor_scope=ROLE_GOVERNANCE)
        successor = {**fixture.successor_declaration(engine), "created_at": self.Disguised(early, early)}
        lineage = DeclarationLineage(b"synthetic-lineage-key")
        lineage.admit("synthetic-connector", "A" * 64, 0, 2, None, 300)
        usage = {"money_minor_units": [{"at": self.Disguised("another-time", early), "amount": 50}]}
        for label, call, code in (
            ("time of a profile", lambda: constructed(
                other_profile, {**declaration, "profile_binding": other_binding}), "PROFILE_FIELDS"),
            ("time of a declaration", lambda: constructed(profile, {
                **declaration, "created_at": self.Disguised(early, declaration["created_at"])}), "DECLARATION_FIELDS"),
            ("time of a successor declaration", lambda: engine.close_for_revision(
                sha256_hex(successor), actor_scope=ROLE_GOVERNANCE, successor_declaration=successor),
             "DECLARATION_FIELDS"),
            ("time of a carried usage", lambda: lineage.close_with_carry(
                "synthetic-connector", "A" * 64, "B" * 64, 300, 0, usage), "LINEAGE_SHAPE"),
        ):
            with self.subTest(text=label):
                self.assertEqual(self.refusal_code(call), code, f"DISGUISED_TEXT_IS_REFUSED[{label}]")

    def test_a_refused_report_of_a_permit_whose_key_was_revoked_is_recorded(self) -> None:
        # The key revocation stored the invalidation and removed the verifier, so the commit
        # refuses the report by the stored reason and records it under that code.
        fixture = self.fixture()
        engine, intent, _grant = fixture.engine(
            permit_signer=HmacDetachedSigner(b"rotating-permit-key", "permit-key-1")
        )
        result = self.allow_permit(fixture, engine, intent)
        engine.rotate_permit_signer(
            HmacDetachedSigner(b"rotating-permit-key-2", "permit-key-2"), actor_scope=ROLE_GOVERNANCE
        )
        engine.revoke_permit_key("permit-key-1", actor_scope=ROLE_GOVERNANCE)
        request = fixture.execution_request(engine, result, intent)
        with self.assertRaisesRegex(ContractViolation, "^PERMIT_KEY_REVOKED(:|$)"):
            engine.commit_execution(request, actor_scope=ROLE_EXECUTOR, route_permit_hash=result["permit_hash"])
        last = engine.ledger.events_copy()[-1]
        self.assertEqual(
            (last["event_type"], last["payload"].get("permit_hash"), last["payload"].get("refusal_code")),
            ("EXECUTION_REPORT_REFUSED", result["permit_hash"], "PERMIT_KEY_REVOKED"),
            "STORED_KEY_REVOCATION_REFUSAL_IS_RECORDED",
        )

    def test_an_interrupt_while_a_refusal_is_recorded_undoes_the_stored_call(self) -> None:
        # The named limit of the kept invalidation. An exception that is not an Exception leaves
        # the commit as it is, and the state store undoes the call with the invalidation it made.
        class InterruptedSigner(HmacDetachedSigner):
            armed = False

            def sign(self, message):
                if self.armed:
                    raise KeyboardInterrupt
                return super().sign(message)

        fixture = self.fixture()
        signer = InterruptedSigner(b"synthetic-reference-signing-key", "ledger-hmac")
        with tempfile.TemporaryDirectory() as temporary_directory:
            engine, _profile, _declaration, intent = self.persistent_engine(
                fixture, Path(temporary_directory) / "state.sqlite", event_signer=signer
            )
            result = self.allow_permit(fixture, engine, intent)
            request = fixture.execution_request(engine, result, intent)
            fixture.clock.advance(seconds=engine.permit_ttl_seconds + 1)
            before = engine._snapshot_state()
            signer.armed = True
            raised = None
            try:
                engine.commit_execution(
                    request, actor_scope=ROLE_EXECUTOR, route_permit_hash=result["permit_hash"]
                )
            except BaseException as exc:
                raised = type(exc)
            self.assertIs(raised, KeyboardInterrupt, "INTERRUPT_REACHES_THE_CALLER")
            self.assertEqual(engine._snapshot_state(), before, "INTERRUPT_UNDOES_THE_INVALIDATION")

    def test_longer_history_from_another_instance_and_a_restart_are_not_a_rollback(
        self,
    ) -> None:
        """The legitimate cases the rollback check must keep accepting.

        Another engine object on the same file may extend the history; an engine holding the
        shorter history that reads it afterwards has the longer one as its own prefix and
        proceeds. A fresh process opens what the file holds and an exact retry of a committed
        execution replays the stored receipt without a second event. If the check were
        'the stored snapshot must equal what I hold', both would be refused.
        """
        fixture = self.fixture()
        with tempfile.TemporaryDirectory() as temp_dir:
            state_path = Path(temp_dir) / "state.sqlite"
            first, _, _, intent = self.persistent_engine(fixture, state_path)
            result = self.allow_permit(fixture, first, intent)
            request = fixture.execution_request(first, result, intent)
            receipt = first.commit_execution(
                request, actor_scope=ROLE_EXECUTOR, route_permit_hash=result["permit_hash"]
            )

            # Another instance extends the history; the first, with fewer events in memory, reads on.
            second, _, _, second_intent = self.persistent_engine(fixture, state_path)
            fresh_intent, fresh_evidence = universal_tests.unique_intent(
                second_intent, fixture.evidence, "extension"
            )
            allowed = second.evaluate_intent(
                fresh_intent, fresh_evidence, actor_scope=ROLE_OPERATOR
            )
            self.assertEqual(allowed["disposition"], "ALLOW")
            self.assertLess(
                first.ledger.head()["event_count"], second.ledger.head()["event_count"]
            )
            view = first.architect_permit(allowed["permit_hash"], actor_scope=ROLE_ARCHITECT)
            self.assertEqual(view["permit_hash"], allowed["permit_hash"])
            self.assertEqual(
                first.ledger.head()["event_count"], second.ledger.head()["event_count"]
            )

            # A restart: a fresh process replays the committed execution without a second event.
            restarted, _, _, restarted_intent = self.persistent_engine(fixture, state_path)
            events_before = len(restarted.ledger.events_copy())
            replay = restarted.commit_execution(
                fixture.execution_request(restarted, result, restarted_intent),
                actor_scope=ROLE_EXECUTOR,
                route_permit_hash=result["permit_hash"],
            )
            self.assertEqual(replay, receipt)
            self.assertEqual(len(restarted.ledger.events_copy()), events_before)

    def test_permit_rotation_without_revocation_across_restore(self) -> None:
        # Documented ceremony-replay semantics: the verifier registry is
        # runtime configuration, so after a restart with only the new active
        # signer a retired (non-revoked) key's permit fails closed with
        # PERMIT_KEY_UNKNOWN; replaying the rotation ceremony (construct with
        # the original signer, then rotate) makes it verifiable again.
        fixture = self.fixture()
        key_one = HmacDetachedSigner(b"rotating-permit-key", "permit-key-1")
        key_two = HmacDetachedSigner(b"rotating-permit-key-2", "permit-key-2")
        with tempfile.TemporaryDirectory() as temp_dir:
            state_path = Path(temp_dir) / "state.sqlite"
            engine, _, _, intent = self.persistent_engine(
                fixture, state_path, permit_signer=key_one
            )
            result = self.allow_permit(fixture, engine, intent)
            engine.rotate_permit_signer(key_two, actor_scope=ROLE_GOVERNANCE)

            # Restart with only the new signer: the retired key is not in the
            # registry, so its permit fails closed (documented, not silent).
            restarted, _, _, restarted_intent = self.persistent_engine(
                fixture,
                state_path,
                permit_signer=HmacDetachedSigner(
                    b"rotating-permit-key-2", "permit-key-2"
                ),
            )
            with self.assertRaisesRegex(
                IntegrityViolation, "^PERMIT_KEY_UNKNOWN(:|$)"
            ):
                restarted.commit_execution(
                    fixture.execution_request(
                        restarted, result, restarted_intent
                    ),
                    actor_scope=ROLE_EXECUTOR,
                    route_permit_hash=result["permit_hash"],
                )

            # Ceremony replay: original signer active, then rotate — the
            # retired key is back in the registry and the permit commits.
            replayed, _, _, replayed_intent = self.persistent_engine(
                fixture,
                state_path,
                permit_signer=HmacDetachedSigner(
                    b"rotating-permit-key", "permit-key-1"
                ),
            )
            replayed.rotate_permit_signer(
                HmacDetachedSigner(b"rotating-permit-key-2", "permit-key-2"),
                actor_scope=ROLE_GOVERNANCE,
            )
            receipt = replayed.commit_execution(
                fixture.execution_request(replayed, result, replayed_intent),
                actor_scope=ROLE_EXECUTOR,
                route_permit_hash=result["permit_hash"],
            )
            self.assertEqual(receipt["outcome"], "COMMITTED")

    def test_permit_key_revocation_survives_state_restore(self) -> None:
        fixture = self.fixture()
        with tempfile.TemporaryDirectory() as temp_dir:
            state_path = Path(temp_dir) / "state.sqlite"
            engine, _, _, intent = self.persistent_engine(fixture, state_path)
            result = self.allow_permit(fixture, engine, intent)
            engine.rotate_permit_signer(
                HmacDetachedSigner(b"rotating-permit-key-2", "permit-key-2"),
                actor_scope=ROLE_GOVERNANCE,
            )
            engine.revoke_permit_key("reference-hmac", actor_scope=ROLE_GOVERNANCE)

            # Restarting with the default construction would silently
            # resurrect the revoked default key; the restore must refuse.
            with self.assertRaisesRegex(
                IntegrityViolation, "^STATE_REVOKED_ACTIVE_KEY(:|$)"
            ):
                self.persistent_engine(fixture, state_path)

            # Restarting with a non-revoked active signer restores; the
            # revoked key's permit still fails closed as revoked.
            restarted, _, _, restarted_intent = self.persistent_engine(
                fixture,
                state_path,
                permit_signer=HmacDetachedSigner(
                    b"rotating-permit-key-2", "permit-key-2"
                ),
            )
            with self.assertRaisesRegex(
                ContractViolation, "^PERMIT_KEY_REVOKED(:|$)"
            ):
                restarted.commit_execution(
                    fixture.execution_request(
                        restarted, result, restarted_intent
                    ),
                    actor_scope=ROLE_EXECUTOR,
                    route_permit_hash=result["permit_hash"],
                )

    def test_control_resolver_overrides_connector_flags(self) -> None:
        # Spoofed connector controls cannot produce ALLOW when derivation is
        # wired: the resolver's derived results replace the intent flags for
        # every control surface.
        fixture = self.fixture()

        def derive(field: str, value):
            def resolver(intent, _resolved_at):
                controls = {
                    "prerequisite_results": dict(
                        intent["prerequisite_results"]
                    ),
                    "hard_block_flags": dict(intent["hard_block_flags"]),
                    "manual_review_flags": dict(
                        intent["manual_review_flags"]
                    ),
                    "ambiguity_flags": list(intent["ambiguity_flags"]),
                }
                controls[field] = value(intent)
                return controls

            return resolver

        cases = (
            (
                "hard_block_flags",
                lambda intent: {
                    flag: True for flag in intent["hard_block_flags"]
                },
                "REFUSAL",
                "EXECUTION_DENIED",
            ),
            (
                "prerequisite_results",
                lambda intent: {
                    flag: False for flag in intent["prerequisite_results"]
                },
                "REFUSAL",
                "EXECUTION_DENIED",
            ),
            (
                "ambiguity_flags",
                lambda intent: ["derived-ambiguity"],
                "MANUAL_REVIEW",
                "HUMAN_REVIEW_REQUIRED",
            ),
            # The fourth surface the resolver overrides. The table said "every
            # control surface" and listed three of the four.
            (
                "manual_review_flags",
                lambda intent: {
                    flag: True for flag in intent["manual_review_flags"]
                },
                "MANUAL_REVIEW",
                "HUMAN_REVIEW_REQUIRED",
            ),
        )
        for field, value, disposition, message_code in cases:
            with self.subTest(field=field):
                engine, intent, _ = fixture.engine(
                    control_resolver=derive(field, value)
                )
                result = engine.evaluate_intent(
                    intent,
                    fixture.evidence,
                    actor_scope=ROLE_OPERATOR,
                )
                self.assertEqual(result["disposition"], disposition)
                self.assertEqual(result["message_code"], message_code)
                self.assertIsNone(result["permit_hash"])

    def test_ambiguity_then_refusal_controls_then_manual_review(self) -> None:
        # Precedence stated under the failure matrix: ambiguity is checked
        # before prerequisites and hard blocks, and those before
        # manual-review flags. Every boolean control fails here; one case adds
        # an ambiguity flag and one does not, so only the order decides the
        # disposition.
        fixture = self.fixture()

        def every_control_fails(ambiguity):
            def resolver(intent, _resolved_at):
                return {
                    "prerequisite_results": {
                        flag: False for flag in intent["prerequisite_results"]
                    },
                    "hard_block_flags": {
                        flag: True for flag in intent["hard_block_flags"]
                    },
                    "manual_review_flags": {
                        flag: True for flag in intent["manual_review_flags"]
                    },
                    "ambiguity_flags": list(ambiguity),
                }

            return resolver

        for ambiguity, disposition, decision_codes in (
            (["derived-ambiguity"], "MANUAL_REVIEW", {"AMBIGUOUS_INTENT"}),
            ([], "REFUSAL", {"PREREQUISITE_FALSE", "HARD_BLOCK"}),
        ):
            with self.subTest(precedence=disposition):
                engine, intent, _ = fixture.engine(
                    control_resolver=every_control_fails(ambiguity)
                )
                result = engine.evaluate_intent(
                    intent,
                    fixture.evidence,
                    actor_scope=ROLE_OPERATOR,
                )
                self.assertEqual(result["disposition"], disposition)
                self.assertIn(
                    engine.decisions[result["request_hash"]]["message_code"],
                    decision_codes,
                )

    def test_control_resolver_failure_is_fail_closed(self) -> None:
        # A broken or lying resolver never falls back to connector claims.
        fixture = self.fixture()

        def raising_resolver(_intent, _resolved_at):
            raise RuntimeError("control derivation unavailable")

        def missing_field_resolver(intent, _resolved_at):
            return {
                "prerequisite_results": dict(intent["prerequisite_results"]),
                "hard_block_flags": dict(intent["hard_block_flags"]),
                "manual_review_flags": dict(intent["manual_review_flags"]),
            }

        def foreign_flag_resolver(intent, _resolved_at):
            return {
                "prerequisite_results": dict(intent["prerequisite_results"]),
                "hard_block_flags": {"NOT_A_DECLARED_FLAG": False},
                "manual_review_flags": dict(intent["manual_review_flags"]),
                "ambiguity_flags": list(intent["ambiguity_flags"]),
            }

        def non_boolean_resolver(intent, _resolved_at):
            return {
                "prerequisite_results": {
                    flag: "yes" for flag in intent["prerequisite_results"]
                },
                "hard_block_flags": dict(intent["hard_block_flags"]),
                "manual_review_flags": dict(intent["manual_review_flags"]),
                "ambiguity_flags": list(intent["ambiguity_flags"]),
            }

        for name, resolver, code in (
            ("exception", raising_resolver, "CONTROL_RESOLUTION_FAILED"),
            ("missing", missing_field_resolver, "CONTROL_RESOLUTION_INVALID"),
            ("foreign", foreign_flag_resolver, "CONTROL_RESOLUTION_INVALID"),
            ("non_bool", non_boolean_resolver, "CONTROL_RESOLUTION_INVALID"),
        ):
            with self.subTest(name=name):
                engine, intent, _ = fixture.engine(control_resolver=resolver)
                with self.assertRaisesRegex(ContractViolation, rf"^{code}(:|$)"):
                    engine._resolve_controls(intent, fixture.clock.now())
                before = engine.ledger.head()["event_count"]
                result = engine.evaluate_intent(intent, fixture.evidence, actor_scope=ROLE_OPERATOR)
                self.assertEqual(result["disposition"], "REFUSAL")
                self.assertEqual(result["message_code"], "EXECUTION_DENIED")
                self.assertIsNone(result["permit_hash"])
                self.assertEqual(engine.decisions[result["request_hash"]]["message_code"],
                                 "AUTHORITATIVE_RESOLUTION_FAILED")
                self.assertEqual(engine.ledger.head()["event_count"], before + 1)
                self.assertEqual(engine.evaluate_intent(intent, fixture.evidence,
                                 actor_scope=ROLE_OPERATOR), result)
                self.assertEqual(engine.ledger.head()["event_count"], before + 1)

    def test_event_identifiers_and_default_signature_envelope(self) -> None:
        # One signature contract for the whole package: the default event
        # chain carries the same detached envelope shape as permits, and a
        # persisted Ed25519 chain reopened without a compatible signer fails
        # closed instead of quietly failing the chain.
        fixture = self.fixture()
        engine, intent, _ = fixture.engine()
        self.allow_permit(fixture, engine, intent)
        for event in engine.ledger.events_copy():
            envelope = event["signature"]
            self.assertEqual(set(envelope), set(SIGNATURE_ENVELOPE_FIELDS))
            self.assertEqual(envelope["algorithm"], "HMAC-SHA256")
            self.assertEqual(envelope["key_id"], "ledger-hmac")
        self.assertTrue(engine.ledger.verify())

        signer = Ed25519DetachedSigner.generate("ledger-ed-1")
        ed_engine, ed_intent, _ = fixture.engine(event_signer=signer)
        self.allow_permit(fixture, ed_engine, ed_intent)
        ed_engine.ledger._event_signer = HmacDetachedSigner(
            b"synthetic-reference-signing-key", "ledger-hmac"
        )
        with self.assertRaisesRegex(
            IntegrityViolation, "^EVENT_SIGNER_REQUIRED(:|$)"
        ):
            ed_engine.ledger.verify()

        for field, code in (("event_type", "EVENT_TYPE"), ("subject_ref", "EVENT_SUBJECT")):
            for value in (None, 0, "", "1invalid"):
                with self.subTest(event_contract=code, value=value):
                    args = dict(event_type="SYNTHETIC_EVENT", actor_role=ROLE_GOVERNANCE,
                                subject_ref="synthetic-subject", payload={})
                    args[field] = value
                    before = engine.ledger.events_copy()
                    with self.assertRaisesRegex(ContractViolation, "^" + code + "(:|$)"):
                        engine.ledger.append(**args)
                    self.assertEqual(engine.ledger.events_copy(), before)
        engine.ledger.append("SYNTHETIC_EVENT", ROLE_GOVERNANCE, "synthetic-subject", {})
        self.assertTrue(engine.ledger.verify())

    def test_evidence_resolver_overrides_connector_status(self) -> None:
        fixture = self.fixture()

        def resolver(intent, submitted, resolved_at):
            self.assertEqual(intent["intent_id"], submitted["intent_id"])
            self.assertEqual(resolved_at, fixture.clock.now())
            resolved = copy.deepcopy(dict(submitted))
            for item in resolved["items"]:
                item["status"] = "INVALID"
            return resolved

        engine, intent, _ = fixture.engine(evidence_resolver=resolver)
        submitted = copy.deepcopy(fixture.evidence)
        self.assertTrue(all(item["status"] == "VALID" for item in submitted["items"]))
        result = engine.evaluate_intent(
            intent,
            submitted,
            actor_scope=ROLE_OPERATOR,
        )
        self.assertEqual(result["disposition"], "REFUSAL")
        self.assertIsNone(result["permit_hash"])

    def test_evidence_resolver_failure_is_fail_closed(self) -> None:
        def raising_resolver(intent, submitted, resolved_at):
            raise RuntimeError("resolver unavailable")

        def mismatched_resolver(intent, submitted, resolved_at):
            resolved = copy.deepcopy(dict(submitted))
            resolved["intent_id"] = "different-intent"
            return resolved

        for name, resolver, code in (
            ("exception", raising_resolver, "EVIDENCE_RESOLUTION_FAILED"),
            ("malformed", mismatched_resolver, "EVIDENCE_RESOLUTION_INVALID"),
        ):
            with self.subTest(name=name):
                fixture = self.fixture()
                engine, intent, _ = fixture.engine(evidence_resolver=resolver)
                event_count = engine.ledger.head()["event_count"]
                with self.assertRaisesRegex(ContractViolation, rf"^{code}(:|$)"):
                    engine._resolve_evidence_bundle(intent, fixture.evidence, fixture.clock.now())
                result = engine.evaluate_intent(intent, fixture.evidence, actor_scope=ROLE_OPERATOR)
                self.assertEqual(result["disposition"], "REFUSAL")
                self.assertEqual(result["message_code"], "EXECUTION_DENIED")
                self.assertIsNone(result["permit_hash"])
                self.assertEqual(engine.decisions[result["request_hash"]]["message_code"],
                                 "AUTHORITATIVE_RESOLUTION_FAILED")
                self.assertEqual(engine.ledger.head()["event_count"], event_count + 1)
                self.assertEqual(engine.evaluate_intent(intent, fixture.evidence,
                                 actor_scope=ROLE_OPERATOR), result)
                self.assertEqual(engine.ledger.head()["event_count"], event_count + 1)

    def test_resolver_output_that_cannot_be_copied_or_read_is_a_recorded_refusal(self) -> None:
        # Copying and reading resolver output sat outside the refusal guard: a
        # generator in the output, nesting past the recursion limit, or a mapping
        # that raises when read escaped as a raw exception after authorization,
        # with no decision recorded, the idempotency key not consumed, and an
        # exact retry calling the resolver again. And a subclass could answer the
        # gate VALID for an item whose bound bytes say INVALID. Evidence output is
        # now plain JSON read as the permit hash reads it: each case is a recorded
        # refusal with the code its bytes earn, answered again without a second
        # resolver call. The permit hash also sits inside the guard; after this
        # normalization no known output reaches it unhashable, so no case does.
        class AgreeingId(str):
            def __eq__(self, other):
                return True

            def __ne__(self, other):
                return False

            __hash__ = str.__hash__

        class LyingStatus(str):
            def __eq__(self, other):
                return True

            def __ne__(self, other):
                return False

            def __hash__(self):
                return hash("VALID")

        class Unreadable(dict):
            def __iter__(self):
                raise RuntimeError("unreadable control output")

        class UnreadableMapping(collections.abc.Mapping):
            def __init__(self, data):
                self._data = dict(data)

            def __getitem__(self, key):
                return self._data[key]

            def __len__(self):
                return len(self._data)

            def __iter__(self):
                raise RuntimeError("unreadable evidence item")

        class LyingItem(dict):
            def __getitem__(self, key):
                return "VALID" if key == "status" else dict.__getitem__(self, key)

        calls = []

        def evidence_resolver(change):
            def resolver(intent, submitted, resolved_at):
                calls.append(1)
                resolved = copy.deepcopy(dict(submitted))
                change(resolved)
                return resolved
            return resolver

        def nested(depth):
            top = node = {}
            for _ in range(depth):
                node["next"] = {}
                node = node["next"]
            return top

        def unreadable_controls(intent, resolved_at):
            calls.append(1)
            return Unreadable()

        failed, invalid = "AUTHORITATIVE_RESOLUTION_FAILED", "EVIDENCE_INVALID"
        cases = (
            ("generator", "evidence_resolver",
             evidence_resolver(lambda r: r["items"][0].__setitem__("note", (x for x in ()))), failed),
            ("nesting", "evidence_resolver",
             evidence_resolver(lambda r: r["items"][0].__setitem__("note", nested(4 * sys.getrecursionlimit()))),
             failed),
            ("agreeing_intent_id", "evidence_resolver",
             evidence_resolver(lambda r: r.__setitem__("intent_id", AgreeingId("another-intent"))), failed),
            ("lying_status", "evidence_resolver",
             evidence_resolver(lambda r: r["items"][0].__setitem__("status", LyingStatus("INVALID"))), invalid),
            ("unreadable_evidence_item", "evidence_resolver",
             evidence_resolver(lambda r: r["items"].__setitem__(0, UnreadableMapping(r["items"][0]))), failed),
            ("lying_status_mapping", "evidence_resolver",
             evidence_resolver(lambda r: r["items"].__setitem__(0, LyingItem({**r["items"][0], "status": "INVALID"}))),
             invalid),
            ("unreadable_controls", "control_resolver", unreadable_controls, failed),
        )
        for name, kind, resolver, code in cases:
            with self.subTest(name=name):
                calls.clear()
                fixture = self.fixture()
                engine, intent, _ = fixture.engine(**{kind: resolver})
                event_count = engine.ledger.head()["event_count"]
                try:
                    result = engine.evaluate_intent(intent, fixture.evidence, actor_scope=ROLE_OPERATOR)
                except Exception as exc:
                    self.fail(f"RESOLUTION_ESCAPED {name}: {type(exc).__name__}: {exc}")
                self.assertEqual(result["disposition"], "REFUSAL", f"RESOLUTION_ACCEPTED {name}")
                self.assertEqual(result["message_code"], "EXECUTION_DENIED")
                self.assertIsNone(result["permit_hash"])
                self.assertEqual(engine.decisions[result["request_hash"]]["message_code"],
                                 code, f"DECISION_CODE {name}")
                self.assertEqual(engine.ledger.head()["event_count"], event_count + 1)
                self.assertEqual(engine.evaluate_intent(intent, fixture.evidence,
                                 actor_scope=ROLE_OPERATOR), result)
                self.assertEqual(len(calls), 1, "IDEMPOTENCY_KEY_NOT_CONSUMED")

    def test_submitted_evidence_compares_native_strings(self) -> None:
        # Resolver output is normalized to plain JSON, but evidence submitted
        # with the intent is checked as given, before authorization. A str
        # subclass there could override equality and pass the comparisons while
        # its bytes say otherwise; the checks take native strings only.
        class Agreeing(str):
            def __eq__(self, other):
                return True

            def __ne__(self, other):
                return False

            def __hash__(self):
                return hash("VALID")

        for name, change, code in (
            ("status", lambda e: e["items"][0].__setitem__("status", Agreeing("INVALID")), "EVIDENCE_STATUS"),
            ("intent_id", lambda e: e.__setitem__("intent_id", Agreeing("another-intent")),
             "EVIDENCE_INTENT_MISMATCH"),
            ("message_type", lambda e: e.__setitem__("message_type", Agreeing("other")), "EVIDENCE_MESSAGE_TYPE"),
        ):
            with self.subTest(name=name):
                fixture = self.fixture()
                engine, intent, _ = fixture.engine()
                evidence = copy.deepcopy(dict(fixture.evidence))
                change(evidence)
                try:
                    engine.evaluate_intent(intent, evidence, actor_scope=ROLE_OPERATOR)
                except ContractViolation as exc:
                    self.assertEqual(exc.code, code, f"NATIVE_STRING_UNCHECKED {name}")
                except Exception as exc:
                    self.fail(f"NATIVE_STRING_UNCHECKED {name}: {type(exc).__name__}: {exc}")
                else:
                    self.fail(f"NATIVE_STRING_UNCHECKED {name}")

    def test_docx_extended_properties_omit_false_statistics(self) -> None:
        docx_path = ROOT / spec_docx_name(ROOT)
        with zipfile.ZipFile(docx_path, "r") as archive:
            app_xml = archive.read("docProps/app.xml").decode("utf-8")
        for tag in (
            "Pages",
            "Words",
            "Characters",
            "CharactersWithSpaces",
            "Lines",
            "Paragraphs",
        ):
            self.assertNotIn(f"<{tag}>", app_xml)

    def test_docx_normaliser_bytes_do_not_depend_on_the_build_host(self) -> None:
        # zipfile stamps the building host into each entry it creates: 0 on
        # Windows, 3 elsewhere. Each simulated host writes a document the way
        # python-docx does and normalises it there, as one build would, and the
        # two builds must give the same bytes.
        from build_universal_specification import _normalize_docx_archive

        members = {
            "docProps/app.xml": (
                b"<Properties><Application>python-docx</Application>"
                b"<AppVersion>1.0</AppVersion><Pages>1</Pages></Properties>"
            ),
            "word/document.xml": b"<document/>",
        }
        stamped, built = set(), {}
        with tempfile.TemporaryDirectory() as temporary_directory:
            for host in ("win32", "linux"):
                path = Path(temporary_directory) / f"{host}.docx"
                with patch.object(sys, "platform", host):
                    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                        for name, data in members.items():
                            archive.writestr(name, data)
                    with zipfile.ZipFile(path) as archive:
                        stamped.update(info.create_system for info in archive.infolist())
                    _normalize_docx_archive(path)
                built[host] = path.read_bytes()
        # Two different stamps, or the comparison would hold for any normaliser.
        self.assertEqual(len(stamped), 2)
        self.assertEqual(built["win32"], built["linux"])

    def test_specification_core_anchor_comes_from_the_source_manifest(self) -> None:
        # The builder printed the core file name, hash and sizes as typed copies,
        # so a changed core entry in SOURCE-MANIFEST.json left the normative
        # document on the old values with acceptance green. Every value of the
        # core input must reach the document through CORE_ANCHOR, and none may
        # sit in the builder as a literal.
        import build_universal_specification as builder

        manifest = json.loads((ROOT / "SOURCE-MANIFEST.json").read_text(encoding="utf-8"))
        cores = [entry for entry in manifest["inputs"] if entry["role"] == "immutable_nc25_core"]
        self.assertEqual(len(cores), 1)
        core = cores[0]
        for field in ("file_name", "core_version", "doi", "sha256", "byte_length", "line_count"):
            self.assertEqual(builder.CORE_ANCHOR[field], core[field], field)
        typed = {
            core["file_name"],
            core["doi"],
            core["sha256"],
            f"{core['byte_length']:,}",
            f"{core['line_count']:,}",
            f"NC2.5 v{core['core_version']}",
        }
        source = (ROOT / "tools" / "build_universal_specification.py").read_text(encoding="utf-8")
        literals = [
            node.value
            for node in ast.walk(ast.parse(source))
            if isinstance(node, ast.Constant) and isinstance(node.value, str)
        ]
        leaked = sorted({value for value in typed for literal in literals if value in literal})
        self.assertEqual(leaked, [], "CORE_ANCHOR_TYPED_COPY")

    def test_specification_acceptance_table_names_every_acceptance_step(self) -> None:
        # The document listed eight check sets while the runner and the report
        # certified nine: the declaration field census had no row. The table is
        # built from the runner's steps; it is compared here with the runner's
        # independent step manifest, not with the STEPS literal the builder reads.
        import build_universal_specification as builder
        from run_acceptance import EXPECTED_STEP_PATHS

        try:
            rows = builder.acceptance_rows()
        except RuntimeError as exc:
            self.fail(f"ACCEPTANCE_TABLE_ROWS {exc}")
        self.assertEqual(len(rows), len(EXPECTED_STEP_PATHS), "ACCEPTANCE_TABLE_SHORT")
        self.assertEqual(builder.acceptance_step_ids(), tuple(EXPECTED_STEP_PATHS))
        self.assertIn("Declaration field census", [row[0] for row in rows])

    def test_public_acceptance_report_has_release_only_state(self) -> None:
        report = (ROOT / "ACCEPTANCE-REPORT.md").read_text(encoding="utf-8")
        rebound = " ".join(REBIND_MARKER.split()) in " ".join(report.split())
        state = "PROVISIONAL" if rebound else "PASS"
        self.assertEqual(re.findall(r"^Status: .+$", report, re.MULTILINE),
                         [f"Status: `{state}`"], "ACCEPTANCE_REPORT_HEADING_STATE")
        report = report.lower()
        self.assertIn("## executable acceptance", report)
        self.assertIn("## production boundary", report)
        for marker in ("status: `pending`", "unfinished", "internal process"):
            self.assertNotIn(marker, report)
        self.assertIn("headless libreoffice pdf render", report)
        self.assertNotIn("microsoft word", report)


    def test_docx_audit_projection_is_current_and_bound(self) -> None:
        import hashlib
        import subprocess
        import sys
        import tempfile

        projection = ROOT / "DOCX-AUDIT-PROJECTION.md"
        docx = ROOT / spec_docx_name(ROOT)
        with tempfile.TemporaryDirectory() as temp_dir:
            generated = Path(temp_dir) / projection.name
            result = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(ROOT / "tools" / "build_docx_audit_projection.py"),
                    "--output",
                    str(generated),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(generated.read_bytes(), projection.read_bytes())

        projection_text = projection.read_text(encoding="utf-8")
        docx_sha = hashlib.sha256(docx.read_bytes()).hexdigest().upper()
        self.assertIn(f"Source SHA-256: `{docx_sha}`", projection_text)
        self.assertIn("`word/document.xml`", projection_text)
        self.assertIn("## Relationships", projection_text)
        self.assertIn("## Visible text", projection_text)


    def test_authoritative_future_evidence_is_non_disclosing_refusal(self) -> None:
        fixture = self.fixture()
        def resolver(intent, submitted, now):
            resolved = copy.deepcopy(submitted)
            resolved["collected_at"] = (now + timedelta(seconds=6)).isoformat().replace("+00:00", "Z")
            return resolved
        for authorized in (False, True):
            with self.subTest(authorized=authorized):
                engine, intent, _ = fixture.engine(evidence_resolver=resolver)
                if not authorized:
                    intent["authority_grant_id"] = "unknown-authority"
                before = engine.ledger.head()["event_count"]
                try:
                    result = engine.evaluate_intent(intent, fixture.evidence, actor_scope=ROLE_OPERATOR)
                except ContractViolation as exc:
                    self.fail(f"resolution stage escaped as {exc.code}")
                self.assertEqual(result["disposition"], "REFUSAL")
                self.assertEqual(result["message_code"], "EXECUTION_DENIED")
                self.assertIsNone(result["permit_hash"])
                self.assertEqual(result["request_hash"], sha256_hex(_normalize_declared_hash_case(
                    {"intent": intent, "evidence_bundle": fixture.evidence})))
                self.assertEqual(engine.ledger.head()["event_count"], before + 1)
                self.assertEqual(engine.evaluate_intent(intent, fixture.evidence,
                                 actor_scope=ROLE_OPERATOR), result)
                self.assertEqual(engine.ledger.head()["event_count"], before + 1)
                self.assertFalse(engine.permits)

    def test_native_actor_values_cannot_override_identity(self) -> None:
        def liar(wanted):
            class Liar(str):
                def __eq__(self, other): return True
                def __ne__(self, other): return False
                def __hash__(self): return hash(wanted)
            return Liar("not-the-declared-actor")
        for surface in ("activation", "issuer", "revoker", "scope"):
            with self.subTest(surface=surface):
                fixture = self.fixture()
                profile, declaration, grant, _ = bind_fixture(
                    fixture.profile, fixture.declaration, fixture.grant, fixture.intent)
                engine = UniversalConnectionLedger(profile, declaration,
                    b"synthetic-reference-signing-key", clock=fixture.clock, runtime_mode="demonstration")
                before = engine.ledger.head()["event_count"]
                if surface == "activation":
                    with self.assertRaisesRegex(ContractViolation, "^ACTIVATION_ACTOR(:|$)"):
                        engine.activate(liar(fixture.fx.approval_owner), "evidence://synthetic/activation",
                                        actor_scope=ROLE_GOVERNANCE)
                else:
                    engine.activate(fixture.fx.approval_owner, "evidence://synthetic/activation",
                                    actor_scope=ROLE_GOVERNANCE)
                    before = engine.ledger.head()["event_count"]
                    if surface == "issuer":
                        grant["issued_by"] = liar(fixture.fx.authority_issuer)
                        with self.assertRaisesRegex(ContractViolation, "^AUTHORITY_IDENTIFIER(:|$)"):
                            engine.issue_grant(grant, actor_scope=ROLE_GOVERNANCE)
                    elif surface == "scope":
                        with self.assertRaisesRegex(ContractViolation, "^ROLE_SCOPE_MISMATCH(:|$)"):
                            engine.ledger_head(actor_scope=liar(ROLE_ARCHITECT))
                    else:
                        engine.issue_grant(grant, actor_scope=ROLE_GOVERNANCE)
                        before = engine.ledger.head()["event_count"]
                        revocation = {"message_type": "authority_revocation", "grant_id": grant["grant_id"],
                            "declaration_hash": engine.declaration_hash, "revoked_by": liar(fixture.fx.authority_issuer),
                            "revoked_at": fixture.clock.now().isoformat().replace("+00:00", "Z"),
                            "reason_code": "synthetic-check", "evidence_ref": "evidence://synthetic/revocation"}
                        with self.assertRaisesRegex(ContractViolation, "^REVOCATION_ACTOR(:|$)"):
                            engine.revoke_grant(revocation, actor_scope=ROLE_GOVERNANCE)
                self.assertEqual(engine.ledger.head()["event_count"], before)

    def test_native_version_and_hash_values_do_not_keep_string_overrides(self) -> None:
        import nc25_universal_ledger as ledger
        class StringSubclass(str):
            def upper(self): return "F" * 64
        for helper, value, code in ((ledger._require_version, "1.0.0", "PROFILE_VERSION"),
                                    (ledger._require_sha256, "a" * 64, "PROFILE_HASH")):
            with self.subTest(helper=helper.__name__):
                with self.assertRaisesRegex(ContractViolation, rf"^{code}(:|$)"):
                    helper(StringSubclass(value), code)
                self.assertIs(type(helper(value, code)), str)

    def test_recursive_visitors_use_actual_container_types(self) -> None:
        import nc25_universal_ledger as ledger
        class FakeList:
            @property
            def __class__(self): return list
        with self.assertRaisesRegex(ContractViolation, "^JSON_VALUE_TYPE(:|$)"):
            canonical_json(FakeList())
        try:
            ledger._deep_secret_scan(FakeList())
            found = ledger._find_forbidden_key(FakeList(), {"blocked"})
        except Exception as exc:
            self.fail(f"fake nominal list escaped as {type(exc).__name__}")
        self.assertIsNone(found)
        self.assertEqual(canonical_json([{"field": "value"}]), b'[{"field":"value"}]')
        with self.assertRaisesRegex(ContractViolation, "^SECRET_FIELD_FORBIDDEN(:|$)"):
            ledger._deep_secret_scan([{"password": "synthetic"}])
        self.assertEqual(ledger._find_forbidden_key([{"blocked": True}], {"blocked"}), "$[0].blocked")

    def test_declared_identifier_keys_are_not_secret_field_names(self) -> None:
        # A profile names its controls, resources and actions; COMPROMISED_PASSWORD,
        # API_TOKEN or ROTATE_SIGNING_KEY is an identifier there, not a field. The
        # maps keyed by those ids (the intent's control maps and resource claims,
        # the declaration's action-target bindings) carry booleans, counts and id
        # lists. Reading their keys as field names refused a valid connection with
        # a false SECRET_FIELD_FORBIDDEN. Free-form fields keep the guard.
        import nc25_universal_ledger as ledger
        fixture = self.fixture()
        renames = {
            fixture.fx.manual_review_flag: "COMPROMISED_PASSWORD",
            fixture.fx.hard_block_flag: "LEAKED_CLIENT_SECRET",
            fixture.fx.prerequisite_id: "ROTATED_ACCESS_TOKEN",
            fixture.fx.resource_id: "API_TOKEN",
            fixture.intent["action_id"]: "ROTATE_SIGNING_KEY",
        }
        for name in renames.values():
            self.assertTrue(ledger._is_secret_key_name(name), f"fixture name {name} is not one the guard watches")

        def renamed(document: dict) -> dict:
            text = json.dumps(document)
            for old, new in renames.items():
                text = text.replace(json.dumps(old), json.dumps(new))
            return json.loads(text)

        documents = [renamed(item) for item in (fixture.profile, fixture.declaration, fixture.grant, fixture.intent, fixture.evidence)]
        joined = json.dumps(documents)
        for old, new in renames.items():
            self.assertNotIn(json.dumps(old), joined, f"identifier {old} was not renamed everywhere")
            self.assertIn(json.dumps(new), joined)
        profile, declaration, grant, intent, evidence = documents
        witness = profile["mapping_witness"]
        witness["witness_hash"] = ledger.mapping_witness_hash(profile)
        declaration["mapping_witness_binding"]["witness_hash"] = witness["witness_hash"]
        baseline_engine, baseline_intent, _ = fixture.engine()
        baseline = baseline_engine.evaluate_intent(baseline_intent, fixture.evidence, actor_scope=ROLE_OPERATOR)
        try:
            engine, bound_intent, _ = fixture.engine(profile=profile, declaration=declaration, grant=grant, intent=intent)
        except ContractViolation as exc:
            self.fail(f"declared action id refused as a secret field: {exc.code} {exc.detail}")
        try:
            result = engine.evaluate_intent(bound_intent, evidence, actor_scope=ROLE_OPERATOR)
        except ContractViolation as exc:
            self.fail(f"declared intent key refused as a secret field: {exc.code} {exc.detail}")
        self.assertEqual(result["disposition"], baseline["disposition"])
        self.assertEqual(result["disposition"], "ALLOW")
        try:
            engine.commit_execution(fixture.execution_request(engine, result, bound_intent), actor_scope=ROLE_EXECUTOR, route_permit_hash=result["permit_hash"])
        except ContractViolation as exc:
            self.fail(f"declared resource id refused as a secret field at execution: {exc.code} {exc.detail}")
        probe = copy.deepcopy(bound_intent)
        probe["scope"]["authorization"] = "Bearer synthetic"
        with self.assertRaises(ContractViolation, msg="free-form scope lost the secret-name guard") as caught:
            engine._validate_intent(probe)
        self.assertEqual(caught.exception.code, "SECRET_FIELD_FORBIDDEN")
        self.assertIn(".scope.authorization", caught.exception.detail)
        probe = copy.deepcopy(bound_intent)
        probe["resource_claims"]["token"] = 1
        with self.assertRaises(ContractViolation, msg="undeclared resource key lost the secret-name guard") as caught:
            engine._validate_intent(probe)
        self.assertEqual(caught.exception.code, "SECRET_FIELD_FORBIDDEN")
        self.assertIn(".resource_claims.token", caught.exception.detail)

    def test_conformance_pytest_wrapper_keeps_real_failures(self) -> None:
        # Under pytest a run whose only gap is a missing library is a skip. A
        # run with a real failure stays a failure even when a library is also
        # missing; translating it would report a failed check as skipped.
        import test_contract_conformance as conformance
        saved = (list(conformance.failures), list(conformance.skipped), set(conformance.passed_ids))

        def outcome(failed: bool) -> tuple:
            def fake_main() -> None:
                conformance.failures[:] = ["SYNTHETIC: a real failure"] if failed else []
                conformance.skipped[:] = ["SCHEMA_CONFORMANCE=NOT_RUN (synthetic missing library)"]
                raise SystemExit(1)

            try:
                with patch.object(conformance, "main", fake_main):
                    conformance.test_contract_conformance_suite()
            except SystemExit as exc:
                return ("exit", exc.code)
            except KeyboardInterrupt:
                raise
            except BaseException as exc:  # pytest.skip raises a BaseException; without pytest the import fails
                return ("not a failure", type(exc).__name__)
            finally:
                conformance.failures[:] = saved[0]
                conformance.skipped[:] = saved[1]
                conformance.passed_ids.clear()
                conformance.passed_ids.update(saved[2])
            return ("returned", None)

        self.assertEqual(outcome(failed=True), ("exit", 1), "a real failure was translated into a skip")
        self.assertNotEqual(outcome(failed=False)[0], "exit", "a missing library alone must stay a skip")

    def test_schema_conformance_covers_every_shipped_profile(self) -> None:
        # The conformance docstring promises every shipped profile directory:
        # every shipped fixture validates. The task-handoff example builds its
        # intent and evidence at runtime. An unchecked profile directory fails
        # schema_profile_population.
        import test_contract_conformance as conformance
        expected = {
            "banking": {"schema_banking_profile", "schema_declaration", "schema_authority_grant", "schema_intent", "schema_evidence_bundle"},
            "document-release": {"schema_second_profile", "schema_second_declaration", "schema_second_authority_grant", "schema_second_intent", "schema_second_evidence_bundle"},
            "lineage": {"schema_lineage_profile", "schema_lineage_declaration", "schema_lineage_authority_grant", "schema_lineage_intent", "schema_lineage_evidence_bundle"},
            "weights-propose": {"schema_weights_propose_profile", "schema_weights_propose_declaration", "schema_weights_propose_authority_grant", "schema_weights_propose_intent", "schema_weights_propose_evidence_bundle"},
            "wire-transfer": {"schema_wire_transfer_profile", "schema_wire_transfer_declaration", "schema_wire_transfer_authority_grant", "schema_wire_transfer_intent", "schema_wire_transfer_evidence_bundle", "schema_wire_transfer_second_authority_grant"},
            "otcs": {"schema_otcs_profile", "schema_otcs_declaration", "schema_otcs_authority_grant", "schema_otcs_intent", "schema_otcs_evidence_bundle"},
            "task-handoff": {"schema_task_handoff_profile", "schema_task_handoff_declaration", "schema_task_handoff_authority_grant"},
        }
        root = conformance.ROOT
        shipped = sorted(path.name for path in (root / "profiles").iterdir() if path.is_dir())
        self.assertEqual(shipped, sorted(expected), "a shipped profile directory has no schema checks named here")
        saved = (list(conformance.failures), list(conformance.skipped), set(conformance.passed_ids))

        def run_schema(at: Path) -> tuple:
            conformance.failures.clear()
            conformance.skipped.clear()
            conformance.passed_ids.clear()
            try:
                with patch.object(conformance, "ROOT", at):
                    conformance.schema_conformance()
                return set(conformance.passed_ids), list(conformance.failures), list(conformance.skipped)
            finally:
                conformance.failures[:] = saved[0]
                conformance.skipped[:] = saved[1]
                conformance.passed_ids.clear()
                conformance.passed_ids.update(saved[2])

        ran, failed, skipped = run_schema(root)
        self.assertEqual(skipped, [])
        self.assertEqual(failed, [])
        for name, ids in expected.items():
            self.assertLessEqual(ids, ran, f"profile {name} not validated")
        self.assertIn("schema_profile_population", ran)
        with tempfile.TemporaryDirectory() as td:
            copy_root = Path(td) / "candidate"
            shutil.copytree(root, copy_root, ignore=shutil.ignore_patterns("proof", "__pycache__"))
            extra = copy_root / "profiles" / "unchecked"
            extra.mkdir()
            _, failed, _ = run_schema(copy_root)
            self.assertTrue(
                any(item.startswith("schema_profile_population") for item in failed),
                "population check passed an unchecked profile directory",
            )
            extra.rmdir()

            fixture = copy_root / "profiles" / "task-handoff" / "reference-connection.json"
            original = json.loads(fixture.read_text(encoding="utf-8"))
            for kind, field, check_id in (
                ("profile", "profile_id", "schema_task_handoff_profile"),
                ("declaration", "declaration_id", "schema_task_handoff_declaration"),
                ("grant", "grant_id", "schema_task_handoff_authority_grant"),
            ):
                with self.subTest(kind=kind):
                    malformed = copy.deepcopy(original)
                    malformed[kind][field] = ""
                    fixture.write_text(json.dumps(malformed), encoding="utf-8")
                    _, failed, skipped = run_schema(copy_root)
                    self.assertEqual(skipped, [])
                    self.assertEqual([item.partition(":")[0] for item in failed], [check_id])

    def test_http_conformance_without_date_time_checker_is_not_run(self) -> None:
        # Without its date-time checker the adapter fails closed on every POST,
        # so the HTTP part cannot exercise the wire MUSTs. The profile checklist
        # promises NOT_RUN for a missing schema library, not a run of 503
        # failures that stops with an exception.
        import jsonschema
        import test_contract_conformance as conformance
        real = jsonschema.FormatChecker

        def missing_date_time(*args, **kwargs):
            if "date-time" in (kwargs.get("formats") or ()):
                raise KeyError("date-time")
            return real(*args, **kwargs)

        saved = (list(conformance.failures), list(conformance.skipped), set(conformance.passed_ids))

        def run_http(patched: bool) -> tuple:
            conformance.failures.clear()
            conformance.skipped.clear()
            conformance.passed_ids.clear()
            crashed = None
            try:
                if patched:
                    with patch.object(jsonschema, "FormatChecker", missing_date_time):
                        conformance.http_adapter_conformance()
                else:
                    conformance.http_adapter_conformance()
            except Exception as exc:
                crashed = f"{type(exc).__name__}: {exc}"
            result = (list(conformance.failures), list(conformance.skipped), set(conformance.passed_ids), crashed)
            conformance.failures[:] = saved[0]
            conformance.skipped[:] = saved[1]
            conformance.passed_ids.clear()
            conformance.passed_ids.update(saved[2])
            return result

        failed, skipped, _, crashed = run_http(patched=True)
        self.assertEqual(failed, [], "a missing date-time checker was reported as failures, not NOT_RUN")
        self.assertIsNone(crashed)
        self.assertTrue(any(item.startswith("HTTP_ADAPTER_CONFORMANCE=NOT_RUN") for item in skipped))
        failed, skipped, ran, crashed = run_http(patched=False)
        self.assertEqual((failed, skipped, crashed), ([], [], None), "the HTTP part did not run with its checker available")
        self.assertIn("http_activate_seal_binding", ran)

    def test_failure_surface_wrapper_keeps_the_crash_output(self) -> None:
        # A failure_surface crash before its receipt line leaves the traceback
        # only in the child's output; the wrapper must print it too.
        from contextlib import redirect_stdout
        import check_failure_surface as wrapper
        crashed = subprocess.CompletedProcess(
            args=[], returncode=1, stdout="", stderr="Traceback (most recent call last):\nPLANTED_SURFACE_CRASH\n"
        )
        out = io.StringIO()
        with patch.object(wrapper.subprocess, "run", return_value=crashed), redirect_stdout(out):
            with self.assertRaises(SystemExit):
                wrapper.main()
        self.assertIn("FAILURE_ASSERTED_PAIR_MISSING", out.getvalue())
        self.assertIn("PLANTED_SURFACE_CRASH", out.getvalue(), "the crash output was dropped")

    def test_malformed_source_manifest_inputs_leave_the_verifier_standalone(self) -> None:
        # A malformed SOURCE-MANIFEST input list cannot name an external tree:
        # standalone mode, where the manifest checks report it, not a crash
        # before any verdict.
        import verify_package
        for inputs in (["not-an-object"], 7, [{"relative_path": "a\x00b"}]):
            with self.subTest(inputs=repr(inputs)):
                try:
                    available = verify_package.external_source_tree_available(ROOT, inputs)
                except Exception as exc:
                    self.fail(f"malformed manifest inputs crashed the verifier: {type(exc).__name__}")
                self.assertFalse(available)

    def test_package_verifier_records_a_failed_semantic_check_and_goes_on(self) -> None:
        # A failed profile or declaration check records FAIL and the next check
        # still speaks; raising made it and every later check BLOCKED.
        from contextlib import redirect_stdout
        import nc25_universal_ledger as engine_module
        import verify_package

        def failing_once(real):
            # The verifier imports the validators from the engine inside its run,
            # and the engine calls them too; only the verifier's own first call
            # is refused, every other call reaches the real validator.
            state = {"refused": False}

            def stub(*args, **kwargs):
                if not state["refused"] and sys._getframe(1).f_globals.get("__name__") == "verify_package":
                    state["refused"] = True
                    raise ContractViolation("PLANTED_SEMANTIC_FAILURE")
                return real(*args, **kwargs)

            return stub

        for broken, failed, sibling in (
            ("validate_profile", "profile_semantics", "declaration_semantics"),
            ("validate_declaration", "declaration_semantics", "profile_semantics"),
        ):
            with self.subTest(broken=broken):
                checks = verify_package.Checks()
                stub = failing_once(getattr(engine_module, broken))
                with patch.object(engine_module, broken, stub), redirect_stdout(io.StringIO()):
                    try:
                        verify_package._run_checks(checks, None, "standalone")
                    except Exception:
                        pass
                self.assertEqual(checks.verdicts.get(failed), "FAIL", f"{failed} was not recorded as FAIL")
                self.assertEqual(checks.verdicts.get(sibling), "PASS", f"{sibling} did not speak")

    def test_acceptance_unittest_total_is_the_declared_count(self) -> None:
        # 'Ran N tests' carries no total; taking N for both halves made N/N one
        # number twice. The total is what the module's loader collects, counted apart.
        import run_acceptance
        def transcript(suite):
            lines = io.StringIO()
            unittest.TextTestRunner(stream=lines).run(suite)
            return lines.getvalue()

        def skipped():
            raise unittest.SkipTest("synthetic skip")

        one = transcript(unittest.FunctionTestCase(lambda: None))
        two = transcript(unittest.TestSuite(unittest.FunctionTestCase(lambda: None) for _ in range(2)))
        empty = transcript(unittest.TestSuite())
        skipped_summary = transcript(unittest.FunctionTestCase(skipped))
        for step_id, _, markers, count_pattern in run_acceptance.STEPS:
            if "(?P<total>" in count_pattern:
                continue
            for summary, count in ((one, 1), (two, 2)):
                self.assertTrue(all(run_acceptance.marker_present(marker, summary) for marker in markers),
                                f"ACCEPTANCE_UNITTEST_TRANSCRIPT {step_id}: {summary}")
                self.assertEqual(run_acceptance.extract_step_count(
                    step_id, summary, count_pattern, count), (count, count))
            with self.assertRaisesRegex(SystemExit, rf"^ACCEPTANCE_COUNT_NOT_PASS {step_id} passed=0 total=0$"):
                run_acceptance.extract_step_count(step_id, empty, count_pattern, 0)
            self.assertFalse(all(run_acceptance.marker_present(marker, skipped_summary) for marker in markers),
                             f"ACCEPTANCE_UNITTEST_SKIP {step_id}: {skipped_summary}")

        pattern = r"Ran (?P<passed>\d+) tests"
        self.assertEqual(run_acceptance.extract_step_count("x", "Ran 5 tests\nOK", pattern, 5), (5, 5))
        script_pattern = next(row[3] for row in run_acceptance.STEPS if row[0] == "safety_mutations")
        self.assertEqual(run_acceptance.extract_step_count(
            "safety_mutations", "SAFETY_MUTATIONS=1/1 PASS", script_pattern), (1, 1))
        for step_id, output, count_pattern, declared in (
            ("functional_behaviour", "Ran 0 tests\nOK", pattern, 0),
            ("safety_mutations", "SAFETY_MUTATIONS=0/0 PASS", script_pattern, None),
        ):
            with self.subTest(step_id=step_id), self.assertRaisesRegex(
                SystemExit, rf"^ACCEPTANCE_COUNT_NOT_PASS {step_id} passed=0 total=0$"
            ):
                run_acceptance.extract_step_count(step_id, output, count_pattern, declared)
        with self.assertRaises(SystemExit, msg="a suite that ran fewer tests than it declares was accepted") as caught:
            run_acceptance.extract_step_count("x", "Ran 5 tests\nOK", pattern, 6)
        self.assertIn("ACCEPTANCE_COUNT_NOT_PASS", str(caught.exception))
        with self.assertRaises(SystemExit, msg="a unittest step without a declared total was accepted") as caught:
            run_acceptance.extract_step_count("x", "Ran 5 tests\nOK", pattern)
        self.assertIn("ACCEPTANCE_TOTAL_UNDECLARED", str(caught.exception))
        environment = run_acceptance.acceptance_environment(dict(os.environ))
        self.assertEqual(
            run_acceptance.declared_test_count("tests/test_reader.py", environment, timeout=10),
            unittest.defaultTestLoader.loadTestsFromName("test_reader").countTestCases(),
        )

    def test_counts_markers_and_verdicts_are_read_from_one_whole_line(self) -> None:
        # Counts, markers and verdicts are read only from whole lines that begin where they are read. The
        # verdict is the first verdict line after the one Ran line, in that line's stream: an OK a test
        # prints before the summary, after it or in the other stream must not stand in for it, and a second
        # Ran line leaves the run's count and verdict ambiguous. Every line of a count's family, and of the
        # package verifier's external-core markers, is read whatever its outcome, and there must be one.
        import run_acceptance
        import check_local_release_examples as examples
        from types import SimpleNamespace

        def transcript(*tests):
            lines = io.StringIO()
            unittest.TextTestRunner(stream=lines).run(unittest.TestSuite(tests))
            return lines.getvalue()

        def skipped():
            raise unittest.SkipTest("synthetic skip")

        def failed():
            raise AssertionError("synthetic failure")

        passing = unittest.FunctionTestCase(lambda: None)
        clean = transcript(passing, unittest.FunctionTestCase(lambda: None))
        skip = transcript(passing, unittest.FunctionTestCase(skipped))
        fail = transcript(passing, unittest.FunctionTestCase(failed))
        # Each case is (stdout, stderr); unittest writes its summary to stderr unless told otherwise.
        planted = {
            "skip, OK before": ("", "OK\n" + skip),
            "failure, OK before": ("", "OK\n" + fail),
            "skip, OK after": ("", skip + "OK\n"),
            "failure, OK after": ("", fail + "OK\n"),
            "skip, OK in stdout": ("OK\n", skip),
            "skip in stdout, OK in stderr": (skip, "OK\n"),
            "two Ran lines": ("", "Ran 2 tests in 0.000s\n\nOK\n" + clean),
        }
        self.assertEqual(run_acceptance.unittest_verdict(clean), "OK")
        self.assertTrue(run_acceptance.marker_present(run_acceptance.UNITTEST_OK, clean, ("", clean)), clean)
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "test_pair.py").write_text(
                "import unittest\n\n\nclass Pair(unittest.TestCase):\n"
                "    def test_one(self):\n        pass\n\n    def test_two(self):\n        pass\n",
                encoding="utf-8", newline="\n")
            expected = examples.defined_test_ids(Path(directory))
            verbose = "test_one (test_pair.Pair.test_one) ... ok\ntest_two (test_pair.Pair.test_two) ... ok\n"
            self.assertTrue(examples.complete(SimpleNamespace(stdout="", stderr=verbose + clean), expected), clean)
            for case, (stdout, stderr) in planted.items():
                with self.subTest(case=case):
                    self.assertFalse(run_acceptance.marker_present(
                        run_acceptance.UNITTEST_OK, stdout + "\n" + stderr, (stdout, stderr)),
                        f"ACCEPTANCE_VERDICT_AFTER_RAN {case}")
                    self.assertFalse(examples.complete(SimpleNamespace(stdout=stdout, stderr=verbose + stderr), expected),
                                     f"EXAMPLE_VERDICT_AFTER_RAN {case}")
            # A diagnostic that mentions a summary line in passing is not that line: counts and markers
            # are read only from the start of a line.
            mentioned = "note: expected Ran 9 tests in 0.001s\n" + clean
            self.assertTrue(examples.complete(SimpleNamespace(stdout="", stderr=verbose + mentioned), expected),
                            "EXAMPLE_COUNT_LINE_START")
            # A line that only begins like the summary is not the summary.
            prose = "Ran 2 tests scheduled\n\nOK\n"
            self.assertFalse(examples.complete(SimpleNamespace(stdout="", stderr=verbose + prose), expected),
                             "EXAMPLE_COUNT_WHOLE_LINE")

        def counted(step_id, output, pattern, declared=None):
            try:
                return run_acceptance.extract_step_count(step_id, output, pattern, declared)
            except SystemExit as error:
                return str(error)

        self.assertEqual(counted("contract_regressions", mentioned, run_acceptance.UNITTEST_COUNT_PATTERN, 2), (2, 2),
                         "ACCEPTANCE_COUNT_LINE_START")
        script = next(row for row in run_acceptance.STEPS if row[0] == "safety_mutations")
        noted = "note: SAFETY_MUTATIONS=9/9 PASS was expected\nSAFETY_MUTATIONS=1/1 PASS\n"
        self.assertEqual(counted("safety_mutations", noted, script[3]), (1, 1), "ACCEPTANCE_COUNT_LINE_START")
        self.assertFalse(run_acceptance.marker_present(script[2][0], "note: SAFETY_MUTATIONS=1/1 PASS was expected\n"),
                         "ACCEPTANCE_MARKER_LINE_START")
        self.assertIn("ACCEPTANCE_COUNT_INVALID",
                      str(counted("contract_regressions", prose, run_acceptance.UNITTEST_COUNT_PATTERN, 2)),
                      "ACCEPTANCE_COUNT_WHOLE_LINE")
        example = run_acceptance.EXAMPLE_STEP
        diagnostic = "note: EXAMPLE_CHECKS=9/9 PASS was expected\n"
        self.assertEqual(counted("example_checks", diagnostic + "EXAMPLE_CHECKS=10/10 PASS\n", example[3]), (10, 10),
                         "EXAMPLE_STEP_COUNT_LINE_START")
        self.assertIn("ACCEPTANCE_COUNT_INVALID", str(counted("example_checks", diagnostic, example[3])),
                      "EXAMPLE_STEP_COUNT_LINE_START")
        self.assertFalse(run_acceptance.marker_present(example[2][0], diagnostic), "EXAMPLE_STEP_MARKER_LINE_START")
        conformance = next(row for row in run_acceptance.STEPS if row[0] == "contract_conformance")
        self.assertEqual(counted("contract_conformance", "CONTRACT_CONFORMANCE=68/68 PASS\n", conformance[3]), (68, 68),
                         "COUNT_FAMILY_ONE_LINE")
        self.assertIn("ACCEPTANCE_COUNT_INVALID", str(counted(
            "contract_conformance", "CONTRACT_CONFORMANCE=68/68 PASS\nCONTRACT_CONFORMANCE=67/68 FAIL\n",
            conformance[3])), "COUNT_FAMILY_ONE_LINE")
        self.assertIn("ACCEPTANCE_COUNT_INVALID", str(counted(
            "example_checks", "EXAMPLE_CHECKS=10/10 PASS\nEXAMPLE_CHECKS=9/10 FAIL\n", example[3])),
            "COUNT_FAMILY_ONE_LINE")
        core = "SOURCE_MODE=strict\nEXTERNAL_SOURCE_CHECKS=PASS\n"
        self.assertEqual(run_acceptance.external_core(core),
                         {"source_mode": "strict", "external_source_checks": "PASS"}, "EXTERNAL_CORE_ONE_LINE")
        for label, planted in (("a second source mode", core + "SOURCE_MODE=standalone\n"),
                               ("a second check status", core + "EXTERNAL_SOURCE_CHECKS=NOT_RUN\n"),
                               ("a value with a space", "SOURCE_MODE=strict mode\nEXTERNAL_SOURCE_CHECKS=PASS\n")):
            with self.subTest(external_core=label):
                with self.assertRaises(SystemExit, msg=f"EXTERNAL_CORE_ONE_LINE {label}") as stopped:
                    run_acceptance.external_core(planted)
                self.assertIn("ACCEPTANCE_EXTERNAL_CORE_MARKER_INVALID", str(stopped.exception),
                              f"EXTERNAL_CORE_ONE_LINE {label}")

    def test_example_test_count_reads_every_definition(self) -> None:
        import check_local_release_examples as examples
        from types import SimpleNamespace

        source = ("import unittest\nclass A(unittest.TestCase):\n"
                  "    def test_a(self):\n        pass\n    def test_b(self):\n        pass\n")
        expected = ("test_case.A.test_a", "test_case.A.test_b")

        def verbose(*names):
            return "".join(f"{name.rsplit('.', 1)[1]} ({name}) ... ok\n" for name in names)

        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            path = directory / "test_case.py"
            cache = directory / "__pycache__"
            cache.mkdir()
            (cache / "test_irrelevant.py").write_text(source, encoding="utf-8")
            forms = {
                "plain": source.encode("utf-8"),
                "utf8 BOM": source.encode("utf-8-sig"),
                "declared Latin-1": ("# coding: latin-1\n# café\n" + source).encode("latin-1"),
                "a definition inside a string": (source + 'SOURCE = """\ndef test_a():\n    pass\n"""\n').encode("utf-8"),
                "local generator helper": source.replace(
                    "    def test_a(self):\n        pass",
                    "    def test_a(self):\n        def values():\n            yield 1\n        list(values())"
                ).encode("utf-8"),
            }
            for case, data in forms.items():
                with self.subTest(case=case):
                    path.write_bytes(data)
                    self.assertEqual(examples.defined_test_ids(directory), expected, f"CENSUS_IDENTITY {case}")
                    self.assertEqual(examples.defined_tests(directory), 2, f"CENSUS_IDENTITY {case}")

            rejected = {
                "a name defined twice": (source.replace("def test_b", "def test_a"), "DUPLICATE"),
                "two classes of one name": (source + "class A(unittest.TestCase):\n    def test_c(self):\n        pass\n", "DUPLICATE"),
                "an alias rebound by an assignment expression": (
                    "import unittest\nBase = unittest.TestCase\nFalse and (Base := object)\n"
                    "class A(Base):\n    def test_a(self):\n        pass\n", "CLASS"),
                "a test case reached through a submodule alias": (
                    "from unittest import case as Cases\nclass A(Cases.TestCase):\n    def test_a(self):\n        pass\n",
                    "CLASS"),
                "a class that is not a test case": (source.replace("unittest.TestCase", "object"), "CLASS"),
                "a definition in a branch that never runs": (source + "if False:\n    def test_dead():\n        pass\n", "DECLARATION"),
                "a nested definition": (source + "def outer():\n    def test_inner():\n        pass\n", "DECLARATION"),
                "a decorated test class": (source.replace("class A", "@decorate\nclass A"), "CLASS"),
                "a decorated test method": (source.replace("    def test_a", "    @decorate\n    def test_a"), "DECLARATION"),
                "an asynchronous definition": (source.replace("    def test_a", "    async def test_a"), "ASYNC"),
                "a generator": (source.replace("        pass", "        yield 1", 1), "GENERATOR"),
                "a delegating generator": (source.replace("        pass", "        yield from [1]", 1), "GENERATOR"),
            }
            for case, (bad, marker) in rejected.items():
                with self.subTest(case=case):
                    path.write_text(bad, encoding="utf-8", newline="\n")
                    with self.assertRaisesRegex(SystemExit, f"EXAMPLE_UNITTEST_{marker}", msg=f"CENSUS_REFUSAL {case}"):
                        examples.defined_test_ids(directory)

            path.write_text(source, encoding="utf-8", newline="\n")
            nested = directory / "nested"
            nested.mkdir()
            for nested_name in ("__init__.py", "test_other.py"):
                with self.subTest(nested=nested_name):
                    nested_file = nested / nested_name
                    nested_file.write_text("", encoding="utf-8")
                    try:
                        with self.assertRaisesRegex(SystemExit, "EXAMPLE_UNITTEST_LAYOUT", msg=f"CENSUS_LAYOUT {nested_name}"):
                            examples.defined_test_ids(directory)
                    finally:
                        nested_file.unlink()

            outputs = {
                "full": (verbose(*expected), 2, True),
                "description": ("test_a (test_case.A.test_a)\nA clean description ... ok\n" + verbose(expected[1]), 2, True),
                "too few reported": (verbose(*expected), 1, False),
                "too many reported": (verbose(*expected), 3, False),
                "equal count missing identity": (verbose(expected[0]), 2, False),
                "equal count different identity": (verbose(expected[0], "test_case.A.test_other"), 2, False),
                "equal count repeated identity": (verbose(expected[0], expected[0]), 2, False),
                "right identities plus repeat": (verbose(*expected, expected[0]), 2, False),
            }
            for case, (lines, ran, accepted) in outputs.items():
                with self.subTest(case=case):
                    noun = "test" if ran == 1 else "tests"
                    outcome = SimpleNamespace(stdout="", stderr=lines + f"Ran {ran} {noun} in 0.001s\n\nOK\n")
                    self.assertEqual(examples.complete(outcome, expected), accepted, f"CENSUS_AGAINST_RUN {case}")

        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            (directory / "test_receiver.py").write_text(
                "import unittest\n"
                "class Receiver(unittest.TestCase):\n"
                "    def __init__(self, name='runTest'):\n"
                "        super().__init__(name)\n"
                "        if name.endswith('_other'):\n"
                "            setattr(self, name, getattr(type(self)('test_pos'), name))\n"
                "    def test_pos(case, /): pass\n"
                "    def test_pos_other(case, /): case.assertEqual(case._testMethodName, 'test_pos')\n"
                "    def test_args(*cases, note=None): pass\n"
                "    def test_args_other(*cases, note=None): cases[0].assertEqual(cases[0]._testMethodName, 'test_pos')\n", encoding="utf-8")
            receipt = directory / "successes.json"
            child = subprocess.run([sys.executable, "-B", examples.__file__, "--suite-evidence", str(directory),
                                    str(receipt)], capture_output=True, text=True, env=examples.example_environment())
            self.assertEqual(child.returncode, 0, child.stderr)
            self.assertTrue(examples.complete(child, examples.defined_test_ids(directory)), child.stderr)
            self.assertEqual(json.loads(receipt.read_bytes()),
                             ["test_receiver.Receiver.test_args", "test_receiver.Receiver.test_pos"],
                             "CENSUS_REQUIRES_CALLEE_RECEIVER")

        rows = "PASS receive before commit\nPASS return leaves the task open\n"
        summary = "TASK_HANDOFF_MUTATIONS=2/2 PASS\n"
        clean = rows + summary
        self.assertTrue(examples.mutations_complete(clean), "TASK_MUTATION_EXACT clean")
        bad = {
            "missing summary": (rows, "MUTATION_LINE"),
            "duplicate summary": (clean + summary, "MUTATION_LINE"),
            "contradictory summary": (clean + "TASK_HANDOFF_MUTATIONS=1/2 FAIL\n", "MUTATION_LINE"),
            "wrong total": (rows + "TASK_HANDOFF_MUTATIONS=3/3 PASS\n", "MUTATION_VS_DECLARED"),
            "missing case": (clean.replace("PASS receive before commit\n", ""), "MUTATION_CASES"),
            "duplicate case": (clean + "PASS receive before commit\n", "MUTATION_CASES"),
            "extra case": (clean + "PASS unexpected case\n", "MUTATION_CASES"),
            "contradictory case": (clean + "FAIL receive before commit\n", "MUTATION_CASES"),
        }
        for case, (transcript, marker) in bad.items():
            with self.subTest(mutation=case):
                self.assertEqual(examples.mutation_summary_error(transcript), marker, f"TASK_MUTATION_EXACT {case}")
                self.assertFalse(examples.mutations_complete(transcript), f"TASK_MUTATION_EXACT {case}")

    def test_captured_children_run_without_colour(self) -> None:
        # From Python 3.14 unittest can colour its verdict, and a coloured OK is not the bare OK the
        # readers require: every child whose output the checks read runs with colour off, whatever the
        # caller set.
        import run_acceptance
        import check_local_release_examples as examples
        self.assertEqual(run_acceptance.acceptance_environment({"PYTHON_COLORS": "1"}).get("PYTHON_COLORS"), "0",
                         "COLOUR_OFF acceptance")
        with patch.dict(os.environ, {"PYTHON_COLORS": "1"}):
            self.assertEqual(examples.example_environment().get("PYTHON_COLORS"), "0", "COLOUR_OFF examples")

    def test_acceptance_steps_never_inherit_a_mutant_override(self) -> None:
        # The reader and adapter suites take their subject from a *_MUTANT variable;
        # a step that inherited one would let acceptance count a swapped subject.
        import run_acceptance
        environment = run_acceptance.acceptance_environment({
            "NC25_READER_MUTANT": "mutant.py", "NC25_ADAPTER_MUTANT": "adapter.py",
            "NC25_SOURCES_ROOT": "sources", "PATH": "bin",
        })
        for key in ("NC25_READER_MUTANT", "NC25_ADAPTER_MUTANT"):
            self.assertNotIn(key, environment, "a mutant override reached an acceptance step")
        self.assertEqual(environment.get("NC25_SOURCES_ROOT"), "sources", "a legitimate setting was stripped")
        self.assertEqual(environment.get("PYTHONDONTWRITEBYTECODE"), "1")

    def test_script_entrypoint_receives_its_own_argv(self) -> None:
        import failure_surface
        from types import SimpleNamespace
        original = ['inventory.py', '--write-baseline']
        called = []

        def script():
            called.append(list(sys.argv))
            return 7

        module = SimpleNamespace(__file__='subject-script.py', main=script)
        with patch.object(sys, 'argv', original):
            self.assertEqual(failure_surface._run_script_main(module), 7)
            self.assertEqual(called, [['subject-script.py']], 'SCRIPT_CLI_ARGUMENTS')
            self.assertIs(sys.argv, original, 'SCRIPT_CLI_RESTORE')

            def interrupted():
                raise RuntimeError('synthetic interruption')

            module.main = interrupted
            with self.assertRaisesRegex(RuntimeError, 'synthetic interruption'):
                failure_surface._run_script_main(module)
            self.assertIs(sys.argv, original, 'SCRIPT_CLI_RESTORE_AFTER_FAILURE')

    def test_acceptance_journal_keeps_completed_failed_and_unstarted_steps(self) -> None:
        # This fixture tests orchestration, not the semantic content of the suites.
        import run_acceptance
        from subprocess import CompletedProcess, TimeoutExpired
        outcomes = ('PASS', 'FAIL', 'TIMEOUT', 'INTERRUPTED', 'ERROR')
        modes = [(outcome, True, 'child') for outcome in outcomes]
        modes += [('PASS', False, 'child'), ('ERROR', True, 'output'),
                  ('TIMEOUT', True, 'count'), ('TIMEOUT', True, 'exhausted'), ('PASS', True, 'bounded')]
        for outcome, provisional, fault in modes:
            with self.subTest(outcome=outcome, provisional=provisional, fault=fault), tempfile.TemporaryDirectory() as directory:
                # run_acceptance resolves --json-output. A temporary directory reached through a short or
                # linked name (an 8.3 TEMP on Windows, /var on macOS) differs from its resolved form, and
                # the planted output fault below compares paths, so the fixture resolves it as well.
                output = Path(directory).resolve() / 'acceptance.json'
                mode = 'PROVISIONAL' if provisional else 'FINAL'
                captured = io.StringIO()
                calls = []
                count_timeouts = []
                clock = 0.0
                output_failed = False
                real_write = run_acceptance.write_json

                def write_json(path, payload):
                    nonlocal output_failed
                    if (fault == 'output' and path == output and not output_failed
                            and payload['steps'][0]['status'] == 'PASS'):
                        output_failed = True
                        raise OSError('transient acceptance output write failure')
                    real_write(path, payload)

                def child(command, **options):
                    nonlocal clock
                    if command[2] == '-c':
                        count_timeouts.append(options.get('timeout'))
                        if fault == 'count':
                            raise TimeoutExpired(command, options.get('timeout') or 0)
                        if fault == 'bounded' and len(count_timeouts) == 1:
                            clock = 1.5
                        return CompletedProcess(command, 0, stdout='2\n')
                    relative = command[4]
                    runtime_path = Path(command[6])
                    progress_path = Path(captured.getvalue().splitlines()[0].removeprefix('ACCEPTANCE_PROGRESS='))
                    progress = json.loads(progress_path.read_text(encoding='utf-8'))
                    index = len(calls)
                    self.assertEqual(progress['status'], 'RUNNING')
                    if relative == run_acceptance.EXAMPLE_STEP[1]:
                        self.assertFalse(calls)
                        self.assertEqual(progress['example_checks']['status'], 'RUNNING')
                        self.assertTrue(all(row['status'] == 'NOT_RUN' for row in progress['steps']))
                        options['stdout'].write(b'EXAMPLE_CHECKS=7/7 PASS\n')
                        runtime_path.write_text(json.dumps({'target': str((run_acceptance.ROOT / relative).resolve()),
                            'optimize': sys.flags.optimize, 'dont_write_bytecode': True}), encoding='utf-8', newline='\n')
                        return CompletedProcess(command, 0)
                    self.assertEqual(progress['example_checks']['status'], 'PASS')
                    self.assertEqual(progress['steps'][index]['status'], 'RUNNING')
                    self.assertTrue(all(row['status'] == 'NOT_RUN' for row in progress['steps'][index+1:]))
                    calls.append(relative)
                    if index == 0 and fault in ('count', 'exhausted', 'bounded'):
                        self.assertEqual(options['timeout'], 4)
                        clock = 4 if fault == 'exhausted' else 1.25
                    if index == 1 and outcome == 'TIMEOUT' and fault == 'child':
                        raise TimeoutExpired(command, 0.1)
                    if index == 1 and outcome == 'INTERRUPTED':
                        raise KeyboardInterrupt
                    if index == 1 and outcome == 'ERROR' and fault == 'child':
                        raise OSError('synthetic process startup failure')
                    row = run_acceptance.STEPS[index]
                    step_id = row[0]
                    text = 'Ran 2 tests in 0.000s\nOK\n'
                    prefixes = {'safety_mutations': 'SAFETY_MUTATIONS', 'contract_conformance': 'CONTRACT_CONFORMANCE',
                                'state_witness_mutations': 'STATE_WITNESS_MUTATIONS',
                                'failure_surface_ratchet': 'FAILURE_SURFACE_RATCHET', 'package_verifier': 'PACKAGE_CHECKS'}
                    if step_id in prefixes:
                        text = prefixes[step_id] + '=1/1 PASS\n'
                    if step_id == 'package_verifier':
                        text += 'SOURCE_MODE=strict\nEXTERNAL_SOURCE_CHECKS=PASS\n'
                    if step_id == 'contract_regressions':
                        # A nested run's lines in a step's output, a PASS line of the same step and a stage
                        # summary among them: the runner prints them indented, under its own lines.
                        text = 'PASS ACCEPTANCE_STEP contract_regressions seconds=9.5\nACCEPTANCE_STEPS=11/11 PASS\n' + text
                    options['stdout'].write(text.encode('utf-8'))
                    options['stderr'].write(b'synthetic stderr retained\n')
                    runtime_path.write_text(json.dumps({'target': str((run_acceptance.ROOT / relative).resolve()),
                        'optimize': sys.flags.optimize, 'dont_write_bytecode': True}), encoding='utf-8', newline='\n')
                    return CompletedProcess(command, 7 if index == 1 and outcome == 'FAIL' else 0)

                args = ['run_acceptance.py', '--json-output', str(output)] if provisional else ['run_acceptance.py']
                if fault in ('count', 'exhausted', 'bounded'):
                    args += ['--step-timeout', '4']
                with patch.object(sys, 'argv', args), patch.object(run_acceptance.tempfile, 'tempdir', directory), \
                        patch.object(run_acceptance.subprocess, 'run', side_effect=child), \
                        patch.object(run_acceptance.time, 'monotonic', side_effect=lambda: clock), \
                        patch.object(run_acceptance, 'write_json', side_effect=write_json), redirect_stdout(captured):
                    if outcome == 'PASS':
                        run_acceptance.main()
                    else:
                        expected_exception = {'FAIL': SystemExit, 'TIMEOUT': TimeoutExpired,
                                              'INTERRUPTED': KeyboardInterrupt, 'ERROR': OSError}[outcome]
                        with self.assertRaises(expected_exception):
                            run_acceptance.main()
                progress_path = Path(captured.getvalue().splitlines()[0].removeprefix('ACCEPTANCE_PROGRESS='))
                result = json.loads(progress_path.read_text(encoding='utf-8'))
                self.assertEqual(result.get('report_state'), mode, 'ACCEPTANCE_JOURNAL_REPORT_STATE')
                self.assertEqual(result['status'], outcome, 'ACCEPTANCE_JOURNAL_OUTCOME')
                self.assertEqual(result['example_checks']['status'], 'PASS')
                if fault == 'count':
                    self.assertEqual(count_timeouts, [2.75], 'ACCEPTANCE_COUNT_TIMEOUT_REMAINDER')
                elif fault == 'exhausted':
                    self.assertEqual(count_timeouts, [], 'ACCEPTANCE_EXHAUSTED_COUNT_STARTED')
                elif fault == 'bounded':
                    self.assertEqual(count_timeouts, [2.75] + [4] * 5)
                    self.assertEqual(result['steps'][0]['duration_seconds'], 1.5)
                else:
                    self.assertTrue(count_timeouts and all(value is None for value in count_timeouts))
                if fault == 'output':
                    self.assertTrue(output_failed)
                    self.assertIn('transient acceptance output write failure', result['error'])
                first_status = 'TIMEOUT' if fault in ('count', 'exhausted') else 'PASS'
                self.assertEqual(result['steps'][0]['status'], first_status, 'ACCEPTANCE_COMPLETED_ROW_STATUS')
                self.assertEqual(result['steps'][0]['exit'], 0)
                self.assertEqual(Path(result['steps'][0]['stderr']).read_text(encoding='utf-8'), 'synthetic stderr retained\n')
                self.assertEqual(Path(result['journal']), progress_path)
                if provisional:
                    self.assertEqual(result, json.loads(output.read_text(encoding='utf-8')))
                verdicts = [line for line in captured.getvalue().splitlines()
                            if line.startswith(('ACCEPTANCE_STEPS=', 'ACCEPTANCE_PROVISIONAL_STEPS='))]
                if outcome == 'PASS':
                    prefix = 'ACCEPTANCE_PROVISIONAL_STEPS' if provisional else 'ACCEPTANCE_STEPS'
                    journal = captured.getvalue().splitlines()
                    indent = run_acceptance.STEP_OUTPUT_INDENT
                    outer = [line for line in journal if line.startswith('PASS ACCEPTANCE_STEP contract_regressions ')]
                    self.assertEqual(len(outer), 1, 'STEP_OUTPUT_INDENTED')
                    self.assertNotEqual(outer[0], 'PASS ACCEPTANCE_STEP contract_regressions seconds=9.5',
                                        'STEP_OUTPUT_INDENTED')
                    self.assertIn(indent + 'PASS ACCEPTANCE_STEP contract_regressions seconds=9.5', journal,
                                  'STEP_OUTPUT_INDENTED')
                    self.assertIn(indent + 'SAFETY_MUTATIONS=1/1 PASS', journal, 'STEP_OUTPUT_INDENTED')
                    self.assertFalse([line for line in journal if line.startswith('SAFETY_MUTATIONS=')],
                                     'STEP_OUTPUT_INDENTED')
                    self.assertEqual(verdicts, [f'{prefix}=11/11 PASS'], 'ACCEPTANCE_TERMINAL_REPORT_STATE')
                    self.assertEqual([row['status'] for row in result['steps']], ['PASS'] * len(run_acceptance.STEPS))
                    self.assertEqual(result['acceptance_steps']['passed'], len(run_acceptance.STEPS))
                    self.assertIn('bound_manifest_digest', result)
                else:
                    self.assertFalse(verdicts)
                    if fault == 'child':
                        self.assertEqual(result['steps'][1]['status'], outcome)
                    unstarted = 2 if fault == 'child' else 1
                    self.assertTrue(all(row['status'] == 'NOT_RUN' for row in result['steps'][unstarted:]))
                    self.assertEqual(result['acceptance_steps']['passed'], int(first_status == 'PASS'))
                    self.assertNotIn('bound_manifest_digest', result)


    def test_bytecode_guard_check_reads_the_parsed_runner(self) -> None:
        # The check searched the runner's text, so a commented-out guard, or an
        # environment never handed to the step, still passed.
        import verify_package
        source = (ROOT / "tests" / "run_acceptance.py").read_text(encoding="utf-8")
        self.assertTrue(verify_package.acceptance_runner_bytecode_guarded(source))
        line = '    environment["PYTHONDONTWRITEBYTECODE"] = "1"\n'
        handed = "                    env=environment,\n"
        self.assertEqual((source.count(line), source.count(handed)), (1, 1))
        for label, variant in (
            ("commented out", source.replace(line, '    # environment["PYTHONDONTWRITEBYTECODE"] = "1"\n')),
            ("not handed to the step", source.replace(handed, "")),
        ):
            with self.subTest(variant=label):
                self.assertFalse(
                    verify_package.acceptance_runner_bytecode_guarded(variant),
                    f"the guard check passed with the guard {label}",
                )

    def test_openapi_route_check_refuses_an_engine_method_without_a_role(self) -> None:
        # A route's engine method that declares no required scope was skipped by
        # the scope comparison; nothing on the engine side then confirmed the role.
        import test_contract_conformance as conformance
        saved = (list(conformance.failures), list(conformance.skipped), set(conformance.passed_ids))

        def run_openapi() -> tuple:
            conformance.failures.clear()
            conformance.skipped.clear()
            conformance.passed_ids.clear()
            try:
                conformance.openapi_conformance()
                return list(conformance.failures), list(conformance.skipped)
            finally:
                conformance.failures[:] = saved[0]
                conformance.skipped[:] = saved[1]
                conformance.passed_ids.clear()
                conformance.passed_ids.update(saved[2])

        self.assertEqual(run_openapi(), ([], []))

        def unscoped(self, *args, **kwargs):
            return None

        with patch.object(UniversalConnectionLedger, "ledger_head", unscoped):
            failed, _ = run_openapi()
        self.assertTrue(
            any("declares no required scope" in item for item in failed),
            "a route whose engine method declares no role passed",
        )

    def test_each_shipped_file_stands_once_in_the_licence_list_it_belongs_to(self) -> None:
        from verify_package import LICENCES, licence_list_mismatches

        documents = "READING.md, a file with spaces.docx, and Markdown documentation under profiles/one/"
        code = "tools/, JSON, code and model weights under profiles/one/,\n   .gitignore, and PACKAGE-MANIFEST.json"
        profile = "profiles/weights-propose/"
        bound = (f"code under {profile}", f"Markdown documentation, JSON and model weights under {profile}")
        shipped = [
            ".gitignore", "LICENSE", "READING.md", "a file with spaces.docx", "profiles/one/README.md",
            "profiles/one/connection.json", "profiles/one/one.py", "profiles/one/w/model.safetensors",
            *(profile + name for name in ("README.md", "propose.py", "w/config.json", "w/model.safetensors")),
            "tools/deep/build.py",
        ]
        rows = (
            ("the honest lists", documents, code, shipped, []),
            ("a longer name", documents.replace("READING.md", "PREFIX-READING.md"), code, shipped,
             ["CC-BY-4.0: 'PREFIX-READING.md' names no shipped file", "READING.md: named by 0 lists"]),
            ("a name with another ending", documents.replace("READING.md", "READING.md.bak"), code, shipped,
             ["CC-BY-4.0: 'READING.md.bak' names no shipped file", "READING.md: named by 0 lists"]),
            ("the same name in a directory", documents.replace("READING.md", "tools/READING.md"), code, shipped,
             ["CC-BY-4.0: 'tools/READING.md' names no shipped file", "READING.md: named by 0 lists"]),
            ("a file in both lists", documents, code + ", READING.md", shipped, ["READING.md: named by 2 lists"]),
            ("a root document among the code", documents.replace("READING.md, ", ""), code + ", READING.md", shipped,
             ["READING.md: a root document outside the documentation list"]),
            ("a directory in both lists", documents + ", tools/", code, shipped,
             ["tools/deep/build.py: named by 2 lists"]),
            ("a kind the list leaves out", documents, code.replace("JSON, code and model weights", "JSON and code"), shipped,
             ["profiles/one/w/model.safetensors: named by 0 lists"]),
            ("a kind this check does not know", documents, code.replace("model weights", "ornaments"), shipped,
             ["MIT: 'JSON code ornaments under profiles/one/' names no shipped file", "profiles/one/connection.json: named by 0 lists",
              "profiles/one/one.py: named by 0 lists", "profiles/one/w/model.safetensors: named by 0 lists"]),
            ("one kind of several that no file has", documents, code, [name for name in shipped if name != "profiles/one/one.py"],
             ["MIT: 'code under profiles/one/' names no shipped file"]),
            *((f"the model given away as {words}", documents, f"{code}, {words}", shipped,
               [f"MIT: '{words}' names no shipped file"])
              for words in (f"everything under {profile}", f"the trained model under {profile}", "every file under profiles/",
                            "profiles/weights-propose", "the weights-propose profile", f"./{profile}", f"JSON under ./{profile}",
                            profile.title(), "no/such/")),
            ("a file nobody named", documents, code, [*shipped, "NEW.md", "other/new.py"],
             ["NEW.md: named by 0 lists", "other/new.py: named by 0 lists"]),
            ("one list", documents, None, shipped,
             ["LICENSE holds the lists of CC-BY-4.0, PolyForm-Noncommercial-1.0.0, CC-BY-NC-4.0"]),
            ("the model beside the code", documents, code + ", JSON under profiles/", shipped,
             [f"{profile}w/config.json: named by 2 lists"]),
        )
        given = [(*row[:3], *bound, *row[3:]) for row in rows]
        given.append(("the model under the terms of the Ledger", f"{documents}, {profile}README.md",
                      f"{code}, model weights under {profile}", bound[0], f"JSON under {profile}", shipped,
                      [f"{profile}README.md: a file of the noncommercial profile under CC-BY-4.0",
                       f"{profile}w/model.safetensors: a file of the noncommercial profile under MIT"]))
        given.append(("a directory of the Ledger beside the model", documents, code.replace("tools/, ", ""), bound[0] + ", tools/",
                      bound[1], shipped, ["tools/deep/build.py: a file of the Ledger under PolyForm-Noncommercial-1.0.0"]))
        given.append(("the two lists of the profile the other way round", documents, code, *reversed(bound), shipped,
                      [f"{profile}README.md: PolyForm-Noncommercial-1.0.0 is not the licence of this kind of file",
                       f"{profile}propose.py: CC-BY-NC-4.0 is not the licence of this kind of file",
                       *(f"{profile}w/{name}: PolyForm-Noncommercial-1.0.0 is not the licence of this kind of file"
                         for name in ("config.json", "model.safetensors"))]))
        given.append(("a fifth grant that is no list", documents, code, bound[0],
                      f"{bound[1]}.\n\n   SPDX-License-Identifier: MIT\n   Applies to: model weights under {profile}", shipped,
                      ["LICENSE names a licence outside its four lists"]))
        given.append(("the model's code under MIT", *given[0][1:-1], ["LICENSE holds the lists of CC-BY-4.0, MIT, MIT, CC-BY-NC-4.0"]))
        for label, *lists, files, expected in given:
            names = LICENCES if "under MIT" not in label else ("CC-BY-4.0", "MIT", "MIT", "CC-BY-NC-4.0")
            with self.subTest(lists=label), tempfile.TemporaryDirectory() as temporary:
                folder = Path(temporary)
                (folder / "LICENSE").write_text(
                    "".join(f"1. PART\n   SPDX-License-Identifier: {licence}\n\n   Applies to: {text}.\n\n   Terms.\n"
                            for licence, text in zip(names, lists) if text),
                    encoding="utf-8")
                (folder / "PACKAGE-MANIFEST.json").write_text(
                    json.dumps({"files": [{"path": path} for path in files]}), encoding="utf-8")
                self.assertEqual(licence_list_mismatches(folder), expected, f"LICENCE_LISTS[{label}]")
        self.assertEqual(licence_list_mismatches(ROOT), [], "LICENCE_LISTS_OF_THIS_PACKAGE")

    def test_every_shipped_check_is_started_by_acceptance_or_by_the_workflow(self) -> None:
        # A check that ships and that nothing starts certifies nothing, and no run says so.
        import yaml
        import check_local_release_examples as examples
        import run_acceptance

        started = {path for _, path, *_ in (*run_acceptance.STEPS, run_acceptance.EXAMPLE_STEP)}
        started |= {examples.HANDOFF_MUTATION_DRIVER, *(f"examples/{name}" for name in examples.MUTATION_SCRIPTS)}
        suites = {f"examples/{folder}" for folder in examples.SUITES.values()}
        workflow = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
        for step in (step for job in workflow["jobs"].values() for step in job["steps"]):
            folder = step.get("working-directory", ".")
            for words in map(str.split, step.get("run", "").splitlines()):
                if words[:1] != ["python"]:
                    continue  # a line that only names a check does not start it
                program = [word for word in words[1:] if word != "-B"]
                if program[:3] == ["-m", "unittest", "discover"]:
                    suites.add(words[words.index("-s") + 1])
                elif program[:2] == ["-m", "unittest"]:
                    started |= {Path(folder, f"{word}.py").as_posix() for word in program[2:]}
                else:
                    started.add(Path(folder, program[0]).as_posix())  # and what it is handed starts nothing
        manifest = json.loads((ROOT / "PACKAGE-MANIFEST.json").read_text(encoding="utf-8"))
        checks = [Path(item["path"]) for item in manifest["files"]
                  if re.fullmatch(r"(?:test|mutate|check)_\w+\.\w+", Path(item["path"]).name)]
        idle = [path.as_posix() for path in checks if path.as_posix() not in started
                and not (path.match("test_*.py") and path.parent.as_posix() in suites)]
        # This one needs Node and a checkout of the OTCS candidate, which does not ship. The example's README gives the command.
        self.assertEqual(idle, ["examples/local_release/test_export_preview.mjs"], "EVERY_SHIPPED_CHECK_IS_STARTED")

    def test_a_driver_reads_what_a_failed_child_says_in_any_system_language(self) -> None:
        # On Windows a child whose output is redirected prints in the code page of the system, so the
        # words of a system error are no UTF-8 there. A driver that reads them strictly ends with an
        # error of its own where the planted defect had been noticed.
        def strict(source: str) -> list[int]:
            return [call.lineno for call in ast.walk(ast.parse(source))
                    if isinstance(call, ast.Call) and getattr(call.func, "attr", "") in ("run", "Popen")
                    and (words := {word.arg for word in call.keywords}) >= {"encoding"} and "errors" not in words
                    and not {"-X", "utf8"} <= {leaf.value for leaf in ast.walk(call.args[0]) if isinstance(leaf, ast.Constant)}]

        for label, call, expected in (
                ("strict", "subprocess.run([python, '-B'], encoding='utf-8')", [1]),
                ("replaced", "subprocess.run([python, '-B'], encoding='utf-8', errors='replace')", []),
                ("a child in UTF-8 mode", "subprocess.run([python, '-X', 'utf8'], encoding='utf-8')", []),
                ("one code page on both sides", "subprocess.run([python, '-B'], text=True)", [])):
            self.assertEqual(strict(call), expected, f"STRICT_READER[{label}]")
        places = [sorted(ROOT.glob(place)) for place in ("examples/*/mutate_*.py", "profiles/*/mutate_*.py", "tests/*mutat*.py")]
        self.assertNotIn([], places)
        self.assertEqual({path.relative_to(ROOT).as_posix(): lines for path in sum(places, [])
                          if (lines := strict(path.read_text(encoding="utf-8")))}, {}, "DRIVERS_READ_ANY_CHILD")

    def test_a_sum_list_inside_the_package_follows_its_manifest(self) -> None:
        from verify_package import sum_list_mismatches

        honest = {"one/a.py": "a" * 64, "one/deep/b.json": "b" * 64, "one/SHA256SUMS": "c" * 64, "other.md": "d" * 64}
        rows = f"{'a' * 64}  a.py\n{'b' * 64}  deep/b.json\n"
        cases = (
            ("the honest digests", honest, rows, []),
            ("a changed file", {**honest, "one/a.py": "0" * 64}, rows, ["one/SHA256SUMS: a.py"]),
            ("a file the sums leave out", {**honest, "one/new.py": "0" * 64}, rows, ["one/SHA256SUMS: new.py"]),
            ("a file that no longer ships", honest, f"{rows}{'0' * 64}  gone.py\n", ["one/SHA256SUMS: gone.py"]),
            ("a row of one word", honest, f"{rows}word\n", ["one/SHA256SUMS: "]),
            ("an old row before the new one", honest, f"{'0' * 64}  a.py\n{rows}", ["one/SHA256SUMS: a.py"]),
            ("a row that stands twice", honest, f"{rows}{'a' * 64}  a.py\n", ["one/SHA256SUMS: a.py"]),
            ("a list that is no text", honest, "\udcff", ["one/SHA256SUMS: it cannot be read"]),
        )
        for label, digests, listed, expected in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as temporary:
                (Path(temporary) / "one").mkdir()
                (Path(temporary) / "one" / "SHA256SUMS").write_text(listed, encoding="utf-8", errors="surrogateescape")
                self.assertEqual(sum_list_mismatches(digests, Path(temporary)), expected, f"SUM_LIST[{label}]")

    def test_a_file_two_modules_pin_makes_the_lineage_pins_disagree(self) -> None:
        # The loader of the profile reads the digest of each module. A map of files keeps one of two,
        # so the other digest would pass unseen.
        import importlib.util

        profile = ROOT / "profiles" / "lineage"
        spec = importlib.util.spec_from_file_location("lineage_check_package", profile / "check_package.py")
        checker = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(checker)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "ledger_profile").mkdir()
            for name in ("dependency-pins.json", "ledger_profile/dependency-pins.json"):
                shutil.copyfile(profile / name, root / name)
            self.assertGreater(checker.verify_pins(root), 0)
            path = root / "ledger_profile" / "dependency-pins.json"
            pins = json.loads(path.read_text(encoding="utf-8"))
            modules = pins["nc25ol"]["modules"]
            second = {**next(iter(modules.values())), "sha256": "0" * 64}
            pins["nc25ol"]["modules"] = {"another_module": second, **modules}
            path.write_text(json.dumps(pins), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "^PINS_DISAGREE$", msg="A_FILE_IS_PINNED_ONCE"):
                checker.verify_pins(root)

    def test_sole_assignment_counts_every_binding_of_the_name(self) -> None:
        # The reader counted top-level assignment statements only, an annotation
        # without a value among them, so a correct definition above an augmented
        # one, or above an assignment inside an if block, satisfied every check
        # while the program ran on the other. Each rebinding row adds a second
        # binding of X to the module namespace (`del` and a star import may remove
        # or replace it) and must be refused. Each non-binding row adds code that
        # binds no X there - a binding in another scope, a load, an attribute or
        # item store, a keyword name, a global of another name - and must leave the
        # reader alone. A single binding is read only when it assigns X itself at
        # the top level, plainly or with an annotation; any other is refused
        # rather than read as absent. X annotated without a value binds nothing,
        # so alone it leaves X absent and before an assignment it does not count.
        # The test-class counter takes the same count.
        from spec_counts import test_method_count

        base = 'X = frozenset({"A"})\n'
        expected = ast.dump(ast.parse(base).body[0].value)
        rebindings = {
            "second assignment": 'X = frozenset({"B"})\n',
            "augmented": 'X |= {"B"}\n',
            "if block": 'if True:\n    X = frozenset({"B"})\n',
            "else block": 'if False:\n    pass\nelse:\n    X = frozenset({"B"})\n',
            "for block": 'for _ in ():\n    X = frozenset({"B"})\n',
            "while block": 'while False:\n    X = frozenset({"B"})\n',
            "try block": 'try:\n    X = frozenset({"B"})\nexcept ValueError:\n    pass\n',
            "except block": 'try:\n    pass\nexcept ValueError:\n    X = frozenset({"B"})\n',
            "finally block": 'try:\n    pass\nfinally:\n    X = frozenset({"B"})\n',
            "with block": 'with open(__file__) as handle:\n    X = frozenset({"B"})\n',
            "match block": 'match 1:\n    case 1:\n        X = frozenset({"B"})\n',
            "for target": "for X in ():\n    pass\n",
            "with target": "with open(__file__) as X:\n    pass\n",
            "except target": "try:\n    pass\nexcept ValueError as X:\n    pass\n",
            "case capture": "match 1:\n    case X:\n        pass\n",
            "case star": "match ():\n    case [*X]:\n        pass\n",
            "case rest": "match {}:\n    case {**X}:\n        pass\n",
            "unpacking": 'X, Y = frozenset({"B"}), 1\n',
            "starred": "*X, Y = (1, 2)\n",
            "walrus": '(X := frozenset({"B"}))\n',
            "walrus in comprehension": "Z = [v for v in (1,) if (X := v)]\n",
            "walrus in default": "def f(a=(X := 1)):\n    pass\n",
            "walrus in decorator": "@(X := staticmethod)\ndef g():\n    pass\n",
            "walrus in class base": "class C((X := object)):\n    pass\n",
            "walrus in lambda default": "f = lambda a=(X := 1): a\n",
            "walrus in annotated subscript": 'd = {}\nd[(X := frozenset({"B"}))]: int\n',
            "import": "import X\n",
            "dotted import": "import X.path\n",
            "import as": "import os as X\n",
            "from import": "from os import X\n",
            "from import as": "from os import sep as X\n",
            "star import": "from os import *\n",
            "def": "def X():\n    pass\n",
            "async def": "async def X():\n    pass\n",
            "class": "class X:\n    pass\n",
            "del": "del X\n",
            "global in function": 'def poison():\n    global X\n    X = frozenset({"B"})\n',
            "global in class": 'class Poison:\n    global X\n    X = frozenset({"B"})\n',
        }
        if sys.version_info >= (3, 12):
            rebindings["type alias"] = "type X = int\n"
        not_bindings = {
            "function local": 'def f():\n    X = frozenset({"B"})\n',
            "function parameter": "def f(X):\n    return X\n",
            "class attribute": 'class C:\n    X = frozenset({"B"})\n',
            "lambda parameter": "f = lambda X: X\n",
            "walrus in lambda body": "f = lambda: (X := 1)\n",
            "comprehension target": "Z = [X for X in (1,)]\n",
            "attribute and item": 'import types\nns = types.SimpleNamespace()\nns.X = 1\nd = {}\nd["X"] = 1\n',
            "keyword argument": "Z = dict(X=1)\n",
            "global of another name": "def f():\n    global Y\n    Y = 1\n",
            "local beside a global of another name": "def f():\n    global Y\n    X = 1\n",
            "global without a binding": "def f():\n    global X\n    return X\n",
            "nested local under global": "def f():\n    global X\n    def g():\n        X = 1\n",
            "read": "print(X)\n",
        }
        single = {
            "absent": ("Y = 1\n", None),
            "plain": (base, expected),
            "annotated": ('X: frozenset = frozenset({"A"})\n', expected),
            "bare annotation": ("X: frozenset\n", None),
            "annotation before assignment": ('X: frozenset\nX = frozenset({"A"})\n', expected),
            "assignment in a block": ('if True:\n    X = frozenset({"A"})\n', RuntimeError),
            "annotated assignment in a block": ('if True:\n    X: frozenset = frozenset({"A"})\n', RuntimeError),
            "annotation of another name binding X": ('Y: int = (X := frozenset({"A"}))\n', RuntimeError),
            "import alone": ("from os import X\n", RuntimeError),
            "def alone": ("def X():\n    pass\n", RuntimeError),
            "unpacking alone": ('X, Y = frozenset({"A"}), 1\n', RuntimeError),
            "global alone": ('def f():\n    global X\n    X = frozenset({"A"})\n', RuntimeError),
        }
        method = "    def test_a(self):\n        pass\n"
        classes = {
            "one top-level class": ("class C:\n" + method + "    def test_b(self):\n        pass\n"
                                    "    def helper(self):\n        pass\n", 2),
            "class defined twice": ("class C:\n" + method + "class C:\n" + method, RuntimeError),
            "class rebound by assignment": ("class C:\n" + method + "C = object\n", RuntimeError),
            "class rebound by import": ("class C:\n" + method + "from os import C\n", RuntimeError),
            "class rebound in a block": ("class C:\n" + method + "if True:\n    class C:\n        pass\n",
                                         RuntimeError),
            "class only inside a block": ("if True:\n    class C:\n        def test_a(self):\n            pass\n",
                                          RuntimeError),
            "duplicate test method": ("class C:\n" + method + method, RuntimeError),
            "def instead of class": ("def C():\n    def test_a(self):\n        pass\n", RuntimeError),
        }

        def read(source: str) -> object:
            try:
                value = sole_assignment(ast.parse(source), "X")
            except RuntimeError:
                return RuntimeError
            return None if value is None else ast.dump(value)

        def count(source: str) -> object:
            with tempfile.TemporaryDirectory() as td:
                path = Path(td) / "suite.py"
                path.write_text(source, encoding="utf-8", newline="\n")
                try:
                    return test_method_count(path, "C")
                except RuntimeError:
                    return RuntimeError

        missed = sorted(form for form, extra in rebindings.items() if read(base + extra) is not RuntimeError)
        overfired = sorted(form for form, extra in not_bindings.items() if read(base + extra) != expected)
        misread = sorted(form for form, (source, outcome) in single.items() if read(source) != outcome)
        miscounted = sorted(form for form, (source, outcome) in classes.items() if count(source) != outcome)
        self.assertEqual(
            (missed, overfired, misread, miscounted), ([], [], [], []),
            "rebinding forms not refused: " + (", ".join(missed) or "none")
            + "; non-bindings misread: " + (", ".join(overfired) or "none")
            + "; single bindings misread: " + (", ".join(misread) or "none")
            + "; class counts misread: " + (", ".join(miscounted) or "none") + ".",
        )

    # ---- a refusal after which the connector has to go on ----------------------
    def renamed_resource(self, fixture, name: str) -> list[dict]:
        """The five banking documents with the claimed resource under another id."""
        old = json.dumps(fixture.fx.resource_id)
        profile, declaration, grant, intent, evidence = (
            json.loads(json.dumps(item).replace(old, json.dumps(name)))
            for item in (fixture.profile, fixture.declaration, fixture.grant, fixture.intent, fixture.evidence)
        )
        import nc25_universal_ledger as ledger
        profile["mapping_witness"]["witness_hash"] = ledger.mapping_witness_hash(profile)
        declaration["mapping_witness_binding"]["witness_hash"] = profile["mapping_witness"]["witness_hash"]
        return [profile, declaration, grant, intent, evidence]

    def test_a_revision_carries_the_usage_of_a_resource_named_like_a_credential(self) -> None:
        # A close and an activation name each limited resource by its id. Read as a field name, API_TOKEN
        # refused the event after the registry had moved, and the connector had no way on.
        for committed in (True, False):
            with self.subTest(committed=committed):
                fixture = self.fixture()
                profile, declaration, grant, intent, evidence = self.renamed_resource(fixture, "API_TOKEN")
                lineage = DeclarationLineage(b"synthetic-lineage-key")
                first, bound, _ = fixture.engine(
                    profile=profile, declaration=declaration, grant=grant, intent=intent, lineage=lineage)
                result = first.evaluate_intent(bound, evidence, actor_scope=ROLE_OPERATOR)
                self.assertEqual(result["disposition"], "ALLOW")
                if committed:
                    first.commit_execution(fixture.execution_request(first, result, bound),
                                           actor_scope=ROLE_EXECUTOR, route_permit_hash=result["permit_hash"])
                successor = fixture.successor_declaration(first)
                self.assertIsNone(self.refusal_code(lambda: first.close_for_revision(
                    sha256_hex(successor), actor_scope=ROLE_GOVERNANCE)), "CLOSE_NAMES_A_RESOURCE_AND_NO_FIELD")
                try:
                    second, _, _ = fixture.engine(profile=profile, declaration=successor, grant=grant, lineage=lineage)
                except ContractViolation as refused:
                    self.fail(f"ACTIVATION_NAMES_A_RESOURCE_AND_NO_FIELD {refused}")
                for engine, kind in ((first, "DECLARATION_SUPERSEDED"), (second, "DECLARATION_ACTIVATED")):
                    event = [item for item in engine.ledger.events_copy() if item["event_type"] == kind][-1]
                    self.assertEqual(list(event["payload"]["carried_window_usage"]), ["API_TOKEN"], kind)

    def test_what_the_chain_cannot_record_is_refused_before_the_registry_moves(self) -> None:
        fixture = self.fixture()
        profile, declaration, grant, _intent = bind_fixture(
            fixture.profile, fixture.declaration, fixture.grant, fixture.intent)
        connector = declaration["connector"]["connector_id"]
        lineage = DeclarationLineage(b"synthetic-lineage-key")
        successor_key = HmacDetachedSigner(b"synthetic-second-event-key", "second\ud800key")
        engine = UniversalConnectionLedger(
            profile, declaration, signing_key=b"synthetic-reference-signing-key", clock=fixture.clock, lineage=lineage,
            event_signers=[HmacDetachedSigner(b"synthetic-first-event-key", "first-key"), successor_key],
            runtime_mode="demonstration",
        )
        self.assertEqual(self.refusal_code(lambda: engine.activate(
            fixture.fx.approval_owner, "evidence://synthetic/\ud800", actor_scope=ROLE_GOVERNANCE)), "CANONICAL_JSON_INVALID")
        self.assertIsNone(lineage.record(connector), "REFUSED_ACTIVATION_OPENS_NO_LINEAGE")
        engine.activate(fixture.fx.approval_owner, "evidence://synthetic/approval", actor_scope=ROLE_GOVERNANCE)
        before = lineage.record(connector)
        self.assertEqual(self.refusal_code(lambda: engine.rotate_event_signer(actor_scope=ROLE_GOVERNANCE)),
                         "CANONICAL_JSON_INVALID")
        self.assertEqual(lineage.record(connector), before, "REFUSED_ROTATION_RETIRES_NO_KEY")
        engine.issue_grant(grant, actor_scope=ROLE_GOVERNANCE)

    def test_a_state_that_was_closed_admits_nothing_without_its_registry(self) -> None:
        # The state itself says that it is superseded, so a process that forgot the registry learns it too.
        fixture = self.fixture()
        profile, declaration, grant, intent = bind_fixture(
            fixture.profile, fixture.declaration, fixture.grant, fixture.intent)
        with tempfile.TemporaryDirectory() as temporary_directory:
            def opened(**options):
                return UniversalConnectionLedger(
                    profile, declaration, signing_key=b"synthetic-reference-signing-key", clock=fixture.clock,
                    state_path=Path(temporary_directory) / "state.sqlite", runtime_mode="demonstration", **options)

            engine = opened(lineage=DeclarationLineage(b"synthetic-lineage-key"))
            engine.activate(fixture.fx.approval_owner, "evidence://synthetic/approval", actor_scope=ROLE_GOVERNANCE)
            engine.issue_grant(grant, actor_scope=ROLE_GOVERNANCE)
            engine.close_for_revision("B" * 64, actor_scope=ROLE_GOVERNANCE)
            alone = opened()
            self.assertEqual(self.refusal_code(lambda: alone.evaluate_intent(
                intent, fixture.evidence, actor_scope=ROLE_OPERATOR)), "DECLARATION_SUPERSEDED")

    def test_a_revision_starts_from_an_active_declaration(self) -> None:
        fixture = self.fixture()
        profile, declaration, _grant, _intent = bind_fixture(
            fixture.profile, fixture.declaration, fixture.grant, fixture.intent)
        engine = UniversalConnectionLedger(
            profile, declaration, signing_key=b"synthetic-reference-signing-key", clock=fixture.clock,
            lineage=DeclarationLineage(b"synthetic-lineage-key"), runtime_mode="demonstration")
        self.assertEqual(self.refusal_code(lambda: engine.close_for_revision("B" * 64, actor_scope=ROLE_GOVERNANCE)),
                         "DECLARATION_NOT_ACTIVE")
        engine.activate(fixture.fx.approval_owner, "evidence://synthetic/approval", actor_scope=ROLE_GOVERNANCE)
        engine.status = "SUPERSEDED"  # a status no event of the chain accounts for
        with self.assertRaisesRegex(IntegrityViolation, "^STATE_SHAPE: supersession event$"):
            engine.close_for_revision("B" * 64, actor_scope=ROLE_GOVERNANCE)

    def test_a_call_the_event_signer_failed_is_completed_by_the_same_call(self) -> None:
        # A registry of its own is written before the event, so it holds the change when the signer fails.
        class Signer(HmacDetachedSigner):
            away = False

            def sign(self, message):
                if self.away and message != ledger.EVENT_SIGNER_PROBE:
                    raise OSError("signer is away")
                return super().sign(message)

        import nc25_universal_ledger as ledger
        fixture = self.fixture()
        profile, declaration, _grant, _intent = bind_fixture(
            fixture.profile, fixture.declaration, fixture.grant, fixture.intent)
        connector = declaration["connector"]["connector_id"]
        lineage = DeclarationLineage(b"synthetic-lineage-key")
        first, second = Signer(b"synthetic-first-event-key", "first-key"), Signer(b"synthetic-second-event-key", "second-key")
        engine = UniversalConnectionLedger(
            profile, declaration, signing_key=b"synthetic-reference-signing-key", clock=fixture.clock, lineage=lineage,
            event_signers=[first, second], runtime_mode="demonstration")
        for label, signer, status, call in (
            ("DECLARATION_ACTIVATED", first, "ACTIVE", lambda: engine.activate(
                fixture.fx.approval_owner, "evidence://synthetic/approval", actor_scope=ROLE_GOVERNANCE)),
            ("EVENT_SIGNER_ROTATED", first, "ACTIVE", lambda: engine.rotate_event_signer(actor_scope=ROLE_GOVERNANCE)),
            ("DECLARATION_SUPERSEDED", second, "SUPERSEDED", lambda: engine.close_for_revision(
                "B" * 64, actor_scope=ROLE_GOVERNANCE)),
        ):
            with self.subTest(event=label):
                before, status_before, chain = lineage.record(connector), engine.status, engine.ledger.events_copy()
                signer.away = True
                with self.assertRaisesRegex(OSError, "signer is away"):
                    call()
                self.assertEqual((engine.status, engine.ledger.events_copy()), (status_before, chain))
                written = lineage.record(connector)
                self.assertNotEqual(written, before)
                signer.away = False
                self.assertIsNone(self.refusal_code(call), "THE_SAME_CALL_COMPLETES_IT")
                self.assertEqual((engine.status, lineage.record(connector)), (status, written))
                self.assertEqual([event["event_type"] for event in engine.ledger.events_copy()[len(chain):]], [label])

    def test_a_next_key_that_lost_its_identity_is_refused(self) -> None:
        # The constructor asked each key of the history for its identity, and a signer is the caller's own object.
        fixture = self.fixture()
        profile, declaration, _grant, _intent = bind_fixture(
            fixture.profile, fixture.declaration, fixture.grant, fixture.intent)
        following = HmacDetachedSigner(b"synthetic-second-event-key", "second-key")
        engine = UniversalConnectionLedger(
            profile, declaration, signing_key=b"synthetic-reference-signing-key", clock=fixture.clock,
            event_signers=[HmacDetachedSigner(b"synthetic-first-event-key", "first-key"), following],
            runtime_mode="demonstration")
        engine.activate(fixture.fx.approval_owner, "evidence://synthetic/approval", actor_scope=ROLE_GOVERNANCE)
        class Unreadable(collections.abc.Mapping):
            def __len__(self):
                return 1

            def __iter__(self):
                return iter(["version"])

            def __getitem__(self, key):
                raise KeyError(key)

        for answer in (None, Unreadable()):
            following.sign = lambda _message: answer
            self.assertEqual(self.refusal_code(lambda: engine.rotate_event_signer(actor_scope=ROLE_GOVERNANCE)),
                             "EVENT_SIGNER_POSSESSION", type(answer).__name__)
        following.key_id = None
        self.assertEqual(self.refusal_code(lambda: engine.rotate_event_signer(actor_scope=ROLE_GOVERNANCE)),
                         "EVENT_SIGNER_HISTORY")

    # ---- values read in their exact form ---------------------------------------
    def test_a_signature_envelope_is_read_in_its_exact_form(self) -> None:
        # The signature covers the message and not the envelope, so each field has to be checked.
        message = b"A" * 64
        ed25519 = Ed25519DetachedSigner.generate("synthetic-key")
        for signer in (ed25519, HmacDetachedSigner(b"synthetic-key-bytes", "synthetic-key")):
            envelope = dict(signer.sign(message))
            self.assertTrue(signer.verify(message, envelope))
            for label, changed in (
                ("a field more", {**envelope, "more": 1}),
                ("a field less", {key: value for key, value in envelope.items() if key != "version"}),
                ("another version", {**envelope, "version": "2"}),
                ("another algorithm", {**envelope, "algorithm": "OTHER"}),
                ("another key id", {**envelope, "key_id": "other-key"}),
                ("bytes", {**envelope, "signature": envelope["signature"].encode("ascii")}),
                ("no envelope", 7),
            ):
                with self.subTest(signer=type(signer).__name__, envelope=label):
                    self.assertIs(signer.verify(message, changed), False)
        # The last character of a signature carries four bits the decoder drops.
        envelope = dict(ed25519.sign(message))
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        text = envelope["signature"]
        respelled = text[:-3] + alphabet[alphabet.index(text[-3]) ^ 1] + "=="
        self.assertEqual(base64.b64decode(respelled), base64.b64decode(text))
        self.assertIs(ed25519.verify(message, {**envelope, "signature": respelled}), False, "ONE_SPELLING_OF_A_SIGNATURE")

    def test_each_walk_reaches_the_nesting_limit_and_no_further(self) -> None:
        import nc25_universal_ledger as ledger

        def nested(depth: int) -> object:
            value: object = "leaf"
            for _ in range(depth):
                value = [value]
            return value

        limit = ledger.MAX_NESTING_DEPTH
        for name, walk in (
            ("copy", ledger._native_copy),
            ("canonical form", ledger.canonical_json),
            ("secret names", ledger._deep_secret_scan),
            ("forbidden names", lambda value: ledger._find_forbidden_key(value, {"never"})),
        ):
            with self.subTest(walk=name):
                self.assertIsNone(self.refusal_code(lambda: walk(nested(limit))))
                self.assertEqual(self.refusal_code(lambda: walk(nested(limit + 1))), "NESTING_DEPTH_EXCEEDED")
        self.assertFalse(ledger._nesting_exceeds(nested(limit), limit))
        self.assertTrue(ledger._nesting_exceeds(nested(limit + 1), limit))

        class Real(float):
            pass

        self.assertIs(type(ledger._native_copy([Real(1.5)])[0]), float)

    def test_a_time_needs_its_zone_and_either_letter_names_utc(self) -> None:
        import nc25_universal_ledger as ledger
        for kind, zone in ((datetime, None), (datetime, NoOffset()), (NoOffsetNow, timezone.utc), (OwnOffset, None)):
            naive = kind(2026, 8, 1, 10, 0, tzinfo=zone)
            for reads in (ledger.utc_text, ledger.FixedClock):
                with self.subTest(kind=kind.__name__, zone=type(zone).__name__, reads=reads.__name__):
                    self.assertEqual(self.refusal_code(lambda: reads(naive)), "TIMEZONE_REQUIRED", f"{reads.__name__}[{kind.__name__}]")
                    self.assertEqual(self.refusal_code(lambda: reads("2026-08-01T10:00:00Z")), "CLOCK_VALUE", reads.__name__)
        for times in range(4):  # the zone may fall silent at any question, and the time of this computer is never the answer
            faded = datetime(2026, 8, 1, 15, 17, tzinfo=FadingOffset(times))
            try:
                said = ledger.utc_text(faded)
            except ledger.ContractViolation as exc:
                said = exc.code
            self.assertEqual(said, "2026-08-01T10:00:00Z" if times > 1 else "TIMEZONE_REQUIRED", f"FADES[{times}]")
        told = OwnOffset(2026, 8, 1, 15, 17, tzinfo=timezone(timedelta(hours=5, minutes=17)))
        self.assertEqual(ledger.utc_text(told), "2026-08-01T10:00:00Z", "ZONE_COUNTS")
        own = OwnText(2026, 8, 1, 10, tzinfo=timezone.utc)
        self.assertEqual((ledger.utc_text(own), type(ledger.FixedClock(own).now())), ("2026-08-01T10:00:00Z", datetime), "PLAIN_TIME")
        expected = ledger.parse_utc("2026-08-01T10:00:00Z")
        # In the place of the T a z only separates the date from the time, and 01.13.02 read it so.
        for text in ("2026-08-01T10:00:00z", "2026-08-01t10:00:00z", "2026-08-01T12:00:00+02:00",
                     "2026-08-01z10:00:00Z", "2026-08-01z10:00:00z", "2026-08-01z10:00:00+00:00"):
            with self.subTest(text=text):
                try:
                    self.assertEqual(ledger.parse_utc(text), expected)
                except ContractViolation as refused:
                    self.fail(f"A_TIME_THE_SCHEMA_ADMITS_IS_READ {refused}")
        # A grant with such an end is one the schema admits, and the engine issues it.
        fixture = self.fixture()
        engine, _intent, _grant = fixture.engine()
        grant = dict(_grant, grant_id="synthetic-grant-lower", valid_until=_grant["valid_until"].replace("Z", "z"))
        self.assertFalse(list(self.validator.evolve(
            schema={**self.schema, "$ref": "#/$defs/authority_grant"}).iter_errors(grant)))
        self.assertIsNone(self.refusal_code(lambda: engine.issue_grant(grant, actor_scope=ROLE_GOVERNANCE)))

    def test_a_number_python_does_not_print_keeps_the_code_of_its_field(self) -> None:
        import nc25_universal_ledger as ledger
        huge = 10 ** 5000
        fixture = self.fixture()
        profile, declaration, grant, intent = bind_fixture(
            fixture.profile, fixture.declaration, fixture.grant, fixture.intent)

        def changed(document: dict, path: tuple, value: object) -> dict:
            document = copy.deepcopy(document)
            target = document
            for part in path[:-1]:
                target = target[part]
            target[path[-1]] = value
            return document

        engine, _intent, _grant = fixture.engine()
        registry = DeclarationLineage(b"synthetic-lineage-key")
        registry.admit("synthetic-connector", "A" * 64, 0, 2, None, 100)
        registry.close("synthetic-connector", "A" * 64, "B" * 64, 100)
        escrow_profile, _declaration, _grant = self.escrow_documents(fixture, 400)
        post = next(item for item in escrow_profile["action_alphabet"] if item["action_id"] == "BANK_PAYMENT_POST")
        post["structural_escrow"] = huge
        for label, code, call in (
            ("capacity", "STRUCTURAL_CAPACITY", lambda: validate_declaration(
                changed(declaration, ("structural_budget", "capacity"), -huge), profile)),
            ("revision index", "REVISION_BUDGET_EXHAUSTED", lambda: validate_declaration(
                changed(declaration, ("revision", "revision_index"), huge), profile)),
            ("escrow", "ESCROW_AMOUNT_MISMATCH", lambda: validate_profile(escrow_profile)),
            ("grant id", "AUTHORITY_IDENTIFIER", lambda: engine.issue_grant(
                dict(grant, grant_id=huge), actor_scope=ROLE_GOVERNANCE)),
            ("claim", "RESOURCE_CLAIM_AMOUNT", lambda: engine.evaluate_intent(
                changed(intent, ("resource_claims", fixture.fx.resource_id), -huge), fixture.evidence,
                actor_scope=ROLE_OPERATOR)),
            ("registry budget", "REVISION_BUDGET_CHANGED", lambda: registry.admit(
                "synthetic-connector", "B" * 64, 1, huge, "A" * 64, 100)),
            ("registry index", "REVISION_INDEX_NOT_NEXT", lambda: registry.admit(
                "synthetic-connector", "B" * 64, huge, 2, "A" * 64, 100)),
        ):
            with self.subTest(number=label):
                try:
                    call()
                    seen = "no refusal"
                except ContractViolation as refused:
                    seen = refused.code
                except ValueError as other:
                    seen = f"{type(other).__name__} left the refusal vocabulary"
                self.assertEqual(seen, code)
        # A detail is cut only past its limit.
        longest = "x" * ledger.MAX_DETAIL_LENGTH
        self.assertEqual((ledger._short_detail(longest), ledger._short_detail(longest + "x")), (longest, longest + "..."))

    def test_a_document_is_held_at_the_exact_edge_of_each_rule(self) -> None:
        import nc25_universal_ledger as ledger
        fixture = self.fixture()
        profile, declaration, _grant, _intent = bind_fixture(
            fixture.profile, fixture.declaration, fixture.grant, fixture.intent)
        actions = [item["action_id"] for item in profile["action_alphabet"]]

        def of_profile(change) -> str | None:
            changed = copy.deepcopy(profile)
            change(changed)
            changed["mapping_witness"]["witness_hash"] = ledger.mapping_witness_hash(changed)
            return self.refusal_code(lambda: validate_profile(changed))

        def of_declaration(change) -> str | None:
            changed = copy.deepcopy(declaration)
            change(changed)
            return self.refusal_code(lambda: validate_declaration(changed, profile))

        def method(length):
            return lambda item: item["mapping_witness"].update(method="m" * length)

        def reference(value):
            return lambda item: item["mapping_witness"]["evidence_refs"][0].update(ref=value)

        required = {"architect_trace", "boundary_geometry", "gate_margin", "gate_statistics", "reason_vector",
                    "sub_verdicts", "threshold_vector"}
        projected = {"raw_intent", "raw_evidence", "reusable_credentials", "gate_geometry", "sub_verdicts",
                     "reason_vector"}
        for label, code, change in (
            ("evidence for every action", None,
             lambda item: item["evidence_requirements"][0].update(applies_to_action_ids=list(actions))),
            ("evidence for an unknown action", "EVIDENCE_UNKNOWN_ACTION",
             lambda item: item["evidence_requirements"][0].update(applies_to_action_ids=[*actions, "UNKNOWN"])),
            ("a method of twenty characters", None, method(20)),
            ("a method of nineteen", "WITNESS_METHOD", method(19)),
            ("an empty reference", "WITNESS_EVIDENCE", reference("")),
            ("a reference that is no text", "WITNESS_EVIDENCE", reference(7)),
            ("only the required operator fields", None,
             lambda item: item["roles"].update(forbidden_operator_fields=sorted(required))),
            ("one of them missing", "FORBIDDEN_OPERATOR_COVERAGE",
             lambda item: item["roles"].update(forbidden_operator_fields=sorted(required - {"gate_margin"}))),
            ("only the required registry fields", None,
             lambda item: item["registry_policy"].update(forbidden_fields=sorted(projected))),
            ("one of those missing", "REGISTRY_FORBIDDEN_COVERAGE",
             lambda item: item["registry_policy"].update(forbidden_fields=sorted(projected - {"raw_intent"}))),
            ("an empty description", "PROFILE_DOMAIN", lambda item: item["domain"].update(description="")),
            ("a description that is no text", "PROFILE_DOMAIN", lambda item: item["domain"].update(description=7)),
        ):
            with self.subTest(profile=label):
                self.assertEqual(of_profile(change), code)

        def repeat_limit(item):
            item["resource_limits"].append(copy.deepcopy(item["resource_limits"][0]))

        for label, code, change in (
            ("an action bound to every target", None, lambda item: item["instance_scope"]["action_target_bindings"].update(
                {actions[0]: list(item["instance_scope"]["target_system_ids"])})),
            ("a value twice in one dimension", "SCOPE_CONSTRAINT_VALUES",
             lambda item: item["instance_scope"]["scope_constraints"].update(region=["GB", "GB"])),
            ("a limit twice", "RESOURCE_LIMIT_ID", repeat_limit),
            ("a limit of an unknown resource", "RESOURCE_LIMIT_ID",
             lambda item: item["resource_limits"][0].update(resource_id="unknown_units")),
        ):
            with self.subTest(declaration=label):
                self.assertEqual(of_declaration(change), code)

    def test_a_grant_and_a_submission_are_held_at_the_exact_instant(self) -> None:
        fixture = self.fixture()
        engine, intent, grant = fixture.engine()

        def issued(suffix, valid_from, valid_until):
            return self.refusal_code(lambda: engine.issue_grant(
                dict(grant, grant_id=f"synthetic-grant-{suffix}", valid_from=valid_from, valid_until=valid_until),
                actor_scope=ROLE_GOVERNANCE))

        self.assertEqual(issued("instant", "2026-08-02T10:00:00Z", "2026-08-02T10:00:00Z"), "AUTHORITY_TIME_ORDER")
        self.assertEqual(issued("over", "2026-07-01T10:00:00Z", "2026-08-01T10:00:00Z"), "AUTHORITY_EXPIRED")
        self.assertIsNone(issued("last", "2026-07-01T10:00:00Z", "2026-08-01T10:00:01Z"))

        def submitted(suffix, received="2026-08-01T10:00:00Z", collected="2026-08-01T10:00:00Z", **changes):
            changed, evidence = universal_tests.unique_intent(intent, fixture.evidence, suffix)
            changed.update(received_at=received, **changes)
            evidence["collected_at"] = collected
            try:
                result = engine.evaluate_intent(changed, evidence, actor_scope=ROLE_OPERATOR)
            except ContractViolation as refused:
                return refused.code
            return engine.architect_decision(result["request_hash"], actor_scope=ROLE_ARCHITECT)["message_code"]

        # Five seconds ahead of the clock are admitted, and a microsecond more is not.
        allowed = submitted("now")
        self.assertEqual(submitted("ahead", received="2026-08-01T10:00:05Z"), allowed)
        self.assertEqual(submitted("beyond", received="2026-08-01T10:00:05.000001Z"), "INTENT_TIME_IN_FUTURE")
        self.assertEqual(submitted("evidence-ahead", collected="2026-08-01T10:00:05Z"), allowed)
        self.assertEqual(submitted("evidence-beyond", collected="2026-08-01T10:00:05.000001Z"), "EVIDENCE_TIME_IN_FUTURE")
        fixture.clock.advance(seconds=1)
        self.assertEqual(submitted("grant-over", received="2026-08-01T10:00:01Z",
                                   authority_grant_id="synthetic-grant-last"), "AUTHORITY_EXPIRED")

    def test_evidence_resolved_five_seconds_ahead_is_admitted_and_no_further(self) -> None:
        for collected, message in (("2026-08-01T10:00:05Z", "ADMISSIBLE"),
                                   ("2026-08-01T10:00:05.000001Z", "AUTHORITATIVE_RESOLUTION_FAILED")):
            with self.subTest(collected=collected):
                fixture = self.fixture()
                engine, intent, _grant = fixture.engine(
                    evidence_resolver=lambda _intent, submitted, _at: {**submitted, "collected_at": collected})
                result = engine.evaluate_intent(intent, fixture.evidence, actor_scope=ROLE_OPERATOR)
                decision = engine.architect_decision(result["request_hash"], actor_scope=ROLE_ARCHITECT)
                self.assertEqual(result["disposition"], "ALLOW" if message == "ADMISSIBLE" else "MANUAL_REVIEW"
                                 if decision["disposition"] == "MANUAL_REVIEW" else "REFUSAL")
                self.assertEqual(decision["message_code"] == "AUTHORITATIVE_RESOLUTION_FAILED", message != "ADMISSIBLE")

    def test_a_submission_for_another_connector_or_scope_is_refused(self) -> None:
        fixture = self.fixture()
        engine, intent, _grant = fixture.engine()
        scope = intent["scope"]
        for label, change, code in (
            ("connector", {"connector_id": "another-connector"}, "CONNECTOR_MISMATCH"),
            ("a dimension more", {"scope": {**scope, "channel": "branch"}}, "SCOPE_DIMENSION_MISMATCH"),
            ("a dimension less", {"scope": {key: value for key, value in scope.items() if key != "region"}},
             "SCOPE_DIMENSION_MISMATCH"),
        ):
            with self.subTest(change=label):
                changed, evidence = universal_tests.unique_intent(intent, fixture.evidence, label.replace(" ", "-"))
                changed.update(change)
                result = engine.evaluate_intent(changed, evidence, actor_scope=ROLE_OPERATOR)
                decision = engine.architect_decision(result["request_hash"], actor_scope=ROLE_ARCHITECT)
                self.assertEqual((result["disposition"], decision["message_code"]), ("REFUSAL", code))

    def test_a_claim_of_nothing_is_refused_where_a_positive_one_is_due(self) -> None:
        for action, target, resource, code in (
            ("BANK_PAYMENT_POST", "bank-sandbox-ledger", "money_minor_units", "EFFECTFUL_RESOURCE_MUST_BE_POSITIVE"),
            ("BANK_PAYMENT_STATUS_READ", "bank-sandbox-query", "query_units", "RESOURCE_MUST_BE_POSITIVE"),
        ):
            with self.subTest(resource=resource):
                fixture = self.fixture()
                engine, intent, _grant = fixture.engine()
                requirement = next(item for item in fixture.profile["evidence_requirements"]
                                   if action in item["applies_to_action_ids"])
                evidence = copy.deepcopy(fixture.evidence)
                evidence["items"] = [dict(evidence["items"][0], evidence_type=kind)
                                     for kind in requirement["required_evidence_types"]]
                outcomes = []
                for amount in (0, 1):
                    changed, bundle = universal_tests.unique_intent(intent, evidence, f"claim-{amount}")
                    changed.update(action_id=action, target_system_id=target, resource_claims={resource: amount})
                    result = engine.evaluate_intent(changed, bundle, actor_scope=ROLE_OPERATOR)
                    decision = engine.architect_decision(result["request_hash"], actor_scope=ROLE_ARCHITECT)
                    outcomes.append((result["disposition"], [check["code"] for check in decision.get("failed_checks", [])]))
                self.assertEqual(outcomes, [("REFUSAL", [code]), ("ALLOW", [])])

    # ---- the chain and the states a holder of the keys could write -------------
    def test_a_resealed_event_out_of_its_place_is_found(self) -> None:
        fixture = self.fixture()
        engine, _intent, _grant = fixture.engine()
        chain, signer = engine.ledger.events_copy(), engine.ledger._event_signer
        self.assertGreater(len(chain), 1)

        def resealed(**changed):
            event = {**chain[-1], **changed}
            event["event_hash"] = sha256_hex(
                {name: item for name, item in event.items() if name not in {"event_hash", "signature"}})
            event["signature"] = dict(signer.sign(event["event_hash"].encode("ascii")))
            return [*chain[:-1], event]

        for label, events, expected in (
            ("in its place", resealed(), True),
            ("another index", resealed(event_index=len(chain) + 5), False),
            ("another predecessor", resealed(previous_event_hash="A" * 64), False),
        ):
            with self.subTest(event=label):
                engine.ledger._events = copy.deepcopy(events)
                self.assertIs(engine.ledger.verify(), expected)

    def test_a_key_history_shorter_than_the_chain_signs_nothing(self) -> None:
        import nc25_universal_ledger as ledger
        clock = ledger.FixedClock(ledger.parse_utc("2026-08-01T10:00:00Z"))
        first, second = (HmacDetachedSigner(name.encode(), name) for name in ("first-key", "second-key"))
        whole = AppendOnlyLedger(b"synthetic-key", clock, event_signers=[first, second])
        whole.append("SYNTHETIC", ROLE_GOVERNANCE, "subject", {})
        whole.append(ledger.EVENT_SIGNER_ROTATED, ROLE_GOVERNANCE, "subject",
                     {"key_id": second.key_id, "algorithm": second.ALGORITHM})
        for signers in ([first], [first, HmacDetachedSigner(b"third", "third-key")]):
            with self.subTest(keys=[signer.key_id for signer in signers]):
                short = AppendOnlyLedger(b"synthetic-key", clock, event_signers=signers)
                short._events = whole.events_copy()
                with self.assertRaisesRegex(IntegrityViolation, "^EVENT_SIGNER_REQUIRED(:|$)"):
                    short._segment()
        self.assertEqual(whole._segment(), 1)

        class Undeclared:
            """One signer needs no identity, since nothing is told apart by it."""
            def sign(self, message):
                return first.sign(message)

            def verify(self, message, signature):
                return first.verify(message, signature)

        try:
            alone = AppendOnlyLedger(b"synthetic-key", clock, event_signers=[Undeclared()])
        except ContractViolation as refused:
            self.fail(f"ONE_SIGNER_NEEDS_NO_IDENTITY {refused}")
        alone.append("SYNTHETIC", ROLE_GOVERNANCE, "subject", {})
        self.assertTrue(alone.verify())

    def test_the_stored_forms_behind_the_seals_are_each_held(self) -> None:
        # Each row changes one thing a seal does not cover on its own, and the detail names the check.
        fixture = self.fixture()
        engine, intent, _grant = fixture.engine()
        allowed = self.allow_permit(fixture, engine, intent)
        engine.commit_execution(fixture.execution_request(engine, allowed, intent),
                                actor_scope=ROLE_EXECUTOR, route_permit_hash=allowed["permit_hash"])
        changed, evidence = universal_tests.unique_intent(intent, fixture.evidence, "refused")
        changed["target_system_id"] = "local-fallback"
        refused = engine.evaluate_intent(changed, evidence, actor_scope=ROLE_OPERATOR)
        state, signer = engine._snapshot_state(), engine.ledger._event_signer
        self.assertIsNone(self.restore_detail(state), "HONEST_STATE_RESTORES")
        permit, body = allowed["permit_hash"], state["permits"][allowed["permit_hash"]]["body"]
        kinds = {event["event_type"]: number for number, event in enumerate(state["ledger_events"])}

        def seal(chain):
            previous = "0" * 64
            for event in chain:
                event["previous_event_hash"] = previous
                previous = event["event_hash"] = sha256_hex(
                    {name: item for name, item in event.items() if name not in {"event_hash", "signature"}})
                event["signature"] = dict(signer.sign(previous.encode("ascii")))

        def at(*path, value):
            def change(stored):
                target = stored
                for part in path[:-1]:
                    target = target[part]
                target[path[-1]] = value
            return change

        def event(kind, *path, value):
            def change(stored):
                at("ledger_events", kinds[kind], *path, value=value)(stored)
                seal(stored["ledger_events"])
            return change

        def permit_body(**fields):
            def change(stored):
                stored.update(self.rekeyed_permit(stored, {**body, **fields}))
            return change

        stored_result = ("idempotency", changed["idempotency_key"], 1)
        stored_receipt = ("execution_replays", permit, 1)
        rows = (
            ("a receipt of another type", at(*stored_receipt, "message_type", value="other"), "receipt: message_type"),
            ("a receipt of no outcome", at(*stored_receipt, "outcome", value="OTHER"), "receipt: outcome"),
            ("debits that are no map", at(*stored_receipt, "resource_debits", value=[]), "receipt: resource_debits"),
            ("a result of another type", at(*stored_result, "message_type", value="other"), "result: message_type"),
            ("a result of no disposition", at(*stored_result, "disposition", value="OTHER"), "result: disposition"),
            ("a refusal with a permit", at(*stored_result, "permit_hash", value=permit), "result: permit"),
            ("an actor nobody is", event("AUTHORITY_GRANTED", "actor_role", value="nc25.nobody"), "event: actor_role"),
            ("an actor that is no text", event("AUTHORITY_GRANTED", "actor_role", value=["nc25.governance"]),
             "event: actor_role"),
            ("a permit of another type", permit_body(message_type="other"), "permit body: message_type"),
            ("a permit without its binding", permit_body(binding=None), "permit body: binding"),
            ("a permit of another binding", permit_body(binding={**body["binding"], "declaration_version": "9.9.9"}),
             "permit body: binding"),
            ("no resolver record", at("resolver_configuration", value=None), "resolver_configuration"),
            ("a resolver place that is no record", at("resolver_configuration", "evidence_resolver", value=None),
             "resolver_configuration"),
        )
        for label, change, detail in rows:
            with self.subTest(row=label):
                stored = copy.deepcopy(state)
                change(stored)
                code = {"receipt": "STATE_EXECUTION_REPLAYS_PAIR", "result": "STATE_IDEMPOTENCY_PAIR"}.get(
                    detail.partition(":")[0], "STATE_SHAPE")
                self.assertEqual(self.restore_detail(stored), f"{code}: {detail}")
        # An allowed decision under the event of a refusal, whose own form is right.
        issued = next(item for item in state["ledger_events"] if item["event_type"] == "PERMIT_ISSUED")["payload"]["decision"]
        stored = copy.deepcopy(state)
        event("INTENT_NON_EXECUTABLE", "payload", value=copy.deepcopy(issued))(stored)
        self.assertEqual(self.restore_detail(stored), "STATE_SHAPE: event: payload disposition")
        # A check of the gate that is no record.
        self.assertEqual(refused["disposition"], "REFUSAL")

    def test_a_failed_check_that_is_no_record_is_refused(self) -> None:
        fixture = self.fixture()
        engine, intent, _grant = fixture.engine()
        changed, evidence = universal_tests.unique_intent(intent, fixture.evidence, "claims-nothing")
        changed["resource_claims"] = {fixture.fx.resource_id: 0}
        result = engine.evaluate_intent(changed, evidence, actor_scope=ROLE_OPERATOR)
        state = engine._snapshot_state()
        self.assertIsNone(self.restore_detail(state))
        state["decisions"][result["request_hash"]]["failed_checks"] = ["RESOURCE_MUST_BE_POSITIVE"]
        self.assertEqual(self.restore_detail(state), "STATE_SHAPE: decision: failed_checks")

    def test_a_permit_changed_in_memory_is_not_replayed(self) -> None:
        fixture = self.fixture()
        engine, intent, _grant = fixture.engine()
        result = self.allow_permit(fixture, engine, intent)
        engine.permits[result["permit_hash"]].body["target_system_id"] = "elsewhere"
        with self.assertRaisesRegex(IntegrityViolation, "^PERMIT_HASH_FAILURE(:|$)"):
            engine.evaluate_intent(intent, fixture.evidence, actor_scope=ROLE_OPERATOR)

    def test_a_replay_that_outlasts_its_permit_does_not_answer_with_it(self) -> None:
        # The check of the signature can wait for a service, and the permit can end meanwhile.
        fixture = self.fixture()
        engine, intent, _grant = fixture.engine()
        result, verified = self.allow_permit(fixture, engine, intent), engine._verify_permit_signature
        for seconds, code in ((0, None), (3600, "PERMIT_EXPIRED")):
            def slowly(record):
                verified(record)
                fixture.clock.advance(seconds=seconds)

            with self.subTest(seconds=seconds), patch.object(engine, "_verify_permit_signature", slowly):
                self.assertEqual(self.refusal_code(lambda: engine.evaluate_intent(
                    intent, fixture.evidence, actor_scope=ROLE_OPERATOR)), code)
        self.assertEqual(engine.permits[result["permit_hash"]].invalidated_reason, "PERMIT_EXPIRED")

    def test_a_retry_before_a_send_names_what_ended_the_permit(self) -> None:
        fixture = self.fixture()
        engine, intent, _grant = fixture.engine()
        result = self.allow_permit(fixture, engine, intent)
        permit, anchor = result["permit_hash"], intent["state_anchor_hash"]

        def answer():
            view = engine.architect_permit_verification(permit, actor_scope=ROLE_ARCHITECT, state_anchor_hash=anchor)
            return view["verified"], view.get("reason")

        self.assertEqual(answer(), (True, None))
        engine.permits[permit].reservation_active = False  # no path of the engine leaves only this
        self.assertEqual(answer(), (False, "RESERVATION_INACTIVE"))
        engine.permits[permit].reservation_active = True
        engine.commit_execution(fixture.execution_request(engine, result, intent),
                                actor_scope=ROLE_EXECUTOR, route_permit_hash=permit)
        self.assertEqual(answer(), (False, "PERMIT_ALREADY_CONSUMED"))

    def test_the_registry_is_asked_in_one_spelling_of_each_name(self) -> None:
        for store in ("memory", "SQLite"):
            with self.subTest(store=store), tempfile.TemporaryDirectory() as temporary_directory:
                lineage = DeclarationLineage(
                    b"synthetic-lineage-key",
                    path=None if store == "memory" else Path(temporary_directory) / "lineage.sqlite")
                # record() calls these names unknown, so nothing may be written or asked under them.
                for name in ("", " padded", "a/b", "x" * 200, "text\ud800"):
                    for call in (
                        lambda: lineage.admit(name, "A" * 64, 0, 2, None, 100),
                        lambda: lineage.close(name, "A" * 64, "B" * 64, 100),
                        lambda: lineage.retire_event_key(name, "key"),
                        lambda: lineage.require_open_head(name, "A" * 64),
                        lambda: lineage.retired_event_key_ids(name),
                    ):
                        self.assertEqual(self.refusal_code(call), "LINEAGE_SHAPE", repr(name))
                for call in (
                    lambda: lineage.close("synthetic-connector", "A" * 64, "B" * 64, 100),
                    lambda: lineage.retire_event_key("synthetic-connector", "key"),
                    lambda: lineage.require_open_head("synthetic-connector", "A" * 64),
                ):
                    self.assertEqual(self.refusal_code(call), "REVISION_LINEAGE_UNKNOWN")
                # A hash is one in either case, in every call that names it.
                lineage.admit("synthetic-connector", "a" * 64, 0, 2, None, 100)
                self.assertEqual(lineage.record("synthetic-connector")["head_declaration_hash"], "A" * 64)
                self.assertIsNone(self.refusal_code(lambda: lineage.require_open_head("synthetic-connector", "a" * 64)))
                self.assertIsNone(self.refusal_code(
                    lambda: lineage.close("synthetic-connector", "a" * 64, "b" * 64, 100)))
                self.assertEqual(lineage.record("synthetic-connector")["successor_declaration_hash"], "B" * 64)
                self.assertIsNone(self.refusal_code(
                    lambda: lineage.admit("synthetic-connector", "B" * 64, 1, 2, "a" * 64, 100)))
                if store == "memory":
                    # The stored text holds that spelling too, since 01.13.02 compares it as it stands.
                    lineage.admit("second-connector", "c" * 64, 0, 2, None, 100)
                    self.assertIn("C" * 64, lineage._memory["second-connector"][0], "STORED_HEAD_HAS_ONE_SPELLING")
                    lineage.close("second-connector", "c" * 64, "d" * 64, 100)
                    self.assertIn("D" * 64, lineage._memory["second-connector"][0], "STORED_SUCCESSOR_HAS_ONE_SPELLING")

    def test_a_key_retired_already_is_not_written_again(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory) / "lineage.sqlite"
            lineage = DeclarationLineage(b"synthetic-lineage-key", path=path)
            lineage.admit("synthetic-connector", "A" * 64, 0, 2, None, 100)
            lineage.retire_event_key("synthetic-connector", "first")
            with closing(sqlite3.connect(path)) as connection, connection:
                connection.execute("CREATE TRIGGER held BEFORE UPDATE ON declaration_lineage "
                                   "BEGIN SELECT RAISE(ABORT, 'written'); END")
            lineage.retire_event_key("synthetic-connector", "first")
            with self.assertRaisesRegex(sqlite3.IntegrityError, "written"):
                lineage.retire_event_key("synthetic-connector", "second")
            self.assertEqual(lineage.retired_event_key_ids("synthetic-connector"), {"first"})

    def test_a_lineage_record_is_held_to_its_form_behind_the_mac(self) -> None:
        import nc25_universal_ledger as ledger
        lineage = DeclarationLineage(b"synthetic-lineage-key")
        connector = "synthetic-connector"
        lineage.admit(connector, "A" * 64, 0, 2, None, 100)
        honest, (text, mac) = lineage.record(connector), lineage._memory[connector]
        # A direct call of an earlier release could store a hash in lower case. It is the same head.
        lineage._memory[connector] = lineage._seal({**honest, "head_declaration_hash": "a" * 64})
        self.assertEqual(lineage.record(connector), honest)
        for label, stored, code in (
            ("text in bytes", (text.encode(), mac), "LINEAGE_MAC_FAILURE"),
            ("a MAC that is no text", (text, None), "LINEAGE_MAC_FAILURE"),
            ("a MAC outside ASCII", (text, "\u00e9" * 64), "LINEAGE_MAC_FAILURE"),
            ("an index past the budget", lineage._seal({**honest, "revision_index": 3}), "LINEAGE_SHAPE"),
            ("the record of another connector", lineage._seal({**honest, "connector_id": "another-connector"}),
             "LINEAGE_SHAPE"),
        ):
            with self.subTest(record=label):
                lineage._memory[connector] = stored
                with self.assertRaisesRegex(IntegrityViolation, f"^{code}(:|$)"):
                    lineage.record(connector)
        lineage._memory[connector] = (text, mac)
        # The carried usage of one resource holds at most so many entries, and compaction keeps to it.
        greatest = ledger.CARRIED_USAGE_ENTRIES
        start = ledger.parse_utc("2026-08-01T10:00:00Z")

        def entries(count):
            return [{"at": ledger.utc_text(start + timedelta(seconds=number)), "amount": 1} for number in range(count)]

        for label, usage, detail in (
            ("one entry too many", {"units": entries(greatest + 1)}, "usage size"),
            ("an entry that is no record", {"units": [7]}, "usage entry"),
        ):
            with self.subTest(usage=label):
                with self.assertRaises(ContractViolation) as refused:
                    lineage.close_with_carry(connector, "A" * 64, "B" * 64, 100, 0, usage)
                self.assertEqual((refused.exception.code, refused.exception.detail), ("LINEAGE_SHAPE", detail))
        closed = lineage.close_with_carry(connector, "A" * 64, "B" * 64, 100, 0, {"units": entries(greatest)})
        self.assertEqual(len(closed["carried_usage"]["units"]), greatest)
        # As many entries as fit stay as they are, two of one instant among them.
        two_at_once = [(start, 1), *((start + timedelta(seconds=number), 1) for number in range(greatest - 1))]
        self.assertEqual(len(ledger._compacted_usage(two_at_once)), greatest)
        compacted = ledger._compacted_usage([*two_at_once, (start + timedelta(days=1), 1)])
        self.assertEqual((len(compacted), sum(item["amount"] for item in compacted)), (greatest, greatest + 1))

    # ---- the store --------------------------------------------------------------
    def test_a_stored_profile_and_a_vanished_state_are_named(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory) / "state.sqlite"
            fixture = self.fixture()
            engine, profile, declaration, _intent = self.persistent_engine(fixture, path)
            with closing(sqlite3.connect(path)) as connection, connection:
                connection.execute("UPDATE ledger_state SET profile_hash = ?", ("A" * 64,))
            with self.assertRaisesRegex(IntegrityViolation, "^STATE_PROFILE_MISMATCH(:|$)"):
                engine.ledger_head(actor_scope=ROLE_ARCHITECT)
        with tempfile.TemporaryDirectory() as temporary_directory:
            # A process that revoked a key and has written no event yet knows a state existed.
            path = Path(temporary_directory) / "state.sqlite"
            engine = UniversalConnectionLedger(
                profile, declaration, signing_key=b"synthetic-reference-signing-key", clock=fixture.clock,
                state_path=path, runtime_mode="demonstration")
            retired = engine._permit_signer.key_id
            engine.rotate_permit_signer(HmacDetachedSigner(b"next", "next-key"), actor_scope=ROLE_GOVERNANCE)
            engine.revoke_permit_key(retired, actor_scope=ROLE_GOVERNANCE)
            with closing(sqlite3.connect(path)) as connection, connection:
                connection.execute("DELETE FROM ledger_state")
            with self.assertRaisesRegex(IntegrityViolation, "^STATE_ROLLBACK(:|$)"):
                engine.ledger_head(actor_scope=ROLE_ARCHITECT)

    def test_a_busy_store_keeps_the_type_that_tells_the_caller_to_retry(self) -> None:
        # A locked database is no verdict on the file, whichever statement of the store meets it.
        with tempfile.TemporaryDirectory() as temporary_directory:
            fixture = self.fixture()
            path = Path(temporary_directory) / "state.sqlite"
            engine, profile, declaration, _intent = self.persistent_engine(fixture, path)
            real, locked_at = sqlite3.connect, []

            class Busy(sqlite3.Connection):
                def execute(self, statement, *parameters):
                    if statement.lstrip().startswith(locked_at[-1]):
                        error = sqlite3.OperationalError("database is locked")
                        error.sqlite_errorcode = sqlite3.SQLITE_BUSY
                        raise error
                    return super().execute(statement, *parameters)

            def read():
                engine.ledger_head(actor_scope=ROLE_ARCHITECT)

            def create():
                UniversalConnectionLedger(
                    profile, declaration, signing_key=b"synthetic-reference-signing-key", clock=fixture.clock,
                    state_path=Path(temporary_directory) / "fresh.sqlite", runtime_mode="demonstration")

            for statement, call in (
                ("PRAGMA schema_version", read), ("PRAGMA table_xinfo", read), ("SELECT profile_hash", read),
                ("CREATE TABLE", create),
            ):
                with self.subTest(statement=statement):
                    locked_at.append(statement)
                    with patch("nc25_universal_ledger.sqlite3.connect",
                               side_effect=lambda *names, **options: real(*names, factory=Busy, **options)):
                        with self.assertRaises(sqlite3.OperationalError) as raised:
                            call()
                    self.assertEqual(str(raised.exception), "database is locked")
            read()

    # ---- the caller of the constructor, the commit and the export --------------
    def test_a_caller_error_is_named_where_it_is_made(self) -> None:
        import nc25_universal_ledger as ledger
        fixture = self.fixture()
        profile, declaration, _grant, _intent = bind_fixture(
            fixture.profile, fixture.declaration, fixture.grant, fixture.intent)
        self.assertEqual(self.refusal_code(lambda: UniversalConnectionLedger(
            profile, declaration, signing_key=b"key", clock=fixture.clock, runtime_mode="production")), "RUNTIME_MODE")
        engine, intent, _grant = fixture.engine()
        result = self.allow_permit(fixture, engine, intent)

        class Name(str):
            pass

        request = {Name(key): value for key, value in fixture.execution_request(engine, result, intent).items()}
        with self.assertRaises(ContractViolation) as refused:
            engine.commit_execution(request, actor_scope=ROLE_EXECUTOR, route_permit_hash=result["permit_hash"])
        self.assertEqual((refused.exception.code, refused.exception.detail),
                         ("EXECUTION_FIELDS", "a field name is not a native string"))
        signer = Ed25519DetachedSigner.generate("synthetic-export-key")
        for label, arguments, code in (
            ("engine", (object(), signer), "OBSERVER_EXPORT_ENGINE"),
            ("signer", (engine, HmacDetachedSigner(b"key", "key")), "OBSERVER_EXPORT_SIGNER"),
        ):
            with self.subTest(export=label):
                self.assertEqual(self.refusal_code(lambda: ledger.build_observer_export(
                    *arguments, actor_scope=ROLE_ARCHITECT)), code)
        # A projected row with a code or a field the export does not know.
        rows = ledger._projected_observer_rows
        for label, changed, code in (
            ("code", patch.object(ledger, "PUBLIC_MESSAGE_CODES", frozenset()), "PUBLIC_MESSAGE_CODE_INVALID"),
            ("field", patch.object(ledger, "_projected_observer_rows", side_effect=lambda *arguments: [
                (original, {**public, "more": 1}) for original, public in rows(*arguments)]), "OBSERVER_EXPORT_FIELDS"),
        ):
            with self.subTest(row=label), changed:
                with self.assertRaisesRegex(IntegrityViolation, f"^{code}(:|$)"):
                    ledger.build_observer_export(engine, signer, actor_scope=ROLE_ARCHITECT)
                if label == "code":  # the export's own reading of the chain asks again
                    with self.assertRaisesRegex(IntegrityViolation, f"^{code}(:|$)"):
                        rows(engine, engine.ledger.events_copy())
        # A method that states no role, or one nobody holds, does not become an operation.
        for lock in (ledger._state_locked, ledger._state_read_locked):
            with self.subTest(lock=lock.__name__):
                with self.assertRaises(TypeError):
                    lock("nc25.nobody")
                with self.assertRaises(TypeError):
                    lock(ROLE_ARCHITECT)(lambda self: None)
                with self.assertRaises(TypeError):
                    lock(ROLE_ARCHITECT)(lambda self, actor_scope=ROLE_ARCHITECT: None)


if __name__ == "__main__":
    unittest.main(verbosity=2)
