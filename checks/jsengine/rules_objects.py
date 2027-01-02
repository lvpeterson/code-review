"""JS-PROTO-001 prototype pollution, JS-RES-004 regular expressions, JS-DESER-001 unsafe
deserialization and JS-XXE-001 XML entity expansion.

The values are followed by the solver of `taint.py`. Three sinks are no library call, so the solver is
given them here: the keys of nested writes, the source of a first-party recursive merge and the text a
regular expression is applied to. What is read around a sink may drop a flow that cannot matter or make
it doubtful; nothing here makes a flow more certain. The patterns of the scanned code are only parsed,
never run.
"""
from __future__ import annotations

import json
import posixpath
import re
from pathlib import Path
from typing import NamedTuple, Optional

from checks.jsengine import next_version, taint
from checks.jsengine import taint_values as V
from checks.jsengine.common import read_lines
from checks.jsengine.exprs import is_test_file
from checks.jsengine.findings import js_finding
from checks.jsengine.ir import _walk, iter_calls
from checks.jsengine.rules_injection import _describe, _route_of
from checks.jsengine.rules_places import render
from checks.jsengine.taint_calls import Calls
from checks.jsengine.taint_tables_objects import (ASKED, DESER, ENTITIES, KEY, MERGE_OWN, OBJECT_MODELS,
                                                  OBJECT_SANITIZERS, OBJECT_SINKS, PATH_OWN, PATTERN,
                                                  PATTERN_KIND, QUERY_SINKS,
                                                  PROTO_KEY, PROTO_MERGE, PROTO_PATH, REGEX, RUNS_CODE,
                                                  VULNERABLE, XXE, YAML_SAFE)
from checks.jsengine.taint_types import Flow, Sink


# -- which patterns backtrack without end ------------------------------------------

_MAX_PATTERN = 1000
_MAX_ITEMS = 40
_OTHER = 1 << 128  # any character outside ASCII
_ANY = (1 << 129) - 1


def _bits(chars) -> int:
    out = 0
    for c in chars:
        out |= 1 << ord(c) if ord(c) < 128 else _OTHER
    return out


_DIGIT = _bits("0123456789")
_WORD = _DIGIT | _bits("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_")
_SPACE = _bits(" \t\n\r\f\v") | _OTHER
_NEWLINE = _bits("\n\r")
_CLASSES = {"d": _DIGIT, "D": _ANY ^ _DIGIT, "w": _WORD, "W": _ANY ^ _WORD, "s": _SPACE,
            "S": _ANY ^ _bits(" \t\n\r\f\v")}
_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "f": "\f", "v": "\v", "0": "\0"}


class _Unread(Exception):
    pass


class _Re(NamedTuple):
    kind: str  # set, group, rep, anchor, assert, backref
    mask: int = 0
    alts: tuple = ()  # group: a tuple of sequences
    body: object = None  # rep
    unbounded: bool = False
    nullable: bool = False
    first: int = 0
    varies: bool = False  # a bounded repeat of two or more counts (`{2,4}`)


def _atom(mask: int) -> _Re:
    return _Re("set", mask, first=mask)


def _group(alts: list) -> _Re:
    mask, first, nullable = 0, 0, False
    for seq in alts:
        empty = True
        for item in seq:
            mask |= item.mask
            if empty:
                first |= item.first
                empty = item.nullable
        nullable = nullable or empty
    return _Re("group", mask, tuple(tuple(s) for s in alts), nullable=nullable, first=first)


class _Parser:
    def __init__(self, source: str, flags: str):
        self.s, self.i, self.depth = source, 0, 0
        self.dot = _ANY if "s" in flags else _ANY ^ _NEWLINE
        self.fold = "i" in flags

    def peek(self) -> str:
        return self.s[self.i:self.i + 1]

    def take(self) -> str:
        c = self.peek()
        if not c:
            raise _Unread()
        self.i += 1
        return c

    def char(self, c: str) -> int:
        return _bits((c.lower(), c.upper()) if self.fold and c.isascii() else (c,))

    def group(self) -> _Re:
        alts = [[]]
        while self.peek() and self.peek() != ")":
            if self.peek() == "|":
                self.i += 1
                alts.append([])
                continue
            alts[-1].append(self.item())
        return _group(alts)

    def item(self) -> _Re:
        c = self.take()
        if c == "(":
            node = self.opened()
        elif c == "[":
            node = _atom(self.charset())
        elif c == ".":
            node = _atom(self.dot)
        elif c in "^$":
            return _Re("anchor", mask=0, nullable=c == "^")  # `$` can fail
        elif c == "\\":
            node = self.escape()
        elif c in "*+?":
            raise _Unread()
        else:
            node = _atom(self.char(c))
        return self.quantified(node)

    def opened(self) -> _Re:
        look = None
        if self.peek() == "?":
            self.i += 1
            c = self.take()
            if c in "=!":
                look = c
            elif c == "<":
                if self.peek() in ("=", "!"):
                    look = self.take()
                else:
                    while self.take() != ">":
                        pass
            elif c != ":":
                raise _Unread()
        self.depth += 1
        if self.depth > 30:
            raise _Unread()
        node = self.group()
        self.depth -= 1
        if self.take() != ")":
            raise _Unread()
        return _Re("assert", nullable=True) if look else node

    def escape(self) -> _Re:
        c = self.take()
        if c in _CLASSES:
            return _atom(_CLASSES[c])
        if c in "bB":
            return _Re("assert", nullable=True)
        if c in "123456789k":
            raise _Unread()
        return _atom(self.char(self.escaped(c)))

    def escaped(self, c: str) -> str:
        if c in _ESCAPES:
            return _ESCAPES[c]
        if c in "xu":
            digits = 2 if c == "x" else 4
            text = self.s[self.i:self.i + digits]
            if len(text) != digits or any(d not in "0123456789abcdefABCDEF" for d in text):
                raise _Unread()
            self.i += digits
            return chr(int(text, 16))
        if c in "pPc":
            raise _Unread()
        return c

    def member(self) -> tuple:
        """(mask, the character when it is a single one)."""
        c = self.take()
        if c == "\\":
            c = self.take()
            if c in _CLASSES:
                return _CLASSES[c], None
            c = "\b" if c == "b" else self.escaped(c)
        return self.char(c), c

    def charset(self) -> int:
        negated = self.peek() == "^"
        self.i += negated
        mask = 0
        while self.peek() != "]":
            got, low = self.member()
            if self.peek() == "-" and self.s[self.i + 1:self.i + 2] not in ("]", ""):
                self.i += 1
                _, high = self.member()
                if low is None or high is None or ord(high) < ord(low):
                    raise _Unread()
                if ord(low) < 128:
                    for n in range(ord(low), min(ord(high), 127) + 1):
                        got |= self.char(chr(n))
                if ord(high) >= 128:
                    got |= _OTHER
            mask |= got
        self.i += 1
        return _ANY ^ mask if negated else mask

    def quantified(self, node: _Re) -> _Re:
        c = self.peek()
        if c in ("*", "+", "?"):
            self.i += 1
            low, high = (1 if c == "+" else 0), (1 if c == "?" else None)
        elif c == "{":
            m = re.compile(r"\{(\d{1,4})(,(\d{0,4}))?\}").match(self.s, self.i)
            if not m:
                return node
            self.i = m.end()
            low = int(m.group(1))
            high = low if not m.group(2) else int(m.group(3)) if m.group(3) else None
        else:
            return node
        if self.peek() == "?":
            self.i += 1
        if high == 1 and low == 1:
            return node
        return _Re("rep", node.mask, body=node, unbounded=high is None or high > 30,
                   nullable=low == 0 or node.nullable, first=node.first,
                   varies=high is not None and high > max(low, 1))


def _flatten_items(seq) -> list:
    """A sequence with its plain groups opened."""
    out = []
    for item in seq:
        if item.kind == "group" and len(item.alts) == 1:
            out += _flatten_items(item.alts[0])
        else:
            out.append(item)
    return out


def _has_repeat(node: _Re) -> bool:
    if node.kind == "rep":
        return node.unbounded or _has_repeat(node.body)
    return node.kind == "group" and any(_has_repeat(x) for seq in node.alts for x in seq)


def _repeated_body(body: _Re) -> int:
    """How ambiguous repeating `body` is: 2 the input can be split in exponentially many ways, 1 perhaps."""
    alts = body.alts if body.kind == "group" else ((body,),)
    worst = 0
    for seq in alts:
        items = _flatten_items(seq)
        if len(items) > _MAX_ITEMS:
            return 1
        asserted = any(x.kind in ("assert", "backref") for x in items)
        for i, start in enumerate(items):
            if not (start.kind == "rep" and (start.unbounded or start.varies)):
                if start.kind == "group" and _has_repeat(start):
                    worst = max(worst, 1)
                continue
            overlapped = False
            # once around the body, ending on the repeat itself in its next turn
            for step in range(1, len(items) + 1):
                item = items[(i + step) % len(items)]
                if item.kind == "rep" and (item.unbounded or item.varies) and item.first & start.mask:
                    sure = start.unbounded and item.unbounded and not overlapped and not asserted
                    worst = max(worst, 2 if sure else 1)
                    break
                if not item.nullable:
                    if not item.mask & start.mask:
                        break
                    overlapped = True
            else:
                continue
            if overlapped:
                worst = max(worst, 1)
    if len(alts) > 1:
        singles = [s[0] for s in alts if len(s) == 1 and s[0].kind == "set"]
        for one in singles:
            if sum(1 for s in alts if s and s[0].first & one.mask) > 1:
                worst = max(worst, 1)
    return worst


def _search(seq, can_fail: bool) -> int:
    """The worst repeat of a sequence; `can_fail`: something after the sequence may still fail."""
    worst, chain = 0, 0
    for i, item in enumerate(seq):
        after = can_fail or any(not x.nullable for x in seq[i + 1:])  # `$` is not nullable
        if item.kind == "rep":
            if item.unbounded:
                got = _repeated_body(item.body)
                worst = max(worst, got if after else min(got, 1))
                chain = chain + 1 if item.body.kind == "set" and i and chain and seq[i - 1].mask & item.mask else 1
                if chain >= 3 and after:
                    worst = max(worst, 1)
            else:
                chain = 0
            if item.body.kind == "group":
                for alt in item.body.alts:
                    worst = max(worst, _search(alt, after or item.unbounded and worst > 0))
        else:
            if not item.nullable:
                chain = 0
            if item.kind == "group":
                for alt in item.alts:
                    worst = max(worst, _search(alt, after))
    return worst


def backtracking(literal: str) -> Optional[str]:
    """"certain", "suspect" or None for a regular expression written as `/source/flags`."""
    end = literal.rfind("/")
    if not literal.startswith("/") or end < 1:
        return None
    source, flags = literal[1:end], literal[end + 1:]
    nested = re.search(r"[*+}]\)[*+{]", source)
    if len(source) > _MAX_PATTERN:
        return "suspect" if nested else None
    parser = _Parser(source, flags)
    try:
        tree = parser.group()
        if parser.i < len(source):
            raise _Unread()
    except _Unread:
        return "suspect" if nested else None
    worst = max(_search(seq, False) for seq in tree.alts)
    return (None, "suspect", "certain")[worst]


# -- the installed version of a package ----------------------------------------------

_NUMBER = re.compile(r"v?(\d+)\.(\d+)\.(\d+)")
_LOCKS = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml")


def _version(text) -> Optional[tuple]:
    m = _NUMBER.fullmatch(text) if isinstance(text, str) else None
    return tuple(int(x) for x in m.groups()) if m else None


def _asked(spec: str) -> Optional[tuple]:
    """(lowest, up to but not) of what a package.json asks for, None when that is not bounded."""
    m = re.fullmatch(r"([\^~=]?)\s*v?(\d+)\.(\d+)\.(\d+)", spec.strip()) if isinstance(spec, str) else None
    if not m:
        return None
    major, minor, patch = (int(x) for x in m.groups()[1:])
    low = (major, minor, patch)
    if m.group(1) == "~" or m.group(1) == "^" and not major and minor:
        return low, (major, minor + 1, 0)
    if m.group(1) == "^" and major:
        return low, (major + 1, 0, 0)
    return low, (major, minor, patch + 1)


def _locked(folder: Path, app: str, package: str) -> list:
    """The versions of `package` that the lock files of `folder` record for the app at `app` below it."""
    out = []
    for name in _LOCKS:
        text = next_version._text(folder / name)
        if text is None:
            continue
        if name.endswith(".json"):
            data = json.loads(text)
            packages = data.get("packages")
            if isinstance(packages, dict):
                parts = app.split("/") if app else []
                for i in range(len(parts), -1, -1):  # as node looks it up
                    key = "/".join([*parts[:i], "node_modules", package])
                    if key in packages:
                        out.append(_version(packages[key].get("version")))
                        break
            else:
                stack = [data]
                while stack:
                    for dep, entry in (stack.pop().get("dependencies") or {}).items():
                        if dep == package:
                            out.append(_version(entry.get("version")))
                        stack.append(entry)
        elif name == "yarn.lock":
            wanted = False
            for line in text.splitlines():
                if line and line[0] not in " #":
                    wanted = any(d.strip().strip('"').rpartition("@")[0] == package for d in line.rstrip(":").split(","))
                elif wanted and (m := re.fullmatch(r'\s+version:?\s+"?([^"\s]+)"?', line)):
                    out.append(_version(m.group(1)))
        else:
            entry = re.compile(rf"""\s+['"]?/?{re.escape(package)}[@/](\d+\.\d+\.\d+[^:'"(_]*)""")
            out += [_version(m.group(1)) for line in text.splitlines() if (m := entry.match(line))]
    return out


def _installed(model, rel: str, package: str) -> tuple:
    """(intervals the installed release of `package` lies in, how that was read); ([], why) when unknown."""
    cache = model.cache.setdefault("js_versions", {})
    folder = posixpath.dirname(rel)
    if (folder, package) in cache:
        return cache[folder, package]
    root = Path(model.root)
    parts = folder.split("/") if folder else []
    asked, app, found = None, "", []
    try:
        for i in range(len(parts), -1, -1):
            here = root.joinpath(*parts[:i])
            manifest = next_version._json(here / "package.json")
            if asked is None and manifest is not None:
                for block in next_version._DEPS:
                    if package in (manifest.get(block) or {}):
                        asked, app = manifest[block][package], "/".join(parts[:i])
            found = _locked(here, app[len("/".join(parts[:i])):].strip("/"), package)
            if found:
                break
    except (next_version._Unreadable, ValueError, AttributeError, TypeError, OSError, RecursionError):
        found, asked = [None], None
    spec = _asked(asked)
    if found and all(found):
        got = [(v, (v[0], v[1], v[2] + 1)) for v in sorted(set(found))]
        # an exact request the lock does not give: the lock is old
        if spec and spec[1] == (spec[0][0], spec[0][1], spec[0][2] + 1) and spec[0] not in found:
            got.append(spec)
        out = got, "the lock file records " + ", ".join(".".join(map(str, v)) for v in sorted(set(found)))
    elif spec and not found:
        out = [spec], f"package.json asks for `{asked}`"
    else:
        out = [], f"the installed version of `{package}` could not be read"
    cache[folder, package] = out
    return out


def status(intervals: list, ranges: Optional[tuple]) -> str:
    """"vulnerable", "fixed" or "unknown"."""
    if ranges == (((0, 0, 0), (10 ** 6, 0, 0)),):  # no release is free of it
        return "vulnerable"
    if ranges is None or not intervals:
        return "unknown"
    if all(any(low <= a and b <= high for low, high in ranges) for a, b in intervals):
        return "vulnerable"
    if all(all(b <= low or a >= high for low, high in ranges) for a, b in intervals):
        return "fixed"
    return "unknown"


# -- declarations across files ------------------------------------------------------

def _variables(model, rel: str) -> dict:
    """{name, and symbol: [what it is declared with and then set to]} of one file."""
    cache = model.cache.setdefault("js_object_vars", {})
    if rel not in cache:
        out = cache[rel] = {}
        for fn in model.ir[rel].functions:
            for s in _walk(fn.body):
                if s.get("k") == "var" and s.get("name"):
                    target, value = s, s.get("init")
                elif s.get("k") in ("assign", "assignx") and (s.get("target") or {}).get("k") == "name":
                    target, value = {"name": s["target"].get("id"), "sym": s["target"].get("sym")}, s.get("value")
                else:
                    continue
                for key in {target.get("name"), target.get("sym") or target.get("name")}:
                    out.setdefault(key, []).append(value)
    return cache[rel]


def _declared(model, rel: str, e, depth: int = 0):
    """`e`, or what the name `e` is once set to, here or in the file it is imported from."""
    if not isinstance(e, dict) or e.get("k") != "name" or depth > 3:
        return e
    name = e.get("id")
    found = _variables(model, rel)
    inits = found.get(e.get("sym")) or found.get(name)
    if inits:
        return _declared(model, rel, inits[0], depth + 1) if len(inits) == 1 else e
    for imp in model.ir[rel].imports:
        for n in imp.names:
            if n.get("local") == name and imp.resolved in model.ir:
                found = _variables(model, imp.resolved).get(n.get("imported")) or []
                if n.get("imported") == "default":
                    found = [x.value for x in model.ir[imp.resolved].exports if x.name == "default" and x.value]
                if len(found) == 1:
                    return _declared(model, imp.resolved, found[0], depth + 1)
    return e


def _null_prototype(model, rel: str, e) -> bool:
    e = _declared(model, rel, e)
    return isinstance(e, dict) and e.get("k") == "call" and render(e.get("callee")) == "Object.create" \
        and bool(e.get("args")) and e["args"][0].get("k") == "null"


def _frozen(model) -> bool:
    if "js_frozen_prototype" not in model.cache:
        model.cache["js_frozen_prototype"] = any(
            render(c.get("callee")) == "Object.freeze" and c.get("args")
            and render(c["args"][0]) == "Object.prototype"
            for rel, f in model.ir.items() if not is_test_file(rel) for fn in f.functions for c in iter_calls(fn))
    return model.cache["js_frozen_prototype"]


def _pattern_of(model, rel: str, e) -> Optional[str]:
    """The regular expression `e` as `/source/flags`."""
    e = _declared(model, rel, e)
    if not isinstance(e, dict):
        return None
    if e.get("k") == "regex":
        return e.get("v")
    if e.get("k") in ("new", "call") and render(e.get("callee")) == "RegExp":
        args = e.get("args") or []
        if args and args[0].get("k") == "str":
            flags = args[1].get("v", "") if len(args) > 1 and args[1].get("k") == "str" else ""
            return f"/{args[0].get('v', '')}/{flags}"
    return None


# -- is a key checked ----------------------------------------------------------------

_NAMES = ("__proto__", "constructor", "prototype")


def _leaves(e, op: str) -> list:
    if isinstance(e, dict) and e.get("k") == "bin" and e.get("op") == op:
        return _leaves(e.get("l"), op) + _leaves(e.get("r"), op)
    return [e]


def _listed(model, rel: str, e) -> set:
    """The strings of an array or a set written in the code."""
    e = _declared(model, rel, e)
    if isinstance(e, dict) and e.get("k") == "new" and render(e.get("callee")) == "Set" and e.get("args"):
        e = _declared(model, rel, e["args"][0])
    if isinstance(e, dict) and e.get("k") == "arr":
        return {i.get("v") for i in e.get("items") or [] if i.get("k") == "str"}
    return set()


# -- a key handed to a helper -----------------------------------------------------------

_HELPERS = 3  # how far one helper is read into the next
_BUILTINS = ("console", "Array", "Number", "Boolean", "String", "Math", "parseInt", "parseFloat", "isNaN")
_OWN = ("hasOwnProperty", "hasOwn", "propertyIsEnumerable")  # read where the key is checked
_ASSERTS = re.compile(r"assert|check|valid|guard|ensure|forbid|sanit|safe|deny|block|reject", re.I)


def _function_named(model, rel: str, name: str, depth: int = 0) -> Optional[tuple]:
    """(file, function) that `name` of the file `rel` is, when there is just one."""
    if depth > _HELPERS:
        return None
    functions = model.ir[rel].functions
    values = _variables(model, rel).get(name)
    if values:
        value = values[0] if len(values) == 1 and isinstance(values[0], dict) else {}
        if value.get("k") == "func":
            return next(((rel, f) for f in functions if f.id == value.get("ref")), None)
        if value.get("k") == "name" and value.get("id") != name:
            return _function_named(model, rel, value.get("id"), depth + 1)
    found = [f for f in functions if f.name == name and not f.class_]
    if found:
        return (rel, found[0]) if len(found) == 1 else None
    for imp in model.ir[rel].imports:
        for n in imp.names:
            if n.get("local") == name and imp.resolved in model.ir:
                wanted = n.get("imported")
                if wanted == "default":
                    value = next((x.value for x in model.ir[imp.resolved].exports
                                  if x.name == "default" and x.value), None) or {}
                    if value.get("k") == "func":
                        return next(((imp.resolved, f) for f in model.ir[imp.resolved].functions
                                     if f.id == value.get("ref")), None)
                    wanted = value.get("id") or name
                return _function_named(model, imp.resolved, wanted, depth + 1)
    return None


def _helper(model, rel: str, callee) -> Optional[tuple]:
    """(file, function) that a call of `callee` runs, when it is written in this code."""
    callee = callee or {}
    if callee.get("k") == "name":
        return _function_named(model, rel, callee.get("id"))
    obj = callee.get("obj") or {}
    if callee.get("k") != "member" or obj.get("k") != "name" or not callee.get("prop"):
        return None
    for imp in model.ir[rel].imports:
        if imp.resolved in model.ir and any(n.get("local") == obj.get("id") for n in imp.names):
            return _function_named(model, imp.resolved, callee["prop"])
    return None


def _handed(model, rel: str, call: dict, key: str) -> Optional[tuple]:
    """(file, helper, parameter) when `call` hands the key, as it is, to a function written here."""
    at = [i for i, a in enumerate(call.get("args") or []) if render(a) == key]
    found = len(at) == 1 and _helper(model, rel, call.get("callee"))
    if not found or at[0] >= len(found[1].params) or not found[1].params[at[0]].name:
        return None
    return found[0], found[1], found[1].params[at[0]].name


def _is_other_type(e, name: str) -> bool:
    """A test that is true of no string: `typeof k !== 'string'`, `typeof k === 'symbol'`."""
    if not isinstance(e, dict) or e.get("k") != "bin":
        return False
    wanted = {"!==": ("string",), "!=": ("string",), "===": ("symbol", "number"), "==": ("symbol", "number")}
    for one, other in ((e.get("l"), e.get("r")), (e.get("r"), e.get("l"))):
        if (one or {}).get("k") == "unary" and one.get("op") == "typeof" and render(one.get("e")) == name \
                and (other or {}).get("k") == "str":
            return other.get("v") in wanted.get(e.get("op"), ())
    return False


def _answers(model, rel: str, fn, param: str, truthy: bool, depth: int) -> set:
    """The names for which the helper plainly returns something truthy, or with `truthy` False falsy."""
    got, decided = set(), set()
    for s in fn.body:
        k = s.get("k")
        if k == "var" or k == "expr" and render((s.get("e") or {}).get("callee")).startswith("console."):
            continue
        if k == "if" and not s.get("else") and len(s.get("then") or []) == 1 \
                and s["then"][0].get("k") in ("return", "throw"):
            cond = s.get("cond")
            leaves = [(x, _refused(model, rel, x, param, True, depth)) for x in _leaves(cond, "||")]
            names = set().union(*(found for _, found in leaves))
            then = s["then"][0]
            value = then.get("e") or {}
            if then["k"] == "return":
                if value.get("k") != "bool":
                    return got
                if (value.get("v") is True) == truthy:
                    got |= names - decided
                elif not all(found or _is_other_type(x, param) for x, found in leaves):
                    # it may answer the other way for anything
                    return got
            decided |= names
            continue
        if k != "return":
            return got
        value = s.get("e") or {}
        if value.get("k") == "bool":
            return got | set(_NAMES) - decided if (value.get("v") is True) == truthy else got
        return got | set().union(*(_refused(model, rel, x, param, truthy, depth)
                                   for x in _leaves(value, "||" if truthy else "&&"))) - decided
    return got if truthy else got | set(_NAMES) - decided  # nothing returned is falsy


def _throws(model, rel: str, fn, param: str) -> set:
    """The names for which the helper plainly throws."""
    got: set = set()
    for s in fn.body:
        if s.get("k") == "var":
            continue
        if s.get("k") != "if" or any(x.get("k") == "return" for x in _walk(s)):
            break
        if any(x.get("k") == "throw" for x in s.get("then") or []):
            got |= set().union(*(_refused(model, rel, x, param, True, 1) for x in _leaves(s.get("cond"), "||")))
    return got


def _made_of(e, key: str) -> bool:
    """Is the key, or something made of it, what `e` is? `s[key]` is what is under it, not the key."""
    if isinstance(e, list):
        return any(_made_of(x, key) for x in e)
    if not isinstance(e, dict):
        return False
    if render(e) == key:
        return True
    if e.get("k") == "member":
        return _made_of(e.get("obj"), key)
    return any(_made_of(v, key) for v in e.values() if isinstance(v, (dict, list)))


def _only_typed(fn, name: str) -> bool:
    """The function does no more with the parameter than ask its type and print it."""
    seen: set = set()
    for d in _walk(fn.body):
        if d.get("k") == "unary" and d.get("op") == "typeof" \
                or d.get("k") == "call" and render(d.get("callee")).startswith("console."):
            seen |= {id(x) for x in _walk(d)}
    return all(id(d) in seen for d in _walk(fn.body) if d.get("k") == "name" and d.get("id") == name)


def _says_nothing(model, rel: str, call: dict, key: str) -> bool:
    """A call handed the key that cannot be what keeps a dangerous name out."""
    callee = call.get("callee") or {}
    prop = callee.get("prop")
    if render(callee).split(".")[0] in _BUILTINS or prop in _OWN or "hasOwnProperty" in render(callee):
        return True
    if prop in ("includes", "has", "indexOf") and _listed(model, rel, callee.get("obj")) \
            or prop == "test" and _pattern_of(model, rel, callee.get("obj")):
        return True  # what the list or the pattern holds is read where the key is checked
    handed = _handed(model, rel, call, key)
    return bool(handed) and _only_typed(handed[1], handed[2])


def _guards(s: dict, key: str, stops: bool) -> bool:
    """Does the `if` decide whether something is done with the key?"""
    if stops or any(x.get("k") in ("return", "throw", "jump") for x in s.get("else") or []):
        return True
    return any(d.get("k") in ("assign", "var")
               or d.get("k") == "call" and not render(d.get("callee")).startswith("console.")
               and any(x.get("k") == "name" and x.get("id") == key for x in _walk(d))
               for d in _walk([s.get("then"), s.get("else")]))


def _asks(model, rel: str, cond, key: str) -> bool:
    """Is the key handed to a call in `cond` that may keep dangerous names out?"""
    return any(d.get("k") == "call" and any(_made_of(a, key) for a in d.get("args") or [])
               and not _says_nothing(model, rel, d, key) for d in _walk(cond))


def _asserts(model, rel: str, call: dict, key: str) -> bool:
    """A call handed the key that throws for dangerous names, or by its name may."""
    if not any(_made_of(a, key) for a in call.get("args") or []):
        return False
    handed = _handed(model, rel, call, key)
    name = render(call.get("callee")).rpartition(".")[2]
    return bool(handed and _throws(model, *handed)) \
        or bool(_ASSERTS.search(name)) and not _says_nothing(model, rel, call, key)


def _looked_over(model, rel: str, call: dict, functions: list) -> bool:
    """`Object.keys(x).forEach(check)`: the names went through something that may refuse them."""
    callee = call.get("callee") or {}
    if callee.get("prop") not in ("forEach", "every", "some", "map", "find") or not call.get("args") \
            or not any(render(d.get("callee")) in ("Object.keys", "Object.entries") for d in _walk(callee.get("obj"))):
        return False
    given = call["args"][0]
    if given.get("k") == "func":
        fn = next((f for f in functions if f.id == given.get("ref") and f.params and f.params[0].name), None)
        return bool(fn) and any(d.get("k") == "call" and _asserts(model, rel, d, fn.params[0].name)
                                for d in _walk(fn.body))
    name = {"k": "name", "id": "a name"}
    return _asserts(model, rel, {"k": "call", "callee": given, "args": [name]}, render(name))


def _filtered(model, rel: str, call: dict, functions: list) -> bool:
    """`Object.keys(x).filter(helper)`: the names that are walked went through a helper."""
    callee = call.get("callee") or {}
    if callee.get("prop") != "filter" or not call.get("args") \
            or not any(render(d.get("callee")) in ("Object.keys", "Object.entries") for d in _walk(callee.get("obj"))):
        return False
    test = call["args"][0]
    if test.get("k") == "name":
        found = _helper(model, rel, test)
        return not found or bool(found[1].params) and not _only_typed(found[1], found[1].params[0].name)
    return any(f.id == test.get("ref") and f.params and f.params[0].name and _asks(model, rel, f.body, f.params[0].name)
               for f in functions)


def _refused(model, rel: str, leaf, key: str, stops: bool, depth: int = 0) -> set:
    """The names that `leaf` singles out: with `stops` a test that is true for them, else one that is
    false for them."""
    if not isinstance(leaf, dict):
        return set()
    negated = leaf.get("k") == "unary" and leaf.get("op") == "!"
    asked = (leaf.get("e") or {}) if negated else leaf
    if asked.get("k") == "call" and depth < _HELPERS and (handed := _handed(model, rel, asked, key)):
        if handed[1].is_async:  # a promise, which is always truthy
            return set()
        return _answers(model, *handed, stops != negated, depth + 1)
    if leaf.get("k") == "bin" and leaf.get("op") in (("===", "==") if stops else ("!==", "!=")):
        for one, other in ((leaf.get("l"), leaf.get("r")), (leaf.get("r"), leaf.get("l"))):
            if render(one) == key and (other or {}).get("k") == "str":
                return {other.get("v")}
        return set()
    if not stops:
        if leaf.get("k") != "unary" or leaf.get("op") != "!":
            return set()
        leaf = leaf.get("e") or {}
    callee = leaf.get("callee") or {}
    args = leaf.get("args") or []
    if leaf.get("k") != "call" or callee.get("k") != "member" or len(args) != 1 or render(args[0]) != key:
        return set()
    if callee.get("prop") in ("includes", "has"):
        return _listed(model, rel, callee.get("obj"))
    pattern = _pattern_of(model, rel, callee.get("obj")) if callee.get("prop") == "test" else None
    return {n for n in _NAMES if pattern and n in pattern}


def _covers(names: set, deep: bool) -> bool:
    return "__proto__" in names and (not deep or bool({"constructor", "prototype"} & names))


def _one_way(fn, key: str, line: int) -> set:
    """The ids of the `if`s that run only under a condition that is not about the key and that the write on
    `line` is not under."""
    out: set = set()
    for s in _walk(fn.body):
        if s.get("k") != "if" or any(render(x) == key for x in _walk(s.get("cond"))):
            continue
        for branch, other in (("then", "else"), ("else", "then")):
            body = s.get(branch) or []
            if any(x.get("line") == line for x in _walk(body)) \
                    or any(x.get("k") in ("return", "throw") for x in s.get(other) or []):
                continue
            out |= {id(n) for n in _walk(body) if n.get("k") == "if"}
    return out


def _passed_on(body) -> bool:
    """The `catch` ends by leaving, so what throws in its `try` stops what comes after it."""
    return bool(body) and body[-1].get("k") in ("return", "throw", "jump")


def _followers(stmts: list, rest: list, out: dict) -> dict:
    """{id of a statement: what runs only when it has run to its end}. A throw in a `try` whose `catch`
    goes on stops nothing outside that `try`."""
    for i, s in enumerate(stmts):
        after = out[id(s)] = stmts[i + 1:] + rest
        if s.get("k") == "block":
            _followers(s.get("body") or [], after, out)
        elif s.get("k") == "try" and (s.get("catch") is None or _passed_on(s["catch"])):
            last = s.get("finally") or []
            _followers(s.get("body") or [], last + after, out)
            _followers(s.get("catch") or [], [], out)
            _followers(last, after, out)
        else:
            for child in [s.get(x) for x in ("body", "then", "else", "catch", "finally")] \
                    + [c.get("body") for c in s.get("cases") or []]:
                _followers(child or [], [], out)
    return out


def _within(stmts: list, functions: list) -> set:
    """The ids of everything in `stmts` and in the functions written there."""
    unread = {f.id: f for f in functions}
    out: set = set()
    stack = list(stmts)
    while stack:
        for n in _walk(stack.pop()):
            out.add(id(n))
            if n.get("k") == "func" and (fn := unread.pop(n.get("ref"), None)):
                stack += fn.body
    return out


def _base(e) -> str:
    """What a chain of members starts from: `t` of `t[k].a`."""
    e = _unwrapped(e)
    while e.get("k") == "member":
        e = _unwrapped(e.get("obj"))
    return render(e)


def _under(e, key: str) -> bool:
    """Is `e` under the key: `t[k]`, `t[k].a`."""
    e = _unwrapped(e)
    while e.get("k") == "member":
        if _computed(e) is not None and render(e["computed"]) == key:
            return True
        e = _unwrapped(e.get("obj"))
    return False


def _given(n: dict) -> Optional[tuple]:
    """(name, what it is given) of a declaration or assignment of a name."""
    if n.get("k") == "var" and n.get("name"):
        return n["name"], n.get("init")
    if n.get("k") in ("assign", "assignx") and (n.get("target") or {}).get("k") == "name":
        return n["target"].get("id"), n.get("value")
    return None


def _writes_under(n: dict, key: str, targets: set, aliases: set) -> bool:
    """Does `n` write under the key, or into what was taken from under it?"""
    target = _assigned_to(n)
    if target is not None:
        base = _base(target)
        return target.get("k") == "member" and (base in aliases or base in targets and _under(target, key))
    if n.get("k") != "call":
        return False
    callee = render(n.get("callee"))
    args = [a for a in n.get("args") or [] if a.get("k") != "bool"]  # `extend(true, target, ..)`
    if not args or callee.startswith("console.") or "hasOwn" in callee:
        return False
    base = _base(args[0])
    return base in aliases or base in targets \
        and (_under(args[0], key) or any(_made_of(a, key) for a in args[1:]))


def _writes(functions: list, key: str, targets: set, line: int, whole: bool) -> list:
    """The writes a check of the key has to come before: with `whole` all of `functions`, else those on
    `line`, the taking of what is under the key counting as one."""
    nodes = [n for f in functions for n in _walk(f.body)]
    taken = {id(n): given[0] for n in nodes if (given := _given(n))
             and any((given[0] in targets or _base(r) in targets) and _under(r, key) for r in _reads_of(given[1]))}
    aliases = set(taken.values())
    return [n for n in nodes if (whole or n.get("line") == line)
            and (_writes_under(n, key, targets, aliases) or not whole and id(n) in taken)]


def _key_check(model, rel: str, functions: list, key: str, line: int, deep: bool, targets: set,
               whole: bool = False) -> str:
    """"refused": the names that reach a prototype cannot get to the write on `line`; "checked":
    something looks at the key, or at those names; "none". The writes are those into `targets`; with
    `whole`, `line` ends the function and every one of its writes counts."""
    def all_in(stmts: list) -> bool:
        found = _writes(functions, key, targets, line, whole)
        inside = _within(stmts, functions)
        return bool(found) and all(id(n) in inside for n in found)

    seen = False
    lines = read_lines(model, rel)
    for fn in functions:
        aside = _one_way(fn, key, line)
        follows = _followers(fn.body, [], {})
        nested = {id(n) for d in _walk(fn.body) if d.get("k") == "if" for n in _walk([d.get("then"), d.get("else")])}
        # `const ok = isSafe(key)` and then `if (!ok)`
        answers = {d["name"]: d["init"] for d in _walk(fn.body)
                   if d.get("k") == "var" and d.get("name") and (init := d.get("init") or {})
                   and (asked := (init.get("e") or {}) if init.get("k") == "await" else init).get("k") == "call"
                   and _handed(model, rel, asked, key)}

        def resolved(x):
            if isinstance(x, dict) and x.get("k") == "unary" and x.get("op") == "!":
                return {**x, "e": resolved(x.get("e"))}
            return answers.get(x.get("id"), x) if isinstance(x, dict) and x.get("k") == "name" else x

        for s in _walk(fn.body):
            kind = s.get("k")
            if kind == "expr":
                # `checkKey(key);` - a helper that throws
                call = s.get("e") or {}
                awaited = call.get("k") == "await"
                call = (call.get("e") or {}) if awaited else call
                handed = call.get("k") == "call" and _handed(model, rel, call, key)
                if handed:
                    thrown = _throws(model, *handed)
                    stopping = awaited or not handed[1].is_async  # else it only rejects a promise
                    if stopping and _covers(thrown, deep) and id(s) not in nested and all_in(follows.get(id(s), [])):
                        return "refused"
            elif kind == "cond":
                seen = seen or _asks(model, rel, s.get("test"), key)
            if kind == "call" and (_filtered(model, rel, s, functions) or _looked_over(model, rel, s, functions)
                                   or _asserts(model, rel, s, key)):
                seen = True
            if kind == "str" and s.get("v") == "__proto__" or kind == "regex" and "__proto__" in str(s.get("v")):
                seen = True
            elif kind == "call":
                name = render(s.get("callee")).rpartition(".")[2]
                if name in ("hasOwnProperty", "hasOwn", "propertyIsEnumerable") \
                        or name == "call" and "hasOwnProperty" in render(s.get("callee")):
                    seen = seen or any(render(a) == key for a in s.get("args") or [])
            elif kind == "name" and _listed(model, rel, s) & {"__proto__"}:
                seen = True
            elif kind == "if":
                start = s.get("line", 0)
                cond = s.get("cond")
                refused = set().union(*(_refused(model, rel, resolved(x), key, True) for x in _leaves(cond, "||")))
                text = " ".join(lines[start - 1:start + 2]) if start else ""
                stops = any(x.get("k") in ("return", "throw") for x in s.get("then") or []) \
                    or not s.get("then") and re.search(r"\b(continue|break)\b", text)
                if stops and start <= line and _covers(refused, deep) and id(s) not in aside:
                    model.cache.setdefault("js_key_checks", set()).add((rel, start))
                    return "refused"
                allowed = set().union(*(_refused(model, rel, resolved(x), key, False) for x in _leaves(cond, "&&")))
                if _covers(allowed, deep) and any(x.get("line") == line for x in _walk(s.get("then") or [])) \
                        and all_in(s.get("then") or []):
                    return "refused"
                seen = seen or bool(refused | allowed) or _guards(s, key, bool(stops)) \
                    and _asks(model, rel, [resolved(x) for x in _leaves(resolved(cond), "||")
                                           + _leaves(cond, "&&")], key)
    return "checked" if seen else "none"


def _excluded(e) -> bool:
    """A key put together with fixed text that no dangerous name holds (`'user_' + id`)."""
    if not isinstance(e, dict) or e.get("k") not in ("tpl", "bin"):
        return False
    parts = e.get("parts") if e["k"] == "tpl" else _leaves(e, "+")
    if e["k"] == "bin" and e.get("op") != "+" or e["k"] == "tpl" and e.get("tag"):
        return False
    texts = [p if isinstance(p, str) else p.get("v") if p.get("k") == "str" else None for p in parts]
    shape = "".join(".*" if t is None else re.escape(t) for t in texts)
    return not any(re.fullmatch(shape, name) for name in _NAMES)


# -- nested writes and first-party merges ---------------------------------------------

class _Write(NamedTuple):
    key: dict  # the key that picks the object that is written into
    deep: bool  # more than one step from that key to the property written
    last: Optional[str]  # the property written, when it is written out
    root: dict
    also: tuple = ()  # ids of other functions that may look at the key
    why: tuple = ()  # doubts about the write itself


def _computed(e: dict) -> Optional[dict]:
    """The key of `x[key]` when it is not written out."""
    if e.get("k") != "member" or e.get("prop") is not None:
        return None
    key = e.get("computed")
    return key if isinstance(key, dict) and key.get("k") not in ("str", "num") else None


def _unwrapped(e):
    while isinstance(e, dict):
        if e.get("k") == "assignx":
            e = e.get("target")
        elif e.get("k") == "bin" and e.get("op") in ("||", "??"):
            e = e.get("l")
        else:
            break
    return e if isinstance(e, dict) else {}


def _last_prop(target: dict) -> Optional[str]:
    if target.get("prop") is not None:
        return target["prop"]
    key = target.get("computed") or {}
    return str(key.get("v")) if key.get("k") in ("str", "num") else None


def _nested_keys(target: dict) -> list:
    e, found, level = _unwrapped(target.get("obj")), [], 0
    while e.get("k") == "member":
        key = _computed(e)
        if key is not None:
            found.append((key, level))
        e, level = _unwrapped(e.get("obj")), level + 1
    return [_Write(key, level_ > 0, _last_prop(target), e) for key, level_ in found]


def _reads_of(value) -> list:
    """The `x[key]` reads that may be what `value` gives."""
    out, stack = [], [value]
    while stack:
        e = stack.pop()
        if not isinstance(e, dict):
            continue
        k = e.get("k")
        if k == "member":
            if _computed(e) is not None:
                out.append(e)
            stack.append(e.get("obj"))
        elif k == "bin" and e.get("op") in ("||", "??", "&&"):
            stack += [e.get("l"), e.get("r")]
        elif k == "cond":
            stack += [e.get("then"), e.get("else")]
        elif k == "assignx":
            stack += [e.get("target"), e.get("value")]
    return out


_STEPS = ("++", "--")


def _assigned_to(s: dict) -> Optional[dict]:
    """What a statement or expression changes: `x = v`, `x += v`, `x++`."""
    if s.get("k") in ("assign", "assignx"):
        return s.get("target") or {}
    if s.get("k") == "unary" and s.get("op") in _STEPS:
        return s.get("e") or {}
    return None


def _creates(value, obj: str) -> bool:
    """Does `obj[key] = value` only make sure that there is something to walk into?"""
    if not isinstance(value, dict):
        return False
    k = value.get("k")
    if k in ("obj", "arr"):
        return True
    if k == "member":
        return (value.get("obj") or {}).get("id") == obj and _computed(value) is not None
    if k == "bin" and value.get("op") in ("||", "??"):
        return _creates(value.get("l"), obj) and _creates(value.get("r"), obj)
    if k == "cond":
        return _creates(value.get("then"), obj) and _creates(value.get("else"), obj)
    return False


def _reduce_walk(functions: dict, call) -> Optional[tuple]:
    """(the path, where it starts, the callback, whether the callback writes) when `call` is a `reduce`
    that goes down an object by the names of the path."""
    callee = call.get("callee") or {}
    args = call.get("args") or []
    if call.get("k") != "call" or callee.get("prop") not in ("reduce", "reduceRight") or len(args) < 2 \
            or args[0].get("k") != "func":
        return None
    fn = functions.get(args[0].get("ref"))
    if fn is None or len(fn.params) < 2 or not fn.params[0].name or not fn.params[1].name:
        return None
    held, key = fn.params[0].name, fn.params[1].name
    nodes = list(_walk(fn.body))
    if not any((r.get("obj") or {}).get("id") == held and _mentions(_computed(r), {key})
               for s in nodes if s.get("k") == "return" for r in _reads_of(s.get("e"))):
        return None
    writes = False
    for s in nodes:
        target = _assigned_to(s)
        if target and target.get("k") == "member" and (target.get("obj") or {}).get("id") == held \
                and _mentions(_computed(target), {key}) and not _creates(s.get("value"), held):
            writes = True
    return callee.get("obj") or {}, args[1], fn, writes


def _held(fn) -> dict:
    """{name: the `x[key]` reads it may hold} of one function."""
    out: dict = {}
    for s in _walk(fn.body):
        if s.get("k") == "var" and s.get("name"):
            out.setdefault(s["name"], []).extend(_reads_of(s.get("init")))
        elif s.get("k") in ("assign", "assignx") and (s.get("target") or {}).get("k") == "name":
            out.setdefault(s["target"].get("id"), []).extend(_reads_of(s.get("value")))
    return out


# functions that write the properties of their later arguments into their first
_ASSIGNERS = ("assign", "assignIn", "extend", "merge", "mergeWith", "defaults", "defaultsDeep")


def _assigns(syms, written: list) -> Optional[int]:
    """Which argument of a call gets the properties of those after it written into it."""
    for spec, path in syms:
        path = tuple(p for p in path if p != "default")
        package, _, member = spec.partition("/")
        if spec == "global" and path == ("Object", "assign") \
                or spec in ("lodash", "lodash-es") and len(path) == 1 and path[0] in _ASSIGNERS \
                or package in ("lodash", "lodash-es") and member in _ASSIGNERS and not path \
                or spec.startswith("lodash.") and not path \
                and spec[7:] in [a.lower() for a in _ASSIGNERS]:
            return 0
        if spec == "extend" and not path:
            return 1 if written and written[0].get("k") == "bool" else 0
    return None


def _chosen_names(v: V.Val) -> bool:
    """Is `v` an object whose property names the request chooses?"""
    if v.obj is not None:
        return True
    return any(t.src[0] == "s" and t.shape != V.TEXT for t in v.traces.values())


def _walked(functions: dict, fn) -> dict:
    """{name: the `reduce` walk whose result it is} of one function."""
    out = {}
    for s in _walk(fn.body):
        if s.get("k") == "var" and s.get("name"):
            name, value = s["name"], s.get("init")
        elif s.get("k") in ("assign", "assignx") and (s.get("target") or {}).get("k") == "name":
            name, value = s["target"].get("id"), s.get("value")
        else:
            continue
        found = _reduce_walk(functions, _unwrapped(value))
        if found:
            out[name] = found
    return out


def _aliased_writes(fn) -> dict:
    """{id of a read `x[key]`: _Write}: the object read is kept in a name that is then written into."""
    reads, writes = {}, {}
    for s in _walk(fn.body):
        k = s.get("k")
        if k == "var" and s.get("name"):
            reads.setdefault(s["name"], []).extend(_reads_of(s.get("init")))
        elif (target := _assigned_to(s)) is not None:
            if target.get("k") == "name":
                reads.setdefault(target.get("id"), []).extend(_reads_of(s.get("value")))
                continue
            e, level = target, 0
            while e.get("k") == "member":
                e, level = _unwrapped(e.get("obj")), level + 1
            if level and e.get("k") == "name":
                writes.setdefault(e.get("id"), []).append((target, level))
    out = {}
    for name, found in reads.items():
        if name in ("req", "request", "ctx") or name not in writes:
            continue
        target, level = max(writes[name], key=lambda w: (w[0].get("prop") is None, w[1]))
        # `cur = cur[key]` walks down as far as the path goes
        walks = any((r.get("obj") or {}).get("id") == name for r in found)
        for read in found:
            last = None if walks else _last_prop(target)
            out[id(read)] = _Write(_computed(read), walks or level > 1, last, {"k": "name", "id": name})
    return out


class _Merge(NamedTuple):
    index: int  # the parameter whose properties are copied
    rest: bool
    doubts: tuple
    inside: frozenset  # the function and those written in it


def _mentions(e, names: set) -> bool:
    return any(d.get("k") == "name" and d.get("id") in names for d in _walk(e))


_WRITERS = re.compile(r"set|assign|define|copy|put|write|add|extend|merge|clone", re.I)
# the calls that are known to write what they are given
_WRITING = ("Object.assign", "Object.defineProperty", "Reflect.set", "Reflect.defineProperty", "_.set", "_.assign")


def _either(value) -> set:
    """The names whose object `value` may be: `x`, `x || {}`, `ok ? x : {}`. A copy of `x` is not `x`."""
    out, stack = set(), [value]
    while stack:
        e = stack.pop()
        if not isinstance(e, dict):
            continue
        k = e.get("k")
        if k == "name":
            out.add(e.get("id"))
        elif k == "bin" and e.get("op") in ("||", "??", "&&"):
            stack += [e.get("r")] if e["op"] == "&&" else [e.get("l"), e.get("r")]
        elif k == "cond":
            stack += [e.get("then"), e.get("else")]
        elif k == "assignx":
            stack += [e.get("target"), e.get("value")]
    return out


def _holding(nodes: list, targets: set) -> set:
    """`targets` and the names that may hold one of them."""
    given = []
    for n in nodes:
        if n.get("k") == "var" and n.get("name"):
            given.append((n["name"], _either(n.get("init"))))
        elif n.get("k") in ("assign", "assignx") and n.get("op", "=") in ("=", "||=", "??=") \
                and (n.get("target") or {}).get("k") == "name":
            given.append((n["target"].get("id"), _either(n.get("value"))))
    holds = set(targets)
    while more := {name for name, of in given if of & holds} - holds:
        holds |= more
    return holds


def _writes_by_key(nodes: list, holds: set, keys: set, own: str) -> Optional[str]:
    """Does the recursion put something into one of `holds` under the key it walks: "yes", "maybe" when a
    function that is not followed is handed the object and the key, else None."""
    maybe = None
    for n in nodes:
        target = _assigned_to(n)
        if target and target.get("k") == "member":
            e, by_key = target, False
            while e.get("k") == "member":
                by_key = by_key or _mentions(_computed(e), keys)
                obj = _unwrapped(e.get("obj"))
                if by_key and obj.get("id") in holds and not _creates(n.get("value"), obj.get("id")):
                    return "yes"
                e = obj
        elif n.get("k") == "call":
            # `_.set(t, k, v)`, `Object.assign(t, {[k]: v})` and a helper that writes
            callee = n.get("callee") or {}
            name = callee.get("prop") or callee.get("id") or ""
            args = n.get("args") or []
            if name != own and args and _unwrapped(args[0]).get("id") in holds \
                    and any(_mentions(a, keys) for a in args[1:]):
                if render(callee) in _WRITING:
                    return "yes"
                if _WRITERS.search(name) or len(args) > 2:
                    maybe = "maybe"
    return maybe


def _merge_of(model, rel: str, fn, functions: list) -> Optional[_Merge]:
    """Is `fn` a recursive copy of one of its parameters into another, key by key?"""
    if not fn.name or not fn.params:
        return None
    inner = [f for f in functions if f.id != fn.id and fn.line <= f.line and (f.end_line or f.line) <= (fn.end_line or fn.line)]
    nodes = [n for f in (fn, *inner) for n in _walk(f.body)]

    def recursion(c):
        callee = c.get("callee") or {}
        return c.get("k") == "call" and fn.name in (callee.get("id"), callee.get("prop"))

    calls = [n for n in nodes if recursion(n)]
    if not calls:
        return None
    for index, param in enumerate(fn.params):
        if not param.name:
            continue
        rest = _is_rest(model, rel, fn, param.name)
        sources = {param.name}
        for n in nodes:
            if n.get("k") == "var" and n.get("name") and rest and _mentions(n.get("init"), {param.name}):
                sources.add(n["name"])
        for n in nodes:
            if n.get("k") == "var" and n.get("name") and isinstance(n.get("init"), dict) \
                    and render(n["init"].get("callee")) in ("Object.keys", "Object.entries",
                                                            "Object.getOwnPropertyNames") \
                    and _mentions(n["init"], sources):
                sources.add(n["name"])
        keys: set = set()
        for n in nodes:
            if n.get("k") == "loop" and _mentions(n.get("head"), sources):
                for s in _walk(n.get("body")):
                    if s.get("k") == "var" and _mentions(s.get("init"), sources):
                        if s.get("name"):
                            keys.add(s["name"])
                        elif (s.get("pattern") or {}).get("k") == "arr" and s["pattern"].get("items"):
                            keys.add(s["pattern"]["items"][0].get("id"))
            callee = n.get("callee") or {}
            if n.get("k") == "call" and callee.get("prop") in ("forEach", "map") and _mentions(callee.get("obj"), sources):
                for a in n.get("args") or []:
                    for f in inner:
                        if a.get("k") == "func" and f.id == a.get("ref") and f.params:
                            first = f.params[0]
                            items = (first.pattern or {}).get("items") or []
                            keys.add(first.name or (items[0].get("id") if items else None))
        keys.discard(None)
        if not keys:
            continue
        targets = {p.name for i, p in enumerate(fn.params) if i != index and p.name} - sources
        holds = _holding(nodes, targets) - sources
        # the next turn writes into what the target has under the key
        into = {n["name"] for n in nodes if n.get("k") == "var" and n.get("name")
                and any((r.get("obj") or {}).get("id") in holds for r in _reads_of(n.get("init")))}
        down = any((d.get("obj") or {}).get("id") in holds and (_computed(d) or {}).get("id") in keys
                   or d.get("k") == "name" and d.get("id") in into
                   for c in calls for a in c.get("args") or [] for d in _walk(a))
        written = down and _writes_by_key(nodes, holds, keys, fn.name)
        if not written:
            continue
        checks = [_key_check(model, rel, [fn, *inner], key, fn.end_line or fn.line, True, holds, True)
                  for key in keys]
        if "refused" in checks:
            return None
        doubts = ("the recursive merge looks at the key; what that refuses is not proven",) \
            if "checked" in checks else ()
        if written == "maybe":
            doubts += ("the recursion hands the target and the key to a function whose writes are not followed",)
        return _Merge(index, rest, doubts, frozenset(f.id for f in (fn, *inner)))
    return None


class _Setter(NamedTuple):
    target: int  # the parameter that is written into
    keys: int  # the parameter that holds the path
    doubts: tuple
    inside: frozenset


def _setter_of(model, rel: str, fn, functions: list) -> Optional[_Setter]:
    """Is `fn` a recursive write along a path that one of its parameters holds?"""
    if not fn.name or len(fn.params) < 2:
        return None
    inner = [f for f in functions if f.id != fn.id and fn.line <= f.line and (f.end_line or f.line) <= (fn.end_line or fn.line)]
    nodes = [n for f in (fn, *inner) for n in _walk(f.body)]
    calls = [n for n in nodes if n.get("k") == "call"
             and fn.name in ((n.get("callee") or {}).get("id"), (n.get("callee") or {}).get("prop"))]
    if not calls:
        return None
    for keys, path in enumerate(fn.params):
        if not path.name:
            continue
        names: dict = {}  # a name taken from the path -> is it plainly one of its parts
        for n in nodes:
            if n.get("k") != "var" or not _mentions(n.get("init"), {path.name, *names}):
                continue
            init = n.get("init") or {}
            items = (n.get("pattern") or {}).get("items") or []
            if n.get("name"):
                names[n["name"]] = init.get("k") == "member" and init.get("prop") is None \
                    or (init.get("callee") or {}).get("prop") in ("shift", "pop", "at")
            elif items and items[0].get("k") == "name":
                names[items[0].get("id")] = True
        sources = {path.name, *names}
        for index, param in enumerate(fn.params):
            if index == keys or not param.name:
                continue
            target = param.name

            def by_path(member, held):
                return member.get("k") == "member" and (member.get("obj") or {}).get("id") in held \
                    and _mentions(_computed(member), sources)

            into = {n["name"] for n in nodes if n.get("k") == "var" and n.get("name")
                    and any(by_path(r, {target}) for r in _reads_of(n.get("init")))}
            down = any(by_path(d, {target}) or d.get("k") == "name" and d.get("id") in into
                       for c in calls for a in (c.get("args") or [])[index:index + 1] for d in _walk(a))
            if not down:
                continue
            used = []
            for n in nodes:
                t = _assigned_to(n)
                if t and by_path(t, {target} | into) and not _creates(n.get("value"), t["obj"].get("id")):
                    used.append(_computed(t))
            if not used:
                continue
            doubts = []
            for key in {render(k) for k in used}:
                check = _key_check(model, rel, [fn, *inner], key, fn.end_line or fn.line, True, {target}, True)
                if check == "refused":
                    return None
                if check == "checked":
                    doubts.append("the recursive setter looks at the key; what that refuses is not proven")
                if not names.get(key) and not any(k.get("k") == "member" and render(k) == key for k in used):
                    doubts.append("how the key is taken from the path is not proven")
            return _Setter(index, keys, tuple(dict.fromkeys(doubts)), frozenset(f.id for f in (fn, *inner)))
    return None


def _is_rest(model, rel: str, fn, name: str) -> bool:
    text = " ".join(read_lines(model, rel)[fn.line - 1:fn.line + 1])
    return bool(re.search(r"\.\.\.\s*" + re.escape(name) + r"\b", text))


# -- the solver with these sinks -------------------------------------------------------

def _objects(v: V.Val, depth: int = 0) -> V.Val:
    """What in a merged value can still be an object: text and objects of strings pollute nothing."""
    if v.obj is not None:
        v = V.flat(v)
    own = V.Val({k: t for k, t in v.traces.items() if t.shape == V.ANY}, v.unk)
    if v.fields is None or depth >= V.MAX_DEPTH:
        return own
    return V.join_all([own] + [_objects(f, depth + 1) for f in v.fields.values()])


_APPLIED = {"match", "matchAll", "replace", "replaceAll", "split", "search"}
_PATTERN_TAKERS = {"match", "matchAll", "search"}
_MADE = "made into a pattern by `RegExp`"


# followed by a property name, not a name of its own: what the `$regex` operators anywhere under that
# property of a literal hold. The value model joins and copies only a few levels of an object, so this is
# kept at the top of each literal around them, a property at a time so that replacing one drops its own.
_HELD = "\0$regex"
_QUERY_DEPTH = 16


def _regex_parts(v: V.Val, depth: int = 0) -> list:
    """The values of the `$regex` operators in `v`."""
    if v.fields is None or depth >= _QUERY_DEPTH:
        return []
    out = []
    for name, f in v.fields.items():
        out += [f] if name == "$regex" or name.startswith(_HELD) else _regex_parts(f, depth + 1)
    return out


def _keep_patterns(v: V.Val, names=None) -> None:
    """`v`, an object or array literal just made: keep the `$regex` parts under its properties `names`,
    all of them when None, within reach."""
    for name, f in list((v.fields or {}).items()):
        if name == "$regex" or name.startswith(_HELD) or names is not None and name not in names:
            continue
        held = V.join_all(V.flat(p) for p in _regex_parts(f))
        if held.traces:
            v.fields[_HELD + name] = held
            v.heavy = None


def _without(v: V.Val, path: list) -> V.Val:
    """`v` before the property at `path` is replaced: without it and what was kept for it."""
    name = path[0]
    if v.fields is None or name is None or _HELD + name not in v.fields and name not in v.fields:
        return v
    fields = dict(v.fields)
    kept = fields.pop(_HELD + name, None) is not None
    if len(path) == 1:
        fields.pop(name, None)  # what is kept further out is read again without it
    elif name in fields:
        fields[name] = _without(fields[name], path[1:])
    out = v.with_(fields=fields)
    if kept and len(path) > 1:
        _keep_patterns(out, (name,))
    return out


def _overridden(value: V.Val, e: dict) -> None:
    """`{...f, a: x}`: what was kept for the `a` of `f` goes with it."""
    spread = False
    for prop in e.get("props") or []:
        spread = spread or bool(prop.get("spread"))
        if spread and prop.get("key") is not None:
            value.fields.pop(_HELD + prop["key"], None)


def _query_patterns(v: V.Val) -> V.Val:
    """What the `$regex` operators of a query filter hold; a `RegExp` made on the way is reported there."""
    return V.join_all(_not_made(p) for p in _regex_parts(v))


def _not_made(v: V.Val) -> V.Val:
    flat = V.flat(v)
    return V.Val({k: t for k, t in flat.traces.items() if not any(s[2] == _MADE for s in t.steps)}, flat.unk)


def _is_package(v: V.Val) -> bool:
    return any(spec != "global" and not spec.startswith("module:") for spec, _ in v.syms)


def _surely_text(holder: dict, recv: V.Val) -> bool:
    if isinstance(recv.lit, str) or (holder or {}).get("k") in ("str", "tpl"):
        return True
    return recv.fields is None and not recv.unk and bool(recv.traces) \
        and all(t.shape == V.TEXT for t in recv.traces.values())


class _Calls(Calls):
    def sink_value(self, sink, v):
        if sink in QUERY_SINKS:
            return _query_patterns(v)
        return _objects(v) if sink.kind == PROTO_MERGE else super().sink_value(sink, v)

    def builtin(self, frame, state, e, path, args, name, line):
        out = super().builtin(frame, state, e, path, args, name, line)
        if path[0] == "RegExp" and out is not None:
            out = V.step(out, frame.rel, line, _MADE)
        return out

    def assigned_into(self, frame, state, e, fnv, args) -> None:
        """`Object.assign(store[key], value)` writes to a prototype when `key` is `__proto__`."""
        written = e.get("args") or []
        at = _assigns(fnv.syms, written)
        if at is None or len(written) <= at + 1 or len(args) <= at + 1:
            return
        why = () if any(_chosen_names(v) for v in args[at + 1:]) else \
            ("which names are assigned is not shown to be the request's choice; only those are set on a prototype",)
        for write in self.solver.picked(frame, written[at], why):
            self.solver.key_sink(frame, state, write, e.get("line", 0))

    def asked_pattern(self, frame, e, fnv, recv, prop, args) -> None:
        """A string method given a string takes it as a pattern."""
        written = e.get("args") or []
        if len(written) != 1 or not args or recv is None:
            return
        value = args[0]
        if value.fields is not None or value.obj is not None or value.funcs:
            return  # not one string
        # an object of a class, of a package or with methods of its own is no text
        if fnv.funcs or recv.funcs or recv.cls or recv.obj is not None or recv.fields is not None \
                or recv.closed and not isinstance(recv.lit, str) or _is_package(recv):
            return
        value = _not_made(value)
        holder = (e.get("callee") or {}).get("obj")
        doubts = frozenset() if _surely_text(holder, recv) else frozenset(
            [f"whether `{render(holder)}` is text, and so takes this as a pattern, is not known"])
        rel, line = frame.rel, e.get("line", 0)
        key = (rel, line, e.get("col"), ASKED.rule, ASKED.kind, ASKED, 0)
        self.handle(frame, key, ASKED, rel, line, value, doubts, report=False)

    def check_sinks(self, frame, state, e, fnv, recv, prop, args, name, at=None) -> None:
        super().check_sinks(frame, state, e, fnv, recv, prop, args, name, at)
        holder = (e.get("callee") or {}).get("obj")
        written = e.get("args") or []
        walk = _reduce_walk(self.solver.functions(frame.rel), e)
        if walk and walk[3]:
            path, start, callback, _ = walk
            write = _Write(path, True, None, start, (callback.id,))
            self.solver.key_sink(frame, state, write, e.get("line", 0))
        self.assigned_into(frame, state, e, fnv, args)
        if prop in _PATTERN_TAKERS:
            self.asked_pattern(frame, e, fnv, recv, prop, args)
        if prop in ("test", "exec") and args:
            pattern, value = _pattern_of(self.model, frame.rel, holder), args[0]
        elif prop in _APPLIED and written and recv is not None:
            pattern, value = _pattern_of(self.model, frame.rel, written[0]), recv
        else:
            return
        grade = pattern and backtracking(pattern)
        if not grade:
            return
        rel, line = frame.rel, e.get("line", 0)
        self.solver.patterns[rel, line] = (pattern, grade)
        key = (rel, line, e.get("col"), PATTERN.rule, PATTERN.kind, PATTERN, 0)
        self.handle(frame, key, PATTERN, rel, line, V.flat(value), frozenset(), report=False)

    def apply(self, frame, state, fid, args, line, name, e, at=None):
        merge = self.solver.merges.get(fid)
        if merge is not None and frame.fn.id not in merge.inside and len(args) > merge.index:
            value = V.join_all(args[merge.index:]) if merge.rest else args[merge.index]
            rel = frame.rel
            key = (rel, line, e.get("col"), MERGE_OWN.rule, MERGE_OWN.kind, MERGE_OWN, 0)
            written = e.get("args") or []
            target = written[0] if merge.index and written else None
            self.solver.own[rel, line] = (merge, target)
            self.handle(frame, key, MERGE_OWN, rel, line, _objects(value), frozenset(merge.doubts), report=False)
        setter = self.solver.setters.get(fid)
        if setter is not None and frame.fn.id not in setter.inside and len(args) > max(setter.target, setter.keys):
            rel = frame.rel
            key = (rel, line, e.get("col"), PATH_OWN.rule, PATH_OWN.kind, PATH_OWN, 0)
            written = e.get("args") or []
            self.solver.own[rel, line] = (setter, written[setter.target] if setter.target < len(written) else None)
            self.handle(frame, key, PATH_OWN, rel, line, V.flat(args[setter.keys]), frozenset(setter.doubts),
                        report=False)
        return super().apply(frame, state, fid, args, line, name, e, at)


class _Solver(taint.Solver):
    def __init__(self, model, routes):
        super().__init__(model, routes, OBJECT_SINKS, OBJECT_SANITIZERS, OBJECT_MODELS)
        self.calls = _Calls(self, OBJECT_SINKS, OBJECT_SANITIZERS, OBJECT_MODELS)
        self.writes: dict = {}  # (file, line) -> [(_Write, function id)]
        self.patterns: dict = {}  # (file, line) -> (pattern, grade)
        self.own: dict = {}  # (file, line) -> (_Merge, the target argument)
        self.aliased: dict = {}  # function id -> _aliased_writes
        self.merges = {}
        self.setters = {}
        self.walked: dict = {}  # function id -> _walked
        self.held: dict = {}  # function id -> _held
        self.by_file: dict = {}  # file -> {function id: function}
        self.made_of_itself = False
        for rel, f in model.ir.items():
            for fn in f.functions:
                found = _merge_of(model, rel, fn, f.functions)
                if found:
                    self.merges[fn.id] = found
                elif found := _setter_of(model, rel, fn, f.functions):
                    self.setters[fn.id] = found

    def functions(self, rel: str) -> dict:
        if rel not in self.by_file:
            self.by_file[rel] = {fn.id: fn for fn in self.model.ir[rel].functions}
        return self.by_file[rel]

    def reduce_walks(self, frame) -> dict:
        fid = frame.fn.id
        if fid not in self.walked:
            self.walked[fid] = _walked(self.functions(frame.rel), frame.fn)
        return self.walked[fid]

    def picked(self, frame, target, why: tuple) -> list:
        """The writes that putting properties into `target` amounts to."""
        e = _unwrapped(target)
        found = [e]
        walk = _reduce_walk(self.functions(frame.rel), e)
        if e.get("k") == "name":
            fid = frame.fn.id
            if fid not in self.held:
                self.held[fid] = _held(frame.fn)
            found = self.held[fid].get(e.get("id"), [])
            walk = self.reduce_walks(frame).get(e.get("id"))
        out = []
        if walk:
            path, start, callback, _ = walk
            out.append(_Write(path, True, None, start, (callback.id,), why))
        for read in found:
            e, level = read, 0
            while e.get("k") == "member":
                key = _computed(e)
                if key is not None:
                    last = None if not level else _last_prop(read)
                    out.append(_Write(key, level > 0, last, _unwrapped(e.get("obj")), (), why))
                e, level = _unwrapped(e.get("obj")), level + 1
        return out

    def written(self, frame, state, target, line):
        """A member is changed: which keys on the way to it pick the object that is changed."""
        for write in _nested_keys(target):
            self.key_sink(frame, state, write, line)
        e, level = _unwrapped(target.get("obj")), 0
        while e.get("k") == "member":
            e, level = _unwrapped(e.get("obj")), level + 1
        if e.get("k") == "name":
            walk = self.reduce_walks(frame).get(e.get("id"))
        else:
            walk = _reduce_walk(self.functions(frame.rel), e)
        if walk:
            path, start, callback, _ = walk
            last = None if level else _last_prop(target)
            self.key_sink(frame, state, _Write(path, True, last, start, (callback.id,)), line)

    def expression(self, frame, state, e):
        if e.get("k") == "unary" and e.get("op") in _STEPS and (e.get("e") or {}).get("k") == "member":
            self.written(frame, state, e["e"], e.get("line", 0))
        value = super().expression(frame, state, e)
        if e.get("k") == "obj" and value.fields:
            _overridden(value, e)
        if e.get("k") in ("obj", "arr"):
            _keep_patterns(value)
        return value

    def assign(self, frame, state, target, value_expr, op, line):
        if isinstance(target, dict) and target.get("k") == "member":
            self.written(frame, state, target, line)
        # `f.a = f.a.filter(..)` may hold what it held before
        before, self.made_of_itself = self.made_of_itself, target.get("k") == "member" and _mentioned(value_expr, target)
        try:
            return super().assign(frame, state, target, value_expr, op, line)
        finally:
            self.made_of_itself = before

    def store(self, frame, state, target, value, line, alias=False):
        path, e = [], target
        while e.get("k") == "member":
            prop = e.get("prop")
            if prop is None and (e.get("computed") or {}).get("k") in ("str", "num"):
                prop = str(e["computed"]["v"])
            path.append(prop)
            e = e["obj"]
        if path and e.get("k") == "name" and not self.made_of_itself:
            held = self.local_key(frame, state, e.get("id"), e.get("sym"))
            if held is not None and len(path) <= V.MAX_DEPTH:  # deeper, the old value is joined in
                state.env[held] = _without(state.env[held], path[::-1])
        super().store(frame, state, target, value, line, alias)

    def read_member(self, frame, state, e):
        fid = frame.fn.id
        if fid not in self.aliased:
            self.aliased[fid] = _aliased_writes(frame.fn)
        write = self.aliased[fid].get(id(e))
        if write is not None:
            self.key_sink(frame, state, write, e.get("line", 0))
        return super().read_member(frame, state, e)

    def key_sink(self, frame, state, write, line):
        rel = frame.rel
        value = self.poisoned(state, self.eval(frame, state, write.key))
        found = self.writes.setdefault((rel, line), [])
        if (write, frame.fn.id) not in found:
            found.append((write, frame.fn.id))
        key = (rel, line, None, KEY.rule, KEY.kind, KEY, 0)
        self.calls.handle(frame, key, KEY, rel, line, V.flat(value), frozenset(), report=False)


# -- reading what is around a sink ------------------------------------------------------

class _Index(NamedTuple):
    """What judging looks up in one file, read from it once: judging takes one look for each flow."""
    around: dict  # line -> the functions that hold it, the innermost first
    top: list
    calls: dict  # line -> [call]
    excluded: set  # lines where fixed text that no dangerous name holds is put around a value
    escapes: set  # lines where an escape for patterns is written out
    cuts: set  # lines where a text is cut to a constant length


def _index(model, rel: str) -> _Index:
    cache = model.cache.setdefault("js_object_index", {})
    if rel not in cache:
        f = model.ir[rel]
        out = cache[rel] = _Index({}, [fn for fn in f.functions if fn.id == f.top], {}, set(), set(), set())
        inner = [fn for fn in f.functions if fn.id != f.top]
        for fn in sorted(inner, key=lambda fn: (fn.end_line or fn.line) - fn.line):
            for line in range(fn.line, (fn.end_line or fn.line) + 1):
                out.around.setdefault(line, []).append(fn)
        for fn in f.functions:
            for d in _walk(fn.body):
                if _excluded(d):
                    out.excluded.add(d.get("line"))
            for c in iter_calls(fn):
                out.calls.setdefault(c.get("line"), []).append(c)
                if _escapes(model, rel, c):
                    out.escapes.add(c.get("line"))
                if _cuts(c):
                    out.cuts.add(c.get("line"))
    return cache[rel]


def _cuts(c: dict) -> bool:
    """`s.slice(0, 10)`, `s.slice(-10)`, `s.substr(2, 8)`: at most a fixed number of characters."""
    prop = (c.get("callee") or {}).get("prop")
    args = c.get("args") or []
    if prop not in ("slice", "substring", "substr"):
        return False
    if len(args) == 2:
        return args[1].get("k") == "num" and (prop == "substr" or args[0].get("k") == "num")
    return prop == "slice" and len(args) == 1 and args[0].get("k") == "unary" and args[0].get("op") == "-" \
        and (args[0].get("e") or {}).get("k") == "num"


def _escapes(model, rel: str, c: dict) -> bool:
    """An escape written out: `s.replace(/[.*+?^${}()|[\\]\\\\]/g, '\\\\$&')`."""
    args = c.get("args") or []
    if (c.get("callee") or {}).get("prop") not in ("replace", "replaceAll") or len(args) != 2 \
            or args[1].get("v") != "\\$&":
        return False
    pattern = _pattern_of(model, rel, args[0]) or ""
    return pattern.startswith("/[") and "g" in pattern.rsplit("/", 1)[-1] and all(x in pattern for x in "*+?()|")


def _around(model, rel: str, line: int) -> list:
    """The functions that hold the line, the innermost first; the module body only when no other does."""
    index = _index(model, rel)
    return index.around.get(line) or index.top


def _calls_named(model, flow) -> list:
    name = flow.sink.symbol.rsplit("#", 1)[-1].rsplit(".", 1)[-1]
    on_line = _index(model, flow.file).calls.get(flow.line, [])
    named = [c for c in on_line if name in ((c.get("callee") or {}).get("prop"), (c.get("callee") or {}).get("id"))]
    return named or [c for c in on_line if c.get("args")]


def _composed_on_the_way(model, flow) -> bool:
    """Was fixed text that no dangerous name holds put around the value before it got to the write?"""
    return any(file in model.ir and (file, line) != (flow.file, flow.line) and line in _index(model, file).excluded
               for file, line, _ in flow.steps)


def _checked_beside(model, rel: str, functions: list, key: str) -> bool:
    """Is the key handed to a check in some other function written within the outermost of `functions`?"""
    index = _index(model, rel)
    if functions is index.top or not functions:
        return False
    outer = functions[-1]
    return any(_asserts(model, rel, c, key) for line in range(outer.line, (outer.end_line or outer.line) + 1)
               for c in index.calls.get(line, ()))


def _judge_key(model, solver, flow) -> Optional[list]:
    verdicts = []
    functions = _around(model, flow.file, flow.line)
    for write, _ in solver.writes.get((flow.file, flow.line), ()):
        key = render(write.key)
        if not write.deep and _null_prototype(model, flow.file, write.root):
            continue
        if _excluded(_declared(model, flow.file, write.key)):
            continue
        others = [solver.functions(flow.file)[i] for i in write.also if i in solver.functions(flow.file)]
        # a `reduce` callback writes into its first parameter
        targets = {_base(write.root), *(f.params[0].name for f in others if f.params)}
        check = _key_check(model, flow.file, [*functions, *others], key, flow.line, write.deep, targets)
        if check == "refused":
            continue
        if check == "none" and _checked_beside(model, flow.file, functions, key):
            check = "checked"
        doubts = list(write.why)
        if check == "checked":
            doubts.append("the key is checked; whether that refuses `__proto__` and `constructor` is not proven")
        if _null_prototype(model, flow.file, write.root):
            doubts.append("the object has no prototype, the ones under it may")
        if write.last is not None:
            doubts.append(f"only the property `{write.last}` of a prototype can be set here")
        if _composed_on_the_way(model, flow):
            doubts.append("fixed text is put around the value on the way, which may keep it from naming a prototype")
        verdicts.append(doubts)
    return min(verdicts, key=len) if verdicts else None


def _judge_merge(model, solver, flow) -> Optional[tuple]:
    if flow.sink in (MERGE_OWN, PATH_OWN):
        merge, target = solver.own.get((flow.file, flow.line), (None, None))
        doubts = []
        if target is not None and _null_prototype(model, flow.file, target):
            doubts.append("the object merged into has no prototype")
        if flow.sink == PATH_OWN:
            return doubts, "a recursive setter in this code that follows every name of a path"
        return doubts, "a recursive merge in this code that copies every key"
    package, ranges = VULNERABLE[flow.sink.symbol]
    doubts = []
    calls = _calls_named(model, flow)
    if package == "extend":
        deep = [_declared(model, flow.file, c["args"][0]) for c in calls if c.get("args")]
        if deep and all(d.get("k") in ("obj", "bool") and d.get("v") is not True for d in deep):
            return None
        if not any(d.get("k") == "bool" and d.get("v") is True for d in deep):
            doubts.append("whether the merge is deep cannot be read")
    elif any(c.get("args") and flow.sink.kind == PROTO_MERGE and _null_prototype(model, flow.file, c["args"][0])
             for c in calls):
        doubts.append("the object merged into has no prototype")
    intervals, read = _installed(model, flow.file, package)
    got = status(intervals, ranges)
    if got == "fixed":
        return None
    if ranges is None:
        doubts.append(f"which releases of `{package}` are affected is not known")
    elif got != "vulnerable":
        doubts.append(f"whether the installed `{package}` is affected is not known: {read}")
    return doubts, f"{package} ({read})"


def _judge_regex(model, flow) -> Optional[list]:
    """None when an escape is written out on the way."""
    if any(file in model.ir and line in _index(model, file).escapes for file, line, _ in flow.steps):
        return None
    if flow.sink in QUERY_SINKS and _may_replace(model, flow):
        return ["the filter is changed on the way, which may take the pattern out of it"]
    if flow.sink in QUERY_SINKS and _handed_to_other_code(model, flow):
        return ["the filter is handed to other code, which may take the pattern out of it"]
    return []


def _has_pattern(e) -> bool:
    return any(p.get("key") == "$regex" for d in _walk(e) if d.get("k") == "obj" for p in d.get("props") or [])


_ASSIGNS = ("Object.assign", "_.assign", "_.extend")
_ADDS = {"push", "unshift", "splice"}
_HANDLER_NAMES = {"req", "request", "res", "response", "ctx"}


def _paths(e, but=frozenset()) -> set:
    """What an expression names, each as a tuple: `f.a[k].b` is ("f", "a"). `but`: `id` of parts left out."""
    out: set = set()
    todo = [e]
    while todo:
        d = todo.pop()
        if isinstance(d, list):
            todo.extend(d)
        elif isinstance(d, dict) and id(d) not in but:
            path, at = [], d
            while at.get("k") == "member":
                path.append(at.get("prop"))
                at = at.get("obj") or {}
            if at.get("k") == "name":
                path = [at.get("id"), *reversed(path)]
                out.add(tuple(path[:path.index(None)] if None in path else path))
            if at.get("k") != "name" or d.get("k") == "member" and None in path:
                todo.extend(v for v in d.values() if isinstance(v, (dict, list)))
    return out


def _related(path: tuple, paths: set) -> bool:
    return any(path[:len(p)] == p[:len(path)] for p in paths)


def _in_filter(model, flow, nodes: list) -> Optional[set]:
    """Paths of the filter of the query and of everything that is put into it or taken from it, in `nodes`;
    None when the query is not seen or the filter is also known where `nodes` do not show it."""
    calls = _calls_named(model, flow)
    given = [a for c in calls for i, a in enumerate(c.get("args") or []) if not flow.sink.args or i in flow.sink.args]
    found = _paths(given)
    if not found or any(a.get("k") == "member" and _root(a).get("id") in _HANDLER_NAMES for a in given):
        return None
    asked = frozenset(id(c) for c in calls)
    links, handed = [], set()
    for n in nodes:
        k = n.get("k")
        if k == "var":
            left, right = [n.get("pattern") or {"k": "name", "id": n.get("name")}], n.get("init")
        elif k in ("assign", "assignx"):
            left, right = [n.get("target")], n.get("value")
        elif k == "loop" and n.get("body"):
            first = n["body"][0]
            left = [first.get("pattern") or {"k": "name", "id": first.get("name")}] if first.get("k") == "var" else []
            right = n.get("head")
        elif k == "call" and render(n.get("callee")) in _ASSIGNS:
            left, right = (n.get("args") or [])[:1], (n.get("args") or [])[1:]
        elif k == "call" and (n.get("callee") or {}).get("prop") in _ADDS:
            left, right = [n["callee"].get("obj")], n.get("args")
        else:
            if k in ("call", "new") and id(n) not in asked and not render(n.get("callee")).startswith("console."):
                handed |= _paths(n.get("args"), asked)  # kept anywhere
            continue
        links.append((_paths(left), _paths(right, asked)))  # what the query gives back is not its filter
    while True:
        more = set()
        for left, right in links:
            if any(_related(p, found) for p in left | right):
                more |= (left | right) - found
        if not more:
            break
        found |= more
    own = {p for p in found if p[0] not in _HANDLER_NAMES}
    if any(_related(p, own) for p in handed) or _captured(model, flow, {p[0] for p in own}):
        return None
    return found


def _related_to(e, held: set) -> bool:
    return any(_related(p, held) for p in _paths(e))


def _root(e) -> dict:
    while (e or {}).get("k") == "member":
        e = e.get("obj")
    return e or {}


def _captured(model, flow, names: set) -> bool:
    """Is one of the names used in a function written next to the query, which may change or hand out what it holds?"""
    functions = {fn.id: fn for fn in model.ir[flow.file].functions}
    around = _around(model, flow.file, flow.line)
    inside = {fn.id for fn in around}
    todo, left = [], set(names)
    for fn in around:  # out to the function that declares the last of them
        todo += [d.get("ref") for d in _walk(fn.body) if d.get("k") == "func" and d.get("ref") not in inside]
        left -= {p.name for p in fn.params} | {
            x for d in _walk(fn.body) if d.get("k") == "var" for x in (
                [d["name"]] if d.get("name") else [q.get("id") for q in _walk(d.get("pattern")) if q.get("k") == "name"])}
        if not left:
            break
    seen: set = set()
    while todo:
        ref = todo.pop()
        if ref in seen or ref not in functions:
            continue
        seen.add(ref)
        for d in _walk(functions[ref].body):
            if d.get("k") == "name" and d.get("id") in names:
                return True
            if d.get("k") == "func":
                todo.append(d.get("ref"))
    return False


def _made_here(e, nodes: list) -> bool:
    """Is the object surely one that the request brought or that these functions wrote as a literal?"""
    if e.get("k") == "obj":
        return not any(d.get("k") == "func" for d in _walk(e))
    if e.get("k") == "call" and render(e.get("callee")) in _ASSIGNS:
        return bool(e.get("args")) and _made_here(e["args"][0], nodes)
    root = _root(e)
    if root.get("k") != "name":
        return False
    sets = [(t, n.get("value") or {}) for n in nodes if (t := _assigned_to(n))]
    if root.get("id") in _HANDLER_NAMES:
        # a call may have put the filter there
        mine = _paths(e)
        return e.get("k") == "member" and not any(
            _related(p, mine) and any(d.get("k") in ("call", "new", "func") for d in _walk(value))
            and not _mentioned(value, t) for t, value in sets for p in _paths(t) if p[0] == root.get("id"))
    if e.get("k") != "name":
        return False  # what a property of it holds may come from anywhere
    name, values = e.get("id"), []
    for n in nodes:
        if n.get("k") == "var" and n.get("name") == name and n.get("init"):
            values.append(n["init"])
        elif n.get("k") == "var" and n.get("pattern") or n.get("k") == "loop":
            first = n if n.get("k") == "var" else next(iter(n.get("body") or []), {})
            if any(d.get("k") == "name" and d.get("id") == name for d in _walk(first.get("pattern"))) \
                    or first is not n and first.get("name") == name:
                return False
    values += [value for t, value in sets if t.get("k") == "name" and t.get("id") == name]
    return bool(values) and all(v.get("k") in ("obj", "call") and _made_here(v, nodes) for v in values)


# calls that only read what they are given
_ONLY_READ = re.compile(r"^((console|log|logger)\..+|JSON\.stringify|Object\.(keys|values|entries)|String"
                        r"|res(ponse)?\.(json|send))$")
_ASKS = {s.symbol.rsplit("#", 1)[-1].rsplit(".", 1)[-1] for s in QUERY_SINKS}


def _holds_names(e) -> set:
    """The local names whose object `e` is or holds; what a call gives back is not looked into."""
    out, todo = set(), [e]
    while todo:
        d = todo.pop()
        if isinstance(d, list):
            todo.extend(d)
        elif isinstance(d, dict) and d.get("k") not in ("call", "new", "func", "tpl", "bin"):
            if d.get("k") in ("name", "member"):
                out.add(_root(d).get("id"))
            else:
                todo.extend(v for v in d.values() if isinstance(v, (dict, list)))
    return out - _HANDLER_NAMES - {None}


def _handed_to_other_code(model, flow) -> bool:
    """Is the filter, a part of it or what holds it given to a helper or to a callback near the flow?"""
    places = {(flow.file, flow.line), *((s[0], s[1]) for s in flow.steps)}
    functions = {(file, fn.id): fn for file, line in places if file in model.ir for fn in _around(model, file, line)}
    nodes = [n for fn in functions.values() for n in _walk(fn.body)]
    calls = [n for n in nodes if n.get("k") in ("call", "new")]
    on_the_way = {(s[1], s[2]) for s in flow.steps}
    way = {id(c) for c in _calls_named(model, flow)} | {
        id(c) for c in calls if (c.get("line"), f"passed to `{render(c.get('callee'))}`") in on_the_way}
    sets = [(_holds_names(n.get("pattern") or n.get("target") or {"k": "name", "id": n.get("name")}),
             n.get("init") or n.get("value")) for n in nodes if n.get("k") in ("var", "assign", "assignx")]
    # a text read from the request is no object that could be changed
    texts = {x for names, value in sets if value and not _holds_names(value) and _walks_no_object(value) for x in names}
    held = {x for c in calls if id(c) in way for x in _holds_names(c.get("args"))} - texts
    while True:
        more = set()
        for names, value in sets:
            inside = _holds_names(value) if value else set()
            if names & held or inside & held:
                more |= (names | inside) - held - texts
        if not more:
            break
        held |= more
    for c in calls:
        callee = c.get("callee") or {}
        if id(c) in way or _ONLY_READ.match(render(callee)) or callee.get("prop") in _ASKS:
            continue
        if render(callee) in _ASSIGNS or callee.get("prop") in _ADDS:
            continue  # `_may_replace` judges those
        if _holds_names(c.get("args")) & held:
            return True
        if any(a.get("k") == "func" for a in c.get("args") or []) and _holds_names(callee.get("obj")) & held:
            return True
    return False


def _walks_no_object(value) -> bool:
    """A read from the request, text, or a call that makes text."""
    if value.get("k") == "call":
        callee = value.get("callee") or {}
        return render(callee) == "String" or callee.get("prop") in ("trim", "toString", "toLowerCase", "toUpperCase",
                                                                     "replace", "slice", "substring")
    return value.get("k") in ("member", "str", "num", "bool", "null", "tpl", "bin", "cond", "regex")


def _may_replace(model, flow) -> bool:
    """`Object.assign(f, x)` or `f.a = f.a.filter(..)` near the flow, where that may drop a `$regex` of the filter."""
    places = {(flow.file, flow.line), *((s[0], s[1]) for s in flow.steps)}
    functions = {(file, fn.id): fn for file, line in places if file in model.ir for fn in _around(model, file, line)}
    around = {(flow.file, fn.id) for fn in _around(model, flow.file, flow.line)}
    nodes = [n for fn in functions.values() for n in _walk(fn.body)]
    holding = {p.get("key") for n in nodes if n.get("k") == "obj" for p in n.get("props") or []
               if _has_pattern(p.get("value"))}
    holding |= {_last_prop(t) for n in nodes if (t := _assigned_to(n)) and _has_pattern(n.get("value"))}
    # a filter handed from function to function has a name in each: every change counts there
    held = [_in_filter(model, flow, nodes) if set(functions) == around else None] \
        if any(render(n.get("callee")) in _ASSIGNS or n.get("k") in ("assign", "assignx") for n in nodes) else [None]
    set_to = {id(d): n for n in nodes if n.get("k") in ("var", "assign", "assignx")
              for d in _walk(n.get("init") or n.get("value")) if d.get("k") == "call"}

    def elsewhere(changed, call=None) -> bool:
        """Is the object that is changed, and what it is kept in, surely not the filter?"""
        if held[0] is None or not changed or not _made_here(changed, nodes):
            return False
        paths = _paths(changed)
        if call is not None and id(call) in set_to:
            n = set_to[id(call)]
            paths |= _paths(n.get("pattern") or n.get("target") or {"k": "name", "id": n.get("name")})
        elif call is not None and not paths:
            return False  # a new object whose use is not seen
        return not any(_related(p, held[0]) for p in paths)

    for n in nodes:
        if n.get("k") == "call" and render(n.get("callee")) in _ASSIGNS:
            if elsewhere(next(iter(n.get("args") or []), None), n):
                continue
            for given in (n.get("args") or [])[1:]:
                props = given.get("props") or []
                if given.get("k") != "obj" or not holding - {None} or any(
                        p.get("spread") or p.get("key") is None or p["key"] in holding for p in props):
                    return True
        target, value = _assigned_to(n), n.get("value") or {}
        if target and target.get("k") == "member" and value.get("k") == "call" \
                and (value.get("callee") or {}).get("prop") != "concat" and _mentioned(value, target) \
                and not (elsewhere(target.get("obj")) and not _related_to(target, held[0])):
            return True
    return False


def _mentioned(e, target: dict) -> bool:
    wanted = render(target)
    return any(d.get("k") == "member" and render(d) == wanted for d in _walk(e))


def _judge_pattern(model, solver, flow) -> list:
    _, grade = solver.patterns[flow.file, flow.line]
    doubts = [] if grade == "certain" else ["whether this pattern really backtracks without end is not proven"]
    for fn in _around(model, flow.file, flow.line):
        if any(s.get("k") == "bin" and s.get("op") in ("<", ">", "<=", ">=")
               and any((s.get(side) or {}).get("prop") == "length" for side in "lr") for s in _walk(fn.body)):
            doubts.append("a length is checked, which may keep the text short enough")
    if any(file in model.ir and line in _index(model, file).cuts
           for file, line in [(flow.file, flow.line), *((s[0], s[1]) for s in flow.steps)]):
        doubts.append("the text is cut to a fixed length, which may keep it short enough")
    return doubts


def _options(model, rel: str, call: dict, start: int) -> tuple:
    """(the properties of the option objects written from argument `start` on, whether one is unreadable)."""
    props, unread = {}, False
    for a in (call.get("args") or [])[start:]:
        a = _declared(model, rel, a)
        if a.get("k") == "obj":
            for p in a.get("props") or []:
                if p.get("spread") or p.get("key") is None:
                    unread = True
                    props.pop("schema", None)  # what is spread after it may replace it
                else:
                    props[p["key"]] = p.get("value")
        elif a.get("k") not in ("func", "null", "str"):
            unread = True
    return props, unread


def _judge_yaml(model, flow) -> Optional[tuple]:
    calls = _calls_named(model, flow)
    if flow.sink.symbol.startswith("npm:yaml#"):
        found = [_options(model, flow.file, c, 1) for c in calls]
        if any("customTags" in props for props, _ in found):
            return ["what the custom tags build is not known"], ""
        if any(unread for _, unread in found):
            return ["whether custom tags are set cannot be read"], ""
        return None
    intervals, read = _installed(model, flow.file, "js-yaml")
    got = status(intervals, (((0, 0, 0), (4, 0, 0)),))
    found = [_options(model, flow.file, c, 1) for c in calls]
    schemas = [props.get("schema") for props, _ in found]
    safe = bool(schemas) and all(s is not None and render(s).rpartition(".")[2] in YAML_SAFE for s in schemas)
    if safe:
        return None
    custom = any(s is not None and render(s).rpartition(".")[2] not in (*YAML_SAFE, "DEFAULT_SCHEMA") for s in schemas)
    unread = any(u for _, u in found)
    if got == "fixed":
        if custom or unread:
            return ["the schema given may build functions or other objects"], f"js-yaml ({read})"
        return None
    doubts = []
    if got != "vulnerable":
        doubts.append(f"whether this js-yaml runs code on load is not known: {read}")
    if unread or custom and any(render(s).rpartition(".")[2] != "DEFAULT_FULL_SCHEMA" for s in schemas if s):
        doubts.append("what the schema option allows cannot be read")
    return doubts, f"js-yaml ({read})"


def _expands(props: dict) -> bool:
    value = props.get("processEntities")
    return isinstance(value, dict) and value.get("k") == "bool" and value.get("v") is True


def _judge_entities(model, flow) -> Optional[list]:
    """fast-xml-parser: only where the code turns entity processing on."""
    def made(rel, e):
        e = _declared(model, rel, e)
        return e if e.get("k") == "new" and render(e.get("callee")).endswith("XMLParser") else None

    parsers = [made(flow.file, (c.get("callee") or {}).get("obj") or {}) for c in _calls_named(model, flow)]
    if parsers and all(parsers):
        if not any(_expands(_options(model, flow.file, p, 0)[0]) for p in parsers):
            return None
        return ["how far entities expand depends on the installed release and its limits"]
    if _expanding_parser(model):
        return ["a parser with entity processing is made in this code; whether it is this one is not traced"]
    return None


def _expanding_parser(model) -> bool:
    if "js_expanding_parser" not in model.cache:
        model.cache["js_expanding_parser"] = any(
            c.get("k") == "new" and render(c.get("callee")).endswith("XMLParser")
            and _expands(_options(model, rel, c, 0)[0])
            for rel, f in model.ir.items() for fn in f.functions for c in iter_calls(fn))
    return model.cache["js_expanding_parser"]


# -- the findings ------------------------------------------------------------------

_TITLES = {
    PROTO_KEY: "Prototype pollution: a key from the request picks the object that is written into",
    PROTO_MERGE: "Prototype pollution: request data is merged deeply into an object",
    PROTO_PATH: "Prototype pollution: request data names the property path that is written",
    REGEX: "Regular expression injection: request data is used as a pattern",
    PATTERN_KIND: "Catastrophic backtracking: request data is matched by a pattern that may not finish",
    DESER: "Unsafe deserialization of request data",
    XXE: "XML external entities are resolved in request data",
    ENTITIES: "XML entities of request data are expanded",
}
_SEVERITY = {PROTO_KEY: "high", PROTO_MERGE: "high", PROTO_PATH: "high", REGEX: "medium", PATTERN_KIND: "medium",
             DESER: "high", XXE: "high", ENTITIES: "medium"}


def _judge(model, solver, flow) -> Optional[tuple]:
    """(doubts to add, a note) or None when the flow cannot matter."""
    kind = flow.sink.kind
    if flow.source is None:
        if kind == XXE:
            return [], ""
        if kind == DESER and flow.sink.symbol in RUNS_CODE:
            return [], ""
        return None
    if kind == PROTO_KEY:
        doubts, note = _judge_key(model, solver, flow), ""
    elif kind in (PROTO_MERGE, PROTO_PATH):
        got = _judge_merge(model, solver, flow)
        if got is None:
            return None
        doubts, note = got
    elif kind == REGEX:
        doubts, note = _judge_regex(model, flow), ""
    elif kind == PATTERN_KIND:
        doubts, note = _judge_pattern(model, solver, flow), f"the pattern is {solver.patterns[flow.file, flow.line][0][:120]}"
    elif kind == ENTITIES:
        doubts, note = _judge_entities(model, flow), ""
    elif kind == DESER and "yaml" in flow.sink.symbol:
        got = _judge_yaml(model, flow)
        if got is None:
            return None
        doubts, note = got
    else:
        doubts, note = [], ""
    if doubts is None:
        return None
    if kind in (PROTO_KEY, PROTO_MERGE, PROTO_PATH) and _frozen(model):
        doubts = [*doubts, "`Object.prototype` is frozen somewhere in the code"]
    return doubts, note


def _sink_text(flow) -> str:
    if flow.sink == KEY:
        return "the key of a nested write"
    if flow.sink == MERGE_OWN:
        return "a recursive merge"
    if flow.sink == PATH_OWN:
        return "a recursive setter"
    if flow.sink == ASKED:
        return "a pattern given to a string method"
    return "a regular expression"


def findings_of(model, routes: list, solver) -> list:
    """One finding for each rule and sink line, from the strongest flow that reaches it."""
    spots: dict = {}
    for flow in solver.result:
        got = _judge(model, solver, flow)
        if got is None:
            continue
        added, note = got
        certain = bool(flow.certain) and flow.source is not None and not added
        doubts = list(dict.fromkeys([*flow.doubts, *added]))
        if not certain and not doubts:
            doubts = ["a step of the way could not be proven"]
        spots.setdefault((flow.sink.rule, flow.file, flow.line), []).append((certain, flow, doubts, note))
    out = []
    for (rule, file, line), found in sorted(spots.items()):
        certain, flow, doubts, note = max(found, key=lambda x: (x[0], x[1].source is not None, -len(x[2])))
        others = len({f.source for _, f, _, _ in found if f.source is not None} - {flow.source})
        title = _TITLES[flow.sink.kind]
        severity = _SEVERITY[flow.sink.kind]
        if flow.sink.symbol == "node:v8#deserialize":
            severity = "medium"
        described = flow
        if flow.sink in (KEY, MERGE_OWN, PATH_OWN, PATTERN, ASKED):
            steps = [s for s in flow.steps if not s[2].startswith("reaches `")]
            described = Flow(Sink("global:" + _sink_text(flow), rule=rule), file, line, flow.source, steps)
        text = _describe(described, certain, doubts, others)
        if note:
            text += f" Read: {note}."
        if flow.source is None:
            severity, title = "medium", title.replace("request data", "a value that was not traced")
        route = _route_of(model, routes, flow.source and flow.source[:2]) or _route_of(model, routes, (file, line))
        out.append(js_finding(
            rule, severity, title, text, file, line, model=model, route=route,
            api_surface=bool(route and route.meta.get("api_surface")), confidence=None if certain else "REVIEW"))
    return out


def check(model, routes: list) -> list:
    solver = _Solver(model, routes)
    solver.solve()
    model.cache.setdefault("js_taint_gaps", {}).update(solver.gaps)
    out = findings_of(model, routes, solver)
    checks = sorted(model.cache.get("js_key_checks", ()))
    if checks:
        where = ", ".join(f"{file}:{line}" for file, line in checks[:5]) + (", ..." if len(checks) > 5 else "")
        note = (f"Prototype pollution: {len(checks)} key check{'s' if len(checks) > 1 else ''} read as keeping "
                f"`__proto__` out ({where}). Whether each stands ahead of the write, in the same loop and outside a "
                "`try` that swallows it, was not checked.")
        if note not in model.notes:
            model.notes.append(note)
    return out
