"""What is read from the whole project for the data-flow solver, to doubt flows it would else call
certain (middleware that can refuse, a sanitizer set up for the whole app, a class with several
instances), and the names that may stand for one object."""
from __future__ import annotations

import re

from checks.jsengine import taint_values as V
from checks.jsengine.common import read_lines
from checks.jsengine.exprs import prop_of, text as render
from checks.jsengine.ir import _walk
from checks.jsengine.taint_guards import narrow, path_of

_PARTS = ("query", "body", "params", "headers", "cookies", "signedCookies", "files", "file")
_REFUSE = {"status", "sendStatus", "send", "json", "end", "redirect", "code", "throw", "abort", "writeHead"}
_CHECK = re.compile(r"valid|check|assert|verify|ensure|guard|parse|allow|restrict|permit", re.I)
_REGISTER = {"use", "get", "post", "put", "patch", "delete", "del", "all", "options", "head", "route"}
_REGEX_NAME = re.compile(r"(?i:regex|regexp|pattern)|^(re|rx)\d*$|[a-z](Re|RE|Rx)\d*$|_(re|RE|rx)\d*$")
_LOGS = re.compile(r"(?i)\b(console|log|logger|debug|metrics)\b")
_REGEX_USE = {"test", "lastIndex", "source", "flags"}


# -- middleware that can refuse a request ---------------------------------------

def _maximal(node, out: list) -> None:
    """The longest `a.b.c` reads in `node`; what is called on is read, the method is not."""
    if isinstance(node, list):
        for x in node:
            _maximal(x, out)
        return
    if not isinstance(node, dict):
        return
    k = node.get("k")
    if k in ("name", "member"):
        p = path_of(node)
        if p is not None:
            out.append(p)
            return
    if k == "call" and (node.get("callee") or {}).get("k") == "member":
        _maximal(node["callee"].get("obj"), out)
        _maximal(node.get("args"), out)
        return
    for v in node.values():
        if isinstance(v, (dict, list)):
            _maximal(v, out)


def reads_in(node) -> list:
    out: list = []
    _maximal(node, out)
    return out


def _part(props) -> tuple | None:
    for i, p in enumerate(props):
        if p in _PARTS:
            return tuple(props[i:])
    return None


def _can_refuse(fn, second: str | None, next_name: str | None) -> bool:
    for d in _walk(fn.body):
        k = d.get("k")
        if k == "throw":
            return True
        if k != "call":
            continue
        callee = d.get("callee") or {}
        args = d.get("args") or []
        if callee.get("k") == "name" and next_name and callee.get("id") == next_name and args:
            return True
        root = path_of(callee)
        if root and root[1] and root[1][-1] in _REFUSE:
            return True
        if second and any(a.get("k") == "name" and a.get("id") == second for a in args):
            return True
        if _CHECK.search((callee.get("id") or callee.get("prop") or "")):
            return True
    return False


def _checked_parts(fn, request: str) -> set:
    """The parts of the request `request` that `fn` tests or hands to a call."""
    found: list = []
    for d in _walk(fn.body):
        k = d.get("k")
        if k == "if" or k == "cond":
            cond = d.get("cond") or d.get("test") or {}
            true, false = narrow(cond, lambda p: V.CONST, lambda e: V.CONST)
            found += [p for kind, p in true + false if kind != "text"]
        elif k == "call" and not _LOGS.search(render(d.get("callee") or {})):
            found += reads_in(d.get("args") or [])
        elif k == "var" and d.get("init"):
            found += reads_in(d["init"])
        elif k == "switch":
            found += reads_in(d.get("e"))
    out = set()
    for name, props in found:
        if name.get("id") == request and (part := _part(props)):
            out.add(part)
    return out


def refusals(model, routes: list, entries: dict) -> list:
    """[(part of the request, why)] for what code other than the handlers may refuse."""
    handlers = {r.meta.get("handler_fid") for r in routes}
    out: list = []
    for rel in sorted(model.ir):
        f = model.ir[rel]
        for fn in f.functions:
            names = [p.name for p in fn.params]
            entry = entries.get(fn.id)
            registered = entry is not None and entry.kind == "middleware"
            shaped = len(names) >= 3 and (names[2] or "").startswith("next") \
                or len(names) == 2 and names[1] == "next"
            next_name = next((n for n in names[1:] if n and n.startswith("next")), None)
            # what never passes the request on is a handler, not a check; a Fastify hook need not call anything
            checks = next_name and (registered or shaped) or registered and entry.framework == "fastify"
            if fn.id not in handlers and checks and names and names[0]:
                second = names[1] if len(names) > 1 else None
                if _can_refuse(fn, second if second != next_name else None, next_name):
                    for part in sorted(_checked_parts(fn, names[0])):
                        out.append((part, f"`{'.'.join((names[0],) + part)}` is checked by the middleware at "
                                          f"{rel}:{fn.line}, which can refuse the request; the routes it runs on "
                                          "are not followed"))
            for d in _walk(fn.body):
                if d.get("k") != "call":
                    continue
                prop = prop_of(d.get("callee") or {})
                args = d.get("args") or []
                if not args or args[0].get("k") != "str":
                    continue
                if prop == "param" and len(args) > 1 and args[1].get("k") in ("func", "name", "member", "call"):
                    out.append((("params", args[0]["v"]),
                                f"a callback given to `param` at {rel}:{d.get('line')} may refuse the value"))
                elif prop in _REGISTER and args[0]["v"].startswith("/"):
                    for name in re.findall(r":(\w+)\(", args[0]["v"]):
                        out.append((("params", name), f"the route at {rel}:{d.get('line')} limits `{name}` with "
                                                      "a pattern, whose limits are not read"))
    return out


def refused(found: list, source_text: str) -> set:
    """The reasons among `found` that apply to the request read `source_text`."""
    if not found:
        return set()
    props = source_text.partition("(")[0].split(".")
    part = _part(props[1:])
    if part is None:
        return {why for _, why in found} if len(props) == 1 and " " not in source_text else set()
    return {why for wanted, why in found if all(a == b for a, b in zip(wanted, part))}


# -- a sanitizer set up for the whole app -----------------------------------------

def app_sanitizer(model) -> str | None:
    """Why NoSQL flows are in doubt everywhere, or None."""
    for rel in sorted(model.ir):
        f = model.ir[rel]
        names = {n.get("local") for i in f.imports if i.spec == "express-mongo-sanitize" for n in i.names
                 if n.get("imported") in ("default", "*")}
        for fn in f.functions:
            for d in _walk(fn.body):
                k = d.get("k")
                hit = None
                if k == "call":
                    callee, args = d.get("callee") or {}, d.get("args") or []
                    made = callee.get("callee") or {}  # `require('express-mongo-sanitize')()`
                    if callee.get("k") == "name" and callee.get("id") in names or made.get("id") == "require" \
                            and (callee.get("args") or [{}])[0].get("v") == "express-mongo-sanitize":
                        hit = "express-mongo-sanitize"
                    elif prop_of(callee) == "set" and args and args[0].get("v") == "sanitizeFilter":
                        hit = "sanitizeFilter"
                elif k == "obj" and any(p.get("key") == "sanitizeFilter" and (p.get("value") or {}).get("v") is True
                                        for p in d.get("props") or []):
                    hit = "sanitizeFilter"
                if hit:
                    return f"`{hit}` is set up at {rel}:{d.get('line')} and may remove query operators"
    return None


# -- classes with several instances -----------------------------------------------

def instances(program) -> dict:
    """{class key: how many places make one of it or of a class that extends it}."""
    out: dict = {}
    for rel, fn in program.functions.values():
        for d in _walk(fn.body):
            if d.get("k") != "new":
                continue
            callee = d.get("callee") or {}
            key = program.class_named(rel, callee.get("id") or callee.get("prop") or "")
            if key:
                for k in program.lineage(key):
                    out[k] = out.get(k, 0) + 1
    return out


# -- names that may stand for one object ------------------------------------------

def aliases(program) -> dict:
    """{(function, key): [(path under it, the other name expression, path under that)]} for
    `p = o` and `p = o.a`, in both directions."""
    out: dict = {}
    for fid, (_, fn) in program.functions.items():
        for d in _walk(fn.body):
            k = d.get("k")
            if k == "var" and d.get("name") and d.get("init"):
                left, right = {"k": "name", "id": d["name"], "sym": d.get("sym")}, d["init"]
            elif k in ("assign", "assignx") and d.get("op", "=") == "=" and (d.get("target") or {}).get("k") == "name":
                left, right = d["target"], d.get("value") or {}
            else:
                continue
            p = path_of(right)
            if p is None or len(p[1]) > 3:
                continue
            name, props = p
            a = program.owner(fid, left.get("id", ""), left.get("sym"))
            b = program.owner(fid, name.get("id", ""), name.get("sym"))
            if a is None or b is None or a == b:
                continue
            out.setdefault(a, []).append(((), name, props, fid))
            out.setdefault(b, []).append((props, left, (), fid))
    return out


# -- commands on a receiver that is not traced --------------------------------------

def regex_names(model, rel: str) -> set:
    """Names in `rel` that the other uses show to be regular expressions."""
    cache = model.cache.setdefault("js_regex_names", {})
    if rel not in cache:
        out = set()
        for fn in model.ir[rel].functions:
            for d in _walk(fn.body):
                k = d.get("k")
                if k == "member" and prop_of(d) in _REGEX_USE:
                    out.add(_last(d.get("obj")))
                elif k == "var" and _is_regex(d.get("init")):
                    out.add(d.get("name"))
                elif k in ("assign", "assignx") and _is_regex(d.get("value")):
                    out.add(_last(d.get("target")))
        cache[rel] = out
    return cache[rel]


def _last(e) -> str | None:
    e = e or {}
    return prop_of(e) if e.get("k") == "member" else e.get("id")


def _is_regex(e) -> bool:
    e = e or {}
    return e.get("k") == "regex" or e.get("k") in ("new", "call") and (e.get("callee") or {}).get("id") == "RegExp"


def command_shape(model, rel: str, e: dict) -> str | None:
    """The name of the `child_process` call that `e` looks like by its name and arguments: `exec` or
    `execSync` with a value that is not written out, or a spawn with `shell: true`."""
    callee = e.get("callee") or {}
    name = callee.get("id") or prop_of(callee)
    args = e.get("args") or []
    if e.get("k") != "call" or not args:
        return None
    if name in ("exec", "execSync"):
        first = args[0]
        if first.get("k") in ("str", "num", "func", "obj") or first.get("k") == "tpl" \
                and all(isinstance(p, str) for p in first.get("parts") or []):
            return None
        holder = callee.get("obj") or {}
        if _is_regex(holder) or _last(holder) and (_REGEX_NAME.search(_last(holder))
                                                   or _last(holder) in regex_names(model, rel)):
            return None
        return name
    if name in ("spawn", "spawnSync", "execFile", "execFileSync"):
        shell = any(p.get("key") == "shell" and (p.get("value") or {}).get("v") is True
                    for a in args if a.get("k") == "obj" for p in a.get("props") or [])
        return name if shell else None
    return None


# -- SQL text on a receiver that is not traced ---------------------------------------

_SQL_TEXT = re.compile(
    r"\s*(?:--[^\n]*\n\s*|/\*[^*]*\*+(?:[^/*][^*]*\*+)*/\s*)*(?:select\s|insert\s+into\s|update\s+\S+.*?\sset\s|delete\s+from\s|"
    r"with\s+(?:recursive\s+)?[\w\"]+\s*(?:\([^)]*\)\s*)?as\s|merge\s+into\s|truncate\s|(?:create|alter|drop)\s+(?:unique\s+|"
    r"or\s+replace\s+|temp(?:orary)?\s+)?(?:table|index|view|schema|database|type|role|user|function|trigger|policy)\s)",
    re.I | re.S)


def sql_text(model, rel: str, e: dict) -> bool:
    """Whether the first argument of the call `e`, or its `text`, `sql` or `query`, is put together from
    a literal that starts as an SQL statement does."""
    args = e.get("args") or []
    first = _started_with(model, rel, args[0]) if args else {}
    if first.get("k") == "obj":
        first = next((_started_with(model, rel, p.get("value") or {}) for p in first.get("props") or []
                      if p.get("key") in ("text", "sql", "query")), {})
    while first.get("k") == "bin" and first.get("op") == "+":
        first = first.get("l") or {}
    if first.get("k") == "tpl" and not first.get("tag"):
        parts = first.get("parts") or []
        # what is filled in may be the name of a table: it does not matter for telling what the text is
        text = "".join(p if isinstance(p, str) else " x " for p in parts)
    else:
        text = first.get("v") if first.get("k") == "str" else ""
    return bool(_SQL_TEXT.match(text or ""))


def _started_with(model, rel: str, e: dict) -> dict:
    """`e`, or what the one variable of that name in the file starts with."""
    if e.get("k") != "name":
        return e
    cache = model.cache.setdefault("js_var_inits", {})
    if rel not in cache:
        found = cache[rel] = {}
        for fn in model.ir[rel].functions:
            for d in _walk(fn.body):
                if d.get("k") == "var" and d.get("name"):
                    found.setdefault(d.get("sym") or d["name"], []).append(d.get("init") or {})
    inits = [i for i in cache[rel].get(e.get("sym") or e.get("id"), []) if i]
    return next((i for i in inits if i.get("k") in ("tpl", "bin", "str", "obj")), e)


# -- literal getters ---------------------------------------------------------------

def is_getter(model, rel: str, fn, key: str) -> bool:
    """`get key() {..}` in an object literal, which the IR does not mark."""
    lines = read_lines(model, rel)
    return 0 < fn.line <= len(lines) and bool(re.search(rf"\bget\s+{re.escape(key)}\s*\(", lines[fn.line - 1]))


def has_jump(model, rel: str, node: dict, allowed: int = 0) -> bool:
    """Whether the loop or switch `node` holds more `break`/`continue` than `allowed`; the IR keeps
    only the labelled ones, so the source is read."""
    last = max((d.get("line") or 0 for d in _walk(node)), default=0)
    text = "\n".join(read_lines(model, rel)[node.get("line", 1) - 1:max(last, node.get("line", 1))])
    found = len(re.findall(r"\b(?:break|continue)\b", text))
    # a `switch` ends each case with one; with an `if` inside, one of them may leave a case early
    return found > allowed or bool(found and node.get("k") == "switch" and re.search(r"\bif\b", text))
