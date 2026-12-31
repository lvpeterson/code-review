"""JS-INJ-001 SQL, -002 NoSQL, -003 command, -004 code, -005 template and -007 XPath/LDAP injection:
the data flows of `taint.py` turned into findings.

No flow is followed here. What the call at the sink looks like may drop a flow that cannot matter (the
object holds values, not query text) or make it doubtful; nothing here makes a flow more certain.
"""
from __future__ import annotations

import posixpath
from typing import Optional

from checks.jsengine.common import unrun
from checks.jsengine.findings import js_finding
from checks.jsengine.ir import iter_calls, iter_exprs
from checks.jsengine.taint_tables import COMMAND, LDAP, NOSQL, SINKS, SQL

# kind -> (severity, title of a traced flow, title of an untraced one)
_KINDS = {
    "sql": ("high", "SQL injection: request data in the text of a query",
            "SQL text built from a value that was not traced"),
    "nosql": ("high", "NoSQL injection: request data used as a query filter", ""),
    "command": ("high", "Command injection: request data in a command",
                "Command built from a value that was not traced"),
    "code": ("high", "Code injection: request data is run as code",
             "Code run from a value that was not traced"),
    "template": ("high", "Template injection: request data reaches the template engine", ""),
    "options": ("high", "Template injection: an object from the request sets the render options", ""),
    "xpath": ("medium", "XPath injection: request data in an XPath expression", ""),
    "ldap": ("medium", "LDAP injection: request data in a directory search", ""),
}
# what is dangerous with any built value, so a value that was not traced is worth a look
_UNTRACED_KINDS = {"sql", "command", "code"}
# these are given functions and computed module names all the time
_TRACED_ONLY = {"global:setTimeout", "global:setInterval", "global:require", "global:import"}
# `run(program, args)`: a built program path is ordinary, so only a traced one counts
_PROGRAM_RUNNERS = {s.symbol for s in SINKS if s.kind == COMMAND and s.args == (1,)}

_SHELLS = {"sh", "bash", "zsh", "dash", "ash", "ksh", "cmd", "powershell", "pwsh"}
_INTERPRETERS = {"node", "nodejs", "deno", "python", "python2", "python3", "ruby", "perl", "php"}
_CODE_FLAGS = {"-c", "/c", "/k", "-e", "-r", "-p", "--eval", "--print", "-command", "-encodedcommand", "-lc", "-ic"}
_TYPEORM_BUILDERS = {"where", "andWhere", "orWhere", "having", "andHaving", "orHaving"}


# -- reading the call at the sink -------------------------------------------------

def _member(symbol: str) -> str:
    return symbol.rsplit("#", 1)[-1].rsplit(":", 1)[-1].rsplit(".", 1)[-1]


def _calls_at(model, flow) -> list[dict]:
    """The calls on the sink's line that name the sink."""
    f = model.ir.get(flow.file)
    if f is None:
        return []
    cache = model.cache.setdefault("js_calls_by_line", {})
    by_line = cache.get(flow.file)
    if by_line is None:
        by_line = cache[flow.file] = {}
        for fn in f.functions:
            for c in iter_calls(fn):
                by_line.setdefault(c.get("line"), []).append(c)
    name = _member(flow.sink.symbol)

    def names_it(c: dict) -> bool:
        callee = c.get("callee") or {}
        if callee.get("prop") == name or callee.get("id") == name:
            return True
        sym = str(callee.get("sym") or c.get("sym") or "")
        return sym.endswith("#" + name)

    return [c for c in by_line.get(flow.line, []) if names_it(c)]


def _constant(e) -> Optional[str]:
    """The text of a string that is written out."""
    if not isinstance(e, dict):
        return None
    if e.get("k") == "str":
        return e.get("v")
    if e.get("k") == "tpl" and not e.get("tag") and all(isinstance(p, str) for p in e.get("parts") or []):
        return "".join(e.get("parts") or [])
    return None


def _var_init(model, rel: str, name: str) -> list:
    """What the declarations of `name` in `rel` start it with."""
    out = []
    for fn in model.ir[rel].functions:
        stack = list(fn.body)
        while stack:
            s = stack.pop()
            if not isinstance(s, dict):
                continue
            if s.get("k") == "var" and s.get("name") == name:
                out.append(s.get("init"))
            for value in s.values():
                if isinstance(value, list):
                    stack.extend(value)
    return out


def _closed_object(e) -> Optional[dict]:
    """{key: value} of an object literal whose keys are all written out."""
    if not isinstance(e, dict) or e.get("k") != "obj":
        return None
    props = e.get("props") or []
    if any(p.get("spread") or p.get("key") is None for p in props):
        return None
    return {p["key"]: p.get("value") for p in props}


# A judgement: None drops the flow, else the doubts it adds (none: what the solver said stands).

def _judge_sql(model, flow, call) -> Optional[list]:
    """The solver reads the `text` and `sql` of an options object; `query` is Sequelize's name."""
    args = call.get("args") or []
    if not args:
        return []
    first = args[0]
    builder = flow.sink.symbol.startswith("npm:typeorm#") and _member(flow.sink.symbol) in _TYPEORM_BUILDERS
    if builder and first.get("k") in ("obj", "arr", "func"):
        return None  # conditions as values, which the query builder binds
    if first.get("k") == "name":
        inits = _var_init(model, flow.file, first.get("id"))
        first = inits[0] if len(inits) == 1 and isinstance(inits[0], dict) else first
    options = _closed_object(first)
    if options is not None:
        texts = [options[k] for k in ("text", "sql", "query") if k in options]
        if texts and all(_constant(t) is not None for t in texts):
            return None  # fixed query text, the data is bound
    return []


def _judge_nosql(model, flow, call) -> Optional[list]:
    args = call.get("args") or []
    for i in flow.sink.args or range(len(args)):
        if i < len(args) and args[i].get("k") != "func":
            return []
    return None if args else []  # a predicate function: an array method, not a filter


def _program_of(model, rel: str, e) -> Optional[str]:
    text = _constant(e)
    if text is None and isinstance(e, dict):
        if e.get("k") == "name":
            inits = _var_init(model, rel, e.get("id"))
            text = _constant(inits[0]) if len(inits) == 1 else None
        elif e.get("k") == "member" and e.get("prop") == "execPath" and (e.get("obj") or {}).get("id") == "process":
            text = "node"
    if text is None:
        return None
    name = posixpath.basename(text.replace("\\", "/")).lower()
    return name[:-4] if name.endswith(".exe") else name


def _judge_arguments(model, flow, call) -> Optional[list]:
    """The arguments of a program that is run without a shell: they matter when the program reads
    one of them as code."""
    args = call.get("args") or []
    if args and args[0].get("k") == "spread":
        return ["which argument is the program is not written here"]
    if len(args) < 2 or args[1].get("k") in ("obj", "func"):
        return None  # the second argument is the options
    program = _program_of(model, flow.file, args[0])
    if program is not None and program not in _SHELLS | _INTERPRETERS:
        return None
    unsure = ["whether the program reads this argument as code is not known"]
    if args[1].get("k") != "arr":
        return unsure
    items = args[1].get("items") or []
    texts = [_constant(i) for i in items]
    flag = next((n for n, t in enumerate(texts) if t is not None and t.lower() in _CODE_FLAGS), None)
    if flag is not None:
        if flag + 1 < len(items) and texts[flag + 1] is not None:
            return None  # the code is fixed; what follows it is data for it
        return [] if program is not None else ["which program runs is not known"]
    if program is None:
        return None
    if not items or texts[0] is not None and not texts[0].startswith("-"):
        return None  # a fixed script; what follows it is its data
    return unsure


def _judge_ldap(model, flow, call) -> Optional[list]:
    args = call.get("args") or []
    if len(args) < 2:
        return []
    options = _closed_object(args[1])
    if options is None or _constant(args[0]) is None:
        return []
    return [] if "filter" in options and _constant(options["filter"]) is None else None


def _judge_shell(model, flow, call) -> Optional[list]:
    """A sink that needs `shell`: `run(program, list)` has no options, though the solver cannot tell a
    list in a variable from them."""
    args = call.get("args") or []
    if flow.source is None and len(args) < 3 and "shell" not in (_closed_object(args[-1] if args else None) or {}):
        return None
    if len(args) == 2 and args[1].get("k") == "name" \
            and any((i or {}).get("k") == "arr" for i in _var_init(model, flow.file, args[1].get("id"))):
        return None
    return []


def _judge(model, flow) -> Optional[list]:
    sink = flow.sink
    if flow.source is None:
        if sink.kind not in _UNTRACED_KINDS or sink.symbol in _TRACED_ONLY:
            return None
        if sink.symbol in _PROGRAM_RUNNERS and sink.when is None:
            return None
    if sink.kind == SQL:
        judge = _judge_sql
    elif sink.kind == NOSQL:
        judge = _judge_nosql
    elif sink.kind == COMMAND and sink.when is not None:
        judge = _judge_shell
    elif sink.kind == COMMAND and sink.args == (1,):
        judge = _judge_arguments
    elif sink.kind == LDAP:
        judge = _judge_ldap
    else:
        return []
    calls = _calls_at(model, flow)
    if not calls:
        return ["the call at this line could not be read"] if judge is _judge_arguments else []
    verdicts = [judge(model, flow, c) for c in calls]
    kept = [v for v in verdicts if v is not None]
    return min(kept, key=len) if kept else None  # in doubt between calls of one line, report


# -- the findings ------------------------------------------------------------------

def _label(symbol: str) -> str:
    head, _, member = symbol.rpartition("#")
    if symbol.startswith("global:"):
        return symbol[len("global:"):]
    package = head.split(":", 1)[-1]
    member = member.replace("*.", "")
    return package if member == "default" else f"{package} {member}"


def _route_of(model, routes: list, spot):
    """The route whose handler holds the line of `spot`."""
    if not spot:
        return None
    for r in routes:
        fid = r.meta.get("handler_fid")
        if not fid:
            continue
        rel = fid.rsplit("#", 1)[0]
        if rel != spot[0] or rel not in model.ir:
            continue
        fn = model.ir[rel].function(fid)
        if fn and fn.line <= spot[1] <= (fn.end_line or fn.line):
            return r
    return None


def _describe(flow, certain: bool, doubts: list, others: int) -> str:
    what = _label(flow.sink.symbol)
    if flow.source is None:
        text = f"The value given to {what} is not a constant and where it comes from was not traced. " \
               "Check that no request data can reach it."
    else:
        file, line, read = flow.source
        text = f"Request data reaches {what}. Source: {read} ({file}:{line})."
        if flow.steps:
            text += " Steps: " + " -> ".join(f"{step} ({f}:{n})" for f, n, step in flow.steps) + "."
    if not certain and doubts:
        text += " Not certain: " + "; ".join(doubts) + "."
    if others:
        text += f" Reached by {others} other traced value{'s' if others > 1 else ''} too."
    return text


def findings_of(model, routes: list, flows: list) -> list:
    """One finding for each rule and sink line, from the strongest flow that reaches it."""
    spots: dict = {}
    for flow in flows:
        added = _judge(model, flow)
        if added is None:
            continue
        certain = bool(flow.certain) and flow.source is not None and not added
        doubts = list(dict.fromkeys([*flow.doubts, *added]))
        if not certain and not doubts and flow.source is not None:
            doubts = ["a step of the way could not be proven"]
        spots.setdefault((flow.sink.rule, flow.file, flow.line), []).append((certain, flow, doubts))
    out = []
    # untraced SQL is one finding for a file, or an app with a query layer drowns in them; untraced values in
    # test code, which serves no requests, are one for the project
    untraced: dict = {}  # (rule, file or None for test code) -> (its place in `out`, file, further places)
    for (rule, file, line), found in sorted(spots.items()):
        certain, flow, doubts = max(found, key=lambda x: (x[0], x[1].source is not None, -len(x[2])))
        others = len({f.source for _, f, _ in found if f.source is not None} - {flow.source})
        severity, traced, open_title = _KINDS[flow.sink.kind]
        if rule == "JS-INJ-002" and flow.sink.kind == "code":
            traced, open_title = ("NoSQL injection: request data in code the database runs",
                                "Code for the database built from a value that was not traced")
        if flow.source is None:
            severity, title = "medium", open_title
        else:
            title = traced
        in_test = unrun(model, file)
        if flow.source is None and (in_test or flow.sink.kind == SQL):
            key = (rule, None if in_test else file)
            if key in untraced:
                untraced[key][2].append((file, line))
                continue
            untraced[key] = (len(out), file, [])
        route = _route_of(model, routes, flow.source and flow.source[:2]) or _route_of(model, routes, (file, line))
        out.append(js_finding(
            rule, severity, title, _describe(flow, certain, doubts, others), file, line, model=model, route=route,
            api_surface=bool(route and route.meta.get("api_surface")), confidence=None if certain else "REVIEW"))
    for (_, name), (at, file, places) in untraced.items():
        if not places:
            continue
        lines = [str(line) if name else f"{f}:{line}" for f, line in places]
        shown = ", ".join(lines[:12]) + (f" and {len(lines) - 12} more" if len(lines) > 12 else "")
        if name:
            out[at].description += f" The same holds in this file at line{'s' if len(lines) > 1 else ''} {shown}."
        else:
            out[at].description += f" This is test code; the same holds in other places in test code: {shown}."
    return out


def check(model, routes: list) -> list:
    from checks.jsengine import taint

    return findings_of(model, routes, taint.flows(model, routes, SINKS))
