"""Server-set request state is trusted only if EVERY write to it that the project makes is trusted.

`req.user`, `req.session.userId`, `c.get('user')` and the like prove authentication only because
something trustworthy fills them in. This module scans the non-test files once per model for every
write to such state and decides which state NAMES (`user`, `userId`, `session`, `locals`, ...) have a
write that is not trusted. A state path is poisoned when any name on it (its own name or any name
above it) has such a write.

What is a write to the name N: an assignment (any operator, destructuring included), `delete` aside,
to a property N of a function parameter (destructured ones too), a local that comes from one,
`this.<anything>`, or a chain that ends in `req`, `request`, `raw`, `ctx`, `context`, `session`,
`locals` or `state`; and the same through `Object.assign`, `Object.defineProperty/defineProperties`,
`Reflect.set`, `X.set('N', v)`. Writing a whole object (`req.session = {...}`) is a write to the name
`session`, which is a name above every path below it. A key that cannot be read writes every name
when the object is a chain from that list, or a parameter that some call site passes a request, a
context or a session chain for (one level); a documented limit: anything else is not seen.

A write is trusted when the value is `null`, `undefined` or `false`, or `delete`; or the write
happens on a path where the interpreter says the request is proven (each function that holds a
write runs once from `proven = False`); or the value is the result of a verifier call; or it is a
term. While deciding, every name that has an untrusted write is treated as untrusted, so a cycle
(`req.user = req.session.user; req.session.user = req.user`) is never trusted: the sets are computed
from "all names are untrusted" downwards until nothing changes. Which functions write is decided
by flow.py (Flow.write_*); this module drives the rounds and keeps the result.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from checks.jsengine.common import unrun
from checks.jsengine.exprs import hidden_writes, is_name, is_test_file, nodes

MAX_ROUNDS = 8
# objects whose properties are request state: `req`, `req.session`, `res.locals`, `ctx.state`, ...
# (`var` is Hono's `c.var`)
STATE_HOLDERS = frozenset({"req", "request", "raw", "ctx", "context", "session", "locals", "state", "var"})
CONTEXT_NAMES = STATE_HOLDERS | {"c"}  # `c` is Hono's context parameter
WRITE_CALLS = {"assign", "defineProperty", "defineProperties", "set", "setPrototypeOf", "__defineGetter__",
               "__defineSetter__"}


@dataclass(frozen=True)
class Index:
    """Names with an untrusted write (`everything` when a write may set any name)."""

    bad: frozenset = frozenset()
    everything: bool = False

    def poisoned(self, path: tuple) -> bool:
        return self.everything or any(p in self.bad for p in path if isinstance(p, str))


@dataclass
class WriteRecord:
    names: frozenset | None  # None: every name
    trusted: bool
    line: int = 0


def _has_write(fn) -> bool:
    for n in nodes(fn.body):
        k = n.get("k")
        if k in ("assign", "assignx"):
            if (n.get("target") or {}).get("k") in ("member", "obj", "arr"):
                return True
        elif k == "unary":
            if n.get("op") in ("++", "--") and (n.get("e") or {}).get("k") == "member":
                return True
        elif k == "call" and (n.get("callee") or {}).get("k") == "member" and n["callee"].get("prop") in WRITE_CALLS:
            return True
    return False


def _candidates(model) -> list:
    """Files that contain something that may write request state (cheap syntactic filter)."""
    out = []
    for rel, f in model.ir.items():
        if not unrun(model, rel) and any(_has_write(fn) for fn in f.functions):
            out.append(rel)
    return out


def _run_rounds(model) -> Index:
    from checks.jsengine import flow

    files = _candidates(model)
    todo = list(files)
    bad: frozenset = frozenset()
    everything = True  # the first pass trusts no term: every name is untrusted
    per_file: dict[str, tuple] = {}
    for _ in range(MAX_ROUNDS):
        for rel in todo:
            top = model.ir[rel].function(model.ir[rel].top)
            if top is None:
                continue
            env = flow.Env(style="any", req=frozenset(), res=frozenset(), poison=False, collect=True, bad=bad,
                           bad_all=everything)
            res = flow.run(model, rel, top, sinks=frozenset(), env=env)
            names: set = set()
            wild = False
            for w in res.writes:
                if w.trusted:
                    continue
                if w.names is None:
                    wild = True
                else:
                    names |= w.names
            per_file[rel] = (frozenset(names), wild)
        new_bad = frozenset(n for names, _ in per_file.values() for n in names)
        new_all = any(w for _, w in per_file.values())
        if new_bad == bad and new_all == everything:
            break
        shrank = (new_bad, new_all) != (bad, everything)
        bad, everything = new_bad, new_all
        # only files that still have an untrusted write can become trusted in the next round
        todo = [rel for rel, (names, wild) in per_file.items() if names or wild]
        if not shrank or not todo:
            break
    return Index(bad, everything)


def unread_writes(model) -> bool:
    """May state be written where the index does not look: a file left out of the model, or a test-named
    file with a write to a state name? (Test-named code can still be loaded by the app.)"""
    if "jsflow_unread" not in model.cache:
        model.cache["jsflow_unread"] = (model.first_party_excluded or hidden_writes(model)
                                        or _test_files_write_state(model))
    return model.cache["jsflow_unread"]


def _test_files_write_state(model) -> bool:
    from checks.jsengine import flow
    from checks.jsengine.proof import AUTH_KEYS, CONTEXT_KEYS, SESSION_KEYS

    state = SESSION_KEYS | AUTH_KEYS | CONTEXT_KEYS | STATE_HOLDERS | {"auth", "passport"}
    for rel, f in model.ir.items():
        if not is_test_file(rel) or not any(_has_write(fn) for fn in f.functions):
            continue
        top = f.function(f.top)
        if top is None:
            return True
        env = flow.Env(style="any", req=frozenset(), res=frozenset(), poison=False, collect=True,
                       bad=frozenset(), bad_all=True)
        res = flow.run(model, rel, top, sinks=frozenset(), env=env)
        if any(w.names is None or w.names & state for w in res.writes):
            return True
    return False


def index(model) -> Index:
    idx = model.cache.get("jsflow_writes")
    if idx is None:
        idx = _run_rounds(model)
        if unread_writes(model):
            idx = Index(idx.bad, True)
        model.cache["jsflow_writes"] = idx
    return idx


def is_poisoned(model, path: tuple) -> bool:
    return index(model).poisoned(path)


def _function_names(model, rel, fn) -> set:
    """The names a function is called by in its own file: its own name, the variable or property it is
    assigned to."""
    names = {fn.name} if fn.name else set()
    for g in model.ir[rel].functions:
        for n in nodes(g.body):
            k = n.get("k")
            if k == "var" and (n.get("init") or {}).get("k") == "func" and n["init"].get("ref") == fn.id and n.get("name"):
                names.add(n["name"])
            elif k == "assign" and (n.get("value") or {}).get("k") == "func" and n["value"].get("ref") == fn.id:
                t = n.get("target") or {}
                names.add(t.get("id") if t.get("k") == "name" else t.get("prop"))
            elif k == "obj":
                names.update(pr.get("key") for pr in n.get("props") or []
                             if (pr.get("value") or {}).get("k") == "func" and pr["value"].get("ref") == fn.id)
    names.discard(None)
    return names


def _call_sites(model) -> dict:
    """{callee name: [argument lists]} over the non-test files, built once."""
    idx = model.cache.get("jsflow_call_sites")
    if idx is None:
        idx = model.cache["jsflow_call_sites"] = {}
        for rel, f in model.ir.items():
            if unrun(model, rel):
                continue
            for g in f.functions:
                for n in nodes(g.body):
                    if n.get("k") == "call":
                        c = n.get("callee") or {}
                        nm = c.get("id") if c.get("k") == "name" else c.get("prop") if c.get("k") == "member" else None
                        if nm:
                            idx.setdefault(nm, []).append(n.get("args") or [])
    return idx


def param_gets_request(model, rel, fn, index: int) -> bool:
    """Does some call site in the project pass a request, a context or a session chain as argument
    `index` of `fn`? One level: the argument itself, not what it was passed from."""
    sites = _call_sites(model)
    for name in _function_names(model, rel, fn):
        for args in sites.get(name, []):
            if index < len(args):
                a = args[index]
                if (a.get("k") == "name" and a.get("id") in CONTEXT_NAMES) or \
                        (a.get("k") == "member" and a.get("prop") in CONTEXT_NAMES):
                    return True
    return False
