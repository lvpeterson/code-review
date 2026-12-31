"""Values handed over out of sight: `session`, `Current` and an interactor's `context`. A read of a name that some code
writes a request value to, plainly, is that value again (REVIEW). A write that is not plain is named in a gap."""
from __future__ import annotations

from languages.ruby.engine.ir import Expr
from languages.ruby.engine.sink_reading import _from_request
from languages.ruby.engine.taint_expr import mentioned, text
from languages.ruby.engine.taint_values import Flow, Origin, Value

THROUGH = " set from "
_INTERACTORS = ("Interactor", "Interactor::Organizer")
# the request's own path is the app's: keeping it to come back to is no attack
_OWN = frozenset("path fullpath original_fullpath".split())


def _key(e: Expr | None) -> str | None:
    return str(e.value).lstrip(":") if e is not None and e.kind in ("sym", "str") and isinstance(e.value, str) else None


def _is(e: Expr | None, name: str) -> bool:
    return e is not None and e.kind == "call" and e.name == name and e.receiver is None and not e.args


def interactor(project, cls: str | None) -> bool:
    return bool(cls) and any(a in _INTERACTORS for a in project.ancestors(cls))


def _current(e: Expr | None) -> bool:
    return e is not None and e.kind == "const" and str(e.value).lstrip(":") == "Current"


def plain_write(v: Expr | None) -> bool:
    if v is None or not _from_request(v):
        return False
    return not (v.kind == "call" and v.name in _OWN and _is(v.receiver, "request"))


def written(e: Expr) -> list:
    """[(mechanism, key, the expression written)] for a call that hands a value over."""
    r = e.receiver
    if e.name == "[]=" and _is(r, "session") and len(e.args) == 2 and _key(e.args[0]):
        return [("session", _key(e.args[0]), e.args[1])]
    if e.name.endswith("=") and len(e.args) == 1 and e.name not in ("[]=", "==", "!=", "<=", ">="):
        if _current(r):
            return [("Current", e.name[:-1], e.args[0])]
        if _is(r, "context"):
            return [("context", e.name[:-1], e.args[0])]
    return []


def _writes(project) -> dict:
    """{(mechanism, key): (the text written, file, line)} of the plain writes, over the whole project."""
    found = project.cache.get("rb_stores")
    if found is not None:
        return found
    found = project.cache["rb_stores"] = {}
    for rel in sorted(project.files):
        f = project.files[rel]
        bodies = [f.top, *(m.body for m in f.top_methods)]
        for c in f.classes:
            bodies += [c.body, c.concern_included, *(m.body for m in c.methods + c.concern_class_methods)]
        for body in bodies:
            stack = list(body)
            while stack:
                s = stack.pop()
                stack += [*s.then, *s.orelse, *s.ensure, *(x for r in s.rescues for x in r.body)]
                t = s.target
                if (s.kind == "assign" or s.op == "||=") and t is not None and t.kind == "call":
                    call = Expr("call", s.line, receiver=t.receiver, args=[*t.args, s.expr],
                                name="[]=" if t.name == "[]" else t.name + "=")
                    for mechanism, key, value in written(call):
                        if plain_write(value):
                            found.setdefault((mechanism, key), (text(value), rel, s.line))
            for x in mentioned(body):
                if x.kind == "call" and x.name in ("call", "call!") and x.receiver is not None \
                        and x.receiver.kind == "const" and x.kwargs:
                    cls = project.resolve_const(str(x.receiver.value), [])
                    if interactor(project, cls):
                        for key, value in x.kwargs.items():
                            if plain_write(value):
                                found.setdefault(("context", key), (text(value), rel, x.line))
    return found


def read_back(frame, e: Expr) -> Value | None:
    """The request value a read of `session[:k]`, `Current.k` or `context.k` may give, or None."""
    r = e.receiver
    if r is None:
        return None
    if _is(r, "session") and e.name in ("[]", "fetch", "dig", "delete") and e.args:
        at = ("session", _key(e.args[0]))
    elif _current(r) and not e.args:
        at = ("Current", e.name)
    elif _is(r, "context") and not e.args and interactor(frame.project, frame.cls):
        at = ("context", e.name)
    else:
        return None
    hit = _writes(frame.project).get(at)
    if hit is None:
        return None
    written_as, file, line = hit
    name = f"session[:{at[1]}]" if at[0] == "session" else f"{at[0]}.{at[1]}"
    return Value({Origin("source", name + THROUGH + written_as, file, line): Flow(weak=True)})
