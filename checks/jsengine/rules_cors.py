"""JS-CFG-001: CORS configured to allow any origin (bare `cors()`, `origin: '*'`,
`origin: true`, or an origin function that reflects the request origin). `@koa/cors` defaults to `*`; before version 4, and with
`credentials`, it answers with the request's own origin.

Options the engine cannot read (a param, a call result, a spread) are reported at
REVIEW confidence, never skipped."""
from __future__ import annotations

from checks.jsengine import bindings
from checks.jsengine.findings import js_finding
from checks.jsengine.ir import iter_calls
from core.models import Finding

_KOA_CORS = "npm:@koa/cors#default"
_CORS = {"npm:cors#default", "npm:hono/cors#cors", _KOA_CORS}
_TITLE = "CORS allows any origin"


def _is_true(e) -> bool:
    return e.get("k") == "bool" and e.get("v") is True


def _first_param(f) -> str | None:
    return f.params[0].name if f.params and f.params[0].name else None


def _reflects(f) -> bool:
    """True when the function returns its first parameter or `true` unconditionally
    (or passes either to its callback); False when its body is anything else."""
    if len(f.body) != 1:
        return False
    s, first = f.body[0], _first_param(f)

    def reflected(e) -> bool:
        return _is_true(e) or bool(first and e.get("k") == "name" and e.get("id") == first)

    e = s.get("e") if s.get("k") in ("return", "expr") else None
    if not e:
        return False
    if s["k"] == "return" and reflected(e):
        return True
    # Callback style: `(origin, cb) => cb(null, origin)` / `cb(null, true)`
    if e.get("k") == "call" and len(f.params) >= 2 and f.params[1].name:
        callee, args = e["callee"], e.get("args") or []
        return (callee.get("k") == "name" and callee.get("id") == f.params[1].name
                and len(args) == 2 and reflected(args[1]))
    return False


_MATCH_ALL = {"", ".*", ".+", ".*?", ".+?", r"[\s\S]*", r"[\s\S]+", "[^]*", "(.*)", "(?:.*)"}


def _regex_verdict(e) -> str:
    """'any' | 'ok' | 'review' for a regex literal used as `origin`."""
    v = e.get("v")
    if not isinstance(v, str) or not v.startswith("/") or v.rfind("/") < 1:
        return "review"
    pat = v[1:v.rfind("/")]
    if pat.startswith("^"):
        pat = pat[1:]
    if pat.endswith("$") and not pat.endswith("\\$"):
        pat = pat[:-1]
    if pat in _MATCH_ALL or (pat and set(pat) <= {"."}):
        return "any"
    return "ok"


def _prop(obj, name):
    """(known, value) for the effective `name` property of an object literal. `known`
    is False when a spread could supply it; value is None when it is simply absent."""
    value = None
    for pr in obj.get("props") or []:
        if pr.get("spread"):
            value = None
            known = False
            continue
        if pr.get("key") == name and pr.get("computed") is None:
            value, known = pr["value"], True
    spread = any(pr.get("spread") for pr in obj.get("props") or [])
    if value is not None:
        return True, value
    return (not spread), None


def _origin_verdict(model, file, fn, obj, ofile) -> str:
    """'any' | 'review' | 'ok' for an options object literal."""
    known, value = _prop(obj, "origin")
    if not known:
        return "review"
    if value is None:
        return "any"  # both cors implementations default to `*`
    k = value.get("k")
    if k == "str":
        return "any" if value["v"] == "*" else "ok"
    if k == "bool":
        return "any" if value["v"] is True else "ok"
    if k == "regex":
        return _regex_verdict(value)
    if k == "arr":
        verdicts = [_regex_verdict(i) for i in value.get("items") or [] if i.get("k") == "regex"]
        return "any" if "any" in verdicts else "review" if "review" in verdicts else "ok"
    if k in ("func", "name", "member", "call"):
        irf = model.ir[ofile]
        scope = fn if ofile == file else irf.function(irf.top)
        found = bindings.origins(model, ofile, value, scope)
        if len(found) == 1 and found[0].kind == "func":
            target = model.ir[found[0].file].function(found[0].key)
            if target is not None:
                return "any" if _reflects(target) else "review"
    return "review"


def _reflected(obj) -> bool:
    """@koa/cors: `credentials` (or what may be) with no `origin` answers with the request's origin."""
    known, origin = _prop(obj, "origin")
    if origin is not None or not known:
        return False
    known, creds = _prop(obj, "credentials")
    if creds is None:
        return not known
    return not (creds.get("k") == "bool" and creds.get("v") is False)


def _evaluate(model, file, fn, call, koa=False) -> tuple[str, bool] | None:
    """(verdict, credentials) or None when the call is not flagged."""
    args = call.get("args") or []
    if not args:
        return "any", False
    resolved = bindings.resolve_objects(model, file, args[0], fn)
    if len(resolved) != 1 or resolved[0][0].kind != "obj" or resolved[0][1] is None:
        return "review", False
    origin, obj = resolved[0]
    if koa and _reflected(obj):
        return "reflected", True
    verdict = _origin_verdict(model, file, fn, obj, origin.file)
    if verdict == "ok":
        return None
    known, creds = _prop(obj, "credentials")
    return verdict, bool(known and creds is not None and _is_true(creds))


def check(model) -> list[Finding]:
    out: list[Finding] = []
    for rel in sorted(model.ir):
        for fn in model.ir[rel].functions:
            for call in iter_calls(fn):
                if call["k"] != "call":
                    continue
                found = bindings.origins(model, rel, call["callee"], fn)
                if len(found) != 1 or found[0].kind != "npm" or found[0].key not in _CORS:
                    continue
                res = _evaluate(model, rel, fn, call, found[0].key == _KOA_CORS)
                if res is None:
                    continue
                verdict, creds = res
                review = verdict == "review"
                if review:
                    desc = ("The CORS options could not be resolved to a literal, so the engine "
                            "could not tell whether any origin is allowed. Verify manually.")
                elif verdict == "reflected":
                    desc = ("The CORS configuration reflects the request's origin, with credentials enabled: "
                            "any site can make requests with the user's cookies.")
                else:
                    desc = ("The CORS configuration allows requests from any origin"
                            + (" with credentials enabled." if creds else "."))
                out.append(js_finding(
                    "JS-CFG-001", "high" if creds and not review else "medium", _TITLE, desc,
                    rel, call["line"], model=model, confidence="REVIEW" if review else None))
    return out
