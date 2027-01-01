"""Effective authentication state of Sinatra and Grape routes.

Same states and the same never-a-false-safe stance as `auth.resolve_rails`:
PROTECTED only when an authenticator provably applies; UNKNOWN when anything
that could authenticate (or hide an authenticator) was not understood;
UNPROTECTED otherwise. Neither framework has an `anonymous` state here: there
is no way to skip a filter or middleware.

Sinatra (`resolve_sinatra`):
  * `before` filters apply in declaration order. A filter pattern is matched
    against `route.app_path` (Sinatra matching: `*` is any run of characters
    including "/", `:name` one non-empty segment). No pattern = every route;
    a regex / unresolved pattern, or a filter that carries conditions
    (`provides:`, `agent:` ...) or sits in a non-literal context, is an
    unknown candidate. A route whose own path is dynamic is only matched
    when the answer is certain (identical text, a literal-prefix glob that
    covers it, or provably disjoint literal prefixes).
  * Each applicable filter and the route block are classified with deny.py,
    resolving receiver-less calls against the app's `helpers` (the last
    definition of a name wins).
  * Middleware: a known auth middleware -> authenticator, unless it was
    registered conditionally or its block accepts every credential; an
    unresolved `use` is unknown; a project class whose `call` returns a
    401/403 is unknown (the author's call).

Grape (`resolve_grape`): the filters in scope and the endpoint block are
classified with the helpers in scope; `http_basic` / `http_digest` / `auth`
and `oauth2` (wine_bouncer) statements in an enclosing scope are
authenticators; anything not understood is unknown. A mount inside a Rails
`constraints` lambda or Devise `authenticate` block inherits that context.
"""
from __future__ import annotations

import re
from types import SimpleNamespace

from core.fsutil import read_text_safe
from languages.ruby.engine.auth import (ANONYMOUS, ASSUMED_NOT_AUTH, PROTECTED, UNKNOWN, UNPROTECTED,  # noqa: F401
                                        AuthInfo, _route_context, split_soft)
from languages.ruby.engine.deny import (DENIES, NEVER, UNKNOWN as V_UNKNOWN, SoftReason, classify_block,
                                        credential_block_checks, default_problem, expr_tree, is_weak, stmt_exprs, walk_stmts)
from languages.ruby.engine.frontend import parse_source
from languages.ruby.engine.identity import (Running, check_taint, guard_defaults_summary, owner_summary, slots_of,
                                            stmts_summary)
from languages.ruby.engine.identity_sources import (grape_middleware_names, hook_taint, middleware_running,
                                                    rails_middleware_names)
from languages.ruby.engine.ir import Block, Expr, MethodIR, Stmt, default_stmts, kw_exprs
from languages.ruby.engine.project import RubyProject
from languages.ruby.engine.proven import Forms, entry_gate, gate
from languages.ruby.engine.tables import KNOWN_AUTH_MIDDLEWARE

UNRESOLVED = "{unresolved}"
_DYN_CHARS = set(":*?(){}|+[]\\<>")
_BUILTIN_CONDITIONS = {"agent", "host_name", "provides", "user_agent", "host"}
_MAX_PREFIX = 10   # statements of a route body tried as a guard prefix


# -- shared helpers --------------------------------------------------------
class HelperMap(dict):
    """name -> the helper that wins; `chain` keeps every definition of a name in order (`super` goes to the one before)."""
    chain: dict


def _helper_map(helpers: list) -> dict[str, MethodIR]:
    out = HelperMap()
    out.chain = {}
    for m in helpers:
        out[m.name] = m          # last definition of a name wins
        out.chain.setdefault(m.name, []).append(m)
    return out


def _file_ir(project: RubyProject, rel: str):
    fir = project.files.get(rel)
    if fir is not None:
        return fir
    key = ("rack_ir", rel)
    hit = project.cache.get(key)
    if hit is None:
        try:
            text = read_text_safe(project.root / rel)
        except OSError:
            text = ""
        hit = parse_source(text, rel) if text else False
        project.cache[key] = hit
    return hit or None


def _ir_stmts(fir) -> list[Stmt]:
    out = list(fir.top)
    for c in fir.classes:
        out += c.body + c.concern_included
        for m in c.methods + c.concern_class_methods:
            out += default_stmts(m) + m.body
    for m in fir.top_methods:
        out += default_stmts(m) + m.body
    return out


def _calls(fir, names: tuple[str, ...], keys: bool = True):
    for s in walk_stmts(_ir_stmts(fir), keys):
        for e in stmt_exprs(s, keys):
            if e.kind == "call" and e.receiver is None and e.name in names:
                yield e


def _find_block_file(project: RubyProject, blk: Block, names: tuple[str, ...], first: list[str]) -> str:
    """The file whose `names` call owns this exact Block object (identity)."""
    cands = list(dict.fromkeys([f for f in first if f] + sorted(project.files)))
    for rel in cands:
        fir = _file_ir(project, rel)
        if fir is None:
            continue
        for e in _calls(fir, names):
            if e.block is blk:
                return rel
    return first[0] if first and first[0] else "<unknown>"


def _gaps_at(project: RubyProject, line: int, *needles: str, file: str | None = None) -> list[str]:
    out = []
    for g in project.gaps:
        if g.line == line and (file is None or g.file == file) and all(n in g.reason for n in needles):
            out.append(f"{g.file}:{g.line} {g.reason}")
    return out


def _class_unknowns(project: RubyProject, cls: str | None, what: str) -> list[str]:
    out: list[str] = []
    if cls is None or cls not in project.classes:
        return out
    for a in project.ancestors(cls):
        info = project.classes.get(a)
        if info is not None and info.partial:
            out.append(f"{what} {a} is partial (syntax error): filters / routes may be missing")
    if project.is_dynamic(cls):
        out.append(f"{what} {cls} is dynamic (method_missing / define_method)")
    return out


def _filter_kind(project: RubyProject, file: str, line: int) -> str:
    """`before` / `before_validation` / `after_validation`, read from the filter's source line."""
    try:
        lines = read_text_safe(project.root / file).splitlines()
        m = re.search(r"\b(before_validation|after_validation|before)\b", lines[line - 1])
        return m.group(1) if m else "before"
    except Exception:  # noqa: BLE001
        return "filter"


def _prefix_guard(project: RubyProject, cls: str | None, stmts: list[Stmt], file: str,
                  helpers: dict[str, MethodIR]) -> tuple[int, int] | None:
    """(line, index) of the statement after which every absent-user path has denied, or None."""
    n = min(len(stmts), _MAX_PREFIX)
    for j in range(1, n + 1):
        v, rs = classify_block(project, cls, stmts[:j], file=file, helpers=helpers)
        if v == DENIES:
            if is_weak(rs):
                return None     # redirect / raise on every path, not an authentication check
            return stmts[j - 1].line, j - 1
        # a guard further down is still tested by the loop; nothing else to do here
    return None


def _guard_behind_defaults(project: RubyProject, cls: str | None, route, helpers, unknowns: list[str],
                           run: Running | None = None) -> int | None:
    """The inline guard of a route block, unless the block's own code before it may be the identity: a default value
    that is neither a literal nor a pure read (it runs first, so the route is unknown and the guard behind it is not
    trusted), a statement before the guard that may set the identity, or an earlier filter or middleware that does
    (`run`)."""
    hit = _prefix_guard(project, cls, route.block.body, route.file, helpers)
    why = default_problem(project, cls, route.block, helpers)
    if why is None:
        if hit is None:
            return None
        body = route.block.body
        r2 = (run or Running(project)).copy()
        r2.add(stmts_summary(project, cls, default_stmts(route.block) + body[:hit[1]], helpers, "route block"), "")
        gsum = stmts_summary(project, cls, body[hit[1]:hit[1] + 1], helpers, "inline guard")
        slots = slots_of(project, gsum)
        before = r2.copy()
        before.add(guard_defaults_summary(project, cls, body[hit[1]:hit[1] + 1], helpers), "")
        before = before.why(slots)
        if before:
            unknowns.append(f"inline guard {route.file}:{hit[0]} not trusted: earlier code may establish identity "
                            f"({before})")
            return None
        return hit[0]
    unknowns.append(f"{route.file}:{route.block.line} route block has a {why}")
    if hit is not None:
        unknowns.append(f"inline guard {route.file}:{hit[0]} not trusted: {why}")
    return None


def _wrap_safe(fn, project: RubyProject, route, *args, **kw) -> AuthInfo:
    try:
        return fn(project, route, *args, **kw)
    except Exception as e:  # noqa: BLE001 -- a resolver failure is unknown, never safe
        info = AuthInfo(UNKNOWN, "none", [f"{type(e).__name__}: {e}"], [], [], [])
        try:
            project.gap(getattr(route, "file", ""), getattr(route, "line", 0),
                        f"auth resolver failed: {info.reasons[0]}")
        except Exception:  # noqa: BLE001
            pass
        return info


def _finish(project: RubyProject, route, auth_src: list[str], reasons_auth: list[str], unknowns: list[str],
            notes: list[str], proven: list) -> AuthInfo:
    """`proven`: the trusted authenticators that are one of the proven forms (proven.py)."""
    if auth_src:
        info = AuthInfo(PROTECTED, auth_src[0], reasons_auth[:3], notes + [f"unresolved: {u}" for u in unknowns], [], [])
        return gate(project, route, info, bool(proven))
    hard, soft = split_soft(unknowns)
    if hard:
        info = AuthInfo(UNKNOWN, "none", list(unknowns), notes, [], [])
        project.gap(getattr(route, "file", ""), getattr(route, "line", 0), f"auth state unknown: {unknowns[0]}")
        return info
    # Callback rule: only soft filters (unresolved, nothing auth-like) remain
    assumed = [r.label for r in soft]
    return AuthInfo(UNPROTECTED, "none", ["no authenticator applies to this route"],
                    notes + [ASSUMED_NOT_AUTH + a for a in assumed], [], [], assumed)


# -- Sinatra pattern matching ---------------------------------------------
def _literal_prefix(p: str) -> str:
    for i, c in enumerate(p):
        if c in _DYN_CHARS:
            return p[:i]
    return p


def _has_dyn(p: str) -> bool:
    return any(c in _DYN_CHARS for c in p)


def _pat_regex(pat: str):
    out, i = [], 0
    while i < len(pat):
        c = pat[i]
        if c == "*":
            out.append(".*")
        elif c == ":":
            m = re.match(r":[A-Za-z_]\w*", pat[i:])
            if m is None:
                return None
            out.append("[^/]+")
            i += len(m.group(0)) - 1
        elif c in _DYN_CHARS:
            return None
        else:
            out.append(re.escape(c))
        i += 1
    return re.compile("".join(out))


def pattern_applies(pat: str | None, path: str) -> bool | None:
    """True / False / None (cannot tell) for a Sinatra filter pattern against
    a route path (app-relative)."""
    if pat is None:
        return True
    if pat == UNRESOLVED or pat.startswith("regex:") or path == UNRESOLVED or path.startswith("regex:"):
        return None
    rx = _pat_regex(pat)
    if rx is None:
        return None
    if not _has_dyn(path):
        return rx.fullmatch(path) is not None
    if pat == path:
        return True
    lit = _literal_prefix(pat)
    if pat == lit + "*" and path.startswith(lit) and not _has_dyn(lit):
        return True            # a literal-prefix glob covers every path with that prefix
    lp, rp = lit, _literal_prefix(path)
    if not (lp.startswith(rp) or rp.startswith(lp)):
        return False           # provably disjoint literal prefixes
    return None


# -- Sinatra middleware ----------------------------------------------------
def _mw_denies(project: RubyProject, name: str) -> str | None:
    """Reason when a project middleware class may reject requests (or cannot be read), else None."""
    cls = project.resolve_const(name, []) or (name if name in project.classes else None)
    if cls is None:
        return None
    anc = project.ancestors(cls)
    info = project.classes.get(cls)
    if any(a in KNOWN_AUTH_MIDDLEWARE for a in anc[1:]):
        return f"project middleware {cls} extends a known auth middleware and may override it"
    if info is not None and (info.partial or any(project.classes[a].partial for a in anc if a in project.classes)):
        return f"project middleware {cls} is partial (syntax error): its call method may deny"
    call = project.find_method(cls, "call")
    if call is None:
        return None
    if call.partial:
        return f"project middleware {cls}#call is partial"
    for st in walk_stmts(call.body):
        for e in stmt_exprs(st):
            for x in expr_tree(e):
                if x.kind == "array" and x.args and x.args[0].kind == "int" and x.args[0].value in (401, 403):
                    return f"project middleware {cls} returns a {x.args[0].value} response ({call.file}:{x.line})"
                if (x.kind == "call" and x.name == "new" and x.receiver is not None and x.receiver.kind == "const"
                        and str(x.receiver.value).lstrip(":") == "Rack::Response"
                        and any(a.kind == "int" and a.value in (401, 403) for a in x.args)):
                    return f"project middleware {cls} builds a 401/403 Rack::Response ({call.file}:{x.line})"
    return None


def _use_call(project: RubyProject, file: str, line: int, name: str) -> Expr | None:
    fir = _file_ir(project, file)
    if fir is None:
        return None
    for e in _calls(fir, ("use",)):
        if e.line == line:
            return e
    return None


_LIT_KINDS = {"str", "sym", "int", "float", "true", "false", "array", "hash"}


def _all_literal(e: Expr) -> bool:
    return e.kind in _LIT_KINDS and all(_all_literal(x) for x in list(e.args) + kw_exprs(e))


def _jwt_problem(e: Expr) -> str | None:
    """Why a `use Rack::JWT::Auth` may let unauthenticated requests through (or cannot be judged), else None."""
    opts: dict[str, Expr] = dict(e.kwargs)
    for a in e.args[1:]:
        if a.kind == "hash":
            opts.update(a.kwargs)
        else:
            return "has a non-literal options argument"
    for k in ("exclude", "optional_routes"):
        if k in opts:
            return f"sets {k}: (some routes skip token verification)"
    v = opts.get("verify")
    if v is not None and v.kind != "true":
        return "sets verify: to something other than literal true"
    s = opts.get("secret")
    if s is None or s.kind == "nil":
        return "has no secret (nil secret)"
    envfetch = (s.kind == "call" and s.name == "fetch" and s.receiver is not None and s.receiver.kind == "const"
                and s.receiver.value == "ENV" and len(s.args) == 1 and s.args[0].kind == "str")
    if s.kind != "str" and not envfetch:
        return "has a secret that is not a literal or ENV.fetch (it may be nil)"
    for k, x in opts.items():
        if k != "secret" and not _all_literal(x):
            return f"has a non-literal option {k}:"
    return None


def _middleware(project: RubyProject, app, auth_src: list[str], unknowns: list[str], notes: list[str],
                forms: Forms, proven: list) -> None:
    for entry in app.middleware:
        name, line, file = entry[0], entry[1], entry[2]
        conditional = bool(entry[3]) if len(entry) > 3 else True   # no flag: assume conditional
        where = f"{file}:{line}"
        if name == UNRESOLVED:
            unknowns.append(f"{where} use with a non-constant middleware")
            continue
        if name in KNOWN_AUTH_MIDDLEWARE and name not in project.classes:
            if conditional:
                unknowns.append(f"use {name} ({where}) is conditional (condition, loop, env-specific configure, "
                                "expression or method body)")
                continue
            e = _use_call(project, file, line, name)
            if e is None:
                unknowns.append(f"use {name} ({where}): the use call could not be re-read")
            elif name == "Rack::JWT::Auth":
                why = _jwt_problem(e)
                if why:
                    unknowns.append(f"use {name} ({where}) {why}")
                else:
                    auth_src.append(f"use {name} ({where})")
            elif not credential_block_checks(e.block, lookup_ok=name.endswith("Digest::MD5")):
                unknowns.append(f"use {name} ({where}) has no credential check that compares the supplied "
                                "credentials (missing block, always-true or presence-only block)")
            else:
                auth_src.append(f"use {name} ({where})")
                if name == "Rack::Auth::Basic" and forms.block_compares(e.block):
                    proven.append(auth_src[-1])
            continue
        why = _mw_denies(project, name) if name != UNRESOLVED else None
        if name in KNOWN_AUTH_MIDDLEWARE and name in project.classes:
            why = f"project redefines {name}"
        if why:
            unknowns.append(f"{where} {why}")
    if any(f"app {app.name} mounted with different middleware" in g.reason for g in project.gaps):
        unknowns.append(f"app {app.name} is mounted with different middleware stacks")


# -- Sinatra ---------------------------------------------------------------
def resolve_sinatra(project: RubyProject, app, route) -> AuthInfo:
    auth_src: list[str] = []
    reasons_auth: list[str] = []
    unknowns: list[str] = []
    notes: list[str] = []
    cls = app.name if app.name in project.classes else None
    helpers = _helper_map(app.helpers)
    path = route.app_path or route.path

    unknowns += _class_unknowns(project, cls, "app")
    if cls is None:
        for rel in {route.file, app.file}:
            fir = project.files.get(rel)
            if fir is not None and (fir.errors or fir.partial_regions):
                unknowns.append(f"{rel} has syntax errors: classic app filters may be missing")
    if route.path == UNRESOLVED or str(route.path).startswith("regex:"):
        notes.append("route path is not a literal: pattern filters cannot be matched")

    # route conditions (custom conditions can authenticate)
    for k in route.conditions:
        if str(k).startswith("<") or str(k) not in _BUILTIN_CONDITIONS:
            unknowns.append(f"{route.file}:{route.line} route condition {k} may authenticate")

    # middleware
    forms = Forms(project, cls, "sinatra", helpers)
    basic: list = []
    proven: list = []
    _middleware(project, app, auth_src, unknowns, notes, forms, basic)

    # Identity set before a check makes the check untrusted: project middleware runs first, then the filters in
    # declaration order (a filter that may apply counts), then the route block.
    # (Rails middleware, config.ru included, also runs before an app mounted from Rails routes)
    run = middleware_running(project, [m[0] for m in app.middleware if m[0] != UNRESOLVED]
                             + rails_middleware_names(project))
    run.add_warden("warden hook", hook_taint(project))
    proven += basic          # Rack::Auth::Basic reads only the Authorization header, not the session
    setters: set = set()     # `@current_x` set by earlier filters

    # filters in declaration order
    for kind, pat, blk, line in app.filters:
        if kind != "before":
            continue
        ap = pattern_applies(pat, path)
        if ap is False:
            continue
        file = _find_block_file(project, blk, ("before", "after"), [route.file, app.file])
        desc = f"before filter ({file}:{line})"
        fsum = owner_summary(project, cls, blk, helpers, desc)
        if ap is None:
            unknowns.append(f"{desc}: pattern {pat} cannot be matched against {path}")
            run.add(fsum, desc)
            continue
        gp = _gaps_at(project, line, "before filter", file=file)
        if gp:
            unknowns.append(f"{desc}: {gp[0]}")
            run.add(fsum, desc)
            continue
        v, rs = classify_block(project, cls, blk, file=file, helpers=helpers)
        if v == DENIES and is_weak(rs):
            unknowns.append(f"{desc}: denies without testing who the caller is")
        elif v == DENIES and run.why(slots_of(project, fsum)):
            unknowns.append(f"{desc}: not trusted, earlier code may establish identity from client input "
                            f"({run.why(slots_of(project, fsum))})")
            run.add(fsum, desc)
        elif v == DENIES and check_taint(project, cls, blk, "filter", helpers):
            unknowns.append(f"{desc}: not trusted, a default value may set the identity "
                            f"({check_taint(project, cls, blk, 'filter', helpers)})")
        elif v == DENIES:
            auth_src.append(desc)
            reasons_auth += rs
            if forms.block(blk, setters):
                proven.append(desc)
                continue
        elif v != NEVER:
            msg = f"{desc}: " + ("; ".join(rs[:2]) if rs else "unknown")
            unknowns.append(SoftReason(msg, desc) if v == V_UNKNOWN and getattr(rs, "soft", False) else msg)
        run.add(fsum, desc)
        setters |= forms.sets(blk.body)

    # the route block itself
    hit = _guard_behind_defaults(project, cls, route, helpers, unknowns, run)
    if hit is not None:
        auth_src.append(f"inline {route.file}:{hit}")
    info = _finish(project, route, auth_src, reasons_auth, unknowns, notes, proven)
    return entry_gate(project, route, info, [cls], "sinatra", helpers)


def resolve_sinatra_safe(project: RubyProject, app, route) -> AuthInfo:
    return _wrap_safe(lambda p, r, a: resolve_sinatra(p, a, r), project, route, app)


# -- Grape -----------------------------------------------------------------
_GRAPE_VERBS = ("get", "post", "put", "patch", "delete", "head", "options", "route")
_GRAPE_AUTH = ("http_basic", "http_digest", "auth", "oauth2")


def _wine_bouncer_active(project: RubyProject) -> bool:
    hit = project.cache.get("wine_bouncer_active")
    if hit is None:
        gem = False
        for name in ("Gemfile", "Gemfile.lock"):
            p = project.root / name
            if p.is_file() and re.search(r"wine_bouncer", read_text_safe(p)):
                gem = True
        used = False
        if gem:
            for fir in project.files.values():
                for e in _calls(fir, ("use",), False):
                    if any(a.kind == "const" and "WineBouncer::OAuth2" in str(a.value) for a in e.args):
                        used = True
        hit = gem and used
        project.cache["wine_bouncer_active"] = hit
    return hit


def _mounted_by(project: RubyProject) -> dict[str, list[str]]:
    hit = project.cache.get("grape_mounted_by")
    if hit is None:
        from languages.ruby.engine.grape_routes import _Walker
        w = _Walker(project, [])
        hit = {}
        for n in sorted(project.classes):
            if w.is_api(n):
                for t in w.mount_targets(n):
                    hit.setdefault(t, []).append(n)
        project.cache["grape_mounted_by"] = hit
    return hit


def _mount_call(e: Expr) -> Expr | None:
    """`e` as a `mount` call: written with any receiver, or through `send`."""
    if e.kind != "call":
        return None
    if e.name == "mount":
        return e
    if (e.name in ("send", "__send__", "public_send") and e.args and e.args[0].kind in ("sym", "str")
            and e.args[0].value in ("mount", ":mount")):
        return Expr("call", e.line, name="mount", args=e.args[1:], kwargs=e.kwargs, dyn_keys=e.dyn_keys)
    return None


_SENDS = ("send", "__send__", "public_send")
_UNRESOLVED_MOUNT = "Grape API mounted through a target the scanner cannot resolve"
_FOREIGN_ROUTE = "Grape route defined inside another API's eval block"


def _assigned_consts(project: RubyProject) -> set[str]:
    """Last segment of every constant the project assigns (`T = ...`): a mount of one may be an alias of an API."""
    out: set[str] = set()
    for fir in project.files.values():
        stmts = fir.top + [s for m in fir.top_methods for s in m.body]
        for c in fir.classes:
            stmts = stmts + c.body + c.concern_included
            for m in c.methods + c.concern_class_methods:
                stmts = stmts + m.body
        for s in walk_stmts(stmts):
            if s.kind in ("assign", "opassign") and s.target is not None:
                out.update(str(x.value).split("::")[-1] for x in expr_tree(s.target) if x.kind == "const")
    return out


_STRING_EVALS = ("class_eval", "instance_eval", "module_eval", "class_exec", "instance_exec")


def _string_eval(e: Expr) -> bool:
    """A `class_eval` / `instance_eval` / `*_exec` given an argument, directly or through `send`: the string it runs
    is not read, so it may mount any API."""
    name, args = e.name, e.args
    if name in _SENDS and args and args[0].kind in ("sym", "str"):
        name, args = str(args[0].value).lstrip(":"), args[1:]
    return name in _STRING_EVALS and bool(args or e.kwargs)


def _unresolvable_mount(project: RubyProject, e: Expr, nesting: list[str], apis: list[str],
                        assigned: set[str]) -> bool:
    """Whether `e` mounts something the engine cannot name: a variable or other expression, a constant alias, a
    `send` whose method or target is not literal, or a string eval. A constant the project never assigns is an
    external class."""
    from languages.ruby.engine.grape_routes import _mount_pairs

    def alias(name: str) -> bool:
        return project.resolve_const(name, nesting) is None and any(p in assigned for p in name.split("::"))

    if _string_eval(e):
        return True
    if e.name in _SENDS and e.args and e.args[0].kind not in ("sym", "str"):
        # which method is called is not known: it counts when a Grape API is the receiver or an argument
        for x in ([e.receiver] if e.receiver is not None else []) + e.args[1:] + kw_exprs(e):
            if x.kind == "const":
                name = str(x.value).lstrip(":")
                if alias(name) or project.resolve_const(name, nesting) in apis:
                    return True
        return False
    call = _mount_call(e)
    if call is None:
        return False
    pairs = _mount_pairs(call)
    if not pairs:
        return bool(call.args or call.kwargs or call.block_pass is not None)
    return any(target is None or alias(target) for target, _path in pairs)


def _mounted_outside(project: RubyProject) -> dict[str, str]:
    """Grape API -> "file:line" of a `mount` of it that neither the Grape walker (a statement of a Grape class body,
    modules it includes counted) nor the Rails route walker follows: filters and a mount path we cannot see."""
    hit = project.cache.get("grape_mounted_outside")
    if hit is not None:
        return hit
    from languages.ruby.engine.grape_routes import _Walker, _deep_stmts, _mount_pairs
    from languages.ruby.engine.rails_routes import rails_routes
    w = _Walker(project, [])
    apis = [n for n in sorted(project.classes) if w.is_api(n)]
    seen: set[int] = set()
    for n in apis:
        for _owner, s, _file, _nest in w._located(n):
            for x in _deep_stmts([s]):
                if x.kind == "expr" and x.expr is not None and x.expr.kind == "call" and x.expr.receiver is None:
                    seen.add(id(x.expr))
    routes = project.cache.get("rb_rails_routes")      # the analyzers' cache: the walker records gaps once
    if routes is None:
        routes = project.cache["rb_rails_routes"] = rails_routes(project)
    drawn = {(r.file, r.line) for r in routes if r.ctx.get("mount")}
    hit = {}
    assigned = _assigned_consts(project) if apis else set()
    unresolved = None
    for rel, fir in sorted(project.files.items()):
        groups = [([], fir.top + [s for m in fir.top_methods for s in default_stmts(m) + m.body])]
        for c in fir.classes:
            stmts = c.body + c.concern_included
            for m in c.methods + c.concern_class_methods:
                stmts = stmts + default_stmts(m) + m.body
            groups.append((c.nesting + [c.name], stmts))
        for nesting, stmts in groups:
            for s in walk_stmts(stmts):
                for e in stmt_exprs(s):
                    if apis and e.kind == "call" and _unresolvable_mount(project, e, nesting, apis, assigned):
                        unresolved = unresolved or f"{rel}:{e.line}"
                        project.gap(rel, e.line, _UNRESOLVED_MOUNT)
                    call = _mount_call(e)
                    if call is None or id(e) in seen or (rel, e.line) in drawn:
                        continue
                    for target, _path in _mount_pairs(call):
                        if target is None:
                            continue
                        full = project.resolve_const(target, nesting)
                        # a name that does not resolve from here may still be any API ending in it
                        for t in ([full] if full else [a for a in apis if a == target or a.endswith("::" + target)]):
                            if t in apis and t not in hit:
                                hit[t] = f"{rel}:{e.line}"
                                project.gap(rel, e.line, f"API {t} is also mounted outside a Grape class")
    project.cache["grape_mounted_outside"] = hit
    project.cache["grape_mount_unresolved"] = unresolved
    return hit


def _auth_dsl_authenticator(e: Expr, where: str, project: RubyProject) -> tuple[str | None, str | None]:
    """-> (authenticator source, unknown reason) for one scoped auth DSL call."""
    if e.name in ("http_basic", "http_digest"):
        if not credential_block_checks(e.block, lookup_ok=e.name == "http_digest"):
            return None, f"{where} {e.name} without a credential check (no block, or it never compares the credentials)"
        return f"{e.name} ({where})", None
    if e.name == "auth":
        a = e.args[0] if e.args else None
        if a is not None and a.kind in ("sym", "str") and a.value in ("http_basic", "http_digest"):
            if not credential_block_checks(e.block, lookup_ok=a.value == "http_digest"):
                return None, f"{where} auth :{a.value} without a credential check"
            return f"auth :{a.value} ({where})", None
        return None, f"{where} auth DSL with an unrecognised strategy"
    # oauth2 (wine_bouncer)
    vals = list(e.args) + list(e.kwargs.values())
    if not vals or any(v.kind in ("false", "nil") for v in vals):
        return None, None      # explicitly turned off: not an authenticator, not unknown
    if e.dyn_keys or not all(v.kind in ("sym", "str", "array") for v in vals):
        return None, f"{where} oauth2 with a non-literal argument"
    if not _wine_bouncer_active(project):
        return None, f"{where} oauth2 without evidence that wine_bouncer middleware is installed"
    return f"oauth2 ({where})", None


def _scan_scope(project: RubyProject, route, auth_src: list[str], unknowns: list[str], blocks: list) -> None:
    """Auth DSL statements (http_basic, http_digest, auth, oauth2) in a scope enclosing the route."""
    api = route.api
    if api not in project.classes:
        return
    for a in project.ancestors(api):
        info = project.classes.get(a)
        if info is None:
            continue
        for d in info.defs:
            _visit(project, route, a, d.file, d.body + d.concern_included, [], False, auth_src, unknowns, blocks)
    for parent in _mounted_by(project).get(api, []):
        for owner, s in project.class_body(parent):
            for st in walk_stmts([s]):
                for e in stmt_exprs(st):
                    if e.kind == "call" and e.receiver is None and e.name in _GRAPE_AUTH:
                        unknowns.append(f"{parent} (which mounts {api}) uses {e.name} at line {e.line}: "
                                        "its scope over this route is not evaluated")


def _visit(project: RubyProject, route, owner: str, file: str, stmts: list[Stmt], enclosing: list[Block],
           cond: bool, auth_src: list[str], unknowns: list[str], blocks: list) -> None:
    for idx, s in enumerate(stmts):
        e = s.expr
        if s.kind in ("if", "case", "loop", "begin"):
            for b in [s.then, s.orelse, s.ensure] + [r.body for r in s.rescues]:
                _visit(project, route, owner, file, b, enclosing, cond or s.kind != "begin", auth_src, unknowns,
                       blocks)
            continue
        if not (s.kind == "expr" and e is not None and e.kind == "call" and e.receiver is None):
            continue
        if e.name in _GRAPE_AUTH:
            if e.block is not None:
                blocks.append(e.block)
            ap = _applies_to(route, owner, file, e.line, enclosing)
            if ap is None:
                unknowns.append(f"{file}:{e.line} {e.name} in another file than the route: scope not evaluated")
            elif ap and not (e.name == "oauth2" and not _attached_oauth2(route, stmts, idx)):
                src, why = _auth_dsl_authenticator(e, f"{file}:{e.line}", project)
                if cond:
                    unknowns.append(f"{file}:{e.line} {e.name} is inside a conditional")
                elif src:
                    auth_src.append(src)
                elif why:
                    unknowns.append(why)
        elif e.block is not None:
            _visit(project, route, owner, file, e.block.body, enclosing + [e.block], cond, auth_src, unknowns, blocks)


def _applies_to(route, owner: str, file: str, line: int, enclosing: list[Block]) -> bool | None:
    """Does a scoped DSL statement cover the route? None when the order cannot be established."""
    if owner != route.api:
        return not enclosing          # a top-level statement of a superclass applies to every route
    if file != route.file:
        return None                   # same class reopened in another file: declaration order unknown
    if line >= route.line:
        return False
    return all(b.line <= route.line <= b.end_line for b in enclosing)


def _attached_oauth2(route, stmts: list[Stmt], idx: int) -> bool:
    """oauth2 is a route setting: it applies to the next route declared after it
    in the same statement list (only `desc` / `params` ... between)."""
    for s in stmts[idx + 1:]:
        e = s.expr
        if s.kind == "expr" and e is not None and e.kind == "call" and e.receiver is None:
            if e.name in _GRAPE_VERBS:
                return e.line == route.line
            if e.name in ("oauth2", "namespace", "resource", "resources", "group", "segment", "route_param"):
                return False
        elif s.kind != "expr":
            return False
    return False


def _in_block(stmts: list[Stmt], names: tuple[str, ...]) -> list[Expr]:
    out = []
    for s in walk_stmts(stmts, False):      # these calls are read as authenticators
        for e in stmt_exprs(s, False):
            if e.kind == "call" and e.receiver is None and e.name in names:
                out.append(e)
    return out


_GRAPE_ORDER = {"before": 0, "before_validation": 1, "after_validation": 2}


def _own_blocks(project: RubyProject, cls: str | None) -> set[int]:
    """ids of the blocks written in `cls` itself, its superclasses and the modules they include."""
    from languages.ruby.engine.grape_routes import _Walker, _deep_stmts
    if cls is None:
        return set()
    return {id(x.expr.block) for _o, s, _f, _n in _Walker(project, [])._located(cls) for x in _deep_stmts([s])
            if x.expr is not None and x.expr.block is not None}


def resolve_grape(project: RubyProject, route, mount_ctx: dict | None = None) -> AuthInfo:
    auth_src: list[str] = []
    reasons_auth: list[str] = []
    unknowns: list[str] = []
    notes: list[str] = []
    cls = route.api if route.api in project.classes else None
    helpers = _helper_map(route.helpers)
    forms = Forms(project, cls, "grape", helpers)
    proven: list = []
    apis, todo = [], [route.api]      # the API and every API that mounts it
    while todo:
        c = todo.pop()
        if c not in apis:
            apis.append(c)
            todo += _mounted_by(project).get(c, [])
    outside = _mounted_outside(project)
    hidden = [a for a in apis if a in outside]
    # A mount we cannot see runs only the route API's own filters, not those of the APIs (or routes file) that mount
    # it here: authenticators from those (`inherited`) do not count for such a route.
    own = _own_blocks(project, cls)
    inherited: set[str] = set()

    if mount_ctx:
        # route-level auth in front of a mounted API is never a proven form (no controller action to resolve)
        a, u, n = _route_context(SimpleNamespace(ctx=mount_ctx))
        auth_src += a
        inherited.update(a)
        unknowns += u
        notes += n

    unknowns += _class_unknowns(project, cls, "API")
    if cls is None:
        unknowns.append(f"API class {route.api} could not be resolved")
    if UNRESOLVED in route.path:
        notes.append("route path has an unresolved segment")

    # Grape runs every `before` filter, then every `before_validation`, then `after_validation`; inside one kind in
    # declaration order (outer scopes and parent APIs first). Identity set by an earlier one makes a later check
    # untrusted.
    # Rails middleware (none for a plain Grape app without config.ru) runs before a mounted API
    run = middleware_running(project, grape_middleware_names(project, route.api, _mounted_by(project))
                             + rails_middleware_names(project))
    run.add_warden("warden hook", hook_taint(project))
    # the auth DSL runs before the filters: its blocks are ordinary earlier code
    dsl_src: list[str] = []
    dsl_unknowns: list[str] = []
    dsl_blocks: list = []
    _scan_scope(project, route, dsl_src, dsl_unknowns, dsl_blocks)
    for blk in dsl_blocks:
        run.add(owner_summary(project, cls, blk, helpers, "auth DSL block"), "auth DSL block")
    setters: set = set()     # `@current_x` set by earlier filters
    ordered = []
    for i, blk in enumerate(route.filters):
        file = _find_block_file(project, blk, ("before", "before_validation", "after_validation"), [route.file])
        kind = _filter_kind(project, file, blk.line)
        ordered.append((_GRAPE_ORDER.get(kind, 0), i, blk, file, kind))
    ordered.sort(key=lambda t: (t[0], t[1]))
    for _rank, _i, blk, file, kind in ordered:
        desc = f"{kind} filter ({file}:{blk.line})"
        foreign = id(blk) not in own
        if (len(blk.body) == 1 and blk.body[0].expr is not None and blk.body[0].expr.kind == "other"
                and blk.body[0].expr.value == "unresolved-filter"):
            unknowns.append(f"{desc} is not a literal block")
            continue
        oa = [e for e in _in_block(blk.body, ("oauth2",))]
        if oa:
            src, why = _auth_dsl_authenticator(oa[0], f"{file}:{oa[0].line}", project)
            if src:
                auth_src.append(src)
                if foreign:
                    inherited.add(src)
                run.add(owner_summary(project, cls, blk, helpers, desc), desc)
                continue
            if why:
                unknowns.append(why)
        fsum = owner_summary(project, cls, blk, helpers, desc)
        v, rs = classify_block(project, cls, blk, file=file, helpers=helpers)
        if v == DENIES and is_weak(rs):
            unknowns.append(f"{desc}: denies without testing who the caller is")
        elif v == DENIES and run.why(slots_of(project, fsum)):
            unknowns.append(f"{desc}: not trusted, earlier code may establish identity from client input "
                            f"({run.why(slots_of(project, fsum))})")
            run.add(fsum, desc)
        elif v == DENIES and check_taint(project, cls, blk, "filter", helpers):
            unknowns.append(f"{desc}: not trusted, a default value may set the identity "
                            f"({check_taint(project, cls, blk, 'filter', helpers)})")
        elif v == DENIES:
            auth_src.append(desc)
            if foreign:
                inherited.add(desc)
            reasons_auth += rs
            if forms.block(blk, setters):
                proven.append(desc)
                continue
        elif v != NEVER:
            msg = f"{desc}: " + ("; ".join(rs[:2]) if rs else "unknown")
            unknowns.append(SoftReason(msg, desc) if v == V_UNKNOWN and getattr(rs, "soft", False) else msg)
        run.add(fsum, desc)
        if not (hidden and foreign):
            setters |= forms.sets(blk.body)

    auth_src += dsl_src
    unknowns += dsl_unknowns

    oa = _in_block(route.block.body, ("oauth2",))
    if oa:
        src, why = _auth_dsl_authenticator(oa[0], f"{route.file}:{oa[0].line}", project)
        if src:
            auth_src.append(src)
        elif why:
            unknowns.append(why)
    hit = _guard_behind_defaults(project, cls, route, helpers, unknowns, run)
    if hit is not None:
        auth_src.append(f"inline {route.file}:{hit}")
    if hidden:
        auth_src = [s for s in auth_src if s not in inherited]
        proven = [s for s in proven if s not in inherited]
        unknowns += [f"API {a} is also mounted outside a Grape class ({outside[a]})" for a in hidden]
    if route.foreign:       # the route belongs to the eval's receiver: the enclosing class's filters do not run
        auth_src, proven = [], []
        unknowns.insert(0, _FOREIGN_ROUTE)
    unresolved = project.cache.get("grape_mount_unresolved")
    if unresolved:      # it may be any API: no route's filters are known to be all that runs
        auth_src, proven = [], []
        unknowns.insert(0, f"{_UNRESOLVED_MOUNT} ({unresolved})")
    info = _finish(project, route, auth_src, reasons_auth, unknowns, notes, proven)
    return entry_gate(project, route, info, apis, "grape", helpers)


def resolve_grape_safe(project: RubyProject, route, mount_ctx: dict | None = None) -> AuthInfo:
    return _wrap_safe(resolve_grape, project, route, mount_ctx=mount_ctx)
