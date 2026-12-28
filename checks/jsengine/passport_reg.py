"""Which passport strategy names does the project register, and does the library behind each one
check the credential itself?

`passport.authenticate('<name>')` is protective only when every registration of `<name>` is a plain
`passport.use(...)` of a strategy whose library verifies a signature or an identity provider's answer
before the app's verify callback runs. For every other strategy (local, basic, bearer, API keys,
session, anonymous, custom, first-party, unknown) the verify callback decides, and it is not analysed.
A name with no visible registration is unknown too. The scan runs once per model over every analysed
file, test-named ones included (the app can load them).

passport-jwt is judged by its options: a `secretOrKey` that keys.py accepts, a `jwtFromRequest` made
by `ExtractJwt`, no `secretOrKeyProvider`, expiry not ignored, and no other option that widens it.

A one-argument `passport.use(x)` registers `x.name`, so the package's default name is taken only
when `x` is `new X(..)` written there (or a const holding one that is used nowhere else) whose options
are readable and set no `name`.

Every name is unknown when some registration cannot be followed: one whose name cannot be read, the
passport object used for anything but a direct call of a member in _MEMBERS (so no `_strategies`, no
computed member, no write, and `use` not aliased or bound), or the object handed to first-party code. So is it when an analysed file loads source that was left out of the model, which may
register anything.
"""
from __future__ import annotations

import posixpath
from dataclasses import dataclass, field

from checks.jsengine import keys, objuse
from checks.jsengine.auth_tables import _variants
from checks.jsengine.bindings import origins, resolve_objects, resolve_value
from checks.jsengine.exprs import hidden_writes, is_name, literal_bool, nodes, prop_of
from checks.jsengine.ir import iter_calls
from checks.jsengine.options import UNREADABLE, option_sets
from checks.jsengine.project import SOURCE_EXTS
from core.fsutil import names_other_root

_USE = {"npm:passport#use", "npm:koa-passport#use"}
_PASSPORT_PKGS = {"passport", "koa-passport"}
_MEMBERS = {"use", "authenticate", "authorize", "initialize", "session", "serializeUser", "deserializeUser",
            "transformAuthInfo"}
# packages whose strategy checks the credential before the verify callback, with the name an unnamed
# `passport.use(new Strategy(..))` registers
_VERIFYING = {
    "passport-jwt": "jwt", "passport-oauth2": "oauth2", "passport-openidconnect": "openidconnect",
    "passport-google-oauth20": "google", "passport-google-oauth": None, "passport-github": "github",
    "passport-github2": "github", "passport-facebook": "facebook", "passport-twitter": "twitter",
    "passport-linkedin-oauth2": "linkedin", "passport-microsoft": "microsoft", "passport-azure-ad": None,
    "passport-auth0": "auth0", "passport-saml": "saml", "@node-saml/passport-saml": "saml",
}
# packages whose verify callback decides: an unnamed registration takes only this name
_DECIDING = {
    "passport-local": "local", "passport-http-bearer": "bearer", "passport-headerapikey": "headerapikey",
    "passport-localapikey": "localapikey", "passport-ldapauth": "ldapauth", "passport-anonymous": "anonymous",
    "passport-custom": "custom",
}
_JWT_OPTIONS = {"secretOrKey", "jwtFromRequest", "issuer", "audience", "algorithms", "passReqToCallback",
                "ignoreExpiration"}
# imports of these run no code of the project
_NOT_CODE = (".d.ts", ".json", ".css", ".scss", ".sass", ".less", ".svg", ".png", ".jpg", ".jpeg", ".gif",
             ".webp", ".ico", ".html", ".txt", ".md", ".yml", ".yaml", ".woff", ".woff2", ".ttf", ".graphql")


@dataclass
class Registrations:
    ok: set = field(default_factory=set)  # names with a registration the library checks
    bad: dict = field(default_factory=dict)  # name -> why one of its registrations is not accepted
    bad_all: bool = False


def _strategy_refusal(model, rel, fn, expr) -> tuple[str | None, str | None]:
    """(why this strategy instance is not accepted, the name it takes when none is given)."""
    found = origins(model, rel, expr, fn)
    if len(found) != 1 or found[0].kind != "new" or not found[0].key.startswith("npm:"):
        return "it is not a single strategy class from a known package", None
    spec = found[0].key[4:].rpartition("#")[0]
    if spec in _DECIDING:
        return f"{spec} leaves the decision to the verify callback, which is not analysed", _DECIDING[spec]
    if spec not in _VERIFYING:
        return f"{spec} is not known to check the credential itself", None
    name = _VERIFYING[spec]
    if spec != "passport-jwt":
        return None, name
    r = resolve_value(model, rel, expr, fn)
    if r is None or r[0].get("k") != "new":
        return "the passport-jwt options cannot be read", name
    return _jwt_refusal(model, r[1], r[2], r[0].get("args") or []), name


def _extract_jwt(model, rel, fn, e) -> bool:
    r = resolve_value(model, rel, e, fn)
    if r is None:
        return False
    e, rel, fn = r
    if e.get("k") != "call":
        return False
    found = origins(model, rel, e, fn)
    return bool(found) and all(o.kind == "call" and o.key.startswith("npm:passport-jwt#")
                               and "ExtractJwt." in o.key for o in found)


def _jwt_refusal(model, rel, fn, args, accepted=keys.accepted) -> str | None:
    if not args:
        return "passport-jwt has no options"
    for opts in option_sets(model, rel, args[0], fn):
        if opts is None or UNREADABLE in opts:
            return "the passport-jwt options cannot be read"
        if "secretOrKeyProvider" in opts:
            return "secretOrKeyProvider is a function that chooses the key"
        other = sorted(set(opts) - _JWT_OPTIONS)
        if other:
            return f"the passport-jwt option {other[0]} is not one the engine reads"
        if "secretOrKey" not in opts:
            return "passport-jwt has no secretOrKey"
        ok, reason = accepted(model, rel, fn, opts["secretOrKey"])
        if not ok:
            return reason or "secretOrKey is empty, a function or cannot be read"
        if "jwtFromRequest" not in opts or not _extract_jwt(model, rel, fn, opts["jwtFromRequest"]):
            return "jwtFromRequest is not made by ExtractJwt"
        if "ignoreExpiration" in opts and literal_bool(opts["ignoreExpiration"]) is not False:
            return "ignoreExpiration is not false"
        if "algorithms" in opts and any(n.get("k") == "str" and n.get("v", "").lower() == "none"
                                        for n in nodes(opts["algorithms"])):
            return "algorithms allows none"
    return None


# -- is the passport object only used in the ways listed? ----------------------------------------

def _is_passport(model, rel, fn, e) -> bool:
    found = origins(model, rel, e, fn)
    return bool(found) and all(o.kind == "npm" and o.key[4:].rpartition("#")[0] in _PASSPORT_PKGS
                               and o.key.rpartition("#")[2] in ("default", "*") for o in found)


def _library_call(model, rel, fn, call) -> bool:
    found = origins(model, rel, call.get("callee") or {}, fn)
    return bool(found) and all(o.kind in ("npm", "call", "new") and o.key.startswith("npm:") for o in found)


def _requires(body):
    """(require call, its ancestors) for every `require(..)` in a function body."""
    stack = [(body, ())]
    while stack:
        node, anc = stack.pop()
        if isinstance(node, dict):
            if node.get("k") == "call" and is_name(node.get("callee"), "require"):
                yield node, anc
            sub = anc + (node,)
            stack.extend((v, sub) for v in node.values() if isinstance(v, (dict, list)))
        elif isinstance(node, list):
            stack.extend((v, anc) for v in node)


def _imports_on_the_spot(model, rel) -> bool:
    """`import('passport')` hands the object to whatever surrounds it, which is not followed."""
    for fn in model.ir[rel].functions:
        for n in nodes(fn.body):
            if n.get("k") == "call" and is_name(n.get("callee"), "import"):
                arg = (n.get("args") or [{}])[0]
                if arg.get("k") == "str" and arg.get("v") in _PASSPORT_PKGS:
                    return True
    return False


def _use_of(model, rel, g, n, anc) -> bool | str:
    """How `n`, or a member of the module `n` stands for, uses the passport object: True in a way that is
    not listed (anything but a call of a listed member, an argument of a library call, or a new name),
    the new name when it is given one, else False."""
    cur, i, found = n, len(anc) - 1, _is_passport(model, rel, g, n)
    while i >= 0 and anc[i].get("k") == "member" and anc[i].get("obj") is cur:
        inner = _is_passport(model, rel, g, anc[i])  # `.default`: still the object
        if found and not inner:
            break
        cur, i, found = anc[i], i - 1, inner
    if not found:
        return False
    parent = anc[i] if i >= 0 else {}
    k = parent.get("k")
    if k == "member" and parent.get("obj") is cur:
        grand = anc[i - 1] if i >= 1 else {}
        return not (prop_of(parent) in _MEMBERS and grand.get("k") == "call" and grand.get("callee") is parent)
    if k == "call" and any(a is cur for a in parent.get("args") or []):
        return not _library_call(model, rel, g, parent)
    if k == "var" and parent.get("init") is cur:
        return parent.get("name") or True  # True: destructured
    return k != "expr"


def _escapes(model, rel) -> bool:
    """Is the passport object used in `rel` in any way through which its registrations may be changed
    unseen?"""
    if _imports_on_the_spot(model, rel):
        return True
    refs = objuse.refs(model, rel)
    names = set()
    for imp in model.ir[rel].imports:
        # `export .. from 'passport'` hands the object on; another named export is not the object
        if imp.spec in _PASSPORT_PKGS and any(n.get("exported") and n.get("imported") in ("default", "*")
                                              for n in imp.names):
            return True
        for n in imp.names:
            local, imported = n.get("local"), n.get("imported")
            if not local:
                continue
            if imp.spec in _PASSPORT_PKGS:
                if imported in ("default", "*"):
                    names.add(local)
                elif imported == "use" or local in refs:
                    return True  # a member taken off the object
            elif imp.resolved:
                names.add(local)  # the file may pass the object on
    todo = [use for fn in model.ir[rel].functions for n, anc in _requires(fn.body)
            if (use := _use_of(model, rel, fn, n, anc))]
    todo += [_use_of(model, rel, g, n, anc) for name in names for g, n, anc in refs.get(name, [])]
    seen = set(names)
    while todo:
        use = todo.pop()
        if use is True:
            return True
        if use and use not in seen:
            seen.add(use)
            todo += [_use_of(model, rel, g, n, anc) for g, n, anc in refs.get(use, [])]
    return False


# -- is there code that cannot be read? ----------------------------------------------------------

def _hidden_source(model, rel, spec, resolved) -> bool:
    """Does `rel` loading `spec` by a relative path run source that is not in the model?"""
    if resolved in model.ir:
        return False
    if resolved is None and names_other_root(spec):
        return True  # never looked up: asking about //host/x would contact the host
    if resolved is None and not spec.startswith("."):
        return False
    if (resolved or spec).lower().endswith(_NOT_CODE):
        return False
    if resolved is not None:
        return True
    if ":" in spec:  # joined on its own below, a segment such as `Q:x` would name a drive
        return True
    base = model.root / posixpath.dirname(rel) / spec
    sources = [base] + [p for e in SOURCE_EXTS for p in (base.parent / (base.name + e), base / f"index{e}")]
    if any(p.is_file() and p.name.endswith(SOURCE_EXTS) for p in sources):
        return True
    data = (base.parent / (base.name + ".json"), base.parent / (base.name + ".d.ts"), base / "index.d.ts")
    return not any(p.is_file() for p in data)  # a path that leads nowhere could be anything


def _loads_unread(model, rel) -> bool:
    f = model.ir[rel]
    if any(_hidden_source(model, rel, i.spec, i.resolved) for i in f.imports):
        return True
    recorded = {i.spec for i in f.imports}
    for fn in f.functions:
        for n in nodes(fn.body):
            callee = n.get("callee") or {}
            if n.get("k") != "call" or not (is_name(callee, "require") or is_name(callee, "import")):
                continue
            arg = (n.get("args") or [{}])[0]
            if arg.get("k") != "str":
                if model.first_party_excluded:
                    return True
            elif arg.get("v") not in recorded and _hidden_source(model, rel, arg.get("v", ""), None):
                return True
    return False


# -- the registrations -------------------------------------------------------------------------

def _is_use(model, rel, fn, call) -> bool:
    callee = call.get("callee") or {}
    if callee.get("k") != "member" or prop_of(callee) != "use":
        return False
    found = origins(model, rel, call, fn)
    return bool(found) and all(o.kind == "call" and any(v in _USE for v in _variants(o.key)) for o in found)


def _name(model, rel, fn, expr):
    r = resolve_value(model, rel, expr, fn)
    return r[0].get("v", "") if r is not None and r[0].get("k") == "str" else None


def _instance(model, rel, fn, e) -> dict | None:
    """The `new X(..)` that `e` is, when nothing but this use of it can have touched the object: written
    in place, or a variable initialised with it whose one reference is `e` and which is not exported."""
    if e.get("k") == "new":
        return e
    found = objuse.private(model, rel, e)
    if found is None or len(found[1]) != 1 or found[0].get("k") != "new":
        return None
    return found[0]


def _is_function(model, rel, fn, e) -> bool:
    found = origins(model, rel, e, fn)
    return bool(found) and all(o.kind == "func" for o in found)


def _keeps_default_name(model, rel, fn, expr) -> bool:
    new = _instance(model, rel, fn, expr)
    if new is None:
        return False
    args = new.get("args") or []
    if not args or len(args) == 1 and _is_function(model, rel, fn, args[0]):
        return True
    sets = option_sets(model, rel, args[0], fn)
    if not sets or any(o is None or UNREADABLE in o or "name" in o for o in sets):
        return False
    return not any(p.get("spread") for _, lit in resolve_objects(model, rel, args[0], fn)
                   for p in lit.get("props") or [])


def _register(model, rel, fn, args, reg: Registrations) -> None:
    if not 1 <= len(args) <= 2 or any(a.get("k") == "spread" for a in args):
        reg.bad_all = True
        return
    why, default = _strategy_refusal(model, rel, fn, args[-1])
    if len(args) == 2:
        name = _name(model, rel, fn, args[0])
    else:
        name = default if _keeps_default_name(model, rel, fn, args[0]) else None
    if name is None:
        reg.bad_all = True
    elif why:
        reg.bad[name] = why
    else:
        reg.ok.add(name)


def registrations(model) -> Registrations:
    reg = model.cache.get("jsauth_passport_reg")
    if reg is not None:
        return reg
    reg = model.cache["jsauth_passport_reg"] = Registrations()
    reg.bad_all = hidden_writes(model)
    try:
        for rel, f in model.ir.items():
            if _escapes(model, rel) or _loads_unread(model, rel):
                reg.bad_all = True
            for fn in f.functions:
                for c in iter_calls(fn):
                    if c["k"] == "call" and _is_use(model, rel, fn, c):
                        _register(model, rel, fn, c["args"], reg)
    except BaseException:
        reg.bad_all = True  # collected in part: no name can be trusted
        raise
    return reg
