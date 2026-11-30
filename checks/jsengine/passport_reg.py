"""Which passport strategy names does the project register, and with what?

`passport.authenticate('<name>')` is only as strong as the strategy registered under that name.
A name is trusted when it is one of the well-known fail-closed names (auth_tables) that the project
does not re-register with something else, or when the project registers it with a class from an
npm package named `passport-*` (other than passport-anonymous and passport-custom, whose
strategies let requests pass). The scan runs once per model over the non-test files.

* `allowed`  names registered as `passport.use('<name>', new X(...))` with X from such a package.
* `bad`      names registered with anything else: a first-party class, another package, a value
             that cannot be followed.
* `bad_all`  a registration whose name cannot be read, or an unnamed one (`passport.use(new X())`,
             where the class decides the name) with an X that is not such a package: it may have
             taken any name.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from checks.jsengine.auth_tables import PASS_THROUGH_STRATEGY_PKGS, _variants
from checks.jsengine.bindings import origins, resolve_value
from checks.jsengine.exprs import is_test_file, prop_of
from checks.jsengine.ir import iter_calls

_USE = {"npm:passport#use", "npm:koa-passport#use"}


@dataclass
class Registrations:
    allowed: set = field(default_factory=set)
    bad: set = field(default_factory=set)
    bad_all: bool = False


def _passport_package(key: str) -> bool:
    """Is `npm:<spec>#<export>` from a package named passport-* that fails closed?"""
    spec = key[4:].rpartition("#")[0]
    name = spec.split("/")[0]
    return name.startswith("passport-") and name not in PASS_THROUGH_STRATEGY_PKGS


def _strategy_ok(model, rel, fn, expr) -> bool:
    found = origins(model, rel, expr, fn)
    return bool(found) and all(o.kind == "new" and o.key.startswith("npm:") and _passport_package(o.key)
                               for o in found)


def _is_use(model, rel, fn, call) -> bool:
    callee = call.get("callee") or {}
    if callee.get("k") != "member" or prop_of(callee) != "use" or not 1 <= len(call.get("args") or []) <= 2:
        return False
    found = origins(model, rel, call, fn)
    return bool(found) and all(o.kind == "call" and any(v in _USE for v in _variants(o.key)) for o in found)


def _name(model, rel, fn, expr):
    r = resolve_value(model, rel, expr, fn)
    return r[0].get("v", "") if r is not None and r[0].get("k") == "str" else None


def registrations(model) -> Registrations:
    reg = model.cache.get("jsauth_passport_reg")
    if reg is not None:
        return reg
    reg = model.cache["jsauth_passport_reg"] = Registrations()
    for rel, f in model.ir.items():
        if is_test_file(rel):
            continue
        for fn in f.functions:
            for c in iter_calls(fn):
                if c["k"] != "call" or not _is_use(model, rel, fn, c):
                    continue
                args = c["args"]
                good = _strategy_ok(model, rel, fn, args[-1])
                name = _name(model, rel, fn, args[0]) if len(args) == 2 else None
                if len(args) == 2 and name is not None:
                    (reg.allowed if good else reg.bad).add(name)
                elif not good:
                    reg.bad_all = True
    return reg
