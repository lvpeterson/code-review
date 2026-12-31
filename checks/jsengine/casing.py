"""Express ignores case when it matches paths, unless the project asks it not to."""
from __future__ import annotations

from checks.jsengine.bindings import origins, resolve_value
from checks.jsengine.exprs import callee_name, literal_bool
from checks.jsengine.ir import iter_calls
from checks.jsengine.options import UNREADABLE, option_sets

_SETTING = "case sensitive routing"


def _turns_it_on(model, rel, fn, c) -> bool:
    args = c.get("args") or []
    name = callee_name(c)
    if not args:
        return False
    setting = args[0]
    if setting.get("k") == "name" and name in ("set", "enable"):
        found = resolve_value(model, rel, setting, fn)
        setting = found[0] if found else setting
    if setting.get("k") == "str" and setting.get("v") == _SETTING:
        if name == "enable":
            return True
        return name == "set" and len(args) > 1 and literal_bool(args[1]) is not False
    callee = c.get("callee") or {}
    if name != "Router" and not any(o.key == "npm:express#Router" for o in origins(model, rel, callee, fn)):
        return False
    for opts in option_sets(model, rel, args[0], fn):
        if opts is None or UNREADABLE in opts:
            return True
        if "caseSensitive" in opts and literal_bool(opts["caseSensitive"]) is not False:
            return True
    return False


def case_sensitive(model) -> bool:
    """Does any file turn case-sensitive routing on, or may one?"""
    if "jsauth_casing" not in model.cache:
        model.cache["jsauth_casing"] = any(
            _turns_it_on(model, rel, fn, c)
            for rel, f in model.ir.items() for fn in f.functions for c in iter_calls(fn))
    return model.cache["jsauth_casing"]
