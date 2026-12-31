"""Is a signing key or secret (a verifier argument, or an option of a table middleware) one the
engine can accept?

* "ok"   a non-empty literal in the code,
* "env"  anything else that is not a function: accepted only with the env switch on (assumptions.py).
         A read of the ConfigService of @nestjs/config is the environment variable of that name,
* "bad"  empty, a function (a key resolver chooses the key itself, so it is never accepted), or
         read from an object that is changed after it is created.
"""
from __future__ import annotations

from checks.jsengine import assumptions, objuse
from checks.jsengine.bindings import origins, resolve_objects, resolve_value
from checks.jsengine.exprs import chain, hidden_writes, is_name, is_null, is_undefined, literal_bool, prop_of

# calls that build key material from their argument, not functions that look a key up
_KEY_MAKERS = {"encode", "from", "createSecretKey", "createPublicKey", "String"}


def literal_key(model, rel, fn, a, depth=0) -> bool:
    """A non-empty string literal, a name with that single definition, or
    `new TextEncoder().encode(..)` / `Buffer.from(..)` of one."""
    if not isinstance(a, dict) or depth > 4:
        return False
    k = a.get("k")
    if k == "str":
        return a.get("v", "") != ""
    if k == "name":
        r = resolve_value(model, rel, a, fn)
        return r is not None and r[0] is not a and literal_key(model, r[1], r[2], r[0], depth + 1)
    if k == "call":
        callee, args = a.get("callee") or {}, a.get("args") or []
        if callee.get("k") != "member" or len(args) != 1:
            return False
        obj = callee.get("obj") or {}
        encode = (callee.get("prop") == "encode" and obj.get("k") == "new"
                  and is_name(obj.get("callee"), "TextEncoder"))
        buffer = callee.get("prop") == "from" and is_name(obj, "Buffer")
        return (encode or buffer) and literal_key(model, rel, fn, args[0], depth + 1)
    return False


def _function_valued(model, rel, fn, a) -> bool:
    r = resolve_value(model, rel, a, fn)
    e, f2, fn2 = r if r is not None else (a, rel, fn)
    k = e.get("k")
    if k == "func":
        return True
    if k in ("call", "new"):
        callee = e.get("callee") or {}
        maker = callee.get("id") if callee.get("k") == "name" else prop_of(callee)
        return maker not in _KEY_MAKERS
    return any(o.kind in ("func", "class", "npm", "call", "method") for o in origins(model, f2, e, fn2))


def _from_changed_object(model, rel, fn, a) -> bool:
    if a.get("k") != "member":
        return False
    base, _ = chain(a)
    if is_name(base) and base.get("id") != "process" and hidden_writes(model):
        return True
    return is_name(base) and any(o.holder is not None and objuse.changed(model, o.holder)
                                 for o, _ in resolve_objects(model, rel, base, fn))


def config_read(model, rel, fn, e) -> dict | None:
    """`process.env.X` (or `process.env.X || <default>`) when `e` reads `X` from the ConfigService of
    @nestjs/config."""
    from checks.jsengine import auth_nestjs  # it imports this module

    return auth_nestjs.config_read(model, rel, fn, e)


def classify(model, rel, fn, a) -> str:
    if not isinstance(a, dict) or is_null(a) or is_undefined(a) or literal_bool(a) is False:
        return "bad"
    if a.get("k") == "str" and a.get("v") == "":
        return "bad"
    if literal_key(model, rel, fn, a):
        return "ok"
    r = resolve_value(model, rel, a, fn)
    if r is not None:
        read = config_read(model, r[1], r[2], r[0])
        if read is not None:
            return classify(model, r[1], r[2], read)
    if _function_valued(model, rel, fn, a) or _from_changed_object(model, rel, fn, a):
        return "bad"
    return "env"


def accepted(model, rel, fn, a) -> tuple[bool, str | None]:
    """(is the key accepted, the reason when only a switch being off refuses it)."""
    got = classify(model, rel, fn, a)
    if got == "env":
        on = assumptions.env_secrets_assumed()
        return on, None if on else assumptions.ENV_REASON
    return got == "ok", None
