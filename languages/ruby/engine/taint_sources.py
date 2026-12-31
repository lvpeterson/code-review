"""Where request data comes from, for `taint.py`: `params`, `request`, headers, cookies and `env`."""
from __future__ import annotations

import re
from dataclasses import replace

from languages.ruby.engine.ir import Expr
from languages.ruby.engine.taint import merge, text
from languages.ruby.engine.taint_blocks import Blocks, _bare_call
from languages.ruby.engine.taint_tables import REQUEST_ATTRS, ROUTE_PARAMS, WEAK_REQUEST_ATTRS
from languages.ruby.engine.taint_values import CLEAN, Flow, Origin, Value, weaken

_SOURCES = frozenset({"params", "request", "cookies", "headers", "env"})
_SERVING = frozenset({"rails", "sinatra", "grape", "view"})
_ROUTED = frozenset({"rails", "view"})      # where the router sets `ROUTE_PARAMS`
_INDEX = frozenset({"[]", "fetch", "dig", "require"})
_JARS = frozenset({"signed", "encrypted", "permanent", "signed_or_encrypted"})
_SEALED_JARS = frozenset({"signed", "encrypted", "signed_or_encrypted"})
_HASH_REQUEST_ATTRS = frozenset("params headers query_parameters request_parameters path_parameters GET POST "
                                "cookies cookie_jar".split())
_CLIENT_ENV = re.compile(r"^(HTTP_|QUERY_STRING$|CONTENT_TYPE$|rack\.input$|PATH_INFO$|REQUEST_URI$|REQUEST_PATH$|"
                         r"SCRIPT_NAME$|omniauth\.(origin|params)$)")     # OmniAuth keeps what the visitor sent
_SERVED_PATHS = frozenset({"PATH_INFO", "REQUEST_URI", "REQUEST_PATH", "SCRIPT_NAME"})


def _cookie_jar(e: Expr | None) -> bool:
    """`cookies`, `request.cookie_jar`, possibly through `.permanent` or another jar."""
    while e is not None and e.kind == "call" and e.name in _JARS and e.receiver is not None:
        e = e.receiver
    return _bare_call(e, "cookies") or e is not None and e.kind == "call" and e.name == "cookie_jar" \
        and _bare_call(e.receiver, "request")


def _direct(e: Expr | None) -> bool:
    """`params`, `declared(params)`, `cookies.signed`, `request.headers` as written."""
    if e is None or e.kind != "call":
        return False
    if e.receiver is None:
        return e.name in _SOURCES | {"declared"}
    if e.name in _JARS:
        return _direct(e.receiver)
    return _bare_call(e.receiver, "request") and e.name in _HASH_REQUEST_ATTRS | {"env"}


class Sources(Blocks):
    # -- sources ---------------------------------------------------------------------------------------------------------
    def origin(self, detail: str, line: int, tag: str, weak: bool = False) -> Value:
        o = Origin("source", detail, self.frame.file, line)
        v = Value({o: Flow(weak=weak or self.frame.framework not in _SERVING)}, tag)
        self.mention(v)
        return v

    def overridden(self, name: str) -> bool:
        f = self.frame
        return name in f.helpers or bool(f.cls) and f.project.find_method(f.cls, name, f.singleton) is not None

    def source(self, e: Expr) -> Value | None:
        name, line = e.name, e.line
        if name in _SEALED_JARS and _cookie_jar(e.receiver):
            # sealed with the server's key, so the client cannot choose it freely: never firm, and not safe either
            return replace(weaken(self.expr(e.receiver)), tag="params")
        if e.receiver is None and e.block is None:
            grape = self.frame.framework == "grape"
            if name == "declared" and grape and e.args:
                value = self.origin("declared(params)", line, "params")
            elif name in _SOURCES and not e.args and not e.kwargs:
                if name == "request":
                    value = Value({}, "request")
                else:
                    value = self.origin(name, line, "env" if name == "env" else "params",
                                        weak=name == "headers" and not grape)
            else:
                return None
            if not self.overridden(name):
                return value
            result = self.hooked(e, CLEAN, [], {})
            return merge(result.ret if result is not None else CLEAN, weaken(value))
        return None

    def route_keys(self, receiver: Expr | None, keys: list) -> bool:
        """`params` asked, in Rails code, for nothing but what the router sets."""
        return self.frame.framework in _ROUTED and _bare_call(receiver, "params") and bool(keys) \
            and all(k.kind in ("str", "sym") and k.value in ROUTE_PARAMS for k in keys)

    def indexed(self, e: Expr, recv: Value) -> Value | None:
        """`params[:q]`, `cookies.signed[:id]`, `request.env["HTTP_X"]`: the origin is named by the whole access."""
        if e.name in ("values_at", "slice") and recv.tag == "params" and self.route_keys(e.receiver, e.args):
            return CLEAN
        if not (e.receiver is not None and e.name in _INDEX and e.args and recv.tag in ("params", "env")):
            return None
        key = e.args[0]
        if key.kind not in ("str", "sym") or not isinstance(key.value, str):
            return None
        if recv.tag == "env":
            if key.value == "omniauth.auth":     # what the provider answered: another service's data
                return Value({Origin("external", text(e), self.frame.file, e.line): Flow()})
            if not _CLIENT_ENV.match(key.value):
                return CLEAN
        held = self.nested(e)
        if held is not None:
            return held
        if not _direct(e.receiver) or not recv.flows:
            return None
        if self.route_keys(e.receiver, [key]):      # the default of `fetch` is still the code's own
            rest = [self.expr(a) for a in e.args[1:]] if e.name == "fetch" else []
            if e.block is not None:
                rest.append(self.block_value(e.block, [CLEAN]))
            return merge(*rest)
        detail = f"{text(e.receiver)}[{':' + key.value if key.kind == 'sym' else chr(34) + key.value + chr(34)}]"
        held = self.env.locals.get(detail)          # Task 6 made this key safe
        if held is not None:
            self.mention(held)
            return held
        weak = all(f.weak for f in recv.flows.values()) or key.value in _SERVED_PATHS
        rest = [self.expr(a) for a in e.args[1:]] if e.name == "fetch" else []
        if e.block is not None:
            rest.append(self.block_value(e.block, [CLEAN]))
        return merge(self.origin(detail, e.line, "params", weak), *rest)

    def nested(self, e: Expr) -> Value | None:
        """`params[:o][:q]` / `params.dig(:o, :q)` where the route has said what that key holds."""
        keys, x = [], e
        while x is not None and x.kind == "call" and x.name in ("[]", "dig") and x.receiver is not None:
            if not all(a.kind in ("str", "sym") and isinstance(a.value, str) for a in x.args):
                return None
            keys[:0] = [":" + a.value if a.kind == "sym" else f'"{a.value}"' for a in x.args]
            x = x.receiver
        if len(keys) < 2 or not _direct(x):
            return None
        held = self.env.locals.get(text(x) + "".join(f"[{k}]" for k in keys))
        if held is not None:
            self.mention(held)
        return held

    def request_attr(self, e: Expr) -> Value:
        name = e.name
        if name in _INDEX | {"values_at"}:
            return self.origin("request[]", e.line, "params")
        if name not in REQUEST_ATTRS:
            return CLEAN
        tag = "env" if name == "env" else "params" if name in _HASH_REQUEST_ATTRS else ""
        return self.origin(f"request.{name}", e.line, tag, weak=name in WEAK_REQUEST_ATTRS)
