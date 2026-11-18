"""Non-route entry points: jobs, listeners, resolvers, filters, handlers and runners."""
from __future__ import annotations

from core.models import EntryPoint

from checks.javaengine.config import normalize_key
from checks.javaengine.ir import FileIR, Method, TypeDecl, iter_methods, iter_types

# Annotation kind -> attributes tried in order (first present wins), as in the legacy analyzer.
_ANNOTATION_KEYS = {
    "Scheduled": ("cron", "fixedRate", "fixedDelay", "value"),
    "KafkaListener": ("topics", "topicPattern", "value"),
    "RabbitListener": ("queues", "value"),
    "JmsListener": ("destination", "value"),
    "EventListener": ("value",),
    "MessageMapping": ("value",),
    "QueryMapping": ("name", "value"),
    "MutationMapping": ("name", "value"),
    "SubscriptionMapping": ("name", "value"),
    "SchemaMapping": ("field", "typeName", "value"),
    "ServiceActivator": ("inputChannel", "value"),
    "InboundChannelAdapter": ("value", "channel"),
    "ReadOperation": (),
    "WriteOperation": (),
    "DeleteOperation": (),
    "ManagedOperation": (),
}

# Class-based kinds: (kind, supertype names, handler method names tried in order).
_CLASS_KINDS = (
    ("Filter", {"OncePerRequestFilter", "GenericFilterBean", "Filter", "WebFilter"},
     ("doFilterInternal", "doFilter", "filter")),
    ("HandlerInterceptor", {"HandlerInterceptor", "AsyncHandlerInterceptor"}, ("preHandle",)),
    ("QuartzJob", {"Job", "QuartzJobBean"}, ("execute", "executeInternal")),
    ("WebSocketHandler", {"WebSocketHandler", "TextWebSocketHandler", "BinaryWebSocketHandler",
                          "AbstractWebSocketHandler"},
     ("handleTextMessage", "handleMessage", "handleBinaryMessage")),
    ("CommandLineRunner", {"CommandLineRunner"}, ("run",)),
    ("ApplicationRunner", {"ApplicationRunner"}, ("run",)),
)
_RUNNERS = ("CommandLineRunner", "ApplicationRunner")
_FUNCTIONAL = ("Function", "Consumer", "Supplier")
_STREAM = "spring.cloud.stream.bindings"
_FUNCTION_DEF = "spring.cloud.function.definition"


def find(model) -> list[EntryPoint]:
    cached = model.cache.get("entry_points")
    if cached is None:
        found: list[EntryPoint] = []
        for f in model.files:
            for t in iter_types(f):
                found.extend(_Scan(model, f, t).run())
        found.sort(key=lambda e: (e.file, e.line))
        cached = model.cache["entry_points"] = found
    return cached


def _short(name: str) -> str:
    return name.rsplit(".", 1)[-1]


def _base(text: str | None) -> str:
    if not text:
        return ""
    return _short(text.split("<", 1)[0].replace("[]", "").strip())


def _text(e) -> str:
    """Source-like text of a simple expression, or "" when it has no readable form."""
    if not isinstance(e, dict):
        return ""
    k = e.get("k")
    if k == "lit":
        v = e.get("v")
        if v is None:
            return ""
        return str(v).lower() if isinstance(v, bool) else str(v)
    if k == "name":
        return e.get("id", "")
    if k == "field":
        obj = _text(e.get("obj"))
        return f"{obj}.{e['name']}" if obj else ""
    if k == "array":
        return ",".join(x for x in (_text(i) for i in e.get("items", [])) if x)
    return ""


def _walk(node):
    if isinstance(node, list):
        for x in node:
            yield from _walk(x)
    elif isinstance(node, dict):
        yield node
        for v in node.values():
            if isinstance(v, (dict, list)):
                yield from _walk(v)


def _real(m: Method) -> bool:
    return m.synthetic is None and not m.is_constructor


class _Scan:
    def __init__(self, model, f: FileIR, t: TypeDecl) -> None:
        self.model, self.f, self.t, self.index = model, f, t, model.index

    def run(self) -> list[EntryPoint]:
        out: list[EntryPoint] = []
        for m in iter_methods(self.t):
            if not _real(m):
                continue
            hit = self._annotated(m)
            if hit is not None:
                out.append(self._ep(hit[0], hit[1], m))
            if "Bean" in {a.name for a in m.annotations}:
                out.extend(self._bean(m))
        if self.t.kind not in ("interface", "annotation"):
            names = self._super_names()
            for kind, supers, handlers in _CLASS_KINDS:
                if not (names & supers):
                    continue
                m = next((x for h in handlers for x in self.t.methods if x.name == h and _real(x)), None)
                if m is not None:
                    out.append(self._ep(kind, self._class_detail(kind), m))
        return out

    def _ep(self, kind: str, detail: str, m: Method) -> EntryPoint:
        return EntryPoint(kind=kind, detail=detail, handler_name=m.name, file=self.f.path,
                          line=m.line, source_start_line=m.start_line, source_end_line=m.end_line)

    def _super_names(self) -> set[str]:
        names = {_base(n) for n in list(self.t.extends) + list(self.t.implements)}
        for s in self.index.supertypes(self.t):
            names.add(s.name)
            names |= {_base(n) for n in list(s.extends) + list(s.implements)}
        return names

    # -- annotation kinds -----------------------------------------------------

    def _annotated(self, m: Method):
        for a in m.annotations:
            kinds = {_short(n) for n in self.index.annotation_names(a, self.f)} & set(_ANNOTATION_KEYS)
            if not kinds:
                continue
            kind = a.name if a.name in kinds else sorted(kinds)[0]
            return kind, self._detail(kind, a, m)
        return None

    def _detail(self, kind: str, a, m: Method) -> str:
        for key in _ANNOTATION_KEYS[kind]:
            expr = a.args.get(key)
            if expr is None:
                continue
            vals = self.index.string_values(expr, self.f, self.t, m=m)
            if vals:
                return f"{key}={','.join(vals)}"
            text = _text(expr)
            if vals is None and text:
                return f"{key}={text}"
        if kind == "EventListener" and len(m.params) == 1:
            ptype = _base(m.params[0].type)
            if ptype:
                return f"event={ptype}"
        return ""

    # -- @Bean kinds ------------------------------------------------------------

    def _bean(self, m: Method) -> list[EntryPoint]:
        rt = _base(m.return_type)
        if rt in _RUNNERS:
            return [self._ep(rt, "", m)]
        if rt in _FUNCTIONAL and "<" in (m.return_type or "") and self._bound(m.name):
            return [self._ep("CloudStreamFunction", f"binding={m.name}", m)]
        return []

    def _bound(self, name: str) -> bool:
        cfg = self.model.config_for(self.f.path)
        definition = cfg.get(_FUNCTION_DEF)
        if definition is not None:
            parts = definition.value.replace("|", ";").replace(",", ";").split(";")
            if name in {p.strip() for p in parts}:
                return True
        prefix = f"{_STREAM}.{normalize_key(name + '-in-0')}"
        return any(k == prefix or k.startswith(prefix + ".") or k.startswith(prefix + "[")
                   for k in cfg.keys(_STREAM))

    # -- class details ------------------------------------------------------------

    def _class_detail(self, kind: str) -> str:
        if kind == "Filter":
            ann = next((a for a in self.t.annotations if a.name == "WebFilter"), None)
            if ann is not None:
                for key in ("urlPatterns", "value"):
                    if key in ann.args:
                        vals = self._values(ann.args[key], self.f, self.t)
                        if vals:
                            return f"urlPatterns={','.join(vals)}"
            return ""
        if kind == "HandlerInterceptor":
            vals = self._interceptor_patterns()
            return f"addPathPatterns={','.join(vals)}" if vals else ""
        return ""

    def _values(self, expr, f: FileIR, t: TypeDecl, m: Method | None = None) -> list[str]:
        vals = self.index.string_values(expr, f, t, m=m)
        if vals is not None:
            return vals
        text = _text(expr)
        return [text] if text else []

    def _interceptor_patterns(self) -> list[str]:
        cache = self.model.cache.setdefault("interceptor_registrations", {})
        if "all" not in cache:
            cache["all"] = self._registrations()
        out: list[str] = []
        for target, vals in cache["all"]:
            if target is self.t:
                out.extend(v for v in vals if v not in out)
        return out

    def _registrations(self) -> list[tuple[TypeDecl, list[str]]]:
        regs: list[tuple[TypeDecl, list[str]]] = []
        for f in self.model.files:
            for t in iter_types(f):
                for m in t.methods:
                    if m.name != "addInterceptors" or not _real(m):
                        continue
                    for node in _walk(m.body):
                        if node.get("k") != "call" or node.get("name") != "addPathPatterns":
                            continue
                        target = self._registered(node.get("obj"), f, t, m)
                        if target is None:
                            continue
                        vals: list[str] = []
                        for arg in node.get("args") or []:
                            vals.extend(self._values(arg, f, t, m))
                        regs.append((target, vals))
        return regs

    def _registered(self, chain, f: FileIR, t: TypeDecl, m: Method) -> TypeDecl | None:
        """Interceptor type of the `addInterceptor(...)` at the root of a builder chain."""
        while isinstance(chain, dict) and chain.get("k") == "call":
            if chain.get("name") == "addInterceptor":
                args = chain.get("args") or []
                return self._interceptor_type(args[0], f, t, m) if args else None
            chain = chain.get("obj")
        return None

    def _interceptor_type(self, arg, f: FileIR, t: TypeDecl, m: Method) -> TypeDecl | None:
        if not isinstance(arg, dict):
            return None
        if arg.get("k") == "new":
            return self.index.resolve_type(arg.get("type") or "", f)
        if arg.get("k") == "name":
            ident = arg["id"]
            ty = next((p.type for p in m.params if p.name == ident), None)
            ty = ty or next((fl.type for fl in t.fields if fl.name == ident), None)
            if ty:
                return self.index.resolve_type(_base(ty), f)
        return None
