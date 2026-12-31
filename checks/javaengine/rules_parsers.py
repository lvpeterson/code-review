"""XML parsers, deserializers, templates, Bean Validation wiring and CDN tags: JAVA-XXE-001,
JAVA-DESER-001, JAVA-XSS-002, JAVA-VALID-001 and JAVA-INT-001.

Whether input reaches a parser, a deserializer or a model attribute comes from the taint solver that
`rules_taint` runs once."""
from __future__ import annotations

import re
from pathlib import Path

from checks.javaengine import rules_taint, sites, taint_sources
from checks.javaengine.findings import java_finding
from checks.javaengine.ir import iter_types

_MAX_TEMPLATE = 500_000


def check(model, routes: list) -> list:
    seeds, result = rules_taint.solved(model, routes)
    # (file, line, class of the sink) -> the flow to it was followed all the way
    tainted: dict[tuple[str, int, str], bool] = {}
    for hit in result.hits:
        if hit.sink.cls in ("xml", "deser") or hit.sink.detail == "model":
            key = (hit.file, hit.line, "model" if hit.sink.detail == "model" else hit.sink.cls)
            tainted[key] = tainted.get(key, False) or rules_taint.certain(hit, result.cut_methods)
    out = _xxe(model, tainted) + _deser(model, tainted)
    templates = _templates(model)
    out += _xss(model, templates, tainted)
    out += _sri(templates)
    out += _validation(model, routes)
    return out


def _finding(rule, severity, title, text, file, line, sure: bool, route=None):
    return java_finding(rule, severity, title, text, file, line, route=route,
                        confidence=None if sure else "REVIEW")


# -- helpers over method bodies --------------------------------------------

def _is_name(e, name: str) -> bool:
    if not isinstance(e, dict):
        return False
    if e.get("k") == "name":
        return e.get("id") == name
    return e.get("k") == "field" and e.get("name") == name and (e.get("obj") or {}).get("k") == "this"


def _root(e):
    """Where a call chain starts."""
    while isinstance(e, dict) and e.get("k") in ("call", "cast"):
        e = e.get("obj") if e.get("k") == "call" else e.get("e")
    return e


def _starts_at(e, node) -> bool:
    """`node` is somewhere on the receiver chain of the expression `e`."""
    while isinstance(e, dict):
        if e is node:
            return True
        e = e.get("obj") if e.get("k") == "call" else e.get("e") if e.get("k") == "cast" else None
    return False


def _unwrap(e):
    while isinstance(e, dict) and e.get("k") == "cast":
        e = e.get("e")
    return e


def _holder(body, node) -> tuple[str | None, bool]:
    """(variable the expression `node` is stored in, it is a field)."""
    if body.m.name.startswith("<field "):
        return body.m.name[7:-1], True
    for n in sites.walk(body.m.body):
        if n.get("k") == "local" and _unwrap(n.get("init")) is node:
            return n.get("name"), False
        if n.get("k") == "assign" and _unwrap(n.get("value")) is node:
            target = n.get("target") or {}
            name = target.get("id") if target.get("k") == "name" else target.get("name")
            local = any(x.get("k") == "local" and x.get("name") == name for x in sites.walk(body.m.body))
            return name, not local and name not in {p.name for p in body.m.params}
    return None, False


def _scope(model, body, is_field: bool) -> list:
    """The method bodies where a variable is visible."""
    if not is_field:
        return [body]
    return [b for b in sites.bodies(model) if b.t is body.t]


def _classpath(e, scope) -> bool:
    """A resource the application ships."""
    seen: set[str] = set()
    stack = [e]
    while stack:
        n = stack.pop()
        if isinstance(n, dict):
            if n.get("k") == "call" and n.get("name") in ("getResourceAsStream", "getResource"):
                return True
            if n.get("k") == "new" and (n.get("type") or "").endswith("ClassPathResource"):
                return True
            if n.get("k") == "name" and n.get("id") not in seen:
                seen.add(n.get("id"))
                stack += [x.get("init") for b in scope for x in sites.walk(b.m.body)
                          if x.get("k") == "local" and x.get("name") == n.get("id") and x.get("init")]
            stack += [v for v in n.values() if isinstance(v, (dict, list))]
        elif isinstance(n, list):
            stack += n
    return False


def _version(model, file: str, artifact: str) -> tuple[int, ...] | None:
    for _, name, version in model.module_of(file).effective_dependencies:
        if name == artifact and version:
            numbers = re.findall(r"\d+", version)[:3]
            if numbers and version[0].isdigit():
                return tuple(int(x) for x in numbers)
    return None


# -- XXE -------------------------------------------------------------------

_JAXP = "javax.xml."
_FACTORIES = {
    "javax.xml.parsers.DocumentBuilderFactory": "dom", "javax.xml.parsers.SAXParserFactory": "sax",
    "org.xml.sax.helpers.XMLReaderFactory": "sax", "javax.xml.stream.XMLInputFactory": "stax",
    "javax.xml.transform.TransformerFactory": "transform", "javax.xml.transform.sax.SAXTransformerFactory": "transform",
    "javax.xml.validation.SchemaFactory": "schema", "org.dom4j.io.SAXReader": "reader",
    "org.jdom2.input.SAXBuilder": "reader", "org.jdom.input.SAXBuilder": "reader"}
_PARSES = frozenset({"parse", "read", "build", "createXMLStreamReader", "createXMLEventReader", "newTransformer",
                     "newTemplates", "transform", "newSchema", "validate", "unmarshal"})
_PRODUCTS = frozenset({"newDocumentBuilder", "newSAXParser", "getXMLReader", "newTransformer", "newSchema",
                       "newValidator", "newTemplates"})
_SETTERS = frozenset({"setFeature", "setProperty", "setAttribute", "setExpandEntityReferences",
                      "setEntityResolver", "setXMLResolver", "setExpandEntities", "setResourceResolver",
                      "setURIResolver"})


def _setting(model, body, node) -> tuple[str, object]:
    """("disallow-doctype-decl", True) for a setter call; the name is "" when it cannot be read."""
    args = node.get("args") or []
    if len(args) != 2:
        return "", None
    key, value = args
    if key.get("k") == "field" or key.get("k") == "name" and key.get("id", "").isupper():
        text = key.get("name") or key.get("id") or ""
    else:
        found = sites.strings(body, key, model)
        text = found[0] if found and len(found) == 1 else ""
    if value.get("k") == "field" and value.get("name") in ("TRUE", "FALSE"):
        read: object = value["name"] == "TRUE"
    else:
        read = sites.literal(value)
    return text.rsplit("/", 1)[-1], read


def _hardened(kind: str, settings: set) -> bool:
    on = {k for k, v in settings if v is True}
    off = {k for k, v in settings if v is False or v == "false"}
    empty = {k for k, v in settings if v == ""}
    dtd = {"ACCESS_EXTERNAL_DTD", "accessExternalDTD"}
    if kind == "stax":
        return bool(off & {"SUPPORT_DTD", "javax.xml.stream.supportDTD", "IS_SUPPORTING_EXTERNAL_ENTITIES",
                           "javax.xml.stream.isSupportingExternalEntities"})
    if kind in ("transform", "schema"):
        return bool(empty & dtd or on & {"FEATURE_SECURE_PROCESSING", "secure-processing", "disallow-doctype-decl"})
    return bool("disallow-doctype-decl" in on or empty & dtd
                or {"external-general-entities", "external-parameter-entities"} <= off)


class _Use:
    """What happens to one factory."""

    def __init__(self) -> None:
        self.settings: set = set()
        self.unknown = ""               # why hardening could not be read
        self.parses: list = []          # (body, call node)
        self.escapes = False


def _collect(model, scope: list, name: str, use: _Use, depth: int) -> None:
    names = {name}
    for body in scope:          # builders and parsers made from the factory, and builders of builders
        for n in sites.walk(body.m.body):
            made = _unwrap(n.get("init") if n.get("k") == "local" else n.get("value") if n.get("k") == "assign" else None)
            if isinstance(made, dict) and made.get("k") == "call" and made.get("name") in _PRODUCTS \
                    and any(_is_name(_root(made), x) for x in names):
                target = n.get("target") or {}
                names.add(n.get("name") or target.get("id") or target.get("name"))
    for body in scope:
        for n in sites.walk(body.m.body):
            k = n.get("k")
            if k == "return" and _unwrap(n.get("e")) is not None and any(_is_name(_unwrap(n["e"]), x) for x in names):
                use.escapes = True
            if k not in ("call", "new"):
                continue
            mine = k == "call" and any(_is_name(_root(n.get("obj")), x) for x in names)
            if mine and n.get("name") in _SETTERS:
                if n["name"] == "setExpandEntityReferences" or n["name"] == "setExpandEntities":
                    continue        # does not stop entities from being read
                if n["name"] in ("setEntityResolver", "setXMLResolver", "setResourceResolver", "setURIResolver"):
                    use.unknown = f"a custom resolver is set ({n['name']}); check that it refuses external entities"
                    continue
                key, value = _setting(model, body, n)
                if not key:
                    use.unknown = "a parser setting with a name that could not be read is applied"
                use.settings.add((key, value))
            elif mine and n.get("name") in _PARSES:
                use.parses.append((body, n))
            for i, a in enumerate(n.get("args") or []):
                if not any(_is_name(a, x) for x in names):
                    continue
                if mine or n.get("name") in ("StAXSource",):
                    continue
                targets = model.index.resolve_call(body.f, body.t, body.m, n) if k == "call" else []
                helpers = [(owner, m) for owner, m in targets if m.body is not None and i < len(m.params)]
                if helpers and depth < 3:
                    for owner, m in helpers:
                        inner = [b for b in sites.bodies(model) if b.m is m]
                        _collect(model, inner, m.params[i].name, use, depth + 1)
                elif k == "new" or n.get("name") in _PARSES:
                    use.parses.append((body, n))
                else:
                    use.unknown = f"it is handed to {n.get('name')}(...), which could not be read"


def _parsed(scope, kind: str, parses: list, tainted: dict) -> list:
    """The parse calls that read XML the application does not ship."""
    out = []
    for body, node in parses:
        name, args = node.get("name"), node.get("args") or []
        if not args:
            continue        # `newTransformer()` copies a tree, it reads no XML
        if kind == "transform" and name == "transform":
            source = args[0]
            if source.get("k") == "name":
                source = next((x.get("init") for x in sites.walk(body.m.body)
                               if x.get("name") == source.get("id") and x.get("init")), source)
            if (source.get("type") or "").endswith("DOMSource"):
                continue
        if _classpath(args[0], scope) and (body.f.path, node.get("line", 0), "xml") not in tainted:
            continue
        out.append((body, node))
    return out


def _xxe(model, tainted: dict) -> list:
    found = [s for s in sites.sites(model, "newInstance", "newDefaultInstance", "newNSInstance",
                                    "newDefaultNSInstance", "newFactory", "newDefaultFactory", "createXMLReader")
             if s.on(*_FACTORIES)]
    found += [s for s in sites.news(model, "SAXReader", "SAXBuilder") if s.on(*_FACTORIES)]
    out = []
    for site in found:
        kind = next(v for q, v in _FACTORIES.items() if site.on(q))
        label = sites.simple(site.owner)
        name, is_field = _holder(site.body, site.node)
        use = _Use()
        if name is None:
            calls = [c for c in site.body.calls if _starts_at(c.node.get("obj"), site.node)]
            if not calls:
                use.escapes = True
            else:       # `newInstance().newDocumentBuilder().parse(x)`: nothing can be set on the way
                use.parses = [(site.body, c.node) for c in calls if c.name in _PARSES]
                holder = next((_holder(site.body, c.node)[0] for c in calls if c.name in _PRODUCTS
                               and _holder(site.body, c.node)[0]), None)
                if holder:
                    _collect(model, [site.body], holder, use, 0)
            scope = [site.body]
        else:
            scope = _scope(model, site.body, is_field)
            _collect(model, scope, name, use, 0)
        if _hardened(kind, use.settings):
            continue
        parses = _parsed(scope, kind, use.parses, tainted)
        if not parses:
            if use.parses or not (use.escapes or is_field or use.unknown):
                continue
        sure = bool(parses) and not use.unknown and not use.settings
        lines = {(b.f.path, n.get("line", 0), "xml") for b, n in parses}
        lines.add((site.file, site.line, "xml"))
        text = f"{label} is created without settings that stop external entities and DOCTYPE declarations."
        if parses:
            b, n = parses[0]
            text += f" It reads XML at {b.f.path}:{n.get('line', 0)}."
        if use.unknown:
            text += f" Review: {use.unknown}."
        elif use.settings:
            text += " Review: the settings applied here do not by themselves stop external entities."
        elif not parses:
            text += " Review: the factory is used elsewhere; check what is set on it there and what it reads."
        severity = "high" if lines & set(tainted) else "medium"
        if severity == "high":
            text += " Request input reaches this parser."
        out.append(_finding("JAVA-XXE-001", severity, f"XML external entities allowed by {label}", text,
                            site.file, site.line, sure))
    return out


# -- deserialization ---------------------------------------------------------

_SERIALIZATION = ("org.apache.commons.lang3.SerializationUtils", "org.apache.commons.lang.SerializationUtils",
                  "org.springframework.util.SerializationUtils")
_EXPORTERS = ("HttpInvokerServiceExporter", "SimpleHttpInvokerServiceExporter", "RmiServiceExporter",
              "HessianServiceExporter", "BurlapServiceExporter")
_GADGETS = ("Deserializing data an attacker controls can run code through classes on the classpath.")


def _calls_on(scope, site, name: str | None, wanted: tuple) -> list:
    """Calls of `wanted` on the object `site` creates."""
    out = [(c.body, c.node) for b in scope for c in b.calls
           if c.node["k"] == "call" and c.name in wanted
           and (_starts_at(c.node.get("obj"), site.node) or name and _is_name(_root(c.node.get("obj")), name))]
    return out


def _returned(body, site, name) -> bool:
    return any(n.get("k") == "return" and (_unwrap(n.get("e")) is site.node or name and _is_name(_unwrap(n.get("e")), name))
               for n in sites.walk(body.m.body))


def _deser(model, tainted: dict) -> list:
    out: list = []

    def add(what: str, body, node, sure: bool, review: str, severity: str = "") -> None:
        line = node.get("line", 0)
        text = f"{what} reads serialized data. {_GADGETS}"
        if sure:
            text += " Request input reaches it."
        else:
            text += f" Review: {review}."
        out.append(_finding("JAVA-DESER-001", severity or ("high" if sure else "medium"),
                            f"Unsafe deserialization with {what}", text, body.f.path, line, sure))

    def reached(body, node) -> bool:
        return tainted.get((body.f.path, node.get("line", 0), "deser"), False)

    def created(*names):
        for site in sites.news(model, *names):
            name, is_field = _holder(site.body, site.node)
            yield site, name, _scope(model, site.body, is_field)

    filtered = bool(sites.sites(model, "setSerialFilter", "setSerialFilterFactory"))

    # Java serialization, XMLDecoder, Hessian
    for site, name, scope in created("ObjectInputStream", "XMLDecoder", "HessianInput", "Hessian2Input",
                                     "BurlapInput"):
        if not site.on("java.io.ObjectInputStream", "java.beans.XMLDecoder", "com.caucho.hessian.io.HessianInput",
                       "com.caucho.hessian.io.Hessian2Input", "com.caucho.burlap.io.BurlapInput"):
            continue
        if site.args and _classpath(site.args[0], scope):
            continue
        reads = _calls_on(scope, site, name, ("readObject", "readUnshared"))
        own = bool(_calls_on(scope, site, name, ("setObjectInputFilter",)))
        review = "check where the stream comes from: a file or a queue others can write to is as dangerous"
        if own or filtered:
            review = "a serialization filter is set; check that it allows only the expected classes"
        for body, node in reads:
            add(site.name, body, node, reached(body, node) and not (own or filtered), review)
        if not reads and _returned(site.body, site, name):
            add(site.name, site.body, site.node, False, "the stream is handed out; check who reads objects from it")
    for site in sites.sites(model, "deserialize"):
        if site.on(*_SERIALIZATION) and not (site.args and _classpath(site.args[0], [site.body])):
            add("SerializationUtils.deserialize", site.body, site.node, reached(site.body, site.node),
                "check where the bytes come from")
    for site in sites.news(model, *_EXPORTERS):
        add(site.name, site.body, site.node, False,
            "this exporter deserializes request bodies; check who can reach it", "high")

    # SnakeYAML
    for site, name, scope in created("Yaml"):
        if not site.on("org.yaml.snakeyaml.Yaml"):
            continue
        safe = any((n.get("type") or "").endswith("SafeConstructor") for n in sites.walk(site.args))
        inspector = any(c.name == "setTagInspector" for b in sites.bodies(model) if b.t is site.body.t for c in b.calls)
        if safe:
            continue
        version = _version(model, site.file, "snakeyaml")
        if version is not None and version[0] >= 2 and not inspector:
            continue
        loads = [x for x in _calls_on(scope, site, name, ("load", "loadAs", "loadAll"))
                 if x[1].get("args") and not _classpath(x[1]["args"][0], scope)]
        for body, node in loads:
            old = version is not None and version[0] < 2
            review = ("a tag inspector is set; check which classes it lets the YAML name" if inspector
                      else "check where the YAML comes from" if old
                      else "the SnakeYAML version could not be read from the build; before 2.0 this constructor "
                           "creates any class the YAML names")
            add("SnakeYAML", body, node, reached(body, node) and old, review)
        if not loads and _returned(site.body, site, name) and (version is None or version[0] < 2):
            add("SnakeYAML", site.body, site.node, False, "the parser is handed out; check what it loads")

    # XStream
    for site, name, scope in created("XStream"):
        if not site.on("com.thoughtworks.xstream.XStream"):
            continue
        rules = [c for b in scope for c in b.calls if c.name in (
            "addPermission", "allowTypes", "allowTypesByWildcard", "allowTypesByRegExp", "allowTypeHierarchy",
            "setupDefaultSecurity")]
        words = {str(n.get("v") or n.get("name") or n.get("id")) for c in rules for n in sites.walk(c.node)}
        anything = bool(words & {"**", "ANY", ".*"})
        if rules and not anything:
            continue
        version = _version(model, site.file, "xstream")
        if not anything and version is not None and version >= (1, 4, 18):
            continue
        for body, node in _calls_on(scope, site, name, ("fromXML", "unmarshal")):
            if node.get("args") and _classpath(node["args"][0], scope):
                continue
            open_to_all = anything or version is not None
            add("XStream", body, node, reached(body, node) and open_to_all,
                "check where the XML comes from" if open_to_all else
                "no allow list is set and the XStream version could not be read; before 1.4.18 any class is allowed")

    # Kryo
    for site, name, scope in created("Kryo"):
        if not site.on("com.esotericsoftware.kryo.Kryo"):
            continue
        settings = [sites.literal((c[1].get("args") or [None])[0])
                    for c in _calls_on(scope, site, name, ("setRegistrationRequired",))]
        if True in settings and False not in settings:
            continue
        version = _version(model, site.file, "kryo")
        if not settings and version is not None and version[0] >= 5:
            continue
        for body, node in _calls_on(scope, site, name, ("readClassAndObject",)):
            add("Kryo", body, node, reached(body, node) and False in settings,
                "check that only registered classes can be read and where the bytes come from")

    # Jackson
    for site in sites.sites(model, "activateDefaultTyping", "enableDefaultTyping",
                            "activateDefaultTypingAsProperty"):
        mapper = site.on("com.fasterxml.jackson.databind.ObjectMapper",
                         "com.fasterxml.jackson.databind.json.JsonMapper")
        words = {str(n.get("name") or n.get("id") or "") for n in sites.walk(site.args)}
        everything = site.name == "enableDefaultTyping" or "LaissezFaireSubTypeValidator" in words
        line = site.line
        sure = mapper and everything
        text = ("Default typing lets the JSON itself name the class to create. If untrusted JSON is read with "
                "this mapper, classes on the classpath can be chained into code execution.")
        if not sure:
            text += (" Review: check that the type validator allows only known classes." if not everything
                     else " Review: the receiver could not be proven to be a Jackson mapper.")
        out.append(_finding("JAVA-DESER-001", "high" if sure else "medium", "Jackson default typing enabled",
                            text, site.file, line, sure))
    for f in model.files:
        for t in iter_types(f):
            for annotations in [t.annotations, *[x.annotations for x in t.fields]]:
                info = sites.annotation(annotations, "JsonTypeInfo")
                use = (info.args.get("use") or {}) if info else {}
                value = use.get("name") or (use.get("id") or "").rsplit(".", 1)[-1]
                if value in ("CLASS", "MINIMAL_CLASS"):
                    out.append(_finding(
                        "JAVA-DESER-001", "medium", f"@JsonTypeInfo takes the class name from the JSON ({value})",
                        "The JSON names the class to create. Review: check that the allowed subtypes are limited "
                        "and whether this type is read from untrusted input.", f.path, info.line, False))
    return out


# -- templates ---------------------------------------------------------------

_TEMPLATE_EXT = (".html", ".htm", ".xhtml", ".jsp", ".jspf", ".ftl", ".ftlh", ".vm")
_SKIPPED_DIRS = ("node_modules/", "src/test/", "target/", "build/", "bower_components/")


def _templates(model) -> list[tuple[str, str]]:
    """(path, text) of the template and page files."""
    out = []
    for rel in model.all_files:
        rel = rel.replace("\\", "/")
        if not rel.endswith(_TEMPLATE_EXT) or any(x in "/" + rel for x in ("/" + d for d in _SKIPPED_DIRS)):
            continue
        path = Path(model.root) / rel
        try:
            if path.stat().st_size > _MAX_TEMPLATE:
                model.notes.append(f"{rel} is too large to read as a template; it was not checked")
                continue
            out.append((rel, path.read_text(encoding="utf-8", errors="replace")))
        except OSError:
            model.notes.append(f"{rel} could not be read; it was not checked as a template")
    return out


_THYMELEAF = re.compile(r"""th:utext\s*=\s*(?:"([^"]*)"|'([^']*)')|\[\(([^\n]*?)\)\]""")
_JSP = re.compile(r"""<%=([^\n]*?)%>|<c:out\b[^<>]*?escapeXml\s*=\s*["']false["'][^<>]*>|\$\{([^}\n]*)\}""")
_FTL = re.compile(r"\$\{([^}\n]*?\?no_esc[^}\n]*)\}|<#noautoesc>")
_VELOCITY = re.compile(r"\$!?\{?([A-Za-z_]\w*)")
_FIXED = re.compile(r"^\s*(?:#\{|'[^']*'\s*$|_csrf\b|\$\{\s*_csrf\b|pageContext\.request\.contextPath|"
                    r"request\.getContextPath\(\)|fn:escapeXml\(|fn:length\()")
_ROOT_NAME = re.compile(r"\$\{\s*([A-Za-z_]\w*)")
_PUTS = frozenset({"addAttribute", "addObject", "setAttribute", "put"})
_HOLDERS = ("Model", "ModelMap", "ModelAndView", "HttpServletRequest", "ServletRequest", "HttpSession", "Map")


def _attributes(model) -> dict[str, dict[str, list]]:
    """view name -> attribute name -> [(body, value expression, line)] put by handlers that render it."""
    out: dict[str, dict[str, list]] = {}
    by_class: dict[int, list] = {}
    for body in sites.bodies(model):
        by_class.setdefault(id(body.t), []).append(body)
    for bodies in by_class.values():
        shared: dict[str, list] = {}        # what `@ModelAttribute` methods add to every view of the class
        own: list = []
        for body in bodies:
            puts: dict[str, list] = {}
            views: set[str] = set()
            for c in body.calls:
                if c.node["k"] == "call" and c.name in _PUTS and len(c.args) == 2 \
                        and sites.simple(c.owner) in _HOLDERS:
                    for key in sites.strings(body, c.args[0], model) or ():
                        puts.setdefault(key, []).append((body, c.args[1], c.line))
                elif c.name == "setViewName" or c.node["k"] == "new" and c.name == "ModelAndView":
                    views.update((sites.strings(body, c.args[0], model) or []) if c.args else [])
            for n in sites.walk(body.m.body):
                if n.get("k") == "return" and n.get("e") is not None:
                    views.update(sites.strings(body, n["e"], model) or ())
            if sites.annotation(body.m.annotations, "ModelAttribute"):
                for key, rows in puts.items():
                    shared.setdefault(key, []).extend(rows)
            else:
                own.append((views, puts))
        for views, puts in own:
            for view in views:
                found = out.setdefault(view.partition("::")[0].strip().lstrip("/"), {})
                for key, rows in [*puts.items(), *shared.items()]:
                    found.setdefault(key, []).extend(rows)
    return out


def _linked(model, attrs: dict, path: str) -> dict[str, list]:
    stem = path.rsplit(".", 1)[0]
    out: dict[str, list] = {}
    for view, found in attrs.items():
        if view and (stem == view or stem.endswith("/" + view)):
            for key, rows in found.items():
                out.setdefault(key, []).extend(rows)
    return out


def _verdict(model, rows: list, tainted: dict) -> str:
    """"certain" (request input is put under this name), "fixed" (only constants), else "review"."""
    if not rows:
        return "review"
    if any(tainted.get((body.f.path, line, "model")) for body, _, line in rows):
        return "certain"
    if all(sites.strings(body, value, model) is not None for body, value, _ in rows):
        return "fixed"
    return "review"


def _xss(model, templates: list, tainted: dict) -> list:
    attrs = _attributes(model)
    out = []
    for path, text in templates:
        linked = _linked(model, attrs, path)
        if path.endswith((".jsp", ".jspf")):
            pattern, engine = _JSP, "JSP"
        elif path.endswith((".ftl", ".ftlh")):
            pattern, engine = _FTL, "FreeMarker"
        elif path.endswith(".vm"):
            # Velocity also generates code and mail: only a view that a handler renders counts.
            if not linked:
                continue
            pattern, engine = _VELOCITY, "Velocity"
        else:
            pattern, engine = _THYMELEAF, "Thymeleaf"
        review: list[tuple[int, str]] = []
        for number, line in enumerate(text.split("\n"), 1):
            if len(line) > 2000:
                continue
            for m in pattern.finditer(line):
                expr = next((g for g in m.groups() if g is not None), m.group(0)).strip()
                if _FIXED.match(expr) or engine == "JSP" and m.group(0).startswith("${") \
                        and "<c:out" in line[max(0, m.start() - 80):m.start()] and 'escapeXml="false"' not in line:
                    continue
                if engine == "Velocity" and (expr.startswith(("esc", "foreach")) or "$esc." in line):
                    continue
                if engine == "JSP" and re.search(r"request\.getParameter|\bparam\.|\bparam\[|\bheader\.", expr):
                    verdict = "certain"
                else:
                    name = _ROOT_NAME.search(m.group(0) if engine == "JSP" else expr)
                    root = name.group(1) if name else expr if engine == "Velocity" else \
                        re.split(r"\W", expr)[0]
                    verdict = _verdict(model, linked.get(root, []), tainted)
                if verdict == "certain":
                    out.append(_finding(
                        "JAVA-XSS-002", "high", f"Unescaped {engine} output of request input",
                        f"`{m.group(0)[:80]}` writes a value without HTML escaping, and the value comes from the "
                        "request.", path, number, True))
                elif verdict == "review":
                    review.append((number, m.group(0)[:60]))
        if review:
            shown = "; ".join(f"line {n}: {t}" for n, t in review[:8]) + (" and more" if len(review) > 8 else "")
            out.append(_finding(
                "JAVA-XSS-002", "medium", f"Unescaped {engine} output",
                f"This template writes values without HTML escaping ({shown}). Review: check where each value "
                "comes from; stored or request data there is cross-site scripting.", path, review[0][0], False))
    return out


# -- CDN tags without SRI ----------------------------------------------------

_TAG = re.compile(r"<(script|link)\b[^<>]*>", re.I)
_ADDRESS = re.compile(r"""(?<![\w-])(?:th:)?(?:src|href)\s*=\s*["'](?:@\{)?((?:https?:)?//[^"'\s}]+)""", re.I)
# Served differently to each browser or time: a hash cannot be pinned.
_DYNAMIC = re.compile(r"(?i)^(?:https?:)?//(?:fonts\.googleapis|fonts\.gstatic|www\.google|maps\.google|"
                      r"apis\.google|accounts\.google|www\.googletagmanager|js\.stripe|www\.paypal|localhost|127\.)")


def _sri(templates: list) -> list:
    out = []
    for path, text in templates:
        found: list[tuple[int, str]] = []
        for m in _TAG.finditer(text):
            tag = m.group(0)
            address = _ADDRESS.search(tag)
            if address is None or "integrity=" in tag.lower() or _DYNAMIC.match(address.group(1)):
                continue
            if m.group(1).lower() == "link" and not re.search(r"(?i)rel\s*=\s*[\"'](?:stylesheet|preload|modulepreload)",
                                                              tag):
                continue
            found.append((text.count("\n", 0, m.start()) + 1, address.group(1)[:100]))
        if found:
            shown = "; ".join(f"line {n}: {u}" for n, u in found[:8]) + (" and more" if len(found) > 8 else "")
            out.append(_finding(
                "JAVA-INT-001", "low", "Script or stylesheet from another host without integrity",
                f"The page loads code from another host with no `integrity` hash, so a changed file there runs "
                f"in this site ({shown}).", path, found[0][0], True))
    return out


# -- Bean Validation ---------------------------------------------------------

_CONSTRAINTS = frozenset({
    "NotNull", "NotBlank", "NotEmpty", "Size", "Min", "Max", "Pattern", "Email", "Positive", "PositiveOrZero",
    "Negative", "NegativeOrZero", "Digits", "DecimalMin", "DecimalMax", "Past", "PastOrPresent", "Future",
    "FutureOrPresent", "AssertTrue", "AssertFalse", "Length", "Range", "URL", "CreditCardNumber"})
_PACKAGES = ("javax.validation.constraints", "jakarta.validation.constraints", "org.hibernate.validator.constraints")


def _constraint(f, annotations) -> bool:
    for a in annotations:
        name = a.name.rsplit(".", 1)[-1]
        if name in _CONSTRAINTS and (a.name.startswith(_PACKAGES) or any(
                i in (f"{p}.{name}", f"{p}.*") for i in f.imports for p in _PACKAGES)):
            return True
    return False


def _names(annotations) -> set[str]:
    return {a.name.rsplit(".", 1)[-1] for a in annotations}


def _constrained_type(model, f, text: str) -> str | None:
    """The simple name of a project class with constraints on its fields that `text` names."""
    found = re.match(r"(?:(?:List|Set|Collection)<\s*)?([\w.]+)", text)
    decl = model.index.resolve_type(found.group(1), f) if found else None
    if decl is None:
        return None
    where = model.index.file_of(decl)
    parts = [*[x.annotations for x in decl.fields], *[p.annotations for p in decl.record_components]]
    return decl.name if any(_constraint(where, a) for a in parts) else None


def _boot(model, file: str) -> tuple[int, ...] | None:
    for artifact in ("spring-boot-starter-web", "spring-boot-starter-webflux", "spring-boot-starter",
                     "spring-boot"):
        version = _version(model, file, artifact)
        if version:
            return version
    return None


def _validation(model, routes: list) -> list:
    out, done = [], set()
    for route in routes:
        if route.meta.get("kind") == "servlet":
            continue
        jaxrs = route.meta.get("kind") == "jaxrs"
        for t, m in taint_sources._handler_methods(model, route):
            f = model.index.file_of(t)
            if (f.path, m.line) in done or m.body is None:
                continue
            done.add((f.path, m.line))
            validated = {n.get("id") for x in sites.walk(m.body) if x.get("k") == "call"
                         and (x.get("name") or "").startswith("validate") for n in (x.get("args") or [])}
            bodies, simple = [], []
            for p in m.params:
                anns = _names(p.annotations)
                entity = "RequestBody" in anns or "ModelAttribute" in anns or jaxrs and not anns
                if entity and not anns & {"Valid", "Validated"} and p.name not in validated:
                    name = _constrained_type(model, f, p.type)
                    if name:
                        bodies.append(f"{p.name} ({name})")
                if not jaxrs and _constraint(f, p.annotations) and not anns & {"RequestBody", "Valid", "Validated"} \
                        and "Validated" not in _names(t.annotations):
                    simple.append(p.name)
            review = ""
            if simple:
                version = _boot(model, f.path)
                if version is None:
                    review = ("check the Spring version: from 6.1 (Boot 3.2) these are enforced without "
                              "@Validated")
                elif version >= (3, 2):
                    simple = []
            if not bodies and not simple:
                continue
            module = model.module_of(f.path)
            if not any("validat" in artifact for _, artifact, _ in module.effective_dependencies):
                review = review or ("no validation library was found in this module's build; check that the "
                                    "constraints run at all")
            parts = []
            if bodies:
                parts.append(f"{', '.join(bodies)} declares constraints, but the parameter has no @Valid, so they "
                             "are not checked here")
            if simple:
                parts.append(f"constraints on {', '.join(simple)} need @Validated on the class")
            text = "; ".join(parts) + "."
            text = text[0].upper() + text[1:]
            if review:
                text += f" Review: {review}."
            out.append(_finding("JAVA-VALID-001", "medium", "Validation constraints are not applied to request input",
                                text, f.path, m.line, not review, route))
    return out
