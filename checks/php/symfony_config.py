"""Which config production surely loads, and what else may still set security: files of other folders and environments,
code of the kernel, an extension or a compiler pass, and services that replace one of Symfony's security services.

Only the first counts as proof; everything else found here is a doubt for every route.
"""
from __future__ import annotations

import re

from checks.php.parse import _preorder, node_text
from checks.php.project import Project, _arguments, _bare, _NAMES, _value, _variable, _written
from checks.php.symfony_values import attributes
from checks.php.yaml_min import UNREAD, load

_DECORATOR = "symfony\\component\\dependencyinjection\\attribute\\asdecorator"
_DI = ("symfony\\component\\dependencyinjection\\", "symfony\\component\\config\\")
# calls on a container, a loader or a configurator that define, replace or bring in something
_DEFINING = frozenset({"setdefinition", "register", "setalias", "getdefinition", "finddefinition", "removedefinition",
                       "removealias", "decorate", "loadfromextension", "prependextensionconfig", "extension", "load",
                       "import", "getalias", "setdefinitions", "adddefinitions", "set", "alias"})
_CONTAINERS = ("containerbuilder", "containerconfigurator", "loaderinterface", "containerinterface")
_WALKED = frozenset({"registercontainerconfiguration", "configurecontainer", "configureroutes"})
_MARKS = (b"containerbuilder", b"containerconfigurator", b"asdecorator", b"loadfromextension",
          b"prependextensionconfig", b"securityconfig", b"extensioninterface")
_XML_COMMENT = re.compile(r"<!--.*?(?:-->|\Z)", re.S)
# how a config names the settings of SensioFrameworkExtraBundle: YAML and PHP, XML, the PHP config class
_SENSIO_NAMES = ("sensio_framework_extra", "sensio-framework-extra", "schema/dic/symfony_extra",
                 "sensioframeworkextraconfig")


def default_files(app) -> list[str]:
    """What `MicroKernelTrait` loads for production, in the order it applies."""
    config = app.prefix + "config/"
    found = []
    for pattern in (r"packages/[^/]+\.(?:php|yaml)", r"packages/prod/[^/]+\.(?:php|yaml)", r"services\.(?:php|yaml)",
                    r"services_prod\.(?:php|yaml)"):
        found += [f for f in sorted(app.files) if f.startswith(config) and re.fullmatch(pattern, f[len(config):])]
    return found


def not_for_production(rel: str) -> bool:
    """Whether a config file is a route file, or one of the dev or test environment."""
    parts = rel.split("/")
    name = parts[-1].rsplit(".", 1)[0]
    return "routes" in parts[:-1] or name in ("routes", "routing") or name.endswith(("_dev", "_test")) \
        or any(parts[i] == "packages" and parts[i + 1] in ("dev", "test") for i in range(len(parts) - 2))


def security_id(name) -> bool:
    """Whether a service id is one of Symfony's security services."""
    low = str(name).lstrip("@?.\\").lower()
    return low.startswith(("security.", "debug.security.")) or low.startswith("symfony\\") and "security" in low


def _own_alias(name, service) -> bool:
    """`Symfony\\...\\SomeInterface: '@security.x'`: the framework's own autowiring alias, which the security services
    themselves do not go by."""
    if str(name).lower().startswith(("security.", "debug.")) or not str(name).endswith("Interface"):
        return False
    if isinstance(service, dict):
        service = service.get("alias") if set(service) <= {"alias", "public"} else None
    else:
        service = service[1:] if isinstance(service, str) and service.startswith("@") else None
    return isinstance(service, str) and service.startswith("security.")


def replaced(document: dict) -> bool:
    """Whether a YAML document defines, aliases or decorates a security service."""
    services, parameters = document.get("services"), document.get("parameters")
    if isinstance(parameters, dict) and any(security_id(k) for k in parameters):
        return True
    if not isinstance(services, dict):
        return False
    for name, service in services.items():
        if security_id(name) and not _own_alias(name, service):
            return True
        given = service.get("decorates") if isinstance(service, dict) else None
        if given is not None and (not isinstance(given, str) or security_id(given) or "security." in given.lower()):
            return True
    return False


def _yaml_may_set(text: str) -> bool:
    if "security" not in text and "decorates" not in text:
        return False
    loaded = load(text)
    if loaded.error:
        return True
    for document in loaded.documents:
        if document is None:
            continue
        if not isinstance(document, dict) or "security" in document or replaced(document):
            return True
        for key, part in document.items():
            if str(key).startswith("when@") and key not in ("when@dev", "when@test") \
                    and (not isinstance(part, (dict, type(None))) or part and ("security" in part or replaced(part))):
                return True
    return False


def may_set(project: Project, app, rel: str) -> bool:
    """Whether a config file may set security."""
    suffix = rel.rsplit(".", 1)[-1].lower()
    if suffix in ("yaml", "yml"):
        return _yaml_may_set(app.text(rel))
    if suffix == "xml":
        text = _XML_COMMENT.sub("", app.text(rel)).lower()
        return "security" in text or "kernel.event_listener" in text or "<import" in text
    if rel.endswith("/bundles.php"):
        return False        # which bundles are on, and in which environments
    return code_may_set(project, rel)


def _literal_start(tree, node) -> str | None:
    """The text that a constant, or the start of a concatenation, begins with."""
    for _ in range(40):
        node = _bare(node)
        if node is None:
            return None
        if node.type != "binary_expression":
            break
        node = node.child_by_field_name("left")
    if node is None:
        return None
    if node.type in ("string", "encapsed_string"):
        inner = next((c for c in node.named_children if c.type == "string_content"), None)
        return node_text(tree, inner) if inner is not None and node.named_children[0] == inner else None
    if node.type == "class_constant_access_expression" and node_text(tree, node).lower().endswith("::class"):
        return node_text(tree, node)[:-7]
    return None


def _local_loader(tree, call) -> bool:
    """`(new XLoader($own, ...))->load()` where `$own` is a container that was made here and is nobody else's."""
    loader = _bare(call.child_by_field_name("object"))
    if loader is None or loader.type != "object_creation_expression":
        return False
    args = next((c for c in loader.named_children if c.type == "arguments"), None)
    first = next((c for c in args.named_children if c.type == "argument"), None) if args is not None else None
    name = _variable(tree, _value(first)) if first is not None else None
    body = call
    while body is not None and body.type != "method_declaration":
        body = body.parent
    if name is None or body is None or "merge" in node_text(tree, body).lower():
        return False
    for node, _ in _preorder(body):
        if node.type == "assignment_expression" and _variable(tree, node.child_by_field_name("left")) == name:
            right = _bare(node.child_by_field_name("right"))
            return right is not None and right.type == "object_creation_expression" \
                and "ContainerBuilder" in node_text(tree, right)[:80]
    return False


def code_may_set(project: Project, rel: str, skip: frozenset = frozenset()) -> bool:
    """Whether the code of a PHP file may set security. `skip` are methods that are read elsewhere."""
    file = project.files.get(rel)
    if file is None or file.tree.unread:
        return True
    tree = file.tree
    root = tree.root
    holds = any(mark in tree.text.lower() for mark in _MARKS[:2]) or "/config/" in "/" + rel
    containers = set()
    for node, _ in _preorder(root):
        if node.type in ("simple_parameter", "property_promotion_parameter"):
            kind = node.child_by_field_name("type")
            written = node_text(tree, kind).lower() if kind is not None else ""
            if written.endswith("securityconfig"):
                return True
            if written.endswith(_CONTAINERS):
                name = _variable(tree, node.child_by_field_name("name"))
                if name:
                    containers.add(name)
    todo = [root]
    while todo:
        node = todo.pop()
        kind = node.type
        if kind == "comment":
            continue
        if kind == "method_declaration":
            name = node.child_by_field_name("name")
            if name is not None and node_text(tree, name).lower() in skip:
                continue
        todo += node.named_children
        if kind in ("string_content", "heredoc_body", "nowdoc_body"):
            if "security" in node_text(tree, node).lower():
                return True
        elif kind == "class_constant_access_expression":
            text = node_text(tree, node)
            if text.lower().endswith("::class"):
                full = project._class_name(text[:-7], file.top.ctx).lower()
                if full.startswith("symfony\\") and "security" in full:
                    return True
        elif kind == "member_call_expression" and holds:
            name = node.child_by_field_name("name")
            called = node_text(tree, name).lower() if name is not None else ""
            if called in ("loadfromextension", "prependextensionconfig", "extension") or called in _DEFINING:
                args = [_value(a) for a in _arguments(node)]
                start = _literal_start(tree, args[0]) if args else None
                if args and (start is None or not start or "security".startswith(start.lower())
                             or security_id(start)) and not (called == "load" and _local_loader(tree, node)):
                    return True
        elif kind in ("scoped_call_expression", "function_call_expression", "object_creation_expression") \
                and containers:
            args = next((c for c in node.named_children if c.type == "arguments"), None)
            if args is None or not any(a.type == "argument" and _variable(tree, _value(a)) in containers
                                       for a in args.named_children):
                continue
            named = node.child_by_field_name("scope") or node.child_by_field_name("function") \
                or next((c for c in node.named_children if c.type in ("name", *_NAMES)), None)
            if named is None or named.type not in ("name", "relative_scope", *_NAMES):
                return True
            written = _written(tree, named)
            if named.type == "relative_scope" or written.lower() in ("self", "static", "parent"):
                continue
            full = project._class_name(written, file.top.ctx)
            if project.cls(full) is None and not full.lower().startswith(_DI):
                return True
    return False


def code_doubts(project: Project, app, config: list) -> list[str]:
    """Why code of the project may set security: "file". `config` are the config files that are looked at as such."""
    out = []
    kernels = {c.file for c in app.kernels}
    tests = (app.prefix + "tests/", app.prefix + "Tests/", app.prefix + "test/")
    files = {c.file for c in app.classes} | {f for f in app.files if f.endswith(".php")}
    for rel in sorted(files - set(config)):
        file = project.files.get(rel)
        if file is None or rel.startswith(tests) or not_for_production(rel) or rel.endswith("/bundles.php"):
            continue
        text = file.tree.text.lower()
        in_config = rel.startswith(app.prefix + "config/")
        if (in_config or rel in kernels or any(m in text for m in _MARKS)) \
                and code_may_set(project, rel, _WALKED if rel in kernels else frozenset()):
            out.append(f"code that may set security is not read ({rel})")
    for cls in app.classes:
        for attr in attributes(project, cls, cls.node) if b"AsDecorator" in project.files[cls.file].tree.text else ():
            given = attr.arg("decorates", 0)
            if attr.name.lower() == _DECORATOR and (not isinstance(given, str) or security_id(given)):
                out.append(f"a class of the project replaces a security service ({cls.file})")
    return out


def sensio_off(app, loaded: list) -> str:
    """The config file that may switch Sensio's security annotations off, or "": it says so, or it was not read.
    https://github.com/sensiolabs/SensioFrameworkExtraBundle/blob/master/src/DependencyInjection/Configuration.php"""
    config = app.prefix + "config/"
    files = {f for f in app.files if f.startswith(config) and not not_for_production(f)}
    for rel in sorted(files | set(loaded) | {c.file for c in app.kernels}):
        if rel.endswith("/bundles.php") or not any(n in app.text(rel).lower() for n in _SENSIO_NAMES):
            continue
        if not rel.lower().endswith((".yaml", ".yml")):
            return rel
        read_ = load(app.text(rel))
        if read_.error:
            return rel
        for document in read_.documents:
            if document is None:
                continue
            if not isinstance(document, dict) or any(v is UNREAD for v in document.values()):
                return rel
            for part in (document, document.get("when@prod")):
                if not isinstance(part, dict) or part.get("sensio_framework_extra") is None:
                    continue
                settings = part["sensio_framework_extra"]
                security = settings.get("security", {}) if isinstance(settings, dict) else None
                if not isinstance(security, dict) or security.get("annotations", True) is not True:
                    return rel
    return ""
