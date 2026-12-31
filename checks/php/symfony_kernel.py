"""What a Symfony kernel loads for production: the config files with their imports, and, when the kernel says it
itself, the routing resource that `framework.router` names. Something loaded that is not read is a doubt, never left out
quietly.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from checks.php.parse import _preorder, node_text
from checks.php.project import _arguments, _bare, _value, _variable
from checks.php.symfony_config import code_doubts, default_files, may_set, not_for_production
from checks.php.symfony_routes import Reader
from checks.php.symfony_values import method
from checks.php.yaml_min import UNREAD, load
from core.fsutil import is_link

_ENV = "prod"
_FILES = 200
_STATEMENTS = 500
_ENVIRONMENT = ("$this->getEnvironment()", "$this->environment")


@dataclass
class Loaded:
    """What the kernel loads in production."""
    files: list = field(default_factory=list)       # config files, in the order they apply
    router: tuple | None = None                     # (resource, type, place)
    doubts: list = field(default_factory=list)      # why the security that is read may not be all of it
    problems: list = field(default_factory=list)    # "what (place)", for the report
    unlisted: list = field(default_factory=list)    # (what, place) of what may hold routes that are not listed
    exact: bool = False                             # the kernel says itself what is loaded


class _Kernel:
    def __init__(self, project, app, cls):
        self.project, self.app, self.cls = project, app, cls
        self.reader = Reader(project, app)
        self.out = Loaded()
        self.seen: set = set()
        self.outside = False        # something outside `config/` is named
        self.count = 0

    def unread(self, what: str, where: str) -> None:
        self.out.problems.append(f"{what} ({where})")
        self.out.doubts.append(f"{what} ({where})")

    # ------------------------------------------------------------ the config files

    def path(self, resource: str, folder: str) -> str | None:
        kernel = self.cls.file.rpartition("/")[0][len(self.app.prefix):] if self.cls is not None else "src"
        resource = resource.replace("%kernel.environment%", _ENV).replace("%kernel.root_dir%", "\0root/" + kernel)
        return self.reader.resolve(folder, resource)

    def bundle(self, resource: str) -> str | None:
        """`@XBundle/...` of a bundle that is in the project."""
        name, _, rest = resource[1:].partition("/")
        found = [c for c in self.app.classes if c.name.rpartition("\\")[2] == name]
        if len(found) != 1 or ".." in rest:
            return None
        folder = found[0].file.rpartition("/")[0]
        return f"{folder}/{rest}" if folder else rest

    def dist_of_parameters(self, rel: str) -> bool:
        """Whether `rel`, which is not there, has a `.dist` beside it that only sets parameters."""
        dist = self.project.root / (rel + ".dist")
        try:
            if is_link(dist.lstat()) or not dist.is_file():
                return False
        except (OSError, ValueError):
            return False
        found = load(self.app.text(rel + ".dist"))
        return not found.error and all(d is None or isinstance(d, dict) and set(d) <= {"parameters"}
                                       for d in found.documents)

    def load(self, resource, folder: str, where: str, stack: tuple, optional: bool = False) -> None:
        if not isinstance(resource, str) or len(stack) > 8 or len(self.seen) > _FILES:
            self.unread("config that the kernel loads was not read", where)
            return
        path = self.bundle(resource) if resource.startswith("@") else self.path(resource, folder)
        found = None if path is None else self.reader.matching(path)
        if found is None:
            self.unread(f"config of {resource[:80]!r} was not read", where)
            return
        config = self.app.prefix + "config"
        if path != config and not path.startswith(config + "/"):
            self.outside = True
        if not found and not set("*?{") & set(path):
            if optional or not self.dist_of_parameters(path):
                self.unread(f"a config file that is loaded is not in the project, {path[:80]},", where)
        for rel in found:
            self.file(rel, stack)

    def file(self, rel: str, stack: tuple) -> None:
        if rel in self.seen or rel in stack:
            return
        if rel.rsplit(".", 1)[-1].lower() in ("yaml", "yml"):
            found = load(self.app.text(rel))
            if found.error:
                self.unread(f"a config file that was not read: {found.error}", rel)
            for document in found.documents:
                if isinstance(document, dict):
                    self.document(document, rel, stack + (rel,))
        else:
            text = self.app.text(rel)
            if "<import" in text or "->import(" in text:
                self.unread("the imports of a config file that is not YAML are not followed", rel)
        self.seen.add(rel)
        self.out.files.append(rel)      # after what it imports, which it overrides

    def document(self, document: dict, rel: str, stack: tuple) -> None:
        folder = rel.rpartition("/")[0]
        when = document.get(f"when@{_ENV}")
        parts = [document] + ([when] if isinstance(when, dict) else [])
        for part in parts:
            imports = part.get("imports")
            if imports is not None and not isinstance(imports, list):
                self.unread("imports that were not read", rel)
                imports = None
            for entry in imports or ():
                entry = entry if isinstance(entry, dict) else {"resource": entry}
                self.load(entry.get("resource"), folder, rel, stack, entry.get("ignore_errors") not in (None, False))
        for part in parts:
            framework = part.get("framework")
            router = framework.get("router") if isinstance(framework, dict) else None
            if framework is UNREAD or router is UNREAD:
                self.out.problems.append(f"the router setting was not read ({rel})")
                self.out.unlisted.append(("the router setting was not read", rel))
            if isinstance(router, dict) and "resource" in router:
                resource = router["resource"]
                path = self.path(resource, folder) if isinstance(resource, str) and "%" in resource else None
                if path is None:
                    self.out.problems.append(f"the routing resource of framework.router was not read ({rel})")
                    self.out.unlisted.append(("the routing resource of framework.router was not read", rel))
                else:
                    self.out.router = ("\0root/" + path[len(self.app.prefix):], router.get("type"), rel)

    # ------------------------------------------------------------ the kernel's method

    def walk(self, owner, func) -> None:
        tree = self.project.files[owner.file].tree
        body = func.node.child_by_field_name("body")
        if body is None or func.unread or tree.unread:
            self.unread("the kernel's config loading was not read", owner.file)
            return
        params = {p.name for p in func.params}
        variables: dict = {}
        todo = [(c, True) for c in reversed(body.named_children)]
        sure_left = True        # no `return` that may have left the method
        while todo:
            node, sure = todo.pop()
            sure = sure and sure_left
            where = f"{owner.file}:{node.start_point[0] + 1}"
            self.count += 1
            if self.count > _STATEMENTS:
                self.unread("the kernel's config loading was not read", where)
                return
            if node.type == "comment":
                continue
            if node.type in ("compound_statement", "else_clause"):
                todo += [(c, sure) for c in reversed(node.named_children)]
                continue
            if node.type in ("if_statement", "else_if_clause"):
                holds = self.holds(owner, node.child_by_field_name("condition"), 0)
                then = node.child_by_field_name("body")
                others = node.children_by_field_name("alternative")
                if holds is not True:       # pushed first, so that the body is walked before them
                    todo += [(o, sure and holds is False and len(others) == 1) for o in reversed(others)]
                if holds is not False and then is not None:
                    todo.append((then, sure and holds is True))
                continue
            if node.type == "return_statement":
                if sure:
                    return
                sure_left = False
                continue
            call = node.named_children[0] if node.type == "expression_statement" else None
            if call is not None and call.type == "assignment_expression":
                target = _variable(tree, call.child_by_field_name("left"))
                right = call.child_by_field_name("right")
                if target and right is not None and target not in params \
                        and not any(_variable(tree, n) in params for n, _ in _preorder(right)):
                    variables[target] = self.reader.php_value(owner, right, variables)
                    continue
            if call is not None and call.type == "member_call_expression" \
                    and _variable(tree, call.child_by_field_name("object")) in params \
                    and node_text(tree, call.child_by_field_name("name")) in ("load", "import"):
                self.loads(owner, call, variables, sure, where)
                continue
            if self.may_load(tree, node, params):
                self.unread("config that the kernel loads in code is not read", where)

    def may_load(self, tree, node, params: set) -> bool:
        """Whether a statement could bring in config: it loads, names security, or hands a loader on."""
        text = node_text(tree, node).lower()
        if "security" in text or "->load(" in text or "->import(" in text or "loadfromextension" in text:
            return True
        return any(n.type == "argument" and _variable(tree, _value(n)) in params for n, _ in _preorder(node))

    def loads(self, owner, call, variables: dict, sure: bool, where: str) -> None:
        tree = self.project.files[owner.file].tree
        args = [_bare(_value(a)) for a in _arguments(call)]
        if not args or args[0] is None:
            self.unread("config that the kernel loads was not read", where)
            return
        if args[0].type in ("anonymous_function", "arrow_function"):
            text = node_text(tree, args[0]).lower()
            if any(word in text for word in ("security", "loadfromextension", "->load(", "->import(", "extension(")):
                self.unread("the kernel configures the container in code, which is not read", where)
            return
        resource = self.reader.php_value(owner, args[0], variables)
        before = len(self.out.files)
        self.load(None if resource is UNREAD else resource, owner.file.rpartition("/")[0], where, ())
        if not sure and any("security" in self.app.text(rel) for rel in self.out.files[before:]):
            self.out.doubts.append(f"whether security config is loaded depends on a condition ({where})")

    def holds(self, owner, node, depth: int) -> bool | None:
        """A condition in production: True, False, or None when it cannot be told."""
        tree = self.project.files[owner.file].tree
        node = _bare(node)
        if node is None or depth > 8:
            return None
        if node.type == "unary_op_expression" and node.children[0].type == "!":
            found = self.holds(owner, node.named_children[-1], depth + 1)
            return None if found is None else not found
        if node.type == "binary_expression":
            operator = node.child_by_field_name("operator")
            operator = operator.type if operator is not None else ""
            sides = [node.child_by_field_name(side) for side in ("left", "right")]
            if None in sides:
                return None
            if operator in ("&&", "and", "||", "or"):
                found = [self.holds(owner, s, depth + 1) for s in sides]
                decides = operator in ("||", "or")
                if decides in found:
                    return decides
                return None if None in found else not decides
            if operator in ("===", "==", "!==", "!="):
                named = [node_text(tree, s)[:80] in _ENVIRONMENT for s in sides]
                if named.count(True) == 1:
                    other = self.reader.php_value(owner, sides[named.index(False)], {})
                    if isinstance(other, str):
                        return (other == _ENV) == (operator in ("===", "=="))
            return None
        if node.type == "function_call_expression":
            name = node.child_by_field_name("function")
            args = [_value(a) for a in _arguments(node)]
            if name is not None and node_text(tree, name).lstrip("\\").lower() == "in_array" and len(args) >= 2 \
                    and args[0] is not None and node_text(tree, args[0])[:80] in _ENVIRONMENT:
                listed = self.reader.php_value(owner, args[1], {})
                if isinstance(listed, list) and all(isinstance(v, str) for v in listed):
                    return _ENV in listed
        return None

    def project_dir(self) -> None:
        owner, func = method(self.project, self.cls, "getprojectdir")
        if func is None:
            return
        body = func.node.child_by_field_name("body")
        statements = [c for c in body.named_children if c.type != "comment"] if body is not None else []
        given = None
        if len(statements) == 1 and statements[0].type == "return_statement" and statements[0].named_children:
            given = self.reader.php_value(owner, statements[0].named_children[0], {})
        if not isinstance(given, str) or self.reader.resolve("", given) != self.app.prefix.rstrip("/"):
            self.unread("the project folder that the kernel gives is not read", owner.file)


def _from_kernel(project, app) -> tuple[Loaded | None, Loaded]:
    """(what the first kernel loads, when that can be taken as it is; what else its method gave)."""
    for cls in app.kernels:
        for name in ("registercontainerconfiguration", "configurecontainer"):
            owner, func = method(project, cls, name)
            if func is None:
                continue
            kernel = _Kernel(project, app, cls)
            kernel.project_dir()
            kernel.walk(owner, func)
            clean = bool(kernel.out.files) and not kernel.out.doubts
            if name == "registercontainerconfiguration" or kernel.outside or clean:
                kernel.out.exact = name == "registercontainerconfiguration" or kernel.outside
                return kernel.out, Loaded()
            return None, kernel.out
    return None, Loaded()


def kernel_config(project, app) -> Loaded:
    """What production surely loads, and every reason why that may not be all that sets security."""
    out, other = _from_kernel(project, app)
    if out is None:
        walker = _Kernel(project, app, app.kernels[0] if app.kernels else None)
        for rel in list(dict.fromkeys(default_files(app) + other.files)):
            walker.file(rel, ())
        out = walker.out
        out.router = None
        out.doubts += other.doubts
        out.problems += other.problems
        out.unlisted += other.unlisted
    for kernel in app.kernels:
        if method(project, kernel, "getconfigdir")[1] is not None:
            out.doubts.append(f"the config folder that the kernel gives is not read ({kernel.file})")
    config = app.prefix + "config/"
    folders = {f.rpartition("/")[0] + "/" for f in out.files}
    folders.add(config)
    rest = [rel for rel in sorted(app.files) if rel not in out.files and not not_for_production(rel)
            and rel.startswith(tuple(folders))]
    out.doubts += [f"a config file that is not surely loaded may set security ({rel})"
                   for rel in rest if may_set(project, app, rel)]
    out.doubts += code_doubts(project, app, list(out.files) + rest)
    out.doubts = list(dict.fromkeys(out.doubts))
    return out
