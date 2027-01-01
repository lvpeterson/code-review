"""Where the Laravel applications of a project are, which version each asks for, and whether it is set up the old way
(an HTTP kernel, to 10) or the new one (`Application::configure` in bootstrap/app.php, 11 and later)."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

from checks.php import files
from checks.php.laravel_syntax import Source, body_of, expression, lineage, nodes, statements
from checks.php.project import Project
from core.fsutil import is_link

_LOCK_BYTES = 20 * 1024 * 1024
_APPLICATION = "illuminate\\foundation\\application"
# what an application class may set differently: none of it changes which routes there are, nor what runs before them
_PATH_METHODS = frozenset({"configpath", "databasepath", "storagepath", "publicpath", "resourcepath", "langpath",
                           "environmentpath", "getnamespace"})
_MAJOR = re.compile(r"\s*(?:\^|~|=|==)?\s*v?(\d{1,3})(?:\.(?:\d+|\*|x))*(?:-[\w.]+|@\w+)?\s*")


@dataclass
class App:
    root: str                       # "" or "folder/", from the project's root
    major: int | None = None
    style: str | None = None        # "old", "new" or None when bootstrap/app.php does not say
    packages: set = field(default_factory=set)
    configure: tuple | None = None  # (Source, node) of the `Application::configure` call
    kernel: str = "App\\Http\\Kernel"
    broken: str | None = None       # why no route can be judged, when the application object is not understood


def _json(path, limit: int):
    try:
        if is_link(path.lstat()):
            return None
        with open(path, "rb") as f:
            raw = f.read(limit + 1)
        return json.loads(raw.decode("utf-8", errors="replace")) if len(raw) <= limit else None
    except (OSError, ValueError, RecursionError):
        return None


def _major(constraint: str) -> int | None:
    """The one major version a composer constraint allows, or None."""
    majors = set()
    for part in re.split(r"\|\|?", constraint[:300]):
        match = _MAJOR.fullmatch(part)
        if match is None:
            return None
        majors.add(int(match[1]))
    return majors.pop() if len(majors) == 1 else None


def _only_calls_parent(project: Project, func) -> bool:
    source = Source(project, project.files[func.file])
    body = statements(body_of(func.node))
    if len(body) != 1:
        return False
    base, calls = source.chain(expression(body[0]))
    return base is not None and len(calls) == 1 and source.text(base).lower() == "parent" \
        and calls[0].name == "__construct" and [source.variable(a) for a in calls[0].args] == \
        [p.name for p in func.params[:len(calls[0].args)]] and None not in calls[0].args


def _application(project: Project, app: App, name: str) -> bool:
    """Whether a class is a Laravel application. What a project's own class changes is taken into `app`."""
    if name.lower() == _APPLICATION:
        return True
    lines, outer, sure = lineage(project, name)
    if (outer or "").lower() != _APPLICATION:
        return False
    for cls in lines:
        changed = [m for m, f in cls.methods.items()
                   if not (m in _PATH_METHODS or m == "__construct" and _only_calls_parent(project, f))]
        changed += [f"${p}" for p in cls.props if p != "namespace"]
        if cls.traits or changed or not sure:
            what = ", ".join(sorted(changed)[:3]) or "a trait"
            app.broken = f"the application class {cls.name} changes how Laravel works: {what} ({cls.file})"
    return True


def _bootstrap(project: Project, app: App, rel: str) -> bool:
    """Reads bootstrap/app.php. Whether it builds a Laravel application."""
    file = project.files[rel]
    source = Source(project, file)
    found = False
    for node in nodes(file.tree.root, "scoped_call_expression", "object_creation_expression"):
        if node.type == "object_creation_expression":
            made = next((c for c in node.named_children if c.type in ("name", "qualified_name")), None)
            name = source.class_name(made)
            if name and _application(project, app, name):
                app.style, found = "old", True
        else:
            name = node.child_by_field_name("name")
            if name is not None and source.text(name).lower() == "configure":
                cls = source.class_name(node.child_by_field_name("scope")) or ""
                if cls.lower() == "application" or cls and _application(project, app, cls):
                    app.configure, app.style = (source, node), "new"
                    found = True
                    break
    if not found:
        return False
    for node in nodes(file.tree.root, "member_call_expression"):
        arguments = source.arguments(node)
        name = node.child_by_field_name("name")
        # the kernel that is bound decides what runs
        if app.style == "old" and len(arguments) == 2 and arguments[0] is not None and arguments[1] is not None \
                and (source.class_name(arguments[0]) or "").lower() == "illuminate\\contracts\\http\\kernel":
            app.kernel = source.class_name(arguments[1]) or ""
    return True


def apps(project: Project) -> list[App]:
    """The folders that hold a Laravel application: by composer.json, or by a bootstrap/app.php that builds one."""
    found: dict[str, App] = {}
    wanted: dict[str, tuple] = {}
    for path in project.found.composer:
        data = _json(path, files.MAX_BYTES)
        if not isinstance(data, dict):
            continue
        root = path.parent.relative_to(project.root).as_posix()
        root = "" if root == "." else root + "/"
        require, dev = data.get("require"), data.get("require-dev")
        require = require if isinstance(require, dict) else {}
        packages = {str(k).lower() for k in (*require, *(dev if isinstance(dev, dict) else {}))}
        constraint = next((v for k, v in require.items() if str(k).lower() == "laravel/framework"), None)
        wanted[root] = (constraint, packages)
        if constraint is not None:
            found[root] = App(root)
    for rel in sorted(project.files):
        if rel == "bootstrap/app.php" or rel.endswith("/bootstrap/app.php"):
            root = rel[:-len("bootstrap/app.php")]
            app = found.get(root) or App(root)
            if _bootstrap(project, app, rel):
                found[root] = app
    for root, app in found.items():
        constraint, packages = wanted.get(root, (None, set()))
        app.packages = set(packages)
        app.major = _major(constraint) if isinstance(constraint, str) else None
        lock = _json(project.root / root / "composer.lock", _LOCK_BYTES)
        if not isinstance(lock, dict):
            continue
        for key in ("packages", "packages-dev"):
            for package in lock.get(key) if isinstance(lock.get(key), list) else ():
                if not isinstance(package, dict):
                    continue
                name = str(package.get("name", "")).lower()
                app.packages.add(name)
                version = re.match(r"v?(\d{1,3})\.", str(package.get("version", "")))
                if name == "laravel/framework" and version:
                    app.major = int(version[1])
    return [found[root] for root in sorted(found)]
