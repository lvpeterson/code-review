"""Project model for the Python engine: file walk, source roots, module names
and aliases, import bindings, symbol index and name resolution.

Everything per-module (bindings, symbols) is computed once in the constructor
so later resolve/binding/qualify calls are cheap. Unresolvable or external
names resolve to None; nothing here raises on odd input.
"""
from __future__ import annotations

import ast
import builtins
import os
import re
import sys
from dataclasses import dataclass, field
from fnmatch import fnmatch
from pathlib import Path
from typing import Iterator, Optional

from checks.py import env
from checks.py.parse import ParsedFile, parse_file
from core.fsutil import _SKIP_DIRS, iter_files, iter_named_files, walk

_EXTRA_SKIP = {"site-packages", "__pypackages__", ".tox", ".nox", ".eggs"}
_VENV_NAMES = frozenset({"env", ".env"})
_ROOT_MARKERS = ("pyproject.toml", "setup.py", "setup.cfg", "manage.py")
_MAX_HOPS = 10
_MAX_TWINS = 8  # more files than this for one name: ambiguous, the rest are not read
_BY_ENDING = "<by ending>"
_BY_TAIL = "<by the ending of a dotted path>"


def _names(modules: str, names: str) -> dict[str, tuple[str, ...]]:
    return {m: tuple(names.split()) for m in modules.split()}


# What `from <library> import *` binds: the public names the rules look for, per module. Each is
# bound as `from <library> import <name>` would bind it. Project modules are never read from here.
_LIBRARY_STARS: dict[str, tuple[str, ...]] = {
    **_names("flask", "Flask Blueprint request session abort redirect url_for render_template make_response "
                      "current_app g jsonify render_template_string send_file send_from_directory Response Markup "
                      "escape"),
    **_names("flask_cors", "CORS cross_origin"),
    **_names("flask_talisman", "Talisman"),
    **_names("flask_wtf", "FlaskForm Form CSRFProtect CsrfProtect"),
    **_names("flask_wtf.csrf", "CSRFProtect CsrfProtect validate_csrf"),
    **_names("flask_wtf.file", "FileField MultipleFileField"),
    **_names("flask_wtf.form", "FlaskForm"),
    **_names("fastapi", "FastAPI APIRouter Depends Security Request HTTPException"),
    **_names("fastapi.middleware.cors starlette.middleware.cors", "CORSMiddleware"),
    **_names("fastapi.middleware.trustedhost starlette.middleware.trustedhost", "TrustedHostMiddleware"),
    **_names("starlette.middleware", "Middleware"),
    **_names("starlette.middleware.sessions", "SessionMiddleware"),
    **_names("starlette.middleware.authentication", "AuthenticationMiddleware"),
    **_names("starlette.middleware.base", "BaseHTTPMiddleware"),
    **_names("starlette.middleware.httpsredirect", "HTTPSRedirectMiddleware"),
    **_names("starlette.applications", "Starlette"),
    **_names("fastapi.responses starlette.responses", "FileResponse HTMLResponse RedirectResponse"),
    **_names("fastapi.templating starlette.templating", "Jinja2Templates"),
    **_names("werkzeug", "run_simple DebuggedApplication"),
    **_names("werkzeug.serving", "run_simple"),
    **_names("werkzeug.debug", "DebuggedApplication"),
    **_names("werkzeug.middleware.proxy_fix", "ProxyFix"),
    **_names("werkzeug.utils", "redirect safe_join secure_filename"),
    **_names("jwt", "decode encode decode_complete get_unverified_header PyJWT PyJWS"),
    **_names("django.conf", "settings"),
    **_names("django.contrib.auth", "authenticate get_user"),
    **_names("django.contrib.auth.decorators", "login_required permission_required user_passes_test"),
    **_names("django.contrib.auth.hashers", "check_password"),
    **_names("django.db", "connection"),
    **_names("django.db.models.expressions", "RawSQL"),
    **_names("django.http django.http.response", "HttpResponse FileResponse HttpResponseRedirect "
                                                 "HttpResponsePermanentRedirect"),
    **_names("django.shortcuts", "redirect render get_object_or_404 get_list_or_404"),
    **_names("django.urls", "reverse reverse_lazy"),
    **_names("django.template", "Template"),
    **_names("django.template.loader", "render_to_string"),
    **_names("django.template.response", "TemplateResponse SimpleTemplateResponse"),
    **_names("django.template.defaultfilters", "escape"),
    **_names("django.utils.html", "conditional_escape escape escapejs format_html mark_safe"),
    **_names("django.utils.safestring", "mark_safe SafeString SafeText"),
    **_names("django.utils.http", "url_has_allowed_host_and_scheme is_safe_url"),
    **_names("django.views.decorators.csrf", "csrf_exempt"),
}


@dataclass
class Module:
    name: str
    pf: ParsedFile
    is_test: bool
    is_package: bool
    aliases: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Symbol:
    module: str
    qualname: str
    kind: str  # "function" | "class" | "method" | "assign"
    node: ast.AST = field(compare=False, hash=False)
    spec: str = ""  # the arguments the node was read with (checks/py/callargs.py)


def _is_venv_dir(d: Path) -> bool:
    return ((d / "pyvenv.cfg").is_file() or (d / "lib" / "site-packages").is_dir()
            or (d / "Lib" / "site-packages").is_dir())


def _dotted(parts: tuple[str, ...]) -> str:
    return ".".join(parts)


def _written(node: ast.AST) -> Optional[str]:
    names: list = []
    while isinstance(node, ast.Attribute):
        names.append(node.attr)
        node = node.value
    return ".".join([node.id, *reversed(names)]) if isinstance(node, ast.Name) else None


class _Target(str):
    """What a name is bound to, with how many of its leading parts the statement imports as modules. 0: a plain
    `import a.b`, whose paths are kept per module."""
    mods = 0

    def __new__(cls, target: str, mods: int) -> "_Target":
        got = super().__new__(cls, target)
        got.mods = mods
        return got

    def __reduce__(self):  # a copy, as the report makes of a route, is the plain name
        return str, (str(self),)


_ABOVE = re.compile(r"^__above\d+__(\.|$)")


def _climb(node: ast.ImportFrom, pkg: str) -> list:
    """The package a relative import starts from, as name parts. One that climbs to the top of the module name or
    past it (the name starts at a marked folder) starts at a name no library has."""
    parts = pkg.split(".") if pkg else []
    up = node.level - 1
    if up and up >= len(parts):
        return [f"__above{up - len(parts) + 1}__"]
    return parts[:len(parts) - up]


def _imported(node: ast.AST, pkg: str) -> list:
    """(local name, dotted target) for each name an import statement binds; a star gives ("*", module)."""
    if isinstance(node, ast.Import):
        return [(a.asname, _Target(a.name, a.name.count(".") + 1)) if a.asname
                else (a.name.split(".")[0], _Target(a.name.split(".")[0], 0)) for a in node.names]
    base = node.module or ""
    if node.level:
        parts = _climb(node, pkg)
        if base:
            parts.append(base)
        base = ".".join(parts)
    mods = base.count(".") + 1 if base else 0
    out = []
    for a in node.names:
        if a.name == "*":
            if base:
                out.append(("*", base))
        else:
            out.append((a.asname or a.name, _Target(f"{base}.{a.name}" if base else a.name, mods or 1)))
    return out


def _stored(target: ast.AST) -> list:
    return [n.id for n in ast.walk(target) if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del))]


def _catches_import_error(handler: ast.ExceptHandler) -> bool:
    types = handler.type.elts if isinstance(handler.type, ast.Tuple) else [handler.type]
    return any(isinstance(t, ast.Name) and t.id in ("ImportError", "ModuleNotFoundError") for t in types)


def _value_key(node: ast.AST) -> tuple:
    """A flat key of an expression, equal for equal source. No recursion: `ast.dump` fails on deep input."""
    out: list = []
    for n in ast.walk(node):
        out.append(type(n).__name__)
        for _name, value in ast.iter_fields(n):
            if isinstance(value, list):
                out.append(len(value))
            elif not isinstance(value, ast.AST):
                out.append(repr(value) if not isinstance(value, int) else hex(value))
    return tuple(out)


def _is_stub_def(node: ast.AST) -> bool:
    """A property setter or an `@overload` signature: no second definition of the name."""
    for d in node.decorator_list:
        leaf = d.attr if isinstance(d, ast.Attribute) else getattr(d, "id", "")
        if leaf == "overload" or isinstance(d, ast.Attribute) and leaf in ("setter", "getter", "deleter"):
            return True
    return False


def _meanings(statements: list, pkg: str) -> dict:
    """What a block of statements binds, and a class body in it as `Class.name`: {name: {meaning key: (kind,
    payload)}} with kind "def" (node), "assign" (statement), "import" (target) or "other". The same target
    imported twice, or the same value assigned twice, is one meaning. Function bodies are not entered."""
    seen: dict = {}

    def add(name: str, key: tuple, kind: str, payload) -> None:
        if name != "_":
            seen.setdefault(name, {}).setdefault(key, (kind, payload))

    def assign(st: ast.AST, target: ast.AST, value: ast.AST, optional: set, prefix: str) -> None:
        if not isinstance(target, ast.Name):
            for name in _stored(target):
                add(prefix + name, ("o", id(st)), "other", None)
        elif not (target.id in optional and isinstance(value, ast.Constant) and value.value is None):
            add(prefix + target.id, ("a", _value_key(value)), "assign", st)  # not `except ImportError: name = None`

    todo: list = []  # (statement, class prefix, names an import failure may set to None), the next one last

    def push(body: list, prefix: str, optional: set) -> None:
        todo.extend((st, prefix, optional) for st in reversed(body))

    push(statements, "", set())
    while todo:  # not recursion: a long `elif` chain nests as deep as it is long
        st, prefix, optional = todo.pop()
        if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if not _is_stub_def(st):
                add(prefix + st.name, ("n", id(st)), "def", st)
                if isinstance(st, ast.ClassDef) and not prefix:
                    push(st.body, st.name + ".", set())
            continue
        if isinstance(st, ast.Try):
            tried = {name for x in st.body if isinstance(x, (ast.Import, ast.ImportFrom))
                     for name, _ in _imported(x, pkg)}
            push(st.finalbody, prefix, optional)
            push(st.orelse, prefix, optional)
            for h in reversed(st.handlers):
                push(h.body, prefix, optional | tried if _catches_import_error(h) else optional)
            push(st.body, prefix, optional)
            continue
        if hasattr(ast, "Match") and isinstance(st, ast.Match):
            for case in reversed(st.cases):
                push(case.body, prefix, optional)
            continue
        push(getattr(st, "orelse", []), prefix, optional)
        push(getattr(st, "body", []), prefix, optional)
        if isinstance(st, (ast.Import, ast.ImportFrom)):
            for name, target in _imported(st, pkg):
                if name != "*":
                    add(prefix + name, ("i", target), "import", target)
        elif isinstance(st, ast.Assign):
            for t in st.targets:
                assign(st, t, st.value, optional, prefix)
        elif isinstance(st, ast.AnnAssign) and st.value is not None:
            assign(st, st.target, st.value, optional, prefix)
        elif isinstance(st, (ast.AugAssign, ast.For, ast.AsyncFor)):
            for name in _stored(st.target):
                add(prefix + name, ("o", id(st)), "other", None)
        elif isinstance(st, ast.Delete):
            for t in st.targets:
                for name in _stored(t):
                    add(prefix + name, ("o", id(st)), "other", None)
    return seen


def _rebound(tree: ast.Module, pkg: str) -> dict:
    """The names (and `Class.name`s) a module binds in more than one way at module level or through `global`."""
    seen = _meanings(tree.body, pkg)

    def add(name: str, key: tuple, kind: str, payload) -> None:
        seen.setdefault(name, {}).setdefault(key, (kind, payload))

    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        declared = {name for n in ast.walk(fn) if isinstance(n, ast.Global) for name in n.names}
        if not declared:
            continue
        for n in ast.walk(fn):
            if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)):
                written = [n.id]
            elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n is not fn:
                written = [n.name]
            elif isinstance(n, (ast.Import, ast.ImportFrom)):
                written = [name for name, _ in _imported(n, pkg)]
            else:
                continue
            for name in written:
                if name in declared:
                    add(name, ("o", id(fn)), "other", None)
    return {name: meanings for name, meanings in seen.items() if len(meanings) > 1}


_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)


def _enclosing(tree: ast.AST) -> dict:
    """{id(node): the functions whose body holds it, outermost first}. Decorators and defaults are outside."""
    out: dict = {}
    todo: list = [(tree, ())]
    while todo:
        node, chain = todo.pop()
        body = {id(st) for st in node.body} if isinstance(node, _FUNCTIONS) else ()
        for child in ast.iter_child_nodes(node):
            inner = chain + (node,) if id(child) in body else chain
            if inner:
                out[id(child)] = inner
            todo.append((child, inner))
    return out


def _locals(fn: ast.AST, pkg: str) -> dict:
    """What a function binds for itself, parameters and every other kind of binding included."""
    seen = _meanings(fn.body, pkg)
    declared: set = set()
    stored: list = []
    todo: list = list(fn.body)
    while todo:
        n = todo.pop()
        if isinstance(n, (ast.Global, ast.Nonlocal)):
            declared.update(n.names)
        elif isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)):
            stored.append(n.id)
        elif isinstance(n, ast.ExceptHandler) and n.name:
            stored.append(n.name)
        if not isinstance(n, (*_FUNCTIONS, ast.ClassDef, ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp,
                              ast.GeneratorExp)):
            todo.extend(ast.iter_child_nodes(n))
    args = fn.args
    for a in [*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg]:
        if a is not None:
            seen.setdefault(a.arg, {}).setdefault(("p", id(a)), ("other", None))
    for name in stored:
        if name != "_":
            seen.setdefault(name, {("o", id(fn)): ("other", None)})
    return {name: meanings for name, meanings in seen.items() if name.split(".")[0] not in declared}


class PyProject:
    def __init__(self, root: Path):
        self.root = root
        self.modules: dict[str, Module] = {}
        self.unparsed: list[ParsedFile] = []
        self._aliases: dict[str, Module] = {}
        self._local: dict[str, dict[str, Module]] = {}  # module -> Lambda-root-relative names
        self._by_rel: dict[str, Module] = {}
        self._symbols: dict[str, dict[str, Symbol]] = {}
        self._bindings: dict[str, dict[str, str]] = {}
        self._stars: dict[str, list[str]] = {}
        self._library_stars: dict[str, dict[str, str]] = {}
        self._venv_cache: dict[tuple[str, ...], bool] = {}
        # Module names (and package prefixes) of .py files the engine could not analyze:
        # unparsed files and files under skipped directories inside the target.
        self._unresolved_mods: set[str] = set()
        # Package names of links and folders the walk did not enter. What is behind them is not listed: an import
        # at or below one of these is unresolved unless a scanned module answers it.
        self._unread_prefixes: set[str] = set()
        self._unparsed_mods: dict[str, ParsedFile] = {}  # module names of files that exist but did not parse
        self._unparsed_rels: dict[str, ParsedFile] = {}
        self.skipped_dirs: dict[str, int] = {}
        self._roots: set[tuple[str, ...]] = {()}
        self._rebound: dict[str, dict] = {}
        self._cand_cache: dict[tuple, tuple] = {}
        self._relmap: dict[str, dict] = {}  # module -> {target of a relative import: the file, by folder}
        self._suffix: Optional[dict] = None  # dotted path ending -> non-test files
        self._top: dict[str, set] = {}  # names a module binds by an import outside any function
        self._scopes: dict[str, Module] = {}  # a module as a function body sees it (`at`)
        self._enclosing: dict[str, dict] = {}
        self._locals: dict[int, dict] = {}
        self._lookups: dict[tuple[str, str], tuple] = {}
        self._dotted_imports: dict[str, set] = {}  # module -> the `a.b.c` of its plain imports
        self._module_names: dict[str, set] = {}  # module -> what its body binds (`_may_bind`)
        self.overrides_unread = False  # `dependency_overrides` is used in a way that does not show every key
        self._build()
        self._replacements()

    def _skip_part(self, parts: tuple[str, ...], i: int) -> bool:
        p = parts[i]
        if p in _EXTRA_SKIP or p.endswith(".egg-info"):
            return True
        if p in _VENV_NAMES:
            key = parts[:i + 1]
            hit = self._venv_cache.get(key)
            if hit is None:
                hit = self._venv_cache[key] = _is_venv_dir(self.root.joinpath(*key))
            return hit
        return False

    def _skipped(self, rel_parts: tuple[str, ...]) -> bool:
        return any(self._skip_part(rel_parts, i) for i in range(len(rel_parts) - 1))

    # -- construction -------------------------------------------------

    def _build(self) -> None:
        root = self.root
        files: list[tuple[Path, tuple[str, ...]]] = []
        for path in iter_files(root, (".py",)):
            parts = path.relative_to(root).parts
            if not self._skipped(parts):
                files.append((path, parts))
        files.sort(key=lambda t: t[1])

        roots = self._roots
        for path in iter_named_files(root, _ROOT_MARKERS):
            parts = path.relative_to(root).parts
            if self._skipped(parts):
                continue
            d = parts[:-1]
            roots.add(d)
            if (path.parent / "src").is_dir():
                roots.add(d + ("src",))

        def candidate_names(parts: tuple[str, ...], is_pkg: bool) -> list[str]:
            containing = sorted((r for r in roots if parts[:len(r)] == r), key=len, reverse=True)
            names: list[str] = []
            for r in containing:
                sub = parts[len(r):]
                sub = sub[:-1] if is_pkg else sub[:-1] + (sub[-1][:-3],)
                if not sub:
                    sub = (r[-1] if r else root.name,)
                n = _dotted(sub)
                if n not in names:
                    names.append(n)
            return names

        for path, parts in files:
            pf = parse_file(path, root)
            is_pkg = parts[-1] == "__init__.py"
            names = candidate_names(parts, is_pkg)
            if pf.tree is None:
                self.unparsed.append(pf)
                self._unresolved_mods.update(names)
                self._unparsed_rels["/".join(parts)] = pf
                for n in names:
                    self._unparsed_mods.setdefault(n, pf)
                continue
            canonical = next((n for n in names if n not in self.modules), None)
            if canonical is None:
                # Every candidate name is taken (e.g. foo.py beside foo/__init__.py):
                # keep the file as a module under a unique path-derived name so it is
                # still analyzed rather than silently dropped.
                stem = parts[:-1] if is_pkg else parts[:-1] + (parts[-1][:-3],)
                canonical = base = _dotted(stem) + "__dup"
                k = 2
                while canonical in self.modules:
                    canonical = f"{base}{k}"
                    k += 1
                names = [canonical]
            mod = Module(canonical, pf, env.is_test_file("/".join(parts)), is_pkg,
                         [n for n in names if n != canonical])
            self.modules[canonical] = mod
            self._by_rel["/".join(parts)] = mod
        self._scan_skipped({p for p, _ in files}, candidate_names)
        self._lambda_roots(files)
        for mod in self.modules.values():
            for a in mod.aliases:
                self._aliases.setdefault(a, mod)
        for mod in self.modules.values():
            self._index(mod)
        self._yield_library_stars()

    def _replacements(self) -> None:
        """`module.name = ...` on a project symbol, and a key of `dependency_overrides`, is one more binding of
        that symbol. Test files may replace what they like."""
        found: list = []
        for mod in self.modules.values():
            if mod.is_test or not ("dependency_overrides" in mod.pf.text or self._bindings[mod.name]):
                continue
            for node in ast.walk(mod.pf.tree):
                keys: list = []
                if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                    for t in node.targets if isinstance(node, ast.Assign) else [node.target]:
                        if isinstance(t, ast.Attribute) and t.attr == "dependency_overrides":
                            keys += node.value.keys if isinstance(node.value, ast.Dict) else []
                        elif isinstance(t, ast.Attribute):
                            found += self._attribute_target(mod, t, node)
                        elif isinstance(t, ast.Subscript) and isinstance(t.value, ast.Attribute) \
                                and t.value.attr == "dependency_overrides":
                            keys.append(t.slice)
                elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "update" \
                        and isinstance(node.func.value, ast.Attribute) \
                        and node.func.value.attr == "dependency_overrides":
                    keys += [k for a in node.args if isinstance(a, ast.Dict) for k in a.keys]
                for key in keys:
                    written = _written(key) if key is not None else None
                    if not written:
                        continue
                    sym = self.resolve(self.at(mod.name, key, written), written, True)
                    if sym is not None:
                        found.append((sym.module.partition("#")[0], sym.qualname, node))
            if "dependency_overrides" in mod.pf.text:
                self.overrides_unread = self.overrides_unread or not self._overrides_read(mod)
        for module, name, node in found:
            meanings = self._rebound[module].setdefault(name, {})
            if not meanings:
                sym = self._symbols[module].get(name)
                if sym is not None:
                    kind = "assign" if sym.kind == "assign" else "def"
                    meanings[("a" if kind == "assign" else "n", id(sym.node))] = (kind, sym.node)
                elif name in self._bindings[module]:
                    target = self._bindings[module][name]
                    meanings[("i", target)] = ("import", target)
            meanings[("r", id(node))] = ("other", None)

    def _overrides_read(self, mod: Module) -> bool:
        """Every use of `dependency_overrides` in `mod` shows which dependencies it replaces."""
        def of_overrides(n) -> bool:
            return isinstance(n, ast.Attribute) and n.attr == "dependency_overrides"

        def named(key: Optional[ast.expr]) -> bool:
            """A function or class, or an import: not a parameter, a loop variable or a built value."""
            written = _written(key) if key is not None else None
            if not written:
                return False
            here = self.at(mod.name, key, written)
            sym = self.resolve(here, written, True)
            if sym is None:
                return self.binding(here, written.split(".")[0]) is not None
            return "#" not in sym.module or sym.kind != "assign"

        def mapping(value) -> bool:
            return isinstance(value, ast.Dict) and all(named(k) for k in value.keys) or of_overrides(value)

        seen: set = set()  # the uses that are accounted for
        for node in ast.walk(mod.pf.tree):
            used, ok = None, True
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                for t in node.targets if isinstance(node, ast.Assign) else [node.target]:
                    if of_overrides(t):
                        seen.add(id(t))
                        if node.value is not None and not mapping(node.value):
                            return False
                        if of_overrides(node.value):
                            seen.add(id(node.value))
            elif isinstance(node, ast.Subscript) and of_overrides(node.value):
                used, ok = node.value, isinstance(node.ctx, ast.Del) or isinstance(node.ctx, ast.Load) or named(node.slice)
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and of_overrides(node.func.value):
                method = node.func.attr
                if method in ("clear", "pop", "get", "copy", "keys"):
                    used = node.func.value
                elif method == "update":
                    used, ok = node.func.value, not node.keywords and all(mapping(a) for a in node.args)
                    seen.update(id(a) for a in node.args if of_overrides(a))
            if not ok:
                return False
            if used is not None:
                seen.add(id(used))
        return all(id(n) in seen for n in ast.walk(mod.pf.tree) if of_overrides(n))

    def assigned_to_class(self, cls: Symbol, attr: str) -> bool:
        """`SomeClass.<attr> = ...` written for `cls` outside its body, also through a module."""
        hit = self.__dict__.get("_class_assigns")
        if hit is None:
            hit = self._class_assigns = set()
            for mod in self.iter_modules():
                for n in ast.walk(mod.pf.tree):
                    if isinstance(n, ast.Attribute) and not isinstance(n.ctx, ast.Load):
                        name = _written(n.value)
                        got = self.resolve(self.at(mod.name, n, name), name, True) if name else None
                        if got is not None and got.kind == "class":
                            hit.add((got.module, got.qualname, n.attr))
        return (cls.module, cls.qualname, attr) in hit

    def _attribute_target(self, mod: Module, target: ast.Attribute, node: ast.AST) -> list:
        """[(module, name, statement)] for an assignment to an attribute that is a project module's or class's."""
        written = _written(target.value)
        if not written:
            return []
        here = self.at(mod.name, target, written)
        bound = self.binding(here, written.split(".")[0])
        owner = None
        if bound is not None:
            full = ".".join([bound, *written.split(".")[1:]])
            owner = self._find(mod, full, True)
        if owner is not None:
            name = target.attr
            return [(owner.name, name, node)] if name in self._symbols[owner.name] \
                or name in self._bindings[owner.name] else []
        sym = self.resolve(here, written, True)
        if sym is None or sym.kind != "class":
            return []
        module, name = sym.module.partition("#")[0], f"{sym.qualname}.{target.attr}"
        return [(module, name, node)] if name in self._symbols[module] else []

    def _lambda_roots(self, files: list) -> None:
        """A Lambda deployment package is rooted at the handler's directory, so its modules
        import each other by bare name (`from db import q`). For every module under such a
        directory (the deepest one wins) record the root-relative names of its siblings;
        `_find` consults them for that module's imports only. Canonical names never change."""
        from checks.py.lambda_util import is_lambda_source
        dirs: set = set()
        for _path, parts in files:
            mod = self._by_rel.get("/".join(parts))
            if mod is not None and len(parts) > 1 and is_lambda_source(mod.pf.text):
                dirs.add(parts[:-1])
        for rel_path, mod in self._by_rel.items():
            parts = tuple(rel_path.split("/"))
            under = [d for d in dirs if parts[:len(d)] == d and len(parts) > len(d)]
            if not under:
                continue
            d = max(under, key=len)
            local: dict = {}
            for other_rel, other in self._by_rel.items():
                oparts = tuple(other_rel.split("/"))
                if oparts[:len(d)] != d or len(oparts) == len(d):
                    continue
                pkg = oparts[-1] == "__init__.py"
                sub = oparts[len(d):-1] if pkg else oparts[len(d):-1] + (oparts[-1][:-3],)
                if sub:
                    local.setdefault(_dotted(sub), other)
            self._local[mod.name] = local

    def _candidates(self, importer: Module, name: str, guard: bool = False, suffix: bool = True) -> list:
        """The files an import of `name` in `importer` may load: parsed modules, or the ParsedFile of one that did
        not parse."""
        return self._files_for(importer, name, guard, suffix)[0]

    def _files_for(self, importer: Module, name: str, guard: bool, suffix: bool = True) -> tuple:
        """(files, the one to read when there are several and the name has no module of its own, whether they are
        matched by the ending of their path alone).

        Any folder above the importer may be on the run-time path, marker or not; a marked root nearest to the
        importer wins over the folders above it. With nothing there, any project file (tests left out) whose path
        ends in the dotted name may be it. A bare name could as well be a library, so from a package folder or by
        its ending it is only taken for a guard (`guard`). A name of the standard library is no exception: the
        project's folder comes first on the path."""
        key = (importer.name, name, guard, suffix)
        hit = self._cand_cache.get(key)
        if hit is not None:
            return hit
        relative = self._relmap.get(importer.name, {})
        local = self._local.get(importer.name, {}).get(name)
        if name in relative:
            got = relative[name]
            hit = ([got] if got is not None else [], None, False)
        elif local is not None:
            hit = ([local], None, False)
        else:
            parts = tuple(name.split("."))
            here = tuple(importer.pf.rel.replace("\\", "/").split("/"))[:-1]
            script = self._script_dir(importer)
            library = parts[0] in sys.stdlib_module_names
            bare = len(parts) == 1 and not guard
            # A Lambda module has its own matching by name (checks/py/lambda_imports.py): only the marked roots and
            # the script folder are searched for it.
            lambda_code = importer.name in self._local and not guard
            nearest = max((i for i in range(len(here) + 1) if here[:i] in self._roots), default=0)
            found: dict = {}  # rel -> (depth of the folder, marked root or script folder, the file)
            for base in [*(here[:i] for i in range(len(here) + 1)), script]:
                marked = base in self._roots or bool(script) and base == script
                if not marked and (lambda_code or bare and self._is_package_dir(base)):
                    continue
                stem = "/".join(base + parts)
                for rel in (stem + "/__init__.py", stem + ".py"):
                    got = self._by_rel.get(rel) or self._unparsed_rels.get(rel)
                    if got is not None:
                        found[rel] = (len(base), marked, got)  # a package beats a module of the same folder
                        break
            if any(i >= nearest for i, _, _ in found.values()):
                found = {rel: v for rel, v in found.items() if v[0] >= nearest}
            files = [v[2] for v in found.values()]
            first = next((v[2] for v in found.values() if v[1]), None)
            ending = False
            if not files and suffix and (guard or not library) and not lambda_code and (len(parts) > 1 or guard):
                files = [got for got in self._by_suffix(name) if got is not importer.pf and got is not importer
                         and getattr(got, "pf", None) is not importer.pf]
                ending = bool(files)
            if first is None and guard:
                first = next((f for f in files if isinstance(f, Module)), None)
            hit = (files, first, ending)
        self._cand_cache[key] = hit
        return hit

    def _is_package_dir(self, base: tuple) -> bool:
        return "/".join(base + ("__init__.py",)) in self._by_rel

    def _by_suffix(self, name: str) -> list:
        if self._suffix is None:
            self._suffix = {}
            for rel, got in [*self._by_rel.items(), *self._unparsed_rels.items()]:
                if env.is_test_file(rel):
                    continue
                stem = rel[:-3].split("/")
                if stem[-1] == "__init__":
                    stem.pop()
                for i in range(len(stem)):
                    self._suffix.setdefault(".".join(stem[i:]), []).append(got)
        return self._suffix.get(name, [])

    def _find(self, importer: Module, name: str, guard: bool = False) -> Optional[Module]:
        """Module `name` as imported from `importer`: a relative import by its folder, then the Lambda root, then
        the one file `_candidates` gives. With none or several there: the project's normal resolution, then a module
        or package in the importer's own directory."""
        relative = self._relmap.get(importer.name)
        if relative and name in relative:
            got = relative[name]
            return got if isinstance(got, Module) else None
        if name.split(".")[0] in sys.builtin_module_names:
            return None  # builtin/frozen modules are never project files
        local = self._local.get(importer.name)
        if local:
            got = local.get(name)
            if got is not None:
                return got
        near, first, _ = self._files_for(importer, name, guard)
        if len(near) == 1:
            return near[0] if isinstance(near[0], Module) else None  # None: that file did not parse
        got = self.module(name)
        if got is not None:
            return got
        parts = self._script_dir(importer)
        if parts:
            base = "/".join(parts + tuple(name.split(".")))
            got = self._by_rel.get(base + ".py") or self._by_rel.get(base + "/__init__.py")
            if got is not None:
                return got
        return first if isinstance(first, Module) else None

    def _relative_imports(self, mod: Module, pkg: str) -> None:
        """A relative import is read by the file's folder: the module name may belong to another file."""
        here = tuple(mod.pf.rel.replace("\\", "/").split("/"))[:-1]
        names = pkg.split(".") if pkg else []
        table: dict = {}

        def at(folder: tuple) -> Optional[object]:
            stem = "/".join(folder)
            for rel in ((stem + "/__init__.py", stem + ".py") if stem else ("__init__.py",)):
                got = self._by_rel.get(rel) or self._unparsed_rels.get(rel)
                if got is not None:
                    return got
            return None

        for node in ast.walk(mod.pf.tree):
            if not isinstance(node, ast.ImportFrom) or not node.level:
                continue
            up = node.level - 1
            # The level counts folders, whatever the module name is made of. A folder outside the scan is not read.
            base, inside = _climb(node, pkg), up <= len(here)
            climbs, folder = bool(up) and up >= len(names), here[:len(here) - up] if inside else ()

            def put(key: list, found_in: tuple) -> Optional[object]:
                got = table[".".join(key)] = at(found_in) if inside else None
                return got

            top = put(base, folder) if base else None
            for part in (node.module or "").split(".") if node.module else []:
                base, folder = base + [part], folder + (part,)
                top = put(base, folder)
            for a in node.names:
                got = put(base + [a.name], folder + (a.name,)) if a.name != "*" else None
                if climbs and top is None and got is None:
                    # never a library's name: what it is bound to is not known
                    self._unresolved_mods.add(".".join(base + ([a.name] if a.name != "*" else [])))
        if table:
            self._relmap[mod.name] = table

    def _script_dir(self, importer: Module) -> tuple[str, ...]:
        """The folder whose files `importer` imports by bare name when run as a script; () for the root and for a
        package folder, which has absolute-import semantics."""
        parts = tuple(importer.pf.rel.replace("\\", "/").split("/"))[:-1]
        return () if "/".join(parts + ("__init__.py",)) in self._by_rel else parts

    def module_for_import(self, importer: str, name: str, guard: bool = False) -> Optional[Module]:
        """The project module an import of `name` in module `importer` refers to."""
        m = self.module(importer)
        return self._find(m, name, guard) if m is not None else self.module(name)

    def _scan_skipped(self, scanned: set, candidate_names) -> None:
        """Record .py files inside the target that were skipped (vendored, virtualenv,
        build output): their module names are unresolved and their directories are
        reported once in a note. Links and folders not entered only give a name prefix."""
        root = self.root
        found, unentered = self._all_py()
        for parts in found:
            if root.joinpath(*parts) in scanned:
                continue
            top = self._skipped_top(parts[:-1])
            if top is None:
                continue
            self.skipped_dirs[top] = self.skipped_dirs.get(top, 0) + 1
            self._unresolved_mods.update(candidate_names(parts, parts[-1] == "__init__.py"))
        for parts in unentered:
            self._unread_prefixes.update(candidate_names(parts + ("__init__.py",), True))
            top = self._skipped_top(parts)
            if top is not None:
                self.skipped_dirs.setdefault(top, 1)          # in the note, whatever is behind it

    def _skipped_top(self, dirs: tuple[str, ...]) -> Optional[str]:
        """The outermost folder on this path that is skipped, or None."""
        for i in range(len(dirs)):
            if dirs[i] in _SKIP_DIRS or self._skip_part(dirs, i):
                return "/".join(dirs[:i + 1])
        return None

    def _all_py(self) -> tuple[list, list]:
        """The path parts of every .py file, skipped folders included, each once; and those of every link or
        folder that was not entered because it was read by another way, or could not be told."""
        root = self.root
        found: list[tuple[str, ...]] = []
        not_read: list[tuple[str, str | None]] = []
        dropped: list[tuple[str, str]] = []
        for folder, _dirs, names in walk(root, not_read, dropped=dropped):
            here = Path(folder)
            found += [(here / n).relative_to(root).parts for n in names
                      if fnmatch(n, "*.py") and (here / n).is_file()]
        return found, [Path(p).relative_to(root).parts for p, _ in not_read + dropped]

    def skipped_note(self) -> Optional[str]:
        if not self.skipped_dirs:
            return None
        items = sorted(self.skipped_dirs.items())
        n = len(items)
        shown = ", ".join(f"{d} ({c} file{'s' if c != 1 else ''})" for d, c in items[:10])
        if n > 10:
            shown += f", and {n - 10} more"
        return (f"{n} director{'y' if n == 1 else 'ies'} inside the target contain Python files that "
                f"were skipped (virtualenv, vendored or build directories): {shown}. Auth names "
                "imported from skipped code are reported as unknown, not protected.")

    def _index(self, mod: Module) -> None:
        tree = mod.pf.tree
        syms: dict[str, Symbol] = {}
        self._symbols[mod.name] = syms

        def add(qual: str, kind: str, node: ast.AST) -> None:
            syms.setdefault(qual, Symbol(mod.name, qual, kind, node))

        def visit(body: list) -> None:
            for st in body:
                if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    add(st.name, "function", st)
                elif isinstance(st, ast.ClassDef):
                    add(st.name, "class", st)
                    for sub in st.body:
                        if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            add(f"{st.name}.{sub.name}", "method", sub)
                elif isinstance(st, ast.Assign):
                    for t in st.targets:
                        if isinstance(t, ast.Name):
                            add(t.id, "assign", st)
                elif isinstance(st, ast.AnnAssign) and st.value is not None and isinstance(st.target, ast.Name):
                    add(st.target.id, "assign", st)
                elif isinstance(st, (ast.If, ast.With, ast.AsyncWith)):
                    visit(st.body)
                    if isinstance(st, ast.If):
                        visit(st.orelse)
                elif isinstance(st, ast.Try):
                    visit(st.body)
                    for h in st.handlers:
                        visit(h.body)
                    visit(st.orelse)
                    visit(st.finalbody)

        visit(tree.body)
        pkg = mod.name if mod.is_package else mod.name.rpartition(".")[0]
        self._relative_imports(mod, pkg)
        self._rebound[mod.name] = _rebound(tree, pkg)

        binds: dict[str, str] = {}
        stars: list[str] = []
        self._bindings[mod.name] = binds
        self._stars[mod.name] = stars
        from_star: dict[str, str] = {}  # names bound from _LIBRARY_STARS
        sources: dict[str, set] = {}  # name -> every target an import anywhere in the module gives it

        paths = self._dotted_imports[mod.name] = set()

        def bind(node: ast.AST, top: bool) -> None:
            if isinstance(node, ast.Import):
                paths.update(a.name for a in node.names if not a.asname)

            def put(k: str, v: str) -> None:
                if top:
                    binds[k] = v
                else:
                    binds.setdefault(k, v)

            for local, target in _imported(node, pkg):
                if local != "*":
                    sources.setdefault(local, set()).add(target)
                    put(local, target)
                    continue
                stars.append(target)
                if (not getattr(node, "level", 0) and target in _LIBRARY_STARS and self._find(mod, target) is None
                        and not self._names_unresolved(mod, target.split("."))):
                    for name in _LIBRARY_STARS[target]:
                        put(name, f"{target}.{name}")
                        from_star[name] = f"{target}.{name}"

        # Module-body imports (including top-level if/try/with) win over nested ones.
        top_nodes: set[int] = set()

        def top_walk(body: list) -> None:
            for st in body:
                if isinstance(st, (ast.Import, ast.ImportFrom)):
                    top_nodes.add(id(st))
                    bind(st, True)
                elif isinstance(st, (ast.If, ast.With, ast.AsyncWith)):
                    top_walk(st.body)
                    if isinstance(st, ast.If):
                        top_walk(st.orelse)
                elif isinstance(st, ast.Try):
                    top_walk(st.body)
                    for h in st.handlers:
                        top_walk(h.body)
                    top_walk(st.orelse)
                    top_walk(st.finalbody)

        top_walk(tree.body)
        self._top[mod.name] = set(binds)
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)) and id(node) not in top_nodes:
                bind(node, False)
        # Imports inside functions (an app factory's `if` / `else`) count as well: the first one is kept above.
        for name, targets in sources.items():
            if len(targets) > 1 and name not in syms and name not in self._top[mod.name] \
                    and name not in self._rebound[mod.name]:
                self._rebound[mod.name][name] = {("i", t): ("import", t) for t in sorted(targets)}
        if from_star:
            self._library_stars[mod.name] = from_star

    def _yield_library_stars(self) -> None:
        """A name a library star import bound is dropped again when the module defines it itself or a
        project module it also star-imports has it: that one may be what runs."""
        for name, from_star in self._library_stars.items():
            mod = self.modules[name]
            others = [m for m in (self._find(mod, src) for src in self._stars[name]) if m is not None]
            for local, target in from_star.items():
                if self._bindings[name].get(local) != target:
                    continue
                if local in self._symbols[name] or any(
                        local in self._symbols[m.name] or self._bindings[m.name].get(local, target) != target
                        for m in others):
                    del self._bindings[name][local]

    def unproven_binding(self, cls: Symbol, name: str) -> bool:
        """The body of class `cls` binds `name`, and not by exactly one plain assignment or definition: what the
        class ends up with is not proven."""
        body = getattr(cls.node, "body", [])
        meanings = _meanings(body, "").get(name)
        if not meanings:
            return False

        def plain(st: ast.stmt) -> bool:
            if isinstance(st, (*_FUNCTIONS, ast.ClassDef)):
                return st.name == name
            targets = st.targets if isinstance(st, ast.Assign) else [st.target] \
                if isinstance(st, ast.AnnAssign) and st.value is not None else []
            return any(isinstance(t, ast.Name) and t.id == name for t in targets)

        return len(meanings) > 1 or not any(plain(st) for st in body)

    # -- queries ------------------------------------------------------

    def module(self, name: str) -> Optional[Module]:
        return self.modules.get(name) or self._aliases.get(name) or self._scopes.get(name)

    def at(self, module: str, node: Optional[ast.AST], dotted: Optional[str]) -> str:
        """The module name to resolve `dotted` in, as written at `node`: where a function around `node` binds its
        head, a view of the module with what those functions bind laid over it; `module` otherwise. A function
        sees the names of the functions around it before the module's."""
        real = module.partition("#")[0]
        m = self.modules.get(real) or self._aliases.get(real)
        if m is None or node is None or not dotted:
            return module
        chains = self._enclosing.get(m.name)
        if chains is None:
            chains = self._enclosing[m.name] = _enclosing(m.pf.tree)
        chain = chains.get(id(node))
        if not chain:
            return module
        pkg = m.name if m.is_package else m.name.rpartition(".")[0]
        head = dotted.split(".")[0]
        found: dict = {}
        for fn in chain:
            own = self._locals.get(id(fn))
            if own is None:
                own = self._locals[id(fn)] = _locals(fn, pkg)
            found.update(own)
        if head not in found:
            return module
        key = f"{m.name}#{id(chain[-1])}"
        if key not in self._scopes:
            self._add_scope(key, m, found)
        return key

    def _add_scope(self, key: str, m: Module, found: dict) -> None:
        syms = dict(self._symbols[m.name])
        binds = dict(self._bindings[m.name])
        rebound = dict(self._rebound[m.name])
        names = {name.split(".")[0] for name in found}
        for table in (syms, binds, rebound):
            for name in [n for n in table if n.split(".")[0] in names]:
                del table[name]
        for name, meanings in found.items():
            if len(meanings) > 1:
                rebound[name] = meanings
            if "." in name:
                continue
            by_kind = {kind: payload for kind, payload in meanings.values()}
            if "def" in by_kind:
                node = by_kind["def"]
                kind = "class" if isinstance(node, ast.ClassDef) else "function"
                syms[name] = Symbol(key, name, kind, node)
                for st in node.body if kind == "class" else ():
                    if isinstance(st, _FUNCTIONS):
                        syms[f"{name}.{st.name}"] = Symbol(key, f"{name}.{st.name}", "method", st)
            elif "import" in by_kind:
                binds[name] = by_kind["import"]
            else:
                node = by_kind.get("assign") or ast.Pass()  # a parameter, a loop variable: not readable
                syms[name] = Symbol(key, name, "assign", node)
        self._scopes[key] = Module(key, m.pf, m.is_test, m.is_package)
        self._symbols[key], self._bindings[key], self._rebound[key] = syms, binds, rebound
        self._stars[key] = self._stars[m.name]
        self._top[key] = self._top[m.name]
        self._dotted_imports[key] = self._dotted_imports[m.name]
        if m.name in self._relmap:
            self._relmap[key] = self._relmap[m.name]
        if m.name in self._local:
            self._local[key] = self._local[m.name]

    def module_for_rel(self, rel: str) -> Optional[Module]:
        return self._by_rel.get(rel.replace("\\", "/"))

    def iter_modules(self, include_tests: bool = False) -> Iterator[Module]:
        for m in self.modules.values():
            if include_tests or not m.is_test:
                yield m

    def symbols(self, module: str) -> dict[str, Symbol]:
        m = self.module(module)
        return self._symbols.get(m.name, {}) if m else {}

    def binding(self, module: str, local: str) -> Optional[str]:
        m = self.module(module)
        return self._bindings.get(m.name, {}).get(local) if m else None

    def qualify(self, module: str, dotted: str) -> str:
        first, sep, rest = dotted.partition(".")
        target = self.binding(module, first)
        if target is None:
            return dotted
        return target + sep + rest if sep else target

    def _names_unresolved(self, importer: Module, full: list[str]) -> bool:
        names = [_dotted(tuple(full[:i])) for i in range(1, len(full) + 1)]
        if any(n in self._unresolved_mods for n in names):
            return True
        beside = _dotted(self._script_dir(importer))    # a link next to a script is imported by its bare name
        for i, n in enumerate(names):
            if n in self._unread_prefixes or beside and f"{beside}.{n}" in self._unread_prefixes:
                return not any(self._find(importer, below) is not None for below in names[i:])
        return False                               # a scanned module at or below the prefix answers the import

    def local_unresolved(self, module: str, dotted: str) -> bool:
        """True when `dotted`, as seen from `module`, is imported from a local module the
        engine could not analyze (unparsed or skipped): its real behaviour is invisible."""
        if not self._unresolved_mods and not self._unread_prefixes:
            return False
        return self._unres(module, tuple(dotted.split(".")), set(), 0)

    def _unres(self, module: str, parts: tuple[str, ...], seen: set, hops: int) -> bool:
        m = self.module(module)
        if m is None or hops > _MAX_HOPS or not parts or (m.name, parts) in seen:
            return False
        seen.add((m.name, parts))
        if self._symbols[m.name].get(_dotted(parts)) is not None:
            return False
        target = self._bindings[m.name].get(parts[0])
        if target is not None:
            full = target.split(".") + list(parts[1:])
            if self._names_unresolved(m, full):
                return True
            for i in range(len(full), 0, -1):
                name = _dotted(tuple(full[:i]))
                found_mod = self._find(m, name)
                if found_mod is not None:
                    if i == len(full):
                        return False
                    return self._unres(found_mod.name, tuple(full[i:]), seen, hops + 1)
            return False
        if not parts[0].startswith("_"):
            for src in self._stars[m.name]:
                sm = self._find(m, src)
                if self._names_unresolved(m, src.split(".")) or self._unres(sm.name if sm is not None else src, parts, seen, hops + 1):
                    return True
        return False

    def unparsed_import(self, importer: Module, name: str) -> Optional[ParsedFile]:
        """The unparsed file an import of `name` in `importer` loads, None when a parsed module answers."""
        if not self._unparsed_mods or self._find(importer, name) is not None:
            return None
        name = _ABOVE.sub("", name)
        hit = self._unparsed_mods.get(name)
        if hit is not None:
            return hit
        parts = tuple(importer.pf.rel.replace("\\", "/").split("/"))[:-1]
        base = "/".join(parts + tuple(name.split(".")))
        return self._unparsed_rels.get(base + ".py") or self._unparsed_rels.get(base + "/__init__.py")

    def is_unparsed(self, name: str) -> bool:
        return name in self._unparsed_mods and self.module(name) is None

    def unparsed_origin(self, module: str, dotted: str) -> bool:
        """True when `dotted`, as seen from `module`, comes from a project file that exists but could not be
        parsed: imported from it, or bound to what such an import returns."""
        if not self._unparsed_mods:
            return False
        return self._origin(module, tuple(dotted.split(".")), set(), 0)

    def _origin(self, module: str, parts: tuple[str, ...], seen: set, hops: int) -> bool:
        m = self.module(module)
        if m is None or hops > _MAX_HOPS or not parts or not all(parts) or (m.name, parts) in seen:
            return False
        seen.add((m.name, parts))
        for i in range(len(parts), 0, -1):
            sym = self._symbols[m.name].get(_dotted(parts[:i]))
            if sym is None:
                continue
            if sym.kind != "assign":
                return False
            value = getattr(sym.node, "value", None)
            if isinstance(value, ast.Call):
                value = value.func
            names: list[str] = []
            while isinstance(value, ast.Attribute):
                names.append(value.attr)
                value = value.value
            if not isinstance(value, ast.Name):
                return False
            names.append(value.id)
            return self._origin(m.name, tuple(reversed(names)) + parts[i:], seen, hops + 1)
        target = self._bindings[m.name].get(parts[0])
        if target is not None:
            full = target.split(".") + list(parts[1:])
            for i in range(len(full), 0, -1):
                name = _dotted(tuple(full[:i]))
                found = self._find(m, name)
                if found is not None:
                    return i < len(full) and self._origin(found.name, tuple(full[i:]), seen, hops + 1)
                if self.unparsed_import(m, name) is not None:
                    return True
            return False
        if parts[0].startswith("_") or hasattr(builtins, parts[0]):
            return False
        for src in self._stars[m.name]:
            sm = self._find(m, src)
            if sm is None and self.unparsed_import(m, src) is not None:
                return True
            if sm is not None and self._origin(sm.name, parts, seen, hops + 1):
                return True
        return False

    # -- names with more than one meaning -----------------------------

    def lookup(self, module: str, dotted: str) -> tuple:
        """(ambiguous, redefined, outcomes, `by_ending`) for `dotted` as seen from `module`. Ambiguous: some hop to it (a
        re-export, a star import, the module lookup, the head of a dotted name) has more than one definition or
        file. Redefined: ambiguous, and it is a function, class or import that differs, not only an assigned
        value. Outcomes: every Symbol it may stand for, and the dotted name of every library one."""
        key = (module, dotted)
        hit = self._lookups.get(key)
        if hit is None:
            out: dict = {}
            files: list = []
            m = self.module(module)
            if m is not None:
                self._walk_name(m, tuple(dotted.split(".")), out, files, set(), 0)
            many = bool(files) or len(out) > 1
            defined = [k for k in out if k[0] != "b"]
            hit = self._lookups[key] = (
                many, any(f != _BY_ENDING for f in files)
                or len(defined) > 1 and any(k[0] not in ("a", "o") for k in defined),
                [v for v in out.values() if v is not None], _BY_ENDING in files)
        return hit

    def ambiguous(self, module: str, dotted: str) -> bool:
        return self.lookup(module, dotted)[0]

    def redefined(self, module: str, dotted: str) -> bool:
        return self.lookup(module, dotted)[1]

    def by_ending(self, module: str, dotted: str) -> bool:
        """What `dotted` stands for is a file matched to a bare module name by the ending of its path alone."""
        return self.lookup(module, dotted)[3]

    def only_by_ending(self, importer: Module, name: str) -> bool:
        """The file an import of `name` in `importer` is read from was found only by the ending of its path: an
        installed package may have the same name. `lookup` counts that as one more meaning, so everything that
        asks whether it is proven which code a name is gets the answer there."""
        return self._files_for(importer, name, True)[2]

    def _walk_name(self, m: Module, parts: tuple, out: dict, files: list, seen: set, hops: int) -> None:
        if hops > _MAX_HOPS or not parts or not all(parts) or (m.name, parts) in seen:
            return
        seen.add((m.name, parts))
        rebound = self._rebound.get(m.name, {})
        head, qual = parts[0], _dotted(parts)

        def definition(key: tuple, node: ast.AST) -> None:
            if len(parts) == 1:
                out[key] = Symbol(m.name, head, "class" if isinstance(node, ast.ClassDef) else "function", node)
                return
            members = [st for st in getattr(node, "body", [])
                       if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)) and st.name == parts[1]]
            out[key] = Symbol(m.name, qual, "method", members[-1]) if members and len(parts) == 2 else None

        if head in rebound:
            for key, (kind, payload) in rebound[head].items():
                if kind == "import":
                    self._walk_target(m, payload, parts[1:], out, files, seen, hops)
                elif kind == "def":
                    definition(key, payload)
                elif kind == "assign" and len(parts) == 1:
                    out[key] = Symbol(m.name, head, "assign", payload)
                else:
                    out[key] = None
            return
        if len(parts) > 1 and qual in rebound:
            for key, (kind, node) in rebound[qual].items():
                if kind == "import":
                    self._walk_target(m, node, (), out, files, seen, hops)
                elif node is None:
                    out[key] = None
                else:
                    out[key] = Symbol(m.name, qual, "method" if kind == "def" else "assign", node)
            return
        sym = self._symbols[m.name].get(qual)
        if sym is not None:
            out[("a" if sym.kind == "assign" else "n", id(sym.node))] = sym
        elif head in self._bindings[m.name]:
            self._walk_target(m, self._bindings[m.name][head], parts[1:], out, files, seen, hops)
        if head.startswith("_"):
            return
        for src in self._stars[m.name]:
            sm = self._find(m, src, True)
            if sm is None:
                continue
            near = [c for c in self._candidates(m, src, True) if isinstance(c, Module)]
            had = len(out)
            for c in near[:_MAX_TWINS] if len(near) > 1 else [sm]:
                self._walk_name(c, parts, out, files, seen, hops + 1)
            if len(out) > had:
                if len(near) > 1:
                    files.append(src)
                if self.only_by_ending(m, src):
                    files.append(_BY_TAIL)

    def _binds(self, pk: Module, name: str) -> bool:
        """The package binds `name` itself, so `from package import name` gives that before any submodule."""
        if name in self._symbols[pk.name] or name in self._rebound[pk.name] or name in self._top[pk.name]:
            return True
        return any(sm is not None and (name in self._symbols[sm.name] or name in self._top[sm.name])
                   for sm in (self._find(pk, src, True) for src in self._stars[pk.name]))

    def _module_parts(self, m: Module, target: str, full: tuple) -> int:
        """How many leading parts of `full` the import that bound `target` loads as modules."""
        mods = getattr(target, "mods", 0)
        if mods:
            return mods
        for path in self._dotted_imports.get(m.name, ()):
            parts = path.split(".")
            n = 0
            while n < min(len(parts), len(full)) and parts[n] == full[n]:
                n += 1
            mods = max(mods, n)
        return mods or 1

    def _may_bind(self, mod: Module, name: str) -> bool:
        """`from <mod> import name` may give something: the module body binds `name`, it is a submodule, or what
        the module binds cannot be read off it, here or in what it star-imports."""
        todo, seen = [mod], {mod.name}
        while todo:  # not recursion: star imports can chain through many modules
            m = todo.pop()
            names = self._module_names.get(m.name)
            if names is None:
                pkg = m.name if m.is_package else m.name.rpartition(".")[0]
                names = self._module_names[m.name] = {*_meanings(m.pf.tree.body, pkg), *self._top[m.name]}
                for n in ast.walk(m.pf.tree):
                    if isinstance(n, ast.Global):
                        names.update(n.names)
            if name in names or "__getattr__" in names or "globals()" in m.pf.text \
                    or "sys.modules[__name__]" in m.pf.text:
                return True
            if m.is_package:
                folder = m.pf.rel.replace("\\", "/").rpartition("/")[0]
                stem = f"{folder}/{name}" if folder else name
                if any(rel in self._by_rel or rel in self._unparsed_rels
                       for rel in (stem + ".py", stem + "/__init__.py")) or (self.root / stem).is_dir():
                    return True
            for src in self._stars[m.name]:
                sm = self._find(m, src, True)
                if sm is None:
                    if src not in _LIBRARY_STARS:
                        return True
                elif sm.name not in seen:
                    seen.add(sm.name)
                    todo.append(sm)
        return False

    def _matching(self, m: Module, full: tuple, i: int, guard: bool, suffix: bool = True) -> tuple:
        """(whether several files match the module `full[:i]`, the files that count). Of several files, one counts
        only if it may have the next name of the import, or did not parse. With none, the import is a library's."""
        files = self._candidates(m, _dotted(full[:i]), guard, suffix)
        if len(files) < 2 or i >= len(full):
            return len(files) > 1, files
        return True, [f for f in files if not isinstance(f, Module) or self._may_bind(f, full[i])]

    def _package_step(self, m: Module, full: tuple, target: str) -> Optional[tuple]:
        """(package, how many parts name it) for the first package on the way to `full` that binds the next
        part although a submodule of that name exists. The module path of an import is never looked up in a
        package: `from a.b import n` loads the module `a.b`, whatever `a` calls `b`. Only the step from it to
        `n`, and the steps after that, are."""
        for j in range(max(1, self._module_parts(m, target, full)), len(full)):
            pk = self._find(m, _dotted(full[:j]), True)
            if pk is None or not pk.is_package or pk.pf is m.pf:
                continue
            if self._binds(pk, full[j]) and self._find(m, _dotted(full[:j + 1]), True) is not None:
                return pk, j
        return None

    def _walk_target(self, m: Module, target: str, rest: tuple, out: dict, files: list, seen: set,
                     hops: int) -> None:
        full = tuple(target.split(".")) + rest
        step = self._package_step(m, full, target)
        if step is not None:
            pk, j = step
            had = len(out), len(files)
            self._walk_name(pk, full[j:], out, files, seen, hops + 1)
            if (len(out), len(files)) == had:
                files.append(_dotted(full[:j + 1]))  # what the package binds cannot be read
            if self.only_by_ending(m, _dotted(full[:j])):
                files.append(_BY_TAIL)
            return
        for i in range(len(full), 0, -1):
            found = self._find(m, _dotted(full[:i]), True)
            if found is None:
                continue
            several, matching = self._matching(m, full, i, True)
            if several and not matching:
                break  # none of these files has the name: the import is the library's
            if len(matching) > 1 or any(len(self._candidates(m, _dotted(full[:j]), True, False)) > 1 for j in range(1, i)):
                files.append(_dotted(full[:i]))
            near = [c for c in matching if isinstance(c, Module)] if several else [found]
            if not near:
                files.append(_dotted(full[:i]))  # only a file that did not parse has it
            before = set(out)
            for c in near[:_MAX_TWINS]:
                if i == len(full):
                    out[("m", c.name)] = None
                    continue
                had = len(out)
                self._walk_name(c, full[i:], out, files, seen, hops + 1)
                if len(near) > 1 and len(out) == had:
                    out[("m", c.name)] = None
            if i > 1 and self.only_by_ending(m, _dotted(full[:i])):
                files.append(_BY_TAIL)
            # A bare name matched by the ending of a path alone is as likely the library of that name.
            if i == 1 and self._files_for(m, full[0], True)[2] and any(k[0] != "e" for k in set(out) - before):
                out[("b", _dotted(full))] = _dotted(full)
                files.append(_BY_ENDING)
                if getattr(target, "mods", 0):
                    files.append(_dotted(full))  # `from <name> import x`: the file may be another definition of x
                # After a plain `import <name>`, `<name>.x(...)` in a body is not another definition: a guard that
                # calls the library stays proven. The name itself is still ambiguous.
            return
        out[("e", _dotted(full))] = _dotted(full)

    def resolve_string(self, importer: str, dotted: str) -> tuple:
        """(Symbol or None, ambiguous, every Symbol it may be) for a `package.module.Name` written as a string in
        module `importer`."""
        mod_name, _, name = dotted.rpartition(".")
        found = self.module_for_import(importer, mod_name, True) if mod_name else None
        if found is None:
            return None, False, []
        m = self.module(importer)
        near = [c for c in self._candidates(m, mod_name, True) if isinstance(c, Module)] if m is not None else []
        if len(near) > 1:
            near = [c for c in near if self._may_bind(c, name.split(".")[0])]
            if not near:
                return None, False, []
            if found not in near:
                found = near[0]
        mods = near[:_MAX_TWINS] if len(near) > 1 else [found]
        every = [o for c in mods for o in self.lookup(c.name, name)[2] if isinstance(o, Symbol)]
        twice = len(mods) > 1 or self.ambiguous(found.name, name) \
            or m is not None and self.only_by_ending(m, mod_name)
        return self.resolve(found.name, name, True), twice, every

    def resolve(self, module: str, dotted: str, guard: bool = False) -> Optional[Symbol]:
        """`guard`: `dotted` names a check, which is never trusted by name while a project file matches its
        import (see `_reach`)."""
        return self._resolve(module, tuple(dotted.split(".")), set(), 0, guard)

    def _resolve(self, module: str, parts: tuple[str, ...], seen: set, hops: int,
                 guard: bool) -> Optional[Symbol]:
        if hops > _MAX_HOPS or not parts or not all(parts):
            return None
        m = self.module(module)
        if m is None:
            return None
        key = (m.name, parts)
        if key in seen:
            return None
        seen.add(key)
        sym = self._symbols[m.name].get(_dotted(parts))
        if sym is not None:
            return sym
        target = self._bindings[m.name].get(parts[0])
        if target is not None:
            full = tuple(target.split(".")) + parts[1:]
            step = self._package_step(m, full, target)
            if step is not None:
                return self._resolve(step[0].name, full[step[1]:], seen, hops + 1, guard)
            for i in range(len(full), 0, -1):
                name = _dotted(full[:i])
                found_mod = self._find(m, name, guard)
                if found_mod is not None:
                    if i == len(full):
                        return None
                    several, matching = self._matching(m, full, i, guard)
                    if several and found_mod not in matching:
                        found_mod = next((c for c in matching if isinstance(c, Module)), None)
                        if found_mod is None:
                            return None
                    return self._resolve(found_mod.name, full[i:], seen, hops + 1, guard)
            return None
        if not parts[0].startswith("_"):
            for src in self._stars[m.name]:
                sm = self._find(m, src, guard)
                found = self._resolve(sm.name if sm is not None else src, parts, seen, hops + 1, guard)
                if found is not None:
                    return found
        return None


_CACHE: dict[Path, PyProject] = {}


def get_project(root: Path) -> PyProject:
    key = Path(root).resolve()
    proj = _CACHE.get(key)
    if proj is None:
        proj = _CACHE[key] = PyProject(key)
    return proj


def clear_project_cache() -> None:
    _CACHE.clear()
