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


def _is_venv_dir(d: Path) -> bool:
    return ((d / "pyvenv.cfg").is_file() or (d / "lib" / "site-packages").is_dir()
            or (d / "Lib" / "site-packages").is_dir())


def _dotted(parts: tuple[str, ...]) -> str:
    return ".".join(parts)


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
        self._build()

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

        roots: set[tuple[str, ...]] = {()}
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

    def _find(self, importer: Module, name: str) -> Optional[Module]:
        """Module `name` as imported from `importer`: its Lambda root first, then the project's
        normal resolution, then a module or package in the importer's own directory (what Python
        finds for a script run from that directory)."""
        if name.split(".")[0] in sys.builtin_module_names:
            return None  # builtin/frozen modules are never project files
        local = self._local.get(importer.name)
        if local:
            got = local.get(name)
            if got is not None:
                return got
        got = self.module(name)
        if got is not None:
            return got
        parts = self._script_dir(importer)
        if not parts:
            return None
        base = "/".join(parts + tuple(name.split(".")))
        return self._by_rel.get(base + ".py") or self._by_rel.get(base + "/__init__.py")

    def _script_dir(self, importer: Module) -> tuple[str, ...]:
        """The folder whose files `importer` imports by bare name when run as a script; () for the root and for a
        package folder, which has absolute-import semantics."""
        parts = tuple(importer.pf.rel.replace("\\", "/").split("/"))[:-1]
        return () if "/".join(parts + ("__init__.py",)) in self._by_rel else parts

    def module_for_import(self, importer: str, name: str) -> Optional[Module]:
        """The project module an import of `name` in module `importer` refers to."""
        m = self.module(importer)
        return self._find(m, name) if m is not None else self.module(name)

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

        binds: dict[str, str] = {}
        stars: list[str] = []
        self._bindings[mod.name] = binds
        self._stars[mod.name] = stars
        pkg = mod.name if mod.is_package else mod.name.rpartition(".")[0]
        from_star: dict[str, str] = {}  # names bound from _LIBRARY_STARS

        def bind(node: ast.AST, top: bool) -> None:
            def put(k: str, v: str) -> None:
                if top:
                    binds[k] = v
                else:
                    binds.setdefault(k, v)

            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.asname:
                        put(a.asname, a.name)
                    else:
                        top_name = a.name.split(".")[0]
                        put(top_name, top_name)
            elif isinstance(node, ast.ImportFrom):
                base = node.module or ""
                if node.level:
                    parts = pkg.split(".") if pkg else []
                    up = node.level - 1
                    if up > len(parts):
                        return
                    parts = parts[:len(parts) - up]
                    if base:
                        parts.append(base)
                    base = ".".join(parts)
                for a in node.names:
                    if a.name == "*":
                        if base:
                            stars.append(base)
                        if (not node.level and base in _LIBRARY_STARS and self._find(mod, base) is None
                                and not self._names_unresolved(mod, base.split("."))):
                            for name in _LIBRARY_STARS[base]:
                                put(name, f"{base}.{name}")
                                from_star[name] = f"{base}.{name}"
                        continue
                    put(a.asname or a.name, f"{base}.{a.name}" if base else a.name)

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
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)) and id(node) not in top_nodes:
                bind(node, False)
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

    # -- queries ------------------------------------------------------

    def module(self, name: str) -> Optional[Module]:
        return self.modules.get(name) or self._aliases.get(name)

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

    def resolve(self, module: str, dotted: str) -> Optional[Symbol]:
        return self._resolve(module, tuple(dotted.split(".")), set(), 0)

    def _resolve(self, module: str, parts: tuple[str, ...], seen: set, hops: int) -> Optional[Symbol]:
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
            for i in range(len(full), 0, -1):
                name = _dotted(full[:i])
                found_mod = self._find(m, name)
                if found_mod is not None:
                    if i == len(full):
                        return None
                    return self._resolve(found_mod.name, full[i:], seen, hops + 1)
            return None
        if not parts[0].startswith("_"):
            for src in self._stars[m.name]:
                sm = self._find(m, src)
                found = self._resolve(sm.name if sm is not None else src, parts, seen, hops + 1)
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
