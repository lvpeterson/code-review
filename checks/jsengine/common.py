"""Plumbing the framework modules share: rendering an expression, source lines, first-party call
sites and which files are tests."""
from __future__ import annotations

import fnmatch
import posixpath
import re
from typing import Iterator

from checks.jsengine.exprs import default_values, hidden_writes, is_name, prop_of
from checks.jsengine.exprs import is_test_file as exprs_is_test_file
from checks.jsengine.ir import iter_calls
from checks.jsengine.project import read_jsonc
from core.bodyscan import extract_request_field_names

_LINE_SPLIT = re.compile(r"\r\n|\r|\n")
_TEST_DIRS = {"__tests__", "__mocks__"}


def text_of(expr) -> str:
    """The short rendering of a middleware or handler expression that reports show."""
    if not isinstance(expr, dict):
        return "?"
    k = expr.get("k")
    if k == "name":
        return expr.get("id", "?")
    if k == "member":
        if expr.get("prop") is not None:
            return f"{text_of(expr['obj'])}.{expr['prop']}"
        return f"{text_of(expr['obj'])}[...]"
    if k == "call":
        return f"{text_of(expr['callee'])}(...)"
    if k == "func":
        return "<inline handler>"
    if k == "str":
        return repr(expr.get("v", ""))
    if k == "unknown":
        return expr.get("text", "?")
    return str(k)


def read_lines(model, rel: str) -> list[str]:
    """The source lines of `rel` (empty when it cannot be read), cached on the model."""
    cache = model.cache.setdefault("js_lines", {})
    if rel not in cache:
        try:
            raw = (model.root / rel).read_bytes()
        except OSError:
            raw = b""
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            text = raw.decode("cp1252", errors="replace")
        cache[rel] = _LINE_SPLIT.split(text)
    return cache[rel]


def request_fields(model, rel: str, fn) -> list[str]:
    """The request fields the source of `fn` (of `rel`) reads by name."""
    lines = read_lines(model, rel)
    return extract_request_field_names("\n".join(lines[fn.line - 1:fn.end_line or fn.line]))


def call_sites(model, rel: str, fid: str) -> list:
    """[(file, function, call expr)] for the calls of the first-party function `fid` of `rel`."""
    from checks.jsengine.bindings import resolve_function

    # what resolves while proving is less than what resolves while reading routes
    key = ("js_call_sites", bool(model.cache.get("js_proving")), hidden_writes(model))
    idx = model.cache.get(key)
    if idx is None:
        idx = {}
        for r in sorted(model.ir):
            for fn in model.ir[r].functions:
                for c in iter_calls(fn):
                    callee = c.get("callee") or {}
                    if c["k"] != "call" or callee.get("k") not in ("name", "member", "call"):
                        continue
                    hit = resolve_function(model, r, callee, fn) or _loaded_default(model, r, callee)
                    if hit:
                        idx.setdefault((hit[0], hit[1].id), []).append((r, fn, c))
        model.cache[key] = idx
    return idx.get((rel, fid), [])


def _loaded_default(model, rel: str, callee: dict):
    """(rel, function) for `require('./x').default` and `(await import('./x')).default`: the default
    export of a file that is loaded where it is called."""
    from checks.jsengine.bindings import export_origins, same_import

    obj = callee.get("obj") or {}
    while obj.get("k") == "await":
        obj = obj.get("e") or {}
    load, args = obj.get("callee") or {}, obj.get("args") or []
    if callee.get("k") != "member" or prop_of(callee) != "default" or obj.get("k") != "call" \
            or not (is_name(load, "require") or is_name(load, "import")) or not args or args[0].get("k") != "str":
        return None
    imp = next((i for i in model.ir[rel].imports if i.spec == args[0]["v"] and i.resolved), None)
    found = export_origins(model, imp.resolved, "default") if imp and len(same_import(model.ir[rel], imp)) == 1 else None
    if not found or len(found) != 1 or found[0].kind != "func" or found[0].file not in model.ir:
        return None
    f = model.ir[found[0].file].function(found[0].key)
    return (found[0].file, f) if f else None


def is_test_file(rel: str) -> bool:
    """Is `rel` named as a test: `.test.` or `.spec.` in its name, or a `__tests__` / `__mocks__`
    directory? Narrower than `exprs.is_test_file`: routes are left out on this one."""
    parts = rel.split("/")
    return ".test." in parts[-1] or ".spec." in parts[-1] or any(p in _TEST_DIRS for p in parts[:-1])


def is_loaded(model, rel: str) -> bool:
    """May the app load `rel`? Yes when in doubt."""
    return load_kind(model, rel) is not None


def load_kind(model, rel: str) -> str | None:
    """"named" when a scanned file loads `rel` by an import, require, re-export or dynamic import that
    resolves (or by a call that names it by a relative path, `module.require`); "doubt" when it only
    may be loaded; else None."""
    kinds = model.cache.get("js_loaded")
    if kinds is None:
        kinds = model.cache["js_loaded"] = _load_kinds(model)
    return kinds.get(rel)


def _names_of(rel: str) -> set[str]:
    """The last segments a specifier or a command may name `rel` by."""
    base = posixpath.basename(rel)
    stem = posixpath.splitext(base)[0]
    out = {base, stem, stem + ".js", stem + ".mjs", stem + ".cjs", stem + ".ts"}
    if stem == "index":
        out.add(posixpath.basename(posixpath.dirname(rel)))
    return out - {""}


def _strings(value):
    stack = [value]
    while stack:
        v = stack.pop()
        if isinstance(v, str):
            yield v
        elif isinstance(v, dict):
            stack.extend(v.values())
        elif isinstance(v, list):
            stack.extend(v)


def _last(spec: str) -> str:
    return spec.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]


def _manifest_names(model) -> tuple[set[str], list[str]]:
    """(last segments, `*` patterns) of what the package.json files and tsconfig paths point at."""
    names: set[str] = set()
    patterns: list[str] = []
    for pkg in model.packages:
        m = pkg.manifest
        for key in ("main", "module", "exports", "bin", "imports"):
            for text in _strings(m.get(key)):
                if "*" in text:
                    patterns.append(posixpath.join(pkg.rel, text.removeprefix("./")))
                else:
                    names.add(_last(text))
        for text in _strings(m.get("scripts")):
            names.update(_last(t) for t in re.split(r"[\s=\"'`;&|()<>:,]+", text) if t and "*" not in t)
            patterns += [posixpath.normpath(posixpath.join(pkg.rel, g)) for g in _script_globs(text)]
    for path in model.tsconfigs:
        options = read_jsonc(path).get("compilerOptions")
        paths = options.get("paths") if isinstance(options, dict) else None
        names.update(_last(t) for t in _strings(paths) if "*" not in t)
    return names, patterns


# tools that read, check or delete the files a glob names, or run them as tests: none starts the app
_NOT_THE_APP = {"eslint", "prettier", "stylelint", "tsc", "jest", "vitest", "mocha", "ava", "jasmine",
                "rimraf", "rm", "del", "cp", "copyfiles", "standard", "xo", "biome"}
_PREFIXES = {"npx", "cross-env", "env", "yarn", "pnpm", "exec"}
_COVERAGE = r"(?:nyc|c8)(?:\s+-\S+)*"  # runs the program named after it
_REQUIRE_READS = {"cache", "resolve", "extensions"}
_COMPARE = {"===", "!==", "==", "!="}
# packages that load whole directories or patterns of files
_LOADER_PACKAGES = {"require-dir", "require-all", "require-directory", "require-glob"}


def _script_globs(text: str) -> Iterator[str]:
    """The `*` patterns of the commands of a package script that may run what they match."""
    for command in re.split(r"&&|\|\||[;|&]", text):
        head = re.match(r"\s*(?:(?:[A-Za-z_]\w*=\S*|" + "|".join(_PREFIXES) + "|" + _COVERAGE + r")\s+)*(\S+)", command)
        program = posixpath.basename(head.group(1).strip("\"'")) if head else ""
        if program in _NOT_THE_APP:
            continue
        for w in (w.strip("\"'") for w in re.split(r"[\s=]+", command)):
            if "*" in w:
                yield re.sub(r"\{[^{}]*\}", "*", w)


def _code_of(model, rel: str):
    """Every (node, its parent) of the code of a file: function bodies, parameter defaults, class
    fields, base classes and decorators."""
    from checks.jsengine import objuse  # both import this module
    from checks.jsengine.options import walk_parents

    f = model.ir[rel]
    roots = [fn.body for fn in f.functions]
    roots += [v for fn in f.functions for p in fn.params for v in default_values(p.pattern)]
    roots += [x.get("init") for c in f.classes for x in c.fields]
    roots += [c.extends for c in f.classes]
    roots += [e for e in objuse.class_expressions(model, rel)]
    for root in roots:
        for n, parent, _ in walk_parents(root):
            yield n, parent


def _literal(a) -> bool:
    return a.get("k") == "str" or a.get("k") == "tpl" and not a.get("tag") \
        and all(isinstance(p, str) for p in a.get("parts") or [])


def _main_reads(n: dict) -> list[dict]:
    """The `require` names in `n` that only ask which file was started: `require.main === module`,
    `require.main.filename`."""
    reads = [n.get("l"), n.get("r")] if n.get("k") == "bin" and n.get("op") in _COMPARE \
        else [n.get("obj")] if n.get("k") == "member" and prop_of(n) in ("filename", "path") else []
    return [m["obj"] for m in reads if isinstance(m, dict) and m.get("k") == "member" and prop_of(m) == "main"
            and is_name(m.get("obj"), "require")]


def _dynamic_load(model, rel: str) -> bool:
    """May the file load something it does not name? `require`, `import()` or a `.require` method of
    what is not a literal, `._load`, `import.meta.glob`, a package that loads directories, or
    `require` used as anything but a direct call: passed on, `require.main.require`, `createRequire`."""
    if any(i.spec in _LOADER_PACKAGES for i in model.ir[rel].imports):
        return True
    harmless: set[int] = set()  # a parent comes before its children
    for n, parent in _code_of(model, rel):
        harmless.update(id(m) for m in _main_reads(n))
        k = n.get("k")
        called = isinstance(parent, dict) and parent.get("k") == "call" and parent.get("callee") is n
        if k == "name" and (n.get("id") == "createRequire" or str(n.get("sym") or "").endswith("#createRequire")):
            return True
        if k == "member" and prop_of(n) == "createRequire":
            return True
        if k == "name" and n.get("id") == "require" and not called and id(n) not in harmless:
            if not (isinstance(parent, dict) and parent.get("k") == "member" and prop_of(parent) in _REQUIRE_READS):
                return True
        if k != "call":
            continue
        callee = n.get("callee") or {}
        if prop_of(callee) == "_load" or prop_of(callee) in ("glob", "globEager") \
                and (callee.get("obj") or {}).get("name") == "import.meta":
            return True
        loads = callee.get("k") == "name" and callee.get("id") in ("require", "import") \
            or prop_of(callee) == "require"
        if loads and not _literal((n.get("args") or [{}])[0]):
            return True
    return False


def _loads_of(model, rel: str) -> tuple[set, set]:
    """(the files `rel` loads, the last segments of the specifiers it loads that did not resolve)."""
    f = model.ir[rel]
    targets = {i.resolved for i in f.imports if i.resolved}
    unresolved = {_last(i.spec) for i in f.imports
                  if not i.resolved and (i.spec.startswith((".", "/", "#", "@", "~")) or "/" in i.spec)}
    named: set[str] = set()
    for n, _ in _code_of(model, rel):
        if n.get("k") != "call":
            continue
        for a in n.get("args") or []:
            v = a.get("v") if a.get("k") == "str" else None
            if isinstance(v, str) and v.startswith(("./", "../")):
                named.add(posixpath.normpath(posixpath.join(posixpath.dirname(rel), v)))
    if named:
        for r in model.ir:
            stem = posixpath.splitext(r)[0]
            if {r, stem, posixpath.dirname(r) if posixpath.basename(stem) == "index" else r} & named:
                targets.add(r)
    return {t for t in targets if t != rel and t in model.ir}, unresolved


def _load_kinds(model) -> dict[str, str]:
    """Only what is written in a file the app may run counts: not a test file, or one that is itself
    loaded. A test helper that only tests load is not part of the app."""
    names, patterns = _manifest_names(model)
    entries = set(model.workspace_entries.values())
    by_name: dict[str, list] = {}
    for r in model.ir:
        for n in _names_of(r):
            by_name.setdefault(n, []).append(r)
    kinds: dict[str, str] = {}
    todo = [r for r in model.ir if not exprs_is_test_file(r)]

    def load(rel, kind):
        if rel not in kinds:
            todo.append(rel)
        if kinds.get(rel) != "named":
            kinds[rel] = kind

    for r in model.ir:
        if r in entries or _names_of(r) & names or any(fnmatch.fnmatch(r, p) for p in patterns):
            load(r, "doubt")
    done: set[str] = set()
    anything = False
    while todo:
        r = todo.pop()
        if r in done:
            continue
        done.add(r)
        targets, unresolved = _loads_of(model, r)
        for t in targets:
            load(t, "named")
        for n in unresolved:
            for t in by_name.get(n, []):
                load(t, "doubt")
        if not anything and _dynamic_load(model, r):  # a computed name may reach any file
            anything = True
            for t in model.ir:
                load(t, "doubt")
    return kinds


def unrun(model, rel: str, named_as_test=None) -> bool:
    """Is `rel` a test file that the app does not load? `named_as_test` is the naming rule that
    applies, by default the wide one of `exprs.is_test_file`."""
    return (named_as_test or exprs_is_test_file)(rel) and not is_loaded(model, rel)


def mark_test_routes(model, routes: list) -> None:
    """Set `meta["test_code"]` on the routes that only test code makes: those written in a test file that
    the app does not load, and those of an app made in one when the same line is also a route of another
    app. In doubt a route is the app's own."""
    names, patterns = _manifest_names(model)

    def is_test(rel: str) -> bool:
        kind = load_kind(model, rel)
        if kind == "doubt" and (_names_of(rel) & names or any(fnmatch.fnmatch(rel, p) for p in patterns)):
            return False  # a package script or manifest may start it
        return kind is None and exprs_is_test_file(rel) or kind == "doubt" and is_test_file(rel)

    def made_in(route) -> str:
        root = str(route.meta.get("router") or "").split(">")[0]
        return next((r for r in (root.rsplit(":", n)[0] for n in range(1, root.count(":") + 1)) if r in model.ir), route.file)

    own = {(r.file, r.line) for r in routes if not r.meta.get("router_unresolved")
           and not is_test(r.file) and not is_test(made_in(r))}
    for r in routes:
        if is_test(r.file) or is_test(made_in(r)) and (r.file, r.line) in own:
            r.meta["test_code"] = True


def route_gap(model, rel: str, line: int, why: str) -> None:
    """Keep a place where routes may be missing from the list; the report shows it as an analysis gap."""
    model.cache.setdefault("js_route_gaps", {}).setdefault((rel, line, why))


def is_generator(fn) -> bool:
    """A frontend that does not say is read as yes."""
    return fn.generator is not False
