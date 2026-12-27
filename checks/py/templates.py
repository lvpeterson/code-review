"""Template XSS for the Python engine: template roots, a textual template scan, and
the link from a render call's per-variable taint to the template lines it reaches.

No template engine is imported; templates are scanned as text (Jinja and Django
share the syntax this needs). The scan finds, per variable and line:

- `safe_vars`: `{{ x|safe }}` (also inside a longer filter chain, unless an
  escape filter precedes `safe`) and every expression inside
  `{% autoescape off %}` (Django) / `{% autoescape false %}` (Jinja) blocks;
- `attr_vars`: expressions inside `href=` / `src=` / `action=` / `on*=` attribute
  values and inside `<script>` blocks (unless a JSON/number/URL-encoding filter is
  applied);
- `includes`: `{% include %}` / `{% extends %}` names.

Linking: the solver reports, at a render call with a literal template name, the
taint of each context variable (`SinkHit.ctx`, "*" = a context it could not split
per key). `link_templates` follows includes/extends from the rendered template and
reports the lines whose variable is tainted. A render call whose template name is
not a literal is not linked (the template then only gets the fallback below).
Fallback (project pass): a `|safe` variable no render call passes tainted is a
REVIEW finding (spec); attribute-context variables are only reported when tainted.
A template variable named `request` is a request source by itself.

Roots: every `templates/` directory, plus literal `template_folder=` /
`Jinja2Templates(directory=)` / `FileSystemLoader(...)` arguments and Django
`TEMPLATES[...]["DIRS"]` entries (string paths, `BASE_DIR / "x"`, `os.path.join`).
Those strings and the template names are scanned text: `checks.py.localpath` judges
them before any filesystem call, so nothing outside the project is opened.

PY-XSS-002 (autoescape disabled) is a code-level scan, `env_findings`.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from checks.py import taint_tables as T
from checks.py.localpath import MAX_TEXT, local_path, outward, refuse, root_spellings, safe_name
from checks.py.project import PyProject
from checks.py.taint import NO_TAINT, unsanitize
from core.fsutil import read_text_safe, walk
from core.models import Finding

TEMPLATE_EXTS = (".html", ".htm", ".jinja", ".jinja2", ".j2", ".djhtml", ".txt.j2")
_MAX_BYTES = 2_000_000
_MAX_CLOSURE = 50
_REFUSED_DIRS = "_refused_template_dirs"
_SKIP_WALK = frozenset({".git", "node_modules", "__pycache__", ".tox", ".mypy_cache", ".pytest_cache"})


def _source(node: ast.AST) -> str:
    """The source text of user code, or a placeholder when it nests too deeply to unparse."""
    try:
        return ast.unparse(node)
    except RecursionError:
        return "<long expression>"


# --- roots ----------------------------------------------------------------------

def _str_parts(node: ast.AST) -> Optional[str]:
    """A literal relative path from `"x"`, `BASE_DIR / "x"` or `os.path.join(BASE_DIR, "x")`, else None."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        tail = _str_parts(node.right)
        if tail is None:
            return None
        head = _str_parts(node.left)
        return f"{head}/{tail}" if head else tail
    if isinstance(node, ast.Call):
        name = _source(node.func) if isinstance(node.func, (ast.Name, ast.Attribute)) else ""
        if name.endswith("join") and len(node.args) >= 2:
            parts = [_str_parts(a) for a in node.args[1:]]
            if all(p is not None for p in parts):
                return "/".join(parts)  # the first argument (BASE_DIR) is the project dir
    return None


def _literal_dirs(tree: ast.AST) -> list:
    """(text, line) of every literal template folder."""
    out: list = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Call):
            last = n.func.attr if isinstance(n.func, ast.Attribute) else (n.func.id if isinstance(n.func, ast.Name) else "")
            vals: list = []
            if last in ("Flask", "Blueprint"):
                vals = [k.value for k in n.keywords if k.arg == "template_folder"]
            elif last == "Jinja2Templates":
                vals = [k.value for k in n.keywords if k.arg == "directory"] + n.args[:1]
            elif last == "FileSystemLoader":
                vals = [k.value for k in n.keywords if k.arg == "searchpath"] + n.args[:1]
            for v in vals:
                for e in (v.elts if isinstance(v, (ast.List, ast.Tuple)) else [v]):
                    s = _str_parts(e)
                    if s:
                        out.append((s, e.lineno))
        elif isinstance(n, ast.Dict):
            for k, v in zip(n.keys, n.values):
                if isinstance(k, ast.Constant) and k.value == "DIRS" and isinstance(v, (ast.List, ast.Tuple)):
                    for e in v.elts:
                        s = _str_parts(e)
                        if s:
                            out.append((s, e.lineno))
    return out


def template_roots(project: PyProject) -> list:
    """Template root directories, shallow first. Cached on the project."""
    cached = project.__dict__.get("_template_roots")
    if cached is not None:
        return cached
    root = project.root
    found: list = []
    seen: set = set()

    def add(p: Path) -> bool:
        """Take `p` as a root when it is a folder; False when it is none."""
        try:
            key = p.resolve()
            if not p.is_dir():
                return False
        except OSError:
            return False
        if key not in seen:
            seen.add(key)
            found.append(p)
        return True

    written = root_spellings(project)

    not_read: list[tuple[str, str | None]] = []
    dropped: list[tuple[str, str]] = []
    for dirpath, dirnames, _files in walk(root, not_read, dropped=dropped):
        rel_parts = Path(dirpath).relative_to(root).parts
        keep = []
        for d in sorted(dirnames):
            parts = rel_parts + (d,)
            if d in _SKIP_WALK or d.endswith(".egg-info") or project._skip_part(parts, len(parts) - 1):
                continue
            keep.append(d)
        dirnames[:] = keep
        if rel_parts and rel_parts[-1] == "templates":
            add(Path(dirpath))
    for link, real in not_read + dropped:                   # read elsewhere, but its name here makes it a root
        if real is not None and Path(link).name == "templates":
            add(Path(link))
    for mod in project.iter_modules(include_tests=True):
        tree = mod.pf.tree
        if tree is None:
            continue
        here = (root / mod.pf.rel).parent
        for lit, line in _literal_dirs(tree):
            # Flask: relative to the app module; Starlette / Django / loaders: relative to the project;
            # settings in a package: BASE_DIR is an ancestor
            bases = [here, root]
            for anc in here.parents:
                bases.append(anc)
                if anc == root.parent:
                    break
            paths = [local_path(root, base, lit, written) for base in bases]
            there = [add(p) for p in paths if p is not None]
            # a base was not opened and no other one has the folder: the folder may be the one not opened
            if None in paths and not any(there):
                refuse(project, mod.pf.rel, line, lit)
                project.__dict__[_REFUSED_DIRS] = True
    found.sort(key=lambda p: (len(p.parts), str(p)))
    project.__dict__["_template_roots"] = found
    return found


def has_refused_folders(project: PyProject) -> bool:
    """A template folder was not opened, so the template found for a name may not be the one that is rendered."""
    return bool(project.__dict__.get(_REFUSED_DIRS))


def _parts(name: str) -> list:
    return [p for p in name.replace("\\", "/").split("/") if p not in ("", ".")]


def refused_name(name: str) -> bool:
    """A template name that is not opened: too long, outward, or with an unsafe part. A `..` name is an
    ordinary miss."""
    if len(name) > MAX_TEXT or outward(name):
        return True
    parts = _parts(name)
    return ".." not in parts and not all(map(safe_name, parts))


def find_template(project: PyProject, name: str, where: tuple) -> Optional[Path]:
    """First template called `name` across the roots (names are `/`-separated, never escape the root).
    `where` is the (file, line) that names it, for the note when the name is refused."""
    if not isinstance(name, str) or not name:
        return None
    if refused_name(name):
        refuse(project, *where, name)
        return None
    parts = _parts(name)
    if not parts or ".." in parts:
        return None
    for r in template_roots(project):
        cand = r.joinpath(*parts)
        try:
            if cand.is_file():
                return cand
        except OSError:
            continue
    return None


def all_templates(project: PyProject) -> list:
    cached = project.__dict__.get("_template_files")
    if cached is not None:
        return cached
    out: list = []
    seen: set = set()
    for r in template_roots(project):
        for dirpath, dirnames, files in walk(r):
            dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_WALK)
            for f in sorted(files):
                if f.lower().endswith(TEMPLATE_EXTS):
                    p = Path(dirpath) / f
                    try:
                        key = p.resolve()
                    except OSError:
                        continue
                    if key not in seen:
                        seen.add(key)
                        out.append(p)
    project.__dict__["_template_files"] = out
    return out


def rel_path(project: PyProject, path: Path) -> str:
    try:
        return path.resolve().relative_to(project.root.resolve()).as_posix()
    except (ValueError, OSError):
        return path.as_posix()


# --- textual scan ---------------------------------------------------------------

@dataclass
class TemplateScan:
    safe_vars: dict = field(default_factory=dict)
    attr_vars: dict = field(default_factory=dict)
    includes: list = field(default_factory=list)
    include_lines: dict = field(default_factory=dict)      # name -> line of its first include


_TOKEN = re.compile(r"\{\{.*?\}\}|\{%.*?%\}|\{#.*?#\}", re.S)
_STRING = re.compile(r"\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'")
_FILTER = re.compile(r"\|\s*([A-Za-z_]\w*)")
# a name not preceded by `.`, not called (`f(`), not a keyword argument name (`a=`)
_IDENT = re.compile(r"(?<![\w.])[A-Za-z_]\w*(?!\w)(?!\s*\()(?!\s*=(?!=))")
_REQ_DATA = re.compile(r"\brequest\s*(?:\.\s*(?:GET|POST|args|form|values|json|cookies|headers|path|query_params|"
                       r"data|files|get_json)\b|\[)")
_INCLUDE = re.compile(r"^\{%-?\s*(?:include|extends)\s+[\"']([^\"']+)[\"']")
_AUTOESCAPE = re.compile(r"^\{%-?\s*autoescape\s+(\w+)")
_END_AUTOESCAPE = re.compile(r"^\{%-?\s*endautoescape\b")
_TAG = re.compile(r"<[A-Za-z][^<>]*>", re.S)
_ATTR = re.compile(r"([A-Za-z_:][-\w:.]*)\s*=\s*(\"[^\"]*\"|'[^']*'|[^\s\"'>]+)")
_SCRIPT = re.compile(r"<script\b[^>]*>(.*?)</script\s*>", re.S | re.I)
_ATTR_NAMES = frozenset({"href", "src", "action", "formaction", "xlink:href", "srcdoc"})
_NOT_VARS = frozenset({
    "if", "else", "elif", "and", "or", "not", "in", "is", "true", "false", "none", "True", "False", "None",
    "loop", "super", "self", "caller", "varargs", "kwargs", "range", "dict", "lipsum", "cycler", "joiner",
    "namespace", "url_for", "forloop", "as", "with", "for",
})
_ESCAPE_FILTERS = frozenset({"e", "escape", "forceescape", "force_escape"})
_NEUTRAL_FILTERS = frozenset({"tojson", "json_script", "urlencode", "int", "float", "length", "count",
                              "escapejs", "floatformat", "slugify", "filesizeformat"})


def _roots(expr: str) -> list:
    body = _STRING.sub("''", expr)
    body = _FILTER.sub(" ", body)
    seen: list = []
    for m in _IDENT.finditer(body):
        name = m.group(0)
        if name not in _NOT_VARS and name not in seen:
            seen.append(name)
    return seen


def _filters(expr: str) -> list:
    return _FILTER.findall(_STRING.sub("''", expr))


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def scan_text(text: str) -> TemplateScan:
    scan = TemplateScan()
    tokens = [(m.start(), m.end(), m.group(0)) for m in _TOKEN.finditer(text)]
    mask_chars = list(text)
    for s, e, _ in tokens:
        for i in range(s, e):
            if mask_chars[i] != "\n":
                mask_chars[i] = "_"
    mask = "".join(mask_chars)

    # attribute and script contexts, as ranges of the masked text
    ranges: list = []
    for tag in _TAG.finditer(mask):
        seg = tag.group(0)
        for am in _ATTR.finditer(seg):
            name = am.group(1).lower()
            if name in _ATTR_NAMES or (name.startswith("on") and len(name) > 2):
                ranges.append((tag.start() + am.start(2), tag.start() + am.end(2)))
    for sm in _SCRIPT.finditer(mask):
        ranges.append((sm.start(1), sm.end(1)))

    stack: list = []
    for s, e, tok in tokens:
        if tok.startswith("{%"):
            inc = _INCLUDE.match(tok)
            if inc and inc.group(1) not in scan.includes:
                scan.includes.append(inc.group(1))
                scan.include_lines[inc.group(1)] = _line_of(text, s)
            ae = _AUTOESCAPE.match(tok)
            if ae:
                stack.append(ae.group(1).lower() in ("off", "false"))
            elif _END_AUTOESCAPE.match(tok) and stack:
                stack.pop()
            continue
        if not tok.startswith("{{"):
            continue
        expr = tok[2:-2].strip("-+ \t\r\n")
        roots = _roots(expr)
        if "request" in roots and _REQ_DATA.search(_STRING.sub("''", expr)):
            roots = ["request#data" if r == "request" else r for r in roots]  # request data, not request.user
        if not roots:
            continue
        filters = _filters(expr)
        line = _line_of(text, s)
        escaped = any(f in _ESCAPE_FILTERS for f in filters)
        if "safe" in filters:
            unsafe = not escaped  # an escape filter before or after |safe escapes it
        else:
            unsafe = bool(stack and stack[-1]) and not escaped
        if unsafe:
            for v in roots:
                lines = scan.safe_vars.setdefault(v, [])
                if line not in lines:
                    lines.append(line)
        elif not any(f in _NEUTRAL_FILTERS for f in filters) and any(a <= s < b for a, b in ranges):
            for v in roots:
                lines = scan.attr_vars.setdefault(v, [])
                if line not in lines:
                    lines.append(line)
    return scan


_SCAN_CACHE: dict = {}


def scan_template(path: Path) -> TemplateScan:
    try:
        st = path.stat()
    except OSError:
        return TemplateScan()
    key = (str(path), st.st_mtime_ns, st.st_size)
    hit = _SCAN_CACHE.get(key)
    if hit is None:
        text = read_text_safe(path) if st.st_size <= _MAX_BYTES else ""
        hit = _SCAN_CACHE[key] = scan_text(text)
    return hit


def template_closure(project: PyProject, path: Path) -> list:
    """`path` plus every template it includes or extends (transitively, cycle-safe, capped)."""
    out: list = []
    seen: set = set()
    todo = [path]
    while todo and len(out) < _MAX_CLOSURE:
        p = todo.pop(0)
        try:
            key = p.resolve()
        except OSError:
            continue
        if key in seen:
            continue
        seen.add(key)
        out.append(p)
        scan = scan_template(p)
        for name in scan.includes:
            q = find_template(project, name, (rel_path(project, p), scan.include_lines[name]))
            if q is not None:
                todo.append(q)
    return out


# --- linking ----------------------------------------------------------------------

@dataclass
class TemplateUse:
    file: str
    line: int
    var: str
    kind: str                  # "safe" | "attr"
    source: Optional[str]      # "request" | "event" | "upstream" | "unknown" | None
    review: bool
    routes: list = field(default_factory=list)


_RANK = {"request": 0, "event": 1, "upstream": 2, "unknown": 3, None: 4}


def taint_source(labels: frozenset) -> Optional[tuple]:
    """(source kind, review) for a variable's labels, None when it carries no taint."""
    kinds = {unsanitize(lab).kind for lab in labels} - {"param"}
    for k in ("request", "event"):
        if k in kinds:
            return k, False
    if "upstream" in kinds:
        return "upstream", False
    if "unknown" in kinds:
        return "unknown", True
    return None


def _offer(uses: dict, use: TemplateUse) -> None:
    key = (use.file, use.line)
    cur = uses.get(key)
    if cur is None:
        uses[key] = use
        return
    if (use.review, _RANK[use.source]) < (cur.review, _RANK[cur.source]):
        use.routes = cur.routes + use.routes
        uses[key] = use
    else:
        cur.routes.extend(use.routes)


def link_templates(project: PyProject, items: list, fallback: bool) -> list:
    """Template lines reached by tainted render-call variables.

    `items` is [(render SinkHit, [routes])]. With `fallback`, templates are also scanned
    on their own: `|safe` variables no linked call passes tainted become REVIEW uses, and
    a template variable named `request` is a request source."""
    uses: dict = {}
    for hit, routes in items:
        if hit.ctx is None:
            continue
        star = hit.ctx.get("*", NO_TAINT)
        mod = project.module(hit.module)
        where = (mod.pf.rel if mod else hit.module, getattr(hit.node, "lineno", 0))
        for name in hit.names:
            p = find_template(project, name, where)
            if p is None:
                continue
            for tp in template_closure(project, p):
                scan = scan_template(tp)
                rel = rel_path(project, tp)
                for kind, table in (("safe", scan.safe_vars), ("attr", scan.attr_vars)):
                    for var, lines in table.items():
                        if var in ("request", "request#data"):
                            continue  # the request object is not context data; request#data is a source on its own
                        src = taint_source(hit.ctx.get(var, NO_TAINT) | star)
                        if src is None:
                            continue
                        for line in lines:
                            _offer(uses, TemplateUse(rel, line, var, kind, src[0], src[1], list(routes)))
    if fallback:
        for tp in all_templates(project):
            scan = scan_template(tp)
            rel = rel_path(project, tp)
            for kind, table in (("safe", scan.safe_vars), ("attr", scan.attr_vars)):
                for var, lines in table.items():
                    for line in lines:
                        if var == "request#data":
                            _offer(uses, TemplateUse(rel, line, "request", kind, "request", False))
                        elif kind == "safe":
                            _offer(uses, TemplateUse(rel, line, var, kind, None, True))
    return list(uses.values())


# --- PY-XSS-002: autoescape disabled ----------------------------------------------

_ENV_NAMES = frozenset({"jinja2.Environment", "jinja2.environment.Environment", "jinja2.sandbox.SandboxedEnvironment",
                        "jinja2.sandbox.ImmutableSandboxedEnvironment", "flask.templating.Environment",
                        "starlette.templating.Jinja2Templates", "fastapi.templating.Jinja2Templates"})


def _autoescape_ok(node: Optional[ast.AST], default_on: bool) -> bool:
    """False only when autoescape is provably off (absent for Environment, constant falsy)."""
    if node is None:
        return default_on
    if isinstance(node, ast.Constant):
        return bool(node.value)
    return True  # select_autoescape(...), a variable, a lambda: not provably off


def _xss2(rel: str, line: int, title: str, desc: str) -> Finding:
    return Finding(check_id=T.XSS_ENV_RULE, severity="medium", title=title, description=desc, file=rel, line=line)


def env_findings(project: PyProject, is_test) -> list:
    """PY-XSS-002 findings for every non-test module."""
    out: list = []
    seen: set = set()
    for mod in project.iter_modules(include_tests=True):
        rel = mod.pf.rel
        if mod.pf.tree is None or is_test(rel):
            continue

        def emit(line: int, title: str, desc: str) -> None:
            if (rel, line) not in seen:
                seen.add((rel, line))
                out.append(_xss2(rel, line, title, desc))

        for n in ast.walk(mod.pf.tree):
            if isinstance(n, ast.Call):
                dotted = _source(n.func) if isinstance(n.func, (ast.Name, ast.Attribute)) else ""
                q = project.qualify(mod.name, dotted) if dotted else ""
                if q in _ENV_NAMES:
                    if any(k.arg is None for k in n.keywords):
                        continue  # **options may set it
                    ae = next((k.value for k in n.keywords if k.arg == "autoescape"), None)
                    default_on = q.endswith("Jinja2Templates")
                    if not _autoescape_ok(ae, default_on):
                        emit(n.lineno, "Template autoescaping is disabled",
                             f"{dotted}(...) creates a template environment without autoescape=True or "
                             "select_autoescape(...); variables are rendered unescaped, so any user data in a "
                             "template becomes XSS. Pass autoescape=select_autoescape() (or True).")
            elif isinstance(n, ast.Dict):
                for k, v in zip(n.keys, n.values):
                    if isinstance(k, ast.Constant) and k.value == "OPTIONS" and isinstance(v, ast.Dict):
                        for k2, v2 in zip(v.keys, v.values):
                            if (isinstance(k2, ast.Constant) and k2.value == "autoescape"
                                    and isinstance(v2, ast.Constant) and not v2.value):
                                emit(v2.lineno, "Django template autoescaping is disabled",
                                     "TEMPLATES OPTIONS sets autoescape to False; every variable is rendered "
                                     "unescaped. Remove the option (the default is True).")
            elif isinstance(n, ast.Assign) and isinstance(n.value, ast.Constant) and not n.value.value:
                for t in n.targets:
                    if isinstance(t, ast.Attribute) and t.attr == "autoescape":
                        emit(n.lineno, "Template autoescaping is disabled",
                             f"{_source(t)} is set to {n.value.value!r}; variables are rendered unescaped.")
                    elif (isinstance(t, ast.Subscript) and isinstance(t.slice, ast.Constant)
                          and t.slice.value == "autoescape"):
                        emit(n.lineno, "Django template autoescaping is disabled",
                             "The template OPTIONS autoescape setting is assigned False; every variable is "
                             "rendered unescaped.")
    return out
