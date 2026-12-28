"""Integrity and API consumption rules (spec "Integrity", "API consumption").

  template_integrity  PY-INT-001  CDN tags without integrity=
  dynamic_code        PY-INT-002  code loaded by a name that comes from data
  signed_data         PY-INT-002  signed tokens read without a check
  runtime_install     PY-INT-003  packages installed or code fetched and run at run time
  insecure_upstream   PY-CONSUME-002  upstream calls over plain HTTP, or following redirects with a credential

All are code rules. Taint cases of dynamic loading are PY-INJ-001 from the taint engine.
"""
from __future__ import annotations

import ast
import ipaddress
import re
from typing import Optional

from checks.py import taint_tables as T
from checks.py import templates as TPL
from checks.py.callgraph import _dotted, resolve_call
from checks.py.config_model import read_value
from checks.py.project import PyProject
from checks.py.rulebase import app_modules, call_sites
from checks.py.rules_crypto import _FUNCS, _Out, _arg, _imports, _keywords, _kw, _lib, _tree, _values_of
from checks.py.rules_resources import _class_values, _enclosing, clients_of
from checks.py.rules_taint import _is_test_module, lambda_findings, project_findings
from core.fsutil import read_text_safe

# -- PY-INT-001 -----------------------------------------------------------------------------------

_COMMENTS = re.compile(r"<!--.*?(?:-->|\Z)|\{#.*?#\}|\{%-?\s*comment\b.*?\{%-?\s*endcomment\s*-?%\}", re.S)
_TAG = re.compile(r"<(script|link)(?=[\s/>])((?:\{\{.*?\}\}|\{%.*?%\}|\"[^\"]*\"|'[^']*'|[^<>\"'{]|\{)*)>", re.S | re.I)
_ATTR = re.compile(r"([^\s\"'=<>/]+)(?:\s*=\s*(\"[^\"]*\"|'[^']*'|[^\s\"'>]+))?")


def _blank(m: re.Match) -> str:
    return re.sub(r"[^\n]", " ", m.group(0))


def template_integrity(project: PyProject) -> list:
    out = []
    from checks.py.rulebase import py_finding
    for path in TPL.all_templates(project):
        rel = TPL.rel_path(project, path)
        if _is_test_module(rel) or path.stat().st_size > 2_000_000:
            continue
        text = _COMMENTS.sub(_blank, read_text_safe(path))
        for m in _TAG.finditer(text):
            tag = m.group(1).lower()
            attrs = {a.group(1).lower(): (a.group(2) or "").strip("\"'").strip()
                     for a in _ATTR.finditer(m.group(2))}
            url = attrs.get("src" if tag == "script" else "href", "")
            if tag == "link" and "stylesheet" not in attrs.get("rel", "").lower().split():
                continue
            if not url.lower().startswith(("http://", "https://", "//")) or attrs.get("integrity"):
                continue
            if re.match(r"(?i)^(?:https?:)?//(?:localhost|127\.0\.0\.1)\b", url):
                continue
            out.append(py_finding(
                "PY-INT-001", "low", "Third-party script or stylesheet without integrity=",
                f"{url[:200]} is loaded from another host with no integrity attribute, so whoever controls that "
                "host can change what runs in the page. Add integrity= (with crossorigin) or serve the file "
                "yourself.", rel, text.count("\n", 0, m.start()) + 1))
    return out


# -- PY-INT-002 -----------------------------------------------------------------------------------

_IMPORTERS = frozenset({"importlib.import_module", "__import__", "builtins.__import__",
                        "django.utils.module_loading.import_string"})
_ENTRY_POINTS = frozenset({"importlib.metadata.entry_points", "importlib_metadata.entry_points",
                           "pkg_resources.iter_entry_points"})


def _qualified(project: PyProject, module: str, func) -> str:
    q = _lib(project, module, func)
    if not q and isinstance(func, ast.Name) and func.id in ("__import__", "exec", "eval", "compile") \
            and project.binding(module, func.id) is None and func.id not in project.symbols(module):
        return func.id
    return q


def _fixed(project: PyProject, module: str, node, depth: int = 0) -> bool:
    """A name that is written in the source: a constant, or a loop over constants."""
    if node is None:
        return True
    v = read_value(project, module, node)
    if v.state == "const":
        return True
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return all(_fixed(project, module, x, depth + 1) for x in node.elts)
    if isinstance(node, ast.Name) and node.id in ("__name__", "__package__"):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return all(_fixed(project, module, x, depth + 1) for x in (node.left, node.right))
    if isinstance(node, ast.JoinedStr):
        return all(_fixed(project, module, p.value, depth + 1) for p in node.values
                   if isinstance(p, ast.FormattedValue))
    if isinstance(node, ast.Name) and depth < 3:
        loops = [p for p in _tree(project, module).up(node)
                 if isinstance(p, (ast.For, ast.AsyncFor)) and _dotted(p.target) == node.id]
        return bool(loops) and _fixed(project, module, loops[0].iter, depth + 1)
    return False


def _taint_lines(project: PyProject, ids: frozenset) -> list:
    return [f for f in project_findings(project) + lambda_findings(project) if f.check_id in ids]


def _entry_selectors(project: PyProject, module: str, node, depth: int = 0) -> Optional[list]:
    """The arguments that choose what `<node>.load()` loads, None when it is not an entry point."""
    if depth > 4 or node is None:
        return None
    if isinstance(node, ast.Call):
        q = _lib(project, module, node.func)
        if q in _ENTRY_POINTS:
            return list(node.args) + [k.value for k in node.keywords]
        if isinstance(node.func, ast.Attribute):
            inner = _entry_selectors(project, module, node.func.value, depth + 1)
            return None if inner is None else inner + list(node.args) + [k.value for k in node.keywords]
        if node.args:
            return _entry_selectors(project, module, node.args[0], depth + 1)
        return None
    if isinstance(node, ast.Subscript):
        inner = _entry_selectors(project, module, node.value, depth + 1)
        return None if inner is None else inner + [node.slice]
    if isinstance(node, ast.Name):
        for p in _tree(project, module).up(node):
            gens = p.generators if isinstance(p, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)) else \
                [p] if isinstance(p, (ast.For, ast.AsyncFor)) else []
            for g in gens:
                if _dotted(g.target) == node.id:
                    return _entry_selectors(project, module, g.iter, depth + 1)
        for value in _tree(project, module).bindings(node):
            if value is not None and value is not node:
                got = _entry_selectors(project, module, value, depth + 1)
                if got is not None:
                    return got
    return None


def dynamic_code(project: PyProject) -> list:
    out = _Out()
    found: list = []
    for site in call_sites(project):
        module, call = site.module, site.call
        q = _qualified(project, module, call.func)
        if not q and isinstance(call.func, ast.Name):  # `load = importlib.import_module`
            q = next((r for r in (_lib(project, module, x) for x in _tree(project, module).bindings(call.func)
                                  if x is not None) if r in _IMPORTERS), "")
        if q in _IMPORTERS:
            args = [_arg(call, 0, "name", "dotted_path")]
        elif q == "pkg_resources.load_entry_point":
            args = list(call.args) + [k.value for k in call.keywords]
        elif isinstance(call.func, ast.Attribute) and call.func.attr == "load" and not call.args:
            args = _entry_selectors(project, module, call.func.value)
            if args is None:
                continue
        else:
            continue
        if not all(_fixed(project, module, a) for a in args):
            found.append((project.module(module).pf.rel.replace("\\", "/"), call.lineno))
    if not found:
        return []
    taken = {(str(f.file).replace("\\", "/"), f.line)
             for f in _taint_lines(project, frozenset({"PY-INJ-001", "LMB-002"}))}
    for rel, line in found:
        if (rel, line) not in taken:
            out.add("PY-INT-002", "medium", "Review: code is loaded by a name that comes from data",
                    "The module or plugin to import is chosen at run time. Whoever can change the setting, row "
                    "or file holding the name runs their code. Map it through a fixed allow-list.",
                    rel, line, "REVIEW")
    return out.list()


_TOKEN_FLOW = re.compile(r"^(?:reset|resets|resetting|invit\w*|verif\w*)$")
_SEGMENT = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")


def signed_data(project: PyProject) -> list:
    out = _Out()
    for site in call_sites(project):
        module, call = site.module, site.call
        rel = project.module(module).pf.rel
        if isinstance(call.func, ast.Attribute) and call.func.attr == "loads_unsafe" \
                and _imports(project, module, "itsdangerous"):
            out.add("PY-INT-002", "medium", "Review: signed data is read without trusting the signature",
                    "loads_unsafe returns the payload even when the signature is wrong. Use loads and handle "
                    "BadSignature.", rel, call.lineno, "REVIEW")
            continue
        if _lib(project, module, call.func) != "django.core.signing.loads":
            continue
        age = _kw(call, "max_age")
        if age is not None and not (isinstance(age, ast.Constant) and age.value is None):
            continue
        names = [p.name for p in _tree(project, module).up(call) if isinstance(p, _FUNCS + (ast.ClassDef,))]
        if any(_TOKEN_FLOW.match(s.lower()) for n in names for s in _SEGMENT.findall(n)):
            out.add("PY-INT-002", "medium", "Review: signed token accepted without max_age",
                    "A reset, invite or verification token read with no max_age never expires. Pass max_age=.",
                    rel, call.lineno, "REVIEW")
    return out.list()


# -- PY-INT-003 -----------------------------------------------------------------------------------

_SHELLS = frozenset({"subprocess.run", "subprocess.call", "subprocess.Popen", "subprocess.check_call",
                     "subprocess.check_output", "subprocess.getoutput", "subprocess.getstatusoutput",
                     "os.system", "os.popen", "asyncio.create_subprocess_shell", "asyncio.create_subprocess_exec"}
                    | {f"os.{n}" for n in ("spawnl spawnle spawnlp spawnlpe spawnv spawnve spawnvp spawnvpe "
                                           "execl execle execlp execlpe execv execve execvp execvpe").split()})
_PIP_MAINS = frozenset({"pip.main", "pip._internal.main", "pip._internal.cli.main.main"})
_PIP = re.compile(r"(?:^|[\s;&|/\\\"'(])pip3?(?:\.exe)?\s+(?:(?:--?[\w-]+(?:[= ]\?)?|--?[\w-]+=\S+)\s+)*install(?![\w-])")
_FETCH_SHELL = re.compile(r"\b(?:curl|wget)\b[^|]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:/(?:usr/)?bin/)?(?:ba|z|da)?sh(?![\w.-])")
_WRAPPERS = frozenset({"decode", "encode", "strip", "lstrip", "rstrip", "replace"})


def _words(project: PyProject, module: str, node, depth: int = 0) -> list:
    """The command words of `node`; what cannot be read is "?"."""
    if node is None or depth > 4:
        return ["?"]
    if isinstance(node, (ast.List, ast.Tuple)):
        return [w for x in node.elts for w in _words(project, module, x, depth + 1)]
    if isinstance(node, ast.Starred):
        return _words(project, module, node.value, depth + 1)
    v = read_value(project, module, node)
    if v.state == "const" and isinstance(v.value, str):
        return [v.value]
    if isinstance(node, ast.JoinedStr):
        return ["".join(str(p.value) if isinstance(p, ast.Constant) else "?" for p in node.values)]
    if isinstance(node, ast.BinOp):
        left = _words(project, module, node.left, depth + 1)
        if isinstance(node.op, ast.Mod):
            return [re.sub(r"%(?:\(\w+\))?[sdr]", "?", " ".join(left))]
        if isinstance(node.op, ast.Add):
            right = _words(project, module, node.right, depth + 1)
            if isinstance(node.left, (ast.List, ast.Name)) and len(left) > 1:
                return left + right
            return [" ".join(left) + " ".join(right)]
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        if node.func.attr == "format":
            return [re.sub(r"\{[^{}]*\}", "?", " ".join(_words(project, module, node.func.value, depth + 1)))]
        if node.func.attr == "join" and node.args:
            return [" ".join(_words(project, module, node.args[0], depth + 1))]
        if node.func.attr == "split":
            return _words(project, module, node.func.value, depth + 1)
    if isinstance(node, ast.Name):
        values = [x for x in _tree(project, module).bindings(node) if x is not None and x is not node]
        if values:
            return _words(project, module, values[-1], depth + 1)
    return ["?"]


def _is_response(project: PyProject, module: str, node, depth: int = 0) -> bool:
    """`node` is the body of an outbound HTTP response."""
    if node is None or depth > 6:
        return False
    if isinstance(node, ast.Await):
        return _is_response(project, module, node.value, depth + 1)
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Attribute) and node.func.attr in _WRAPPERS:
            return _is_response(project, module, node.func.value, depth + 1)
        if _qualified(project, module, node.func) == "compile":
            return _is_response(project, module, _arg(node, 0, "source"), depth + 1)
        if isinstance(node.func, ast.Attribute) and node.func.attr in T._UPSTREAM_READERS:
            return _is_fetch(project, module, node.func.value)
        return False
    if isinstance(node, ast.Attribute) and node.attr in T._UPSTREAM_READERS:
        return _is_fetch(project, module, node.value)
    if isinstance(node, ast.Name):
        return any(x is not node and _is_response(project, module, x, depth + 1)
                   for x in _tree(project, module).bindings(node) if x is not None)
    return False


def _is_fetch(project: PyProject, module: str, node, depth: int = 0) -> bool:
    """`node` is a response object."""
    if depth > 3:
        return False
    if isinstance(node, ast.Await):
        return _is_fetch(project, module, node.value, depth + 1)
    if isinstance(node, ast.Call):
        q = _lib(project, module, node.func)
        if q.startswith(T._UPSTREAM_MODULES) and q.rsplit(".", 1)[-1] in T._UPSTREAM_CALLS:
            return True
        return isinstance(node.func, ast.Attribute) and node.func.attr in T._UPSTREAM_CALLS \
            and bool(clients_of(project, module, node.func.value))
    if isinstance(node, ast.Name):
        values = [x for x in _tree(project, module).bindings(node) if x is not None and x is not node]
        for p in _tree(project, module).up(node):
            if isinstance(p, (ast.With, ast.AsyncWith)):
                values += [i.context_expr for i in p.items if _dotted(i.optional_vars) == node.id]
        return any(_is_fetch(project, module, x, depth + 1) for x in values)
    return False


def runtime_install(project: PyProject) -> list:
    out = _Out()

    def fetched(rel: str, line: int) -> None:
        out.add("PY-INT-003", "high", "Code fetched from the network is run",
                "Whatever the server returns (or whoever sits between) runs with the application's rights. "
                "Ship the code with the build, or verify a pinned hash or signature first.", rel, line)

    for site in call_sites(project):
        module, call = site.module, site.call
        rel = project.module(module).pf.rel.replace("\\", "/")
        q = _qualified(project, module, call.func)
        if q in ("exec", "eval", "compile", "builtins.exec", "builtins.eval", "builtins.compile"):
            if _is_response(project, module, call.args[0] if call.args else _kw(call, "source")):
                fetched(rel, call.lineno)
            continue
        if q not in _SHELLS and q not in _PIP_MAINS:
            continue
        args = list(call.args) + [k.value for k in call.keywords if k.arg in ("args", "cmd", "command")]
        words = [w for a in args for w in _words(project, module, a)]
        text = " ".join(words)
        if _FETCH_SHELL.search(text):
            out.add("PY-INT-003", "high", "A downloaded script is piped to a shell",
                    "curl or wget piped to a shell runs whatever the server returns. Download, verify a pinned "
                    "hash, then run.", rel, call.lineno)
        elif (q in _PIP_MAINS and "install" in words) or _PIP.search(text):
            out.add("PY-INT-003", "medium", "Packages are installed while the application runs",
                    "A runtime pip install takes whatever the index serves at that moment. Install pinned, "
                    "hashed dependencies at build time.", rel, call.lineno)
    for f in project_findings(project):  # response data that reaches exec through other functions
        if f.check_id == T.UPSTREAM_RULE and getattr(f, "_taint_sink", None) in ("exec", "eval", "compile"):
            fetched(str(f.file).replace("\\", "/"), f.line)
    return out.list()


# -- PY-CONSUME-002 -------------------------------------------------------------------------------

_VERBS = frozenset({"get", "post", "put", "patch", "delete", "head", "options"})
_URL_SECOND = frozenset({"request", "stream"})  # (method, url)
_LIBS = ("requests", "httpx", "aiohttp", "urllib3")
_HTTP = re.compile(r"(?i)^\s*http://(?:[^/@?#\x00]*@)?(\[[^\]\x00]*\]?|[^/:?#\x00]*)([/:?#]?)")
_TRUSTED_SUFFIX = (".local", ".internal", ".svc")
_PRIVATE = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "::1/128", "0.0.0.0/32")
_HOLE = "\x00"


def _texts(project: PyProject, module: str, node, depth: int = 0) -> list:
    """The strings `node` can be, with `\\0` standing for every part that cannot be read."""
    if node is None or depth > 5:
        return [_HOLE]
    v = read_value(project, module, node)
    if v.state == "const" and isinstance(v.value, str):
        return [v.value]

    def of(x) -> list:
        return _texts(project, module, x, depth + 1)

    def join(parts: list) -> list:
        out = [""]
        for options in parts:
            out = [a + b for a in out for b in options][:8]
        return out

    if isinstance(node, ast.JoinedStr):
        return join([[str(p.value)] if isinstance(p, ast.Constant) else of(p.value) for p in node.values])
    if isinstance(node, ast.BinOp):
        if isinstance(node.op, ast.Add):
            return join([of(node.left), of(node.right)])
        if isinstance(node.op, ast.Mod):
            return [re.sub(r"%(?:\(\w+\))?[sdri]", _HOLE, t) for t in of(node.left)]
    if isinstance(node, ast.BoolOp):
        return [t for x in node.values for t in of(x) if t != _HOLE] or [_HOLE]
    if isinstance(node, ast.IfExp):
        return of(node.body) + of(node.orelse)
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Attribute):
            if node.func.attr == "format":
                return [re.sub(r"\{[^{}]*\}", _HOLE, t) for t in of(node.func.value)]
            if node.func.attr in ("rstrip", "strip", "lower"):
                return of(node.func.value)
        if _lib(project, module, node.func) in ("urllib.parse.urljoin", "os.path.join", "str") and node.args:
            return join([of(node.args[0]), [_HOLE]])
        return [_HOLE]
    values: list = []
    if isinstance(node, ast.Name):
        values = [x for x in _tree(project, module).bindings(node) if x is not None and x is not node]
    pairs = _class_attr(project, module, node)
    if pairs:
        return [t for m, x in pairs for t in _texts(project, m, x, depth + 1)][:8]
    if isinstance(node, ast.Name) and not values:
        values = _param_default(project, module, node)
    if values:
        return [t for x in values for t in of(x)][:8]
    return [_HOLE]


def _class_attr(project: PyProject, module: str, node) -> list:
    """(module, value) for `self.ATTR`, `cls.ATTR` or `SomeClass.ATTR`, inherited ones included."""
    head, _, attr = _dotted(node).rpartition(".")
    if not head:
        return []
    cls = _enclosing(project, module, node, ast.ClassDef) if head in ("self", "cls") else None
    if cls is None:
        sym = project.resolve(module, head)
        if sym is None or sym.kind != "class":
            return []
        module, cls = sym.module, sym.node
    return _class_values(project, module, cls, attr)


def _param_default(project: PyProject, module: str, node: ast.Name) -> list:
    """The default of the parameter `node` names: what ships when no caller passes another."""
    for fn in _tree(project, module).up(node):
        if isinstance(fn, _FUNCS):
            a = fn.args
            pos = a.posonlyargs + a.args
            pairs = list(zip(pos[len(pos) - len(a.defaults):], a.defaults)) + list(zip(a.kwonlyargs, a.kw_defaults))
            found = [d for p, d in pairs if p.arg == node.id and d is not None]
            if found or any(p.arg == node.id for p in pos + a.kwonlyargs):
                return found
    return []


def _trusted_host(host: str) -> bool:
    host = host.lower().strip("[]").rstrip(".")
    if host == "localhost" or host.endswith(_TRUSTED_SUFFIX) or host.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return "." not in host and ":" not in host and bool(host)
    return any(ip.version == n.version and ip in n for n in map(ipaddress.ip_network, _PRIVATE))


def _plain_http(text: str) -> Optional[bool]:
    """None: not an untrusted http URL. False: it is one. True: the host cannot be read."""
    m = _HTTP.match(text)
    if m is None:
        return None
    host = m.group(1)
    rest = text[m.end(1):]
    if not rest.startswith(_HOLE):  # the host is complete
        return None if not host or _trusted_host(host) else False
    suffix = re.split(r"[/:?#]", rest.lstrip(_HOLE), maxsplit=1)[0].lower()
    if suffix.endswith(_TRUSTED_SUFFIX) or suffix.endswith(".svc.cluster.local"):
        return None
    if re.match(r"^(?:10|127|192\.168)\.", host):
        return None
    return True


def _check_url(project: PyProject, out: _Out, module: str, node, line: int) -> None:
    verdicts = [v for v in (_plain_http(t) for t in _texts(project, module, node)) if v is not None]
    if not verdicts:
        return
    out.add("PY-CONSUME-002", "medium", "Upstream API is called over plain HTTP",
            "Anyone on the network path can read and change the request and the response, which the "
            "application then trusts. Use https://.", project.module(module).pf.rel, line,
            None if False in verdicts else "REVIEW")


_HEADER = re.compile(r"(?i)(?:^|[-_])(?:api[-_]?key|key|token|secret|auth|password|credential|session)(?:$|[-_])|apikey")
_NOT_HEADER = re.compile(r"(?i)^(?:(?:proxy-)?authorization$|idempotency|cache|x-cache)")
_BODY_KEY = re.compile(r"(?i)^(?:password|passwd|secret|client_secret|api[-_]?key|token|access_token|refresh_token"
                       r"|private_key|credential)$")


def _dict_keys(project: PyProject, module: str, node) -> Optional[list]:
    """The string keys of a dict expression, None when it cannot be read."""
    if node is None:
        return []
    keys: list = []
    readable = False
    for value in _values_of(project, module, node):
        if isinstance(value, ast.Call) and _dotted(value.func) == "dict":
            readable = True
            keys += [k.arg for k in value.keywords if k.arg]
        if isinstance(value, ast.Dict):
            readable = True
            keys += [k.value for k in value.keys if isinstance(k, ast.Constant) and isinstance(k.value, str)]
    d = _dotted(node)
    for n in _tree(project, module).nodes if d else ():
        if isinstance(n, ast.Assign):
            for t in n.targets:
                if isinstance(t, ast.Subscript) and _dotted(t.value) == d and isinstance(t.slice, ast.Constant):
                    keys.append(str(t.slice.value))
        elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "update" \
                and _dotted(n.func.value) == d and n.args and isinstance(n.args[0], ast.Dict):
            keys += [k.value for k in n.args[0].keys if isinstance(k, ast.Constant) and isinstance(k.value, str)]
    return keys if readable or keys else None


def _custom_credential(keys: Optional[list]) -> bool:
    return any(_HEADER.search(k) and not _NOT_HEADER.match(k) for k in keys or ())


def _true(project: PyProject, module: str, node) -> bool:
    if node is None:
        return False
    v = read_value(project, module, node)
    return not (v.state == "const" and not v.value)


def _client_headers(project: PyProject, client) -> list:
    """Header keys set on a client: at construction, or later through `.headers`."""
    keys: list = []
    if client.call is not None:
        keys += _dict_keys(project, client.module, _kw(client.call, "headers")) or []
    for module, target, names in _header_writes(project):
        if any(c.key == client.key for c in clients_of(project, module, target)):
            keys += names
    return keys


def _header_writes(project: PyProject) -> list:
    """(module, receiver, header names) for every `<receiver>.headers[...] =` / `.update(...)`."""
    hit = project.__dict__.get("_header_writes")
    if hit is not None:
        return hit
    hit = project.__dict__["_header_writes"] = []
    for mod in app_modules(project):
        for n in _tree(project, mod.name).nodes:
            target, names = None, []
            if isinstance(n, ast.Assign):
                for t in n.targets:
                    if isinstance(t, ast.Subscript) and isinstance(t.value, ast.Attribute) \
                            and t.value.attr == "headers" and isinstance(t.slice, ast.Constant):
                        target, names = t.value.value, [str(t.slice.value)]
            elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "update" \
                    and isinstance(n.func.value, ast.Attribute) and n.func.value.attr == "headers" and n.args:
                target, names = n.func.value.value, _dict_keys(project, mod.name, n.args[0]) or []
            if target is not None:
                hit.append((mod.name, target, names))
    return hit


def _redirects(project: PyProject, out: _Out, module: str, call: ast.Call, found: list, lib: str) -> None:
    given = dict(_keywords(project, module, call))
    if lib == "aiohttp":
        allow = given.get("allow_redirects")
        if allow is not None and not _true(project, module, allow):
            return
    else:
        follow = given.get("follow_redirects")
        if follow is not None:
            if not _true(project, module, follow):
                return
        elif not any(c.call is not None and _true(project, c.module, _kw(c.call, "follow_redirects"))
                     for c in found):
            return
    headers = _dict_keys(project, module, given.get("headers"))
    stored = [k for c in found for k in _client_headers(project, c)]
    body = [k for name in ("json", "data") for k in _dict_keys(project, module, given.get(name)) or []]
    unreadable = headers is None and lib == "httpx"
    if unreadable or _custom_credential(headers) or _custom_credential(stored) \
            or any(_BODY_KEY.match(k) for k in body):
        _redirect_finding(out, project.module(module).pf.rel, call.lineno)


def _redirect_finding(out: _Out, rel: str, line: int) -> None:
    out.add("PY-CONSUME-002", "low", "Redirects are followed with a credential attached",
            "Only the Authorization header is dropped when a redirect leaves the host. A key in a custom header "
            "or in the body goes to wherever the upstream redirects. Do not follow redirects, or check the "
            "target host.", rel, line, "REVIEW")


def insecure_upstream(project: PyProject) -> list:
    out = _Out()
    for site in call_sites(project):
        module, call = site.module, site.call
        q = _lib(project, module, call.func)
        rel = project.module(module).pf.rel
        attr = call.func.attr if isinstance(call.func, ast.Attribute) else ""
        leaf = q.rsplit(".", 1)[-1]
        if q in T.HTTP_CLIENT_CTORS:
            lib = q.split(".", 1)[0]
            base = _kw(call, "base_url")
            if base is None and lib == "aiohttp" and call.args:
                base = call.args[0]
            if base is None and lib == "urllib3" and "ConnectionPool" in q:
                continue
            if base is not None:
                _check_url(project, out, module, base, call.lineno)
            if lib == "httpx" and _true(project, module, _kw(call, "follow_redirects")):
                if _custom_credential(_dict_keys(project, module, _kw(call, "headers"))):
                    _redirect_finding(out, rel, call.lineno)
            continue
        found: list = []
        if q in ("urllib.request.urlopen", "urllib.request.Request"):
            lib = "urllib"
        elif q.split(".", 1)[0] in _LIBS and leaf in _VERBS | _URL_SECOND | {"urlopen"} and q.count(".") <= 2:
            lib = q.split(".", 1)[0]
        elif attr in _VERBS | _URL_SECOND | {"ws_connect", "urlopen"}:
            found = clients_of(project, module, call.func.value)
            if not found:
                continue
            lib = found[0].lib
            leaf = attr
        else:
            continue
        second = leaf in _URL_SECOND or (lib == "urllib3" and leaf == "urlopen")
        url = _arg(call, 1 if second else 0, "url")
        if url is not None:
            _check_url(project, out, module, url, call.lineno)
        if lib in ("httpx", "aiohttp"):
            _redirects(project, out, module, call, found, lib)
    for mod in app_modules(project):  # `client.base_url = "http://..."`
        for n in _tree(project, mod.name).nodes:
            if isinstance(n, ast.Assign):
                for t in n.targets:
                    if isinstance(t, ast.Attribute) and t.attr == "base_url" \
                            and clients_of(project, mod.name, t.value):
                        _check_url(project, out, mod.name, n.value, n.lineno)
    return out.list()
