"""Source, sink and sanitizer tables for the Python taint engine, plus the small
matchers the solver and the findings layer use.

Data only -- no project state. `match_sink` receives the qualified dotted name
from `callgraph.call_name` (e.g. "subprocess.run") or a "*.<attr>" form for a
method call on a receiver the engine could not resolve. Lookup order:
exact name, then prefix rows (`os.exec*`, `shutil.*`, `cPickle.*`), then the
attribute name (last dotted segment), so `self.cur.execute` and `*.execute`
both reach the `execute` row. Unresolved means conservative: unknown receivers
get `review_only` rows rather than no row.

Conditions that depend on call shape are evaluated here against the ast.Call
(yaml Loader, shell=True, list-literal program, numpy allow_pickle, torch
weights_only, built log message, lxml parser, nosql receiver name). The one
module-level condition, "defusedxml is imported", is an optional
`module_imports` argument: the solver passes the set of imported module names.

Extensions beyond the task rows (all conservative): `SinkSpec.review_only`
(the solver reports REVIEW, not a finding), `SinkSpec.lambda_only` (LMB-016),
kind "assume_role", shell launchers (`sh`, `bash`, `env`, ...) are treated like
ARG_INJECTION_PROGRAMS for list-literal programs, `asyncio.create_subprocess_shell`,
and keyword names added to `args` where a sink is commonly called by keyword.
"""
from __future__ import annotations

import ast
import dataclasses
import os
import re
from dataclasses import dataclass
from typing import Callable, Optional


@dataclass(frozen=True)
class SinkSpec:
    rule: str
    kind: str
    args: tuple  # positional indexes and/or keyword names; "*" = any argument
    lambda_rule: Optional[str] = None
    review_only: bool = False
    lambda_only: bool = False
    service: str = ""  # boto3 service: REVIEW unless the solver proves the receiver is that client


ARG_INJECTION_PROGRAMS = frozenset({"git", "tar", "find", "zip", "rsync", "ssh", "scp", "curl", "wget"})
# A literal program that is itself a shell or a command launcher: the next
# element is code, so a list literal is not safe here.
_SHELL_PROGRAMS = frozenset({
    "sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "fish", "cmd", "powershell", "pwsh",
    "env", "xargs", "sudo", "doas", "nohup", "nice", "timeout", "busybox", "python", "python3", "perl", "ruby", "node",
})


def _S(rule, kind, args, lam=None, review=False, lam_only=False, service="") -> SinkSpec:
    return SinkSpec(rule, kind, tuple(args), lam, review, lam_only, service)


# --- call-shape helpers -------------------------------------------------------

def _dotted(node: ast.AST) -> str:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return ""


def _kw(call: ast.Call, name: str) -> Optional[ast.AST]:
    for k in call.keywords:
        if k.arg == name:
            return k.value
    return None


def _arg(call: ast.Call, idx: int, kwname: Optional[str] = None) -> Optional[ast.AST]:
    if idx < len(call.args):
        return call.args[idx]
    return _kw(call, kwname) if kwname else None


def _const_truthy(node: Optional[ast.AST]) -> Optional[bool]:
    """True/False for a constant, None when absent or not a constant."""
    if isinstance(node, ast.Constant):
        return bool(node.value)
    return None


def _built_message(node: Optional[ast.AST]) -> bool:
    """f-string with substitutions, %-formatted, +-built or .format()-built."""
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp):
        if isinstance(node.op, ast.Mod):
            return not isinstance(node.right, ast.Constant)
        if isinstance(node.op, ast.Add):
            return not (_all_const(node.left) and _all_const(node.right))
        return False
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return bool(node.args or node.keywords)
    return False


def _all_const(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _all_const(node.left) and _all_const(node.right)
    return False


def _receiver_names(func: ast.AST) -> list[str]:
    """Every name segment on the receiver chain (self.db.users -> users, db, self)."""
    out: list[str] = []
    node = func.value if isinstance(func, ast.Attribute) else None
    while node is not None:
        if isinstance(node, ast.Attribute):
            out.append(node.attr)
            node = node.value
        elif isinstance(node, ast.Name):
            out.append(node.id)
            node = None
        elif isinstance(node, ast.Subscript):
            node = node.value
        elif isinstance(node, ast.Call):
            node = node.func
        else:
            node = None
    return out


# --- conditional rows -----------------------------------------------------------

Cond = Callable[[SinkSpec, str, ast.Call, frozenset], Optional[SinkSpec]]


def _c_subprocess(spec, q, call, imports):
    shell = _kw(call, "shell")
    if any(k.arg is None for k in call.keywords):
        return dataclasses.replace(spec, args=("*",))  # **opts may carry shell=True
    if shell is not None and _const_truthy(shell) is not False:
        return dataclasses.replace(spec, args=("*",))  # shell=True, or not provably False
    first = _arg(call, 0, "args")
    if isinstance(first, (ast.List, ast.Tuple)):
        head = first.elts[0] if first.elts else None
        if head is None:
            return None
        if isinstance(head, ast.Constant) and isinstance(head.value, str):
            prog = os.path.basename(head.value.replace("\\", "/")).lower()
            if prog.endswith(".exe"):
                prog = prog[:-4]
            if prog in ARG_INJECTION_PROGRAMS or prog in _SHELL_PROGRAMS:
                return spec
            return None
    return spec


def _c_yaml_load(spec, q, call, imports):
    loader = _arg(call, 1, "Loader")
    if loader is not None and _dotted(loader).rsplit(".", 1)[-1] in ("SafeLoader", "CSafeLoader"):
        return None
    return spec


def _c_numpy_load(spec, q, call, imports):
    ap = _kw(call, "allow_pickle")
    if ap is None or _const_truthy(ap) is False:
        return None
    return spec


def _c_torch_load(spec, q, call, imports):
    return None if _const_truthy(_kw(call, "weights_only")) is True else spec


def _c_xml(spec, q, call, imports):
    # defusedxml only replaces the stdlib parsers; it never makes lxml safe.
    if not q.startswith("lxml.") and any(m == "defusedxml" or m.startswith("defusedxml.") for m in imports):
        return None
    if q.startswith("lxml."):
        parser = _arg(call, 1, "parser")
        if isinstance(parser, ast.Call) and _dotted(parser.func).rsplit(".", 1)[-1] == "XMLParser":
            if _const_truthy(_kw(parser, "resolve_entities")) is False:
                return None
    return spec


def _c_log(spec, q, call, imports):
    idx = spec.args[0]
    return spec if _built_message(_arg(call, idx, "msg")) else None


_NOSQL_RECV = re.compile(r"(?i)coll|collection|db|mongo|table")
_NOSQL_DISTINCT = frozenset({"update_one", "update_many", "delete_one", "delete_many", "aggregate",
                             "count_documents", "find_one"})


def _c_nosql(spec, q, call, imports):
    if q.startswith(("pymongo.", "motor.")):
        return spec
    if any(_NOSQL_RECV.search(n) for n in _receiver_names(call.func)):
        return spec
    if q.rsplit(".", 1)[-1] in _NOSQL_DISTINCT:
        return dataclasses.replace(spec, review_only=True)  # distinctive name, unknown receiver
    return None  # plain `find` on an unknown receiver is almost always str.find


MONGO_ROOT = re.compile(r"(?i)^\w*(db|database|mongo|client)\w*$")  # root of `db.users` / `client.app.users`
_NOSQL_OPS = frozenset({"find", "find_one", "update_one", "update_many", "delete_one", "delete_many",
                        "aggregate", "count_documents"})
_NOSQL_BASE = SinkSpec("PY-INJ-002", "nosql", (0,))


# --- the sink table -------------------------------------------------------------

_ROWS: list = []  # (name pattern, spec, cond)


def _row(names: str, spec: SinkSpec, cond: Optional[Cond] = None) -> None:
    for n in names.split():
        _ROWS.append((n, spec, cond))


_SQL = _S("SQLI-001", "sql", (0,), "LMB-004")
_row("*.execute *.executemany *.executescript *.raw django.db.models.expressions.RawSQL "
     "*.exec_driver_sql sqlalchemy.literal_column", _SQL)
_DB_RECV = re.compile(r"(?i)^\w*(conn|connection|pool|db|database|cursor|session)s?\d*$")


def _c_asyncpg_fetch(spec, q, call, imports):
    """asyncpg `fetch/fetchrow/fetchval`: only on a connection/pool-like receiver, or one that resolves to asyncpg."""
    if q.startswith("asyncpg."):
        return spec
    return spec if any(_DB_RECV.match(n) for n in _receiver_names(call.func)) else None


_row("*.fetch *.fetchrow *.fetchval", _S("SQLI-001", "sql", (0, "query"), "LMB-004"), _c_asyncpg_fetch)
_row("pandas.read_sql pandas.read_sql_query", _S("SQLI-001", "sql", (0, "sql"), "LMB-004"))
_row("*.execute_sql *.execute_query", _S("SQLI-001", "sql", (0, "sql", "query"), "LMB-004"))  # peewee, tortoise
_row("*.fetch_all *.fetch_one *.fetch_val", _S("SQLI-001", "sql", (0, "query"), "LMB-004"))  # databases
_row("sqlalchemy.text sqlalchemy.sql.text", _S("SQLI-001", "sql", (0, "text"), "LMB-004"))
_row("*.extra", _S("SQLI-001", "sql", ("where", "select", "tables"), "LMB-004"))


def _c_statement(spec, q, call, imports):
    """boto3 statement APIs: the keyword names the statement, so bound parameters are never watched."""
    name = spec.args[0].partition("[")[0]
    return spec if any(k.arg in (name, None) for k in call.keywords) else None


# (method, keyword that holds the statement, service). `X[].Statement`: a list of dicts.
for _method, _keyword, _service in (
        ("execute_statement", "Statement", "dynamodb"),
        ("batch_execute_statement", "Statements[].Statement", "dynamodb"),
        ("execute_transaction", "TransactStatements[].Statement", "dynamodb"),
        ("execute_statement", "sql", "rds-data"),
        ("batch_execute_statement", "sql", "rds-data"),
        ("execute_statement", "Sql", "redshift-data"),
        ("batch_execute_statement", "Sqls", "redshift-data"),
        ("start_query_execution", "QueryString", "athena")):
    _row(f"*.{_method}", _S("SQLI-001", "sql", (_keyword,), "LMB-004", review=True, service=_service), _c_statement)
_row("*.order_by", _S("SORT-001", "sql_order", ("*",)))
_row("*.extra", _S("SORT-001", "sql_order", ("order_by",)))

_CMD = _S("CMD-001", "cmd", ("*",), "LMB-001")
_row("os.system os.popen os.exec* os.spawn*", _CMD)
_row("asyncio.create_subprocess_shell", _S("CMD-001", "cmd", (0, "cmd"), "LMB-001"))
_row("subprocess.run subprocess.call subprocess.Popen subprocess.check_output subprocess.check_call",
     _S("CMD-001", "cmd", (0, "args"), "LMB-001"), _c_subprocess)
_row("subprocess.getoutput subprocess.getstatusoutput", _S("CMD-001", "cmd", (0, "cmd"), "LMB-001"))

_row("eval exec compile builtins.eval builtins.exec builtins.compile importlib.import_module __import__ "
     "django.utils.module_loading.import_string",
     _S("PY-INJ-001", "code", (0,), "LMB-002"))

_row("flask.render_template_string flask.templating.render_template_string", _S("PY-SSTI-001", "ssti", (0, "source")))
_row("jinja2.Template jinja2.environment.Template django.template.Template *.from_string", _S("PY-SSTI-001", "ssti", (0,)))

_PATH = _S("PATH-001", "path", ("*",), "LMB-006")
_row("open io.open codecs.open os.remove os.unlink os.rmdir os.rename os.replace os.makedirs os.listdir "
     "shutil.* flask.send_file flask.helpers.send_file fastapi.responses.FileResponse starlette.responses.FileResponse "
     "django.http.FileResponse django.http.response.FileResponse *.extract *.extractall", _PATH)
# pathlib I/O methods: the receiver is the path. Path(...) construction only propagates taint.
_PATH_RECV = _S("PATH-001", "path", ("recv",), "LMB-006")
_PATH_RECV_TARGET = _S("PATH-001", "path", ("recv", 0, "target"), "LMB-006")
_PATH_SHAPE = frozenset({"Path", "PurePath", "PurePosixPath", "PureWindowsPath", "joinpath", "resolve",
                         "absolute", "expanduser", "with_name", "with_suffix", "parent"})


def _path_shaped(call) -> bool:
    recv = call.func.value if isinstance(call.func, ast.Attribute) else None
    for n in ast.walk(recv) if recv is not None else []:
        if (isinstance(n, ast.Name) and n.id in _PATH_SHAPE) or (isinstance(n, ast.Attribute) and n.attr in _PATH_SHAPE):
            return True
    return False


def _c_path_move(spec, q, call, imports):
    """Path.rename/replace(target): the target is a path too when the receiver is path-shaped."""
    return _PATH_RECV_TARGET if _path_shaped(call) else spec


def _c_path_replace(spec, q, call, imports):
    n = len(call.args) + len(call.keywords)
    if n != 1 or (call.keywords and call.keywords[0].arg != "target"):
        return None  # str.replace takes two arguments
    return _c_path_move(spec, q, call, imports)


_row("*.read_text *.read_bytes *.write_text *.write_bytes *.open *.unlink *.rmdir *.iterdir "
     "*.mkdir *.touch", _PATH_RECV)
_row("*.rename", _PATH_RECV, _c_path_move)
_row("*.replace", _PATH_RECV, _c_path_replace)
_row("PIL.Image.open", _S("PATH-001", "path", (0, "fp"), "LMB-006"))
_row("tarfile.open", _S("PATH-001", "path", (0, "name"), "LMB-006"))
_row("zipfile.ZipFile", _S("PATH-001", "path", (0, "file"), "LMB-006"))
_row("shutil.unpack_archive", _S("PATH-001", "path", ("*",), "LMB-006"))
# os.path.join is deliberately not a sink: the result propagates and the
# consuming call is the sink.

_row("flask.redirect flask.helpers.redirect werkzeug.utils.redirect", _S("REDIRECT-001", "redirect", (0, "location")))
_row("django.shortcuts.redirect", _S("REDIRECT-001", "redirect", (0, "to")))
_row("django.http.HttpResponseRedirect django.http.HttpResponsePermanentRedirect "
     "django.http.response.HttpResponseRedirect django.http.response.HttpResponsePermanentRedirect "
     "fastapi.responses.RedirectResponse starlette.responses.RedirectResponse",
     _S("REDIRECT-001", "redirect", (0, "url", "redirect_to")))

_SSRF = _S("SSRF-001", "ssrf", (0, "url"), "LMB-005")
_SSRF_REQ = _S("SSRF-001", "ssrf", (1, "url"), "LMB-005")
_HTTP_VERBS = "get post put patch delete head options"
_row(" ".join(f"requests.{v}" for v in _HTTP_VERBS.split()), _SSRF)
_row(" ".join(f"httpx.{v}" for v in _HTTP_VERBS.split()), _SSRF)
_row("requests.request httpx.request", _SSRF_REQ)
_row("urllib.request.urlopen urllib.request.Request", _SSRF)
for _cls in ("requests.Session", "requests.sessions.Session", "httpx.Client", "httpx.AsyncClient",
             "aiohttp.ClientSession", "aiohttp.client.ClientSession"):
    _row(" ".join(f"{_cls}.{v}" for v in _HTTP_VERBS.split()), _SSRF)
    _row(f"{_cls}.request", _SSRF_REQ)
# Unresolved receivers: REVIEW only.
_row(" ".join(f"*.{v}" for v in _HTTP_VERBS.split()), dataclasses.replace(_SSRF, review_only=True))
_row("*.request", dataclasses.replace(_SSRF_REQ, review_only=True))
_row("boto3.client boto3.resource", _S("SSRF-001", "ssrf", ("endpoint_url",), "LMB-005"))
# urllib3.<PoolManager|HTTPConnectionPool|...>.request is handled in _lookup.

_DESER = _S("DESER-001", "deser", (0,), "LMB-003")
_row("pickle.load pickle.loads cPickle.* dill.load dill.loads marshal.load marshal.loads shelve.open "
     "jsonpickle.decode yaml.unsafe_load yaml.full_load yaml.unsafe_load_all yaml.full_load_all", _DESER)
_row("yaml.load yaml.load_all", _DESER, _c_yaml_load)
_row("numpy.load", _DESER, _c_numpy_load)
_row("torch.load", _DESER, _c_torch_load)

_XML = _S("XML-001", "xml", (0,))
_row("lxml.etree.fromstring lxml.etree.parse lxml.etree.XML xml.dom.minidom.parseString xml.dom.minidom.parse "
     "xml.sax.parseString xml.sax.parse xml.etree.ElementTree.fromstring xml.etree.ElementTree.parse "
     "xml.etree.ElementTree.XML", _XML, _c_xml)

# HTML output (XSS). Markup/mark_safe disable escaping; response constructors send the string as HTML.
_row("markupsafe.Markup flask.Markup jinja2.Markup jinja2.utils.Markup django.utils.safestring.mark_safe "
     "django.utils.html.mark_safe django.utils.safestring.SafeString django.utils.safestring.SafeText",
     _S("PY-XSS-001", "html", (0,)))


def _c_html_response(spec, q, call, imports):
    """A response whose content type is explicitly something other than HTML is not an XSS sink."""
    for kwn in ("mimetype", "content_type"):
        v = _kw(call, kwn)
        if v is not None:
            if isinstance(v, ast.Constant) and isinstance(v.value, str):
                return spec if "html" in v.value.lower() else None
            return spec  # not a constant: unknown, stay conservative
    headers = _kw(call, "headers")
    if isinstance(headers, ast.Dict):
        for k, v in zip(headers.keys, headers.values):
            if (isinstance(k, ast.Constant) and isinstance(k.value, str) and k.value.lower() == "content-type"
                    and isinstance(v, ast.Constant) and isinstance(v.value, str)):
                return spec if "html" in v.value.lower() else None
    return spec


_RESP = _S("PY-XSS-003", "html", (0, "response", "content"))
_row("flask.make_response flask.Response flask.wrappers.Response flask.helpers.make_response "
     "django.http.HttpResponse django.http.response.HttpResponse "
     "fastapi.responses.HTMLResponse starlette.responses.HTMLResponse", _RESP, _c_html_response)


_row("*.find *.find_one *.update_one *.update_many *.delete_one *.delete_many *.aggregate *.count_documents",
     _S("PY-INJ-002", "nosql", (0,)), _c_nosql)
_row("*.search_s *.search *.search_ext *.search_ext_s",
     _S("PY-INJ-003", "ldap", (1, 2, "filterstr", "search_filter")))  # python-ldap: (base, scope, filterstr)
_row("*.xpath lxml.etree.XPath", _S("PY-INJ-004", "xpath", (0,)))

_row("*.debug *.info *.warning *.warn *.error *.exception *.critical *.fatal",
     _S("PY-LOG-001", "log", (0,)), _c_log)
_row("logging.log", _S("PY-LOG-001", "log", (1,)), _c_log)

_row("re.compile re.match re.search re.fullmatch re.findall re.finditer re.sub re.subn re.split",
     _S("PY-RES-004", "redos", (0, "pattern")))

_row("*.assume_role", _S("LMB-016", "assume_role", ("RoleArn",), "LMB-016", lam_only=True))
_row("*.download_file", _S("LMB-006", "path", (2, "Filename"), "LMB-006", lam_only=True))  # boto3 S3 local target

# --- template render calls ---------------------------------------------------------
# The solver reports per-variable taint at a recognized render call with a literal
# template name (SinkHit kind "render"). A non-literal template name is not linked.

@dataclass(frozen=True)
class RenderSpec:
    name_pos: int
    name_kw: str
    ctx_pos: Optional[int]
    ctx_kw: Optional[str]
    kw_vars: bool  # keyword arguments are template variables (flask, jinja render(**ctx))


RENDER_SINK = SinkSpec("PY-XSS-001", "render", ("*",))

_RENDER_EXACT = {
    "flask.render_template": RenderSpec(0, "template_name_or_list", None, None, True),
    "flask.templating.render_template": RenderSpec(0, "template_name_or_list", None, None, True),
    "django.shortcuts.render": RenderSpec(1, "template_name", 2, "context", False),
    "django.template.response.TemplateResponse": RenderSpec(1, "template", 2, "context", False),
    "django.template.response.SimpleTemplateResponse": RenderSpec(0, "template", 1, "context", False),
    "django.template.loader.render_to_string": RenderSpec(0, "template_name", 1, "context", False),
}
_OLD_TEMPLATE_RESPONSE = RenderSpec(0, "name", 1, "context", False)    # TemplateResponse(name, ctx)
_NEW_TEMPLATE_RESPONSE = RenderSpec(1, "name", 2, "context", False)    # TemplateResponse(request, name, ctx)
_GET_TEMPLATE_RENDER = RenderSpec(-1, "", 0, "context", True)         # env.get_template("x").render(...)


def _str_const(node: Optional[ast.AST]) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def match_render(qualified: str, call: ast.Call) -> Optional[RenderSpec]:
    """The render-call row for this call, or None. `name_pos == -1` means the template name is
    the literal passed to the `get_template(...)` the receiver was built from."""
    hit = _RENDER_EXACT.get(qualified)
    if hit is not None:
        return hit
    last = qualified.rsplit(".", 1)[-1] if qualified else (call.func.attr if isinstance(call.func, ast.Attribute) else "")
    if last == "TemplateResponse":
        # Starlette: old style passes the name first; new style passes the request first.
        return _OLD_TEMPLATE_RESPONSE if _str_const(call.args[0] if call.args else _kw(call, "name"))             and not (len(call.args) > 1 and _str_const(call.args[1])) else _NEW_TEMPLATE_RESPONSE
    if isinstance(call.func, ast.Attribute) and call.func.attr == "render":
        inner = call.func.value
        if (isinstance(inner, ast.Call) and isinstance(inner.func, ast.Attribute)
                and inner.func.attr in ("get_template", "select_template") and inner.args):
            return _GET_TEMPLATE_RENDER
    return None


def render_template_names(call: ast.Call, spec: RenderSpec) -> tuple:
    """Literal template name(s) of the call, or () when the name is not a literal."""
    if spec.name_pos == -1:
        inner = call.func.value if isinstance(call.func, ast.Attribute) else None
        expr = inner.args[0] if isinstance(inner, ast.Call) and inner.args else None
    else:
        expr = call.args[spec.name_pos] if spec.name_pos < len(call.args) else _kw(call, spec.name_kw)
    if _str_const(expr):
        return (expr.value,)
    if isinstance(expr, (ast.List, ast.Tuple)) and expr.elts and all(_str_const(e) for e in expr.elts):
        return tuple(e.value for e in expr.elts)
    return ()


def render_context_expr(call: ast.Call, spec: RenderSpec) -> Optional[ast.AST]:
    if spec.ctx_pos is None:
        return None
    if spec.ctx_pos < len(call.args):
        return call.args[spec.ctx_pos]
    return _kw(call, spec.ctx_kw) if spec.ctx_kw else None


# Indexes (built once).
_EXACT: dict = {}
_PREFIX: list = []
_ATTR: dict = {}
for _name, _spec, _cond in _ROWS:
    if _name.startswith("*."):
        _ATTR.setdefault(_name[2:], []).append((_spec, _cond))
    elif _name.endswith("*"):
        for _p, _l in _PREFIX:
            if _p == _name[:-1]:
                _l.append((_spec, _cond))
                break
        else:
            _PREFIX.append((_name[:-1], [(_spec, _cond)]))
    else:
        _EXACT.setdefault(_name, []).append((_spec, _cond))


def _lookup(q: str) -> list:
    rows = _EXACT.get(q)
    if rows:
        return rows
    for prefix, lst in _PREFIX:
        if q.startswith(prefix):
            return lst
    if q.startswith("urllib3.") and q.endswith(".request"):
        return [(_SSRF_REQ, None)]
    if "." in q:
        return _ATTR.get(q.rsplit(".", 1)[-1], [])
    return []


_ASYNCPG_FETCH = frozenset({"fetch", "fetchrow", "fetchval"})
_ASYNCPG_SPEC = _S("SQLI-001", "sql", (0, "query"), "LMB-004")


def _chain_in(dotted: str, names: frozenset) -> bool:
    """`dotted` or a strict prefix of it is in `names`: `self.client.app.users` -> `self.client`."""
    if not dotted:
        return False
    parts = dotted.split(".")
    return any(".".join(parts[:i]) in names for i in range(1, len(parts) + 1))


def match_sinks(qualified: str, call: ast.Call, module_imports: frozenset = frozenset(),
                nosql_recvs: frozenset = frozenset(), asyncpg_recvs: frozenset = frozenset()) -> list:
    """Every sink row that applies to this call (`*.extra` is both SQL and sort).
    `nosql_recvs`: dotted names the solver proved are Mongo collections (assigned from an attribute or
    subscript of a db/client object, or a pymongo/motor client); a query method on one, or on an attribute
    chain below one (`self.client.app.users`), is a confirmed PY-INJ-002 sink.
    `asyncpg_recvs`: dotted names the solver proved are asyncpg connections or pools."""
    out: list = []
    if (not qualified or "." not in qualified) and isinstance(call.func, ast.Attribute):
        qualified = "*." + call.func.attr  # receiver is not a name chain (conn.cursor().execute)
    for spec, cond in _lookup(qualified):
        s = cond(spec, qualified, call, module_imports) if cond else spec
        if s is not None:
            out.append(s)
    if (nosql_recvs and isinstance(call.func, ast.Attribute) and call.func.attr in _NOSQL_OPS
            and _chain_in(_dotted(call.func.value), nosql_recvs)):
        out = [x for x in out if x.kind != "nosql"] + [_NOSQL_BASE]
    if (asyncpg_recvs and isinstance(call.func, ast.Attribute) and call.func.attr in _ASYNCPG_FETCH
            and _dotted(call.func.value) in asyncpg_recvs and not any(x.kind == "sql" for x in out)):
        out.append(_ASYNCPG_SPEC)
    return out


def match_sinks_exact(qualified: str, call: ast.Call, module_imports: frozenset = frozenset()) -> list:
    """Sink rows keyed by an exact or prefix qualified name only (no `*.attr` wildcard rows): used for a
    call that resolved to a project symbol, where a same-named project file must not hide a library sink."""
    if not qualified or "." not in qualified:
        return []
    rows = _EXACT.get(qualified)
    if not rows:
        rows = next((lst for prefix, lst in _PREFIX if qualified.startswith(prefix)), [])
    out: list = []
    for spec, cond in rows:
        s = cond(spec, qualified, call, module_imports) if cond else spec
        if s is not None:
            out.append(s)
    return out


def match_sink(qualified: str, call: ast.Call, module_imports: frozenset = frozenset()) -> Optional[SinkSpec]:
    """First applicable sink row, or None. Use `match_sinks` when a call can be two kinds."""
    found = match_sinks(qualified, call, module_imports)
    return found[0] if found else None


# Rule ids owned by later modules, declared here so they are emitted from source.
UPSTREAM_RULE = "PY-CONSUME-001"  # upstream-only taint reaching a sink (findings layer)
XSS_ENV_RULE = "PY-XSS-002"  # used by the template module
XSS_RESPONSE_RULE = "PY-XSS-003"  # used by the template module


def all_rule_ids() -> set:
    return {spec.rule for _, spec, _ in _ROWS} | {UPSTREAM_RULE, XSS_ENV_RULE, XSS_RESPONSE_RULE}


def lambda_web_rules() -> dict:
    """Lambda rule id -> the web rule ids of the same sink rows (lambda_only rows have none)."""
    out: dict = {}
    for _, spec, _ in _ROWS:
        if spec.lambda_rule and not spec.lambda_only:
            out.setdefault(spec.lambda_rule, set()).add(spec.rule)
    return out


# --- sources ----------------------------------------------------------------------

_FLASK_REQUEST_ATTRS = (
    "args", "form", "values", "json", "data", "files", "cookies", "headers", "view_args", "stream",
    "get_json", "get_data", "environ", "url", "full_path", "path", "base_url", "host", "host_url",
    "query_string", "referrer", "user_agent", "authorization", "remote_addr", "script_root", "url_root",
    "mimetype", "content_type", "origin",
)
GLOBAL_SOURCES: dict = {"flask.request": "request"}
GLOBAL_SOURCES.update({f"flask.request.{a}": "request" for a in _FLASK_REQUEST_ATTRS})

REQUEST_OBJECT_ATTRS: frozenset = frozenset({
    # Django
    "GET", "POST", "body", "FILES", "COOKIES", "META", "headers", "path", "path_info", "data",
    "query_params", "get_full_path",
    # Starlette / FastAPI
    "path_params", "cookies", "url", "json", "form",
})

_UPSTREAM_MODULES = ("requests.", "httpx.", "urllib.request.", "urllib3.", "aiohttp.")
_UPSTREAM_READERS = frozenset({"json", "text", "content", "read", "iter_content", "iter_lines", "raw"})
_UPSTREAM_CALLS = frozenset({"get", "post", "put", "patch", "delete", "head", "options", "request", "send",
                             "urlopen", "fetch"})
# Constructors whose instances are outbound HTTP clients: only calls on a receiver built from one of
# these (in the same function or module) count as upstream, never a name guess like `session`.
HTTP_CLIENT_CTORS = frozenset({
    "requests.Session", "requests.session", "requests.sessions.Session", "httpx.Client", "httpx.AsyncClient",
    "aiohttp.ClientSession", "aiohttp.client.ClientSession", "urllib3.PoolManager", "urllib3.ProxyManager",
    "urllib3.HTTPConnectionPool", "urllib3.HTTPSConnectionPool",
})


def is_http_client_ctor(expr: ast.AST, qualify: Optional[Callable[[str], str]] = None) -> bool:
    """`requests.Session()` / `httpx.AsyncClient(...)` and friends (alias-aware through `qualify`)."""
    if not isinstance(expr, ast.Call):
        return False
    name = _dotted(expr.func)
    if not name:
        return False
    return (qualify(name) if qualify else name) in HTTP_CLIENT_CTORS


def is_upstream_response_call(expr: ast.AST, qualify: Optional[Callable[[str], str]] = None,
                              clients: frozenset = frozenset()) -> bool:
    """`requests.get(u)`, `client.get(u)` on a receiver built from an HTTP client constructor,
    `urlopen(u)`: a response object from an outbound call."""
    while isinstance(expr, ast.Await):
        expr = expr.value
    if not isinstance(expr, ast.Call):
        return False
    name = _dotted(expr.func)
    q = (qualify(name) if qualify and name else name)
    leaf = q.rsplit(".", 1)[-1]
    if q.startswith(_UPSTREAM_MODULES) and leaf in _UPSTREAM_CALLS:
        return True
    if q in ("urlopen", "urllib.request.urlopen"):
        return True
    if isinstance(expr.func, ast.Attribute) and expr.func.attr in _UPSTREAM_CALLS:
        recv = expr.func.value
        while isinstance(recv, ast.Await):
            recv = recv.value
        if is_http_client_ctor(recv, qualify):
            return True
        d = _dotted(recv)
        return bool(d) and d in clients
    return False


def match_upstream(call_expr: ast.AST, qualify: Optional[Callable[[str], str]] = None,
                   clients: frozenset = frozenset()) -> bool:
    """`<client call>(...).json()/.text/.content/.read()/.iter_content()/.iter_lines()/.raw`."""
    node = call_expr
    if isinstance(node, ast.Call):  # .json() / .read()
        node = node.func
    if not isinstance(node, ast.Attribute) or node.attr not in _UPSTREAM_READERS:
        return False
    return is_upstream_response_call(node.value, qualify, clients)


# --- sanitizers -------------------------------------------------------------------

# "datetime.*" is a prefix pattern: match through is_type_sanitizer(), not `in`.
TYPE_SANITIZERS: frozenset = frozenset({
    "int", "float", "bool", "uuid.UUID", "decimal.Decimal", "datetime.*",
})


def is_type_sanitizer(qualified: str) -> bool:
    return qualified in TYPE_SANITIZERS or qualified.startswith("datetime.")


SANITIZERS: dict = {
    "cmd": frozenset({"shlex.quote"}),
    "path": frozenset({"werkzeug.utils.secure_filename", "os.path.basename", "werkzeug.utils.safe_join",
                       "flask.send_from_directory"}),
    "redirect": frozenset({"django.utils.http.url_has_allowed_host_and_scheme", "django.utils.http.is_safe_url"}),
    "html": frozenset({"markupsafe.escape", "html.escape", "django.utils.html.escape",
                       "django.utils.html.format_html", "flask.escape", "jinja2.escape",
                       "jinja2.utils.escape", "django.utils.html.conditional_escape",
                       "django.template.defaultfilters.escape", "django.utils.html.escapejs",
                       "bleach.clean", "markupsafe.Markup.escape"}),
    "ldap": frozenset({"ldap.filter.escape_filter_chars", "ldap3.utils.conv.escape_filter_chars"}),
    "sql": frozenset(),  # bound parameters are handled by SinkSpec.args
}
