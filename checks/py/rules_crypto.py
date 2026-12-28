"""Secrets, crypto and TLS code rules (spec "Sessions, authentication, crypto").

  secret_scan   SECRET-001..006 on every parsed module (tests and dev files included)
  crypto_calls  PY-CRY-001..005
  tls_calls     PY-CRY-006

Library names are matched only when the module imports them. A value is read with
`config_model.read_value`; what cannot be read is REVIEW where it decides the verdict.
Password hashing belongs to PY-SESS-002 and is not reported as PY-CRY-001.
"""
from __future__ import annotations

import ast
import re
from dataclasses import replace
from pathlib import PurePosixPath
from typing import Iterator, Optional

from checks import secrets
from checks.py import env
from checks.py.callgraph import _dotted, resolve_call
from checks.py.config_model import read_value
from checks.py.project import PyProject
from checks.py.rulebase import app_modules, call_sites, py_finding
from core.rulescan import make_finding, scan_text

# -- shared helpers ---------------------------------------------------------------------------

_STAR_LIBS = ("hashlib", "hmac", "random", "ssl", "paramiko")
_FUNCS = (ast.FunctionDef, ast.AsyncFunctionDef)
_SCOPES = _FUNCS + (ast.ClassDef, ast.Module)


def _lib(project: PyProject, module: str, expr) -> str:
    """The imported library name `expr` refers to ("" when it is not an imported name)."""
    d = _dotted(expr) if expr is not None else ""
    if not d:
        return ""
    first = d.split(".", 1)[0]
    if project.binding(module, first) is not None:
        q = project.qualify(module, d)
    elif first in project.symbols(module):
        return ""
    else:
        q = next((f"{s}.{d}" for s in project._stars.get(module, ()) if s in _STAR_LIBS), "")
    return "Crypto." + q[len("Cryptodome."):] if q.startswith("Cryptodome.") else q


class _Tree:
    """Parents and name bindings of one module."""

    def __init__(self, tree: ast.Module):
        self.nodes = list(ast.walk(tree))
        self.parents = {id(c): n for n in self.nodes for c in ast.iter_child_nodes(n)}
        self._binds: dict = {}

    def up(self, node) -> Iterator[ast.AST]:
        p = self.parents.get(id(node))
        while p is not None:
            yield p
            p = self.parents.get(id(p))

    def bindings(self, name_node: ast.Name) -> list:
        """The values assigned to a name in the nearest scope that assigns it; an entry is None
        when a binding has no readable value (a parameter, a loop target, unpacking)."""
        inner = False  # inside a function: class-body names are not visible
        for scope in self.up(name_node):
            if not isinstance(scope, _SCOPES) or (isinstance(scope, ast.ClassDef) and inner):
                continue
            inner = inner or isinstance(scope, _FUNCS)
            hit = self._scope(scope).get(name_node.id)
            if hit:
                return hit
        return []

    def _scope(self, scope) -> dict:
        out = self._binds.get(id(scope))
        if out is not None:
            return out
        out = self._binds[id(scope)] = {}
        if isinstance(scope, _FUNCS):
            a = scope.args
            for p in a.posonlyargs + a.args + a.kwonlyargs + [x for x in (a.vararg, a.kwarg) if x is not None]:
                out.setdefault(p.arg, []).append(None)
        stack = list(ast.iter_child_nodes(scope))
        while stack:
            n = stack.pop()
            if isinstance(n, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
                for t in (n.targets if isinstance(n, ast.Assign) else [n.target]):
                    if isinstance(t, ast.Name) and n.value is not None:
                        out.setdefault(t.id, []).append(n.value)
            elif isinstance(n, (ast.For, ast.AsyncFor, ast.comprehension)):
                for t in ast.walk(n.target):
                    if isinstance(t, ast.Name):
                        out.setdefault(t.id, []).append(None)
            if not isinstance(n, _SCOPES):
                stack.extend(ast.iter_child_nodes(n))
        return out


def _tree(project: PyProject, module: str) -> _Tree:
    cache = project.__dict__.setdefault("_crypto_trees", {})
    hit = cache.get(module)
    if hit is None:
        hit = cache[module] = _Tree(project.module(module).pf.tree)
    return hit


def _values_of(project: PyProject, module: str, node) -> list:
    """`node`, or the values bound to it when it is a name."""
    if isinstance(node, ast.Name):
        return _tree(project, module).bindings(node) or [node]
    return [node]


def _kw(call: ast.Call, name: str):
    return next((k.value for k in call.keywords if k.arg == name), None)


def _arg(call: ast.Call, pos: Optional[int], *names: str):
    for n in names:
        v = _kw(call, n)
        if v is not None:
            return v
    if pos is not None and len(call.args) > pos and not any(isinstance(a, ast.Starred) for a in call.args[:pos + 1]):
        return call.args[pos]
    return None


def _splat(call: ast.Call) -> bool:
    return any(isinstance(a, ast.Starred) for a in call.args) or any(k.arg is None for k in call.keywords)


class _Out:
    """One finding per (id, file, line): a confirmed one beats REVIEW, then the higher severity."""

    _RANK = {"high": 3, "medium": 2, "low": 1}

    def __init__(self):
        self.best: dict = {}

    def add(self, cid: str, sev: str, title: str, desc: str, rel: str, line: int, confidence: Optional[str] = None):
        f = py_finding(cid, sev, title, desc, rel, line, confidence=confidence)
        key = (cid, f.file, line)
        old = self.best.get(key)
        if old is None or (f.confidence is None, self._RANK[sev]) > (old.confidence is None, self._RANK[old.severity]):
            self.best[key] = f

    def list(self) -> list:
        return sorted(self.best.values(), key=lambda f: (f.file, f.line, f.check_id))


# -- secrets ------------------------------------------------------------------------------------

_DEV_PLACEHOLDER = re.compile(r"(?i)^(?:changeme|x{3,}|dev-secret|test|example|dummy)$")
_LOWER = {"high": "medium", "medium": "low", "low": "low"}


_ENV_NAME = re.compile(r"^[A-Z][A-Z0-9_]+$")


def _is_dev_file(rel: str) -> bool:
    p = PurePosixPath(rel.replace("\\", "/"))
    return (env.is_dev_module(rel) or env.is_dev_settings(rel) or env.is_test_file(rel)
            or p.name in ("runtests.py", "conftest.py") or "docs" in p.parts[:-1])


def _only_env_names(line: str) -> bool:
    """True when every credential-looking value on the line is the name of a variable."""
    values = [m.group("value") for m in secrets._GENERIC_SECRET.finditer(line)]
    return bool(values) and all("_" in v and _ENV_NAME.match(v) for v in values)


def _dev_rules() -> list:
    """The shared rules without hits on a placeholder value."""
    def wrap(keep):
        def kept(m):
            value = m.groupdict().get("value")
            if value is not None and _DEV_PLACEHOLDER.match(value.strip()):
                return False
            return keep(m) if keep else True
        return kept
    return [replace(r, keep=wrap(r.keep), _compiled={}) for r in secrets.secret_rules()]


def _secret_key_literals(tree: ast.Module) -> Iterator[tuple]:
    """(statement or call, value expression) for every place that sets a secret key."""
    def key(n) -> bool:
        return isinstance(n, ast.Constant) and n.value == "SECRET_KEY"

    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            for t in (node.targets if isinstance(node, ast.Assign) else [node.target]):
                pairs = [(t, node.value)]
                if isinstance(t, (ast.Tuple, ast.List)) and isinstance(node.value, (ast.Tuple, ast.List)):
                    pairs = list(zip(t.elts, node.value.elts))
                for target, value in pairs:
                    if ((isinstance(target, ast.Name) and target.id == "SECRET_KEY")
                            or (isinstance(target, ast.Attribute) and target.attr in ("SECRET_KEY", "secret_key"))
                            or (isinstance(target, ast.Subscript) and key(target.slice))):
                        yield node, value
        elif isinstance(node, ast.Call):
            for k in node.keywords:
                if k.arg == "SECRET_KEY":
                    yield k.value, k.value
            if isinstance(node.func, ast.Attribute) and node.func.attr == "setdefault" \
                    and len(node.args) == 2 and key(node.args[0]):
                yield node, node.args[1]
        elif isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values):
                if k is not None and key(k):
                    yield v, v


def _secret_keys(project: PyProject, mod, dev: bool, found: list) -> None:
    """A SECRET_KEY literal or environment default: certain, so it replaces the shared rules'
    REVIEW hit on the same line."""
    rel = mod.pf.rel
    if "SECRET_KEY" not in mod.pf.text and "secret_key" not in mod.pf.text:
        return
    for where, expr in _secret_key_literals(mod.pf.tree):
        v = read_value(project, mod.name, expr)
        if v.state != "const" or not isinstance(v.value, (str, bytes)):
            continue
        text = v.value.decode("latin-1") if isinstance(v.value, bytes) else v.value
        if not text.strip():
            continue
        lines = range(where.lineno, (where.end_lineno or where.lineno) + 1)
        same = [f for f in found if f.line in lines and f.check_id.startswith("SECRET-")]
        if _DEV_PLACEHOLDER.match(text.strip()) or secrets.is_placeholder(text):
            if dev or any(f.check_id != "SECRET-005" for f in same):
                continue
            for f in same:  # the shared rules' medium REVIEW: the shipping placeholder is stronger
                found.remove(f)
            found.append(make_finding(
                "SECRET-006", "high", "Placeholder SECRET_KEY ships",
                "SECRET_KEY is a placeholder outside development files, so anyone can forge signed cookies, "
                "sessions and tokens. Load a random key from the environment or a secrets manager.",
                rel, where.lineno))
        elif _ENV_NAME.match(text):
            # `{'SECRET_KEY': 'DJANGO_SECRET_KEY'}` probably names a variable, `SECRET_KEY = 'CHANGE_ME_IN_PROD'`
            # is a key that ships: the two cannot be told apart, so it stays, as a review item
            source = mod.pf.text.split("\n")
            if "_" in text:
                for f in [f for f in same
                          if f.check_id == "SECRET-005" and _only_env_names(source[f.line - 1])]:
                    found.remove(f)
                    same.remove(f)
            if not same:
                item = make_finding(
                    "SECRET-005", "low", "SECRET_KEY literal that looks like a variable name",
                    "The secret key is a literal in capitals. If it names an environment variable, the code must "
                    "read that variable; as written the text itself may be the key.", rel, where.lineno)
                item.confidence = "REVIEW"
                found.append(item)
        elif all(f.check_id == "SECRET-005" for f in same):
            for f in same:
                found.remove(f)
            found.append(make_finding(
                "SECRET-005", _LOWER["high"] if dev else "high", "Hardcoded SECRET_KEY",
                "The application's secret key is a literal in source (possibly as an environment default, "
                "which is what ships when the variable is unset). Rotate it and require it from the environment.",
                rel, where.lineno))


def secret_scan(project: PyProject) -> list:
    out: list = []
    for mod in project.iter_modules(include_tests=True):
        rel = mod.pf.rel
        dev = _is_dev_file(rel)
        found = scan_text(mod.pf.text, _dev_rules() if dev else secrets.secret_rules(), rel, "hash")
        if dev:
            for f in found:
                f.severity = _LOWER.get(f.severity, f.severity)
        _secret_keys(project, mod, dev, found)
        for f in found:
            f.file = str(f.file).replace("\\", "/")
        out.extend(found)
    return out


# -- security context ---------------------------------------------------------------------------

_SEGMENT = re.compile(
    r"^(?:tokens?|secrets?|pass(?:w|wd|word|words|phrase)|passw\w*|h?otps?|totps?|reset(?:s|ting)?|verif\w*"
    r"|sessions?|nonces?|salt(?:s|ed)?|sign(?:s|ed|ing|er|ature|atures)?|hmacs?"
    r"|o?auth(?:n|z|2)?|authenticat\w*|authori[sz]\w*|apikeys?|[cx]srf|invit(?:e|es|ed|ation|ations)|codes?)$")


def _segments(name: str) -> list:
    return [s.lower() for s in env._SEGMENT.findall(name)]


def security_name(name: str) -> bool:
    """True when a whole segment of `name` is security related (`encode` and `barcode` are not)."""
    segs = _segments(name)
    return (any(_SEGMENT.match(s) for s in segs)
            or any(a == "api" and b in ("key", "keys") for a, b in zip(segs, segs[1:])))


def _idents(nodes, skip=frozenset()) -> list:
    out: list = []
    for root in nodes:
        for n in ast.walk(root):
            if id(n) in skip:
                continue
            if isinstance(n, ast.Name):
                out.append(n.id)
            elif isinstance(n, ast.Attribute):
                out.append(n.attr)
            elif isinstance(n, ast.Subscript) and isinstance(n.slice, ast.Constant) and isinstance(n.slice.value, str):
                out.append(n.slice.value)
    return out


def _targets(tree: _Tree, call: ast.Call) -> list:
    """The names the value of `call` is stored under: assignment or loop targets, keyword and
    dict-key names up to the enclosing statement."""
    out: list = []
    node: ast.AST = call
    for p in tree.up(call):
        if isinstance(p, ast.Call) and isinstance(p.func, ast.Attribute) \
                and p.func.attr in ("append", "extend", "add", "insert"):
            out.extend(_idents([p.func.value]))
        elif isinstance(p, ast.keyword) and p.arg:
            out.append(p.arg)
        elif isinstance(p, ast.Dict):
            out.extend(k.value for k, v in zip(p.keys, p.values)
                       if v is node and isinstance(k, ast.Constant) and isinstance(k.value, str))
        elif isinstance(p, ast.Assign):
            out.extend(_idents(p.targets))
        elif isinstance(p, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr, ast.For, ast.comprehension)):
            out.extend(_idents([p.target]))
        if isinstance(p, ast.stmt):
            break
        node = p
    return out


def _passed_on(tree: _Tree, call: ast.Call, targets: list) -> list:
    """Where `targets` go next in the same function: `otp = x`."""
    out: list = []
    scope = next((p for p in tree.up(call) if isinstance(p, _FUNCS + (ast.Module,))), None)
    for n in ast.walk(scope) if targets and scope is not None else ():
        if isinstance(n, ast.Assign) and isinstance(n.value, ast.Name) and n.value.id in targets:
            out.extend(_idents(n.targets))
    return out


def _arg_exprs(tree: _Tree, call: ast.Call, targets: list) -> list:
    """The call's arguments, plus what is later fed to `target.update(...)` in the same function."""
    out = list(call.args) + [k.value for k in call.keywords]
    if targets:
        scope = next((p for p in tree.up(call) if isinstance(p, _FUNCS + (ast.Module,))), None)
        for n in ast.walk(scope) if scope is not None else ():
            if (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "update"
                    and isinstance(n.func.value, ast.Name) and n.func.value.id in targets):
                out.extend(n.args)
    return out


_SAMPLING = {"sample", "shuffle", "choice", "choices"}
_NOT_SECURITY = {"checksum", "checksums", "etag", "etags", "cache", "cached", "caching", "fingerprint", "integrity",
                 "md5sum", "sha1sum", "dedup", "dedupe", "file", "files", "download", "downloads"}


def _receivers(nodes) -> set:
    """The ids of the objects that only have a method called on them (`session` in `session.query()`)."""
    out: set = set()
    for root in nodes:
        for n in ast.walk(root):
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute):
                x = n.func.value
                while isinstance(x, (ast.Name, ast.Attribute)):
                    out.add(id(x))
                    x = getattr(x, "value", None)
    return out


def _arg_names(tree: _Tree, call: ast.Call, targets: list, sampling: str) -> list:
    """The argument identifiers that count as evidence. A sampling call's arguments are its data:
    `sample` and `shuffle` count none; `choice` and `choices` skip method receivers and the
    "code" of a constant table (`STATUS_CODES`)."""
    if sampling in ("sample", "shuffle"):
        return []
    exprs = _arg_exprs(tree, call, targets)
    if not sampling:
        return _idents(exprs)
    return [n for n in _idents(exprs, _receivers(exprs))
            if not (n.isupper() and not security_name("_".join(x for x in _segments(n) if x not in ("code", "codes"))))]


def _marks_non_security(name: str) -> bool:
    return bool(_NOT_SECURITY & (set(_segments(name)) | set(name.lower().split("_"))))


def _scope_names(tree: _Tree, call: ast.Call) -> list:
    return [p.name for p in tree.up(call) if isinstance(p, _FUNCS + (ast.ClassDef,))]


def _use(tree: _Tree, call: ast.Call, sampling: str, also: list) -> Optional[bool]:
    """None outside a security context. True when the only evidence is an argument or a function
    name and a name (`also`: those of a wrapped function) says the digest is a checksum or key."""
    targets = _targets(tree, call)
    stored = targets + _passed_on(tree, call, targets)
    if any(security_name(n) for n in stored):
        return False
    scopes = _scope_names(tree, call)
    if not any(security_name(n) for n in scopes + _arg_names(tree, call, targets, sampling)):
        return None
    return any(_marks_non_security(n) for n in stored + scopes + also)


def _returned(tree: _Tree, call: ast.Call, fn) -> bool:
    """True when `fn` returns the value of `call`, directly or through a local."""
    for p in tree.up(call):
        if p is fn:
            break
        if isinstance(p, ast.Return):
            return True
    targets = _targets(tree, call)
    held = set(targets)
    if not held:
        return False

    def reads(value) -> bool:
        return any(isinstance(n, ast.Name) and n.id in held for n in ast.walk(value))

    assigns = [n for n in ast.walk(fn) if isinstance(n, ast.Assign)]
    for _ in range(3):  # `h = md5(x); out = h.hexdigest(); return out`
        for n in assigns:
            if reads(n.value):
                held.update(t.id for t in n.targets if isinstance(t, ast.Name))
    return any(isinstance(r, ast.Return) and r.value is not None and reads(r.value) for r in ast.walk(fn))


def _callers(project: PyProject, module: str, fn) -> list:
    """(module, call) for every call of the function `fn` the project can resolve."""
    index = project.__dict__.get("_crypto_callers")
    if index is None:
        index = project.__dict__["_crypto_callers"] = {}
        for site in call_sites(project):
            if site.func is not None:
                target = resolve_call(project, site.func, site.call)
            else:
                dotted = _dotted(site.call.func)
                target = project.resolve(site.module, dotted) if dotted else None
            if target is not None and target.kind in ("function", "method"):
                index.setdefault(id(target.node), []).append((site.module, site.call))
    out = list(index.get(id(fn), ()))
    outer = next((p for p in _tree(project, module).up(fn) if isinstance(p, _FUNCS)), None)
    if outer is not None:  # a nested def has no symbol: its callers are in the function around it
        out += [(module, n) for n in ast.walk(outer)
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == fn.name]
    return out


def _context(project: PyProject, module: str, call: ast.Call, sampling: str, excused) -> Optional[tuple]:
    """(non-security digest, text naming the caller) when `call` serves a security purpose, here or,
    one level up, where the function returning its value is called. `excused(tree, call)` says a
    use does not count."""
    tree = _tree(project, module)
    direct = _use(tree, call, sampling, [])
    if direct is not None:
        return None if excused(tree, call) else (direct, "")
    fn = next((p for p in tree.up(call) if isinstance(p, _FUNCS)), None)
    if fn is None or not _returned(tree, call, fn):
        return None
    also = _scope_names(tree, call) + _targets(tree, call)
    best = None
    for where, outer in _callers(project, module, fn):
        other = _tree(project, where)
        use = _use(other, outer, sampling, also)
        if use is None or excused(other, outer):
            continue
        if best is None or (best[0] and not use):
            name = next((p.name for p in other.up(outer) if isinstance(p, _FUNCS)), "")
            best = (use, f" The result is used by {f'`{name}`' if name else 'module level code'}.")
    return best


_NOT_PASSWORD = {"reset", "token", "link", "url", "email", "id"}
_TOKEN_USE = {"token", "tokens", "reset", "sign", "signature", "hmac", "otp", "nonce", "session"}


def _is_password(name: str) -> bool:
    segs = _segments(name)
    return any(s.startswith("passw") or s == "pwd" for s in segs) and not _NOT_PASSWORD & set(segs)


def _hashes_password(tree: _Tree, call: ast.Call) -> bool:
    """A password hash (PY-SESS-002's subject): the result is stored as a password, or a password
    is hashed where nothing says the digest is a token or signature."""
    targets = _targets(tree, call)
    if any(_is_password(n) for n in targets):
        return True
    if not any(_is_password(n) for n in _idents(_arg_exprs(tree, call, targets))):
        return False
    uses = targets + [p.name for p in tree.up(call) if isinstance(p, _FUNCS)]
    return not any(_TOKEN_USE & set(_segments(n)) for n in uses)


# -- weak hash and random -------------------------------------------------------------------------

_HASHES = "cryptography.hazmat.primitives.hashes."
_WEAK_HASH = {"hashlib.md5", "hashlib.sha1", _HASHES + "MD5", _HASHES + "SHA1",
              "Crypto.Hash.MD5.new", "Crypto.Hash.SHA.new", "Crypto.Hash.SHA1.new"}
_WEAK_NAMES = {"md5", "sha1", "sha"}
_RANDOM_SAFE = {"SystemRandom", "seed", "getstate", "setstate", "get_state", "set_state", "SeedSequence"}


def _digest_state(project: PyProject, module: str, node) -> str:
    """"weak", "strong" or "unknown" for a digest given by name or by constructor reference."""
    q = _lib(project, module, node)
    if q.startswith(("hashlib.", _HASHES)):
        return "weak" if q in _WEAK_HASH else "strong"
    v = read_value(project, module, node)
    if v.state == "const" and isinstance(v.value, str):
        return "weak" if v.value.lower().replace("-", "") in _WEAK_NAMES else "strong"
    return "unknown"


def _weak_hash(project: PyProject, tree: _Tree, site, q: str, rel: str, out: _Out) -> None:
    call, module = site.call, site.module
    unsafe = _kw(call, "usedforsecurity")
    if unsafe is not None:
        v = read_value(project, module, unsafe)
        if v.state == "const" and v.value is False:
            return
    title = "Weak hash (MD5/SHA-1) used for security"
    desc = ("MD5 and SHA-1 are broken for tokens, signatures and integrity. Use SHA-256 or better, "
            "or pass usedforsecurity=False when the digest protects nothing.")
    if q in ("hmac.new", "hmac.HMAC", "hmac.digest"):
        digest = _arg(call, 2, "digestmod", "digest")
        state = _digest_state(project, module, digest) if digest is not None else "strong"
        if state != "strong":
            out.add("PY-CRY-001", "low", "HMAC with MD5/SHA-1", desc, rel, call.lineno,
                    "REVIEW" if state == "unknown" else None)
        return
    confidence = None
    if q in ("hashlib.new", "hashlib.file_digest"):
        name = _arg(call, 0, "name") if q == "hashlib.new" else _arg(call, 1, "digest")
        state = _digest_state(project, module, name) if name is not None else "unknown"
        if state == "strong":
            return
        confidence = "REVIEW" if state == "unknown" else None
    elif q not in _WEAK_HASH:
        return
    context = _context(project, module, call, "", _hashes_password)
    if context is None:
        return
    non_security, via = context
    desc += via
    parent = tree.parents.get(id(call))
    if q.startswith(_HASHES) and isinstance(parent, ast.Call) \
            and _lib(project, module, parent.func).endswith((".hmac.HMAC", ".HOTP", ".TOTP")):
        out.add("PY-CRY-001", "low", "HMAC with MD5/SHA-1", desc, rel, call.lineno)
        return
    if non_security:  # a checksum or cache key: still shown, for a person to confirm
        out.add("PY-CRY-001", "low", title, desc, rel, call.lineno, "REVIEW")
        return
    out.add("PY-CRY-001", "medium", title, desc, rel, call.lineno, confidence)


def _slept(tree: _Tree, call: ast.Call) -> bool:
    """Jitter: the value is consumed by a sleep."""
    for p in tree.up(call):
        if isinstance(p, ast.stmt):
            return False
        if isinstance(p, ast.Call) and _dotted(p.func).rsplit(".", 1)[-1] == "sleep":
            return True
    return False


def _weak_random(project: PyProject, site, q: str, rel: str, out: _Out) -> None:
    last = q.rsplit(".", 1)[-1]
    if not q.startswith(("random.", "numpy.random.")) or last in _RANDOM_SAFE or _slept(_tree(project, site.module), site.call):
        return
    context = _context(project, site.module, site.call, last if last in _SAMPLING else "", _slept)
    title = "Predictable random number generator used for a security value"
    desc = ("`random` is not a cryptographic generator. Use the `secrets` module for tokens, codes, "
            "session ids and salts.")
    if context is not None:
        out.add("PY-CRY-002", "medium", title, desc + context[1], rel, site.call.lineno)
    elif last in ("sample", "shuffle"):
        # only the data's name speaks of security (`sample(token_chars, 8)`): a person decides
        tree = _tree(project, site.module)
        data = _arg_names(tree, site.call, _targets(tree, site.call), "choice")
        if any(security_name(n) for n in data):
            out.add("PY-CRY-002", "low", title, desc, rel, site.call.lineno, "REVIEW")


# -- ciphers, keys and padding --------------------------------------------------------------------

_WEAK_ALGS = {"TripleDES", "ARC4", "Blowfish", "IDEA", "CAST5", "SEED"}
_WEAK_CIPHERS = {f"Crypto.Cipher.{n}.new" for n in ("DES", "DES3", "ARC4", "ARC2", "Blowfish")}
_PRIM = "cryptography.hazmat."
_AEADS = ("Fernet", "AESGCM", "ChaCha20Poly1305", "AESCCM", "AESSIV", "AESGCMSIV")
_DECODERS = {"base64.b64decode", "base64.urlsafe_b64decode", "base64.standard_b64decode", "base64.decodebytes",
             "base64.b32decode", "base64.b16decode", "base64.b85decode", "binascii.unhexlify",
             "binascii.a2b_base64", "binascii.a2b_hex"}
_ENCODERS = {"base64.b64encode", "base64.urlsafe_b64encode", "base64.standard_b64encode", "base64.encodebytes",
             "base64.b32encode", "base64.b32hexencode", "base64.b16encode", "base64.b85encode", "base64.a85encode",
             "binascii.hexlify", "binascii.b2a_hex", "binascii.b2a_base64"}
_HASH_CTOR = re.compile(r"^hashlib\.(?:new|md5|sha\w+|blake2[bs]|shake_\d+)$")


def _all_constant(states: list) -> str:
    """The state of a value built from all of `states`."""
    if not states or "no" in states:
        return "no"
    return "yes" if set(states) == {"yes"} else "maybe"


def _any_constant(states: list) -> str:
    """The state of a value that is one of `states`."""
    if states and all(s == "yes" for s in states):
        return "yes"
    return "maybe" if any(s != "no" for s in states) else "no"


def _digest_constant(project: PyProject, module: str, at, obj, depth: int) -> str:
    """The state of `obj.digest()`: fixed when everything fed to the hash is fixed."""
    tree = _tree(project, module)
    fed: list = []  # later `obj.update(x)` in the same scope
    if isinstance(obj, ast.Name):
        scope = next((p for p in tree.up(at) if isinstance(p, _FUNCS + (ast.Module,))), None)
        for n in ast.walk(scope) if scope is not None else ():
            if (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "update"
                    and isinstance(n.func.value, ast.Name) and n.func.value.id == obj.id):
                fed.extend(n.args)
    states = []
    for made in _values_of(project, module, obj):
        q = _lib(project, module, made.func) if isinstance(made, ast.Call) else ""
        if not _HASH_CTOR.match(q):
            states.append("no")
            continue
        data = _arg(made, 1, "data") if q == "hashlib.new" else _arg(made, 0, "data", "string")
        parts = [x for x in [data, _kw(made, "key")] if x is not None] + fed
        states.append(_all_constant([_constant_bytes(project, module, x, depth + 1) for x in parts]))
    return _any_constant(states)


def _constant_bytes(project: PyProject, module: str, node, depth: int = 0) -> str:
    """"yes" when `node` is a fixed key, IV, nonce or salt; "maybe" when one of the values it can
    hold is fixed; "no" otherwise."""
    if node is None or depth > 6:
        return "no"
    v = read_value(project, module, node)
    if v.state == "const" and isinstance(v.value, (str, bytes, bytearray)):
        return "yes"
    if isinstance(node, ast.Call):
        f = node.func
        if isinstance(f, ast.Attribute) and f.attr in ("encode", "hex", "ljust", "rjust", "zfill"):
            return _constant_bytes(project, module, f.value, depth + 1)
        if isinstance(f, ast.Attribute) and f.attr in ("digest", "hexdigest"):
            return _digest_constant(project, module, node, f.value, depth)
        q = _lib(project, module, f)
        name = _dotted(f)
        if (q in _DECODERS or q in _ENCODERS or name == "bytes.fromhex") and node.args:
            return _constant_bytes(project, module, node.args[0], depth + 1)
        if name in ("bytes", "bytearray") and node.args:
            a = node.args[0]
            av = read_value(project, module, a)
            if av.state == "const" and isinstance(av.value, (int, str, bytes, list, tuple)):
                return "yes"
            return _constant_bytes(project, module, a, depth + 1)
        return "no"
    if isinstance(node, ast.BinOp):
        sides = [_constant_bytes(project, module, s, depth + 1) for s in (node.left, node.right)]
        if isinstance(node.op, ast.Mult):
            return "yes" if "yes" in sides else "no"
        return "yes" if sides == ["yes", "yes"] else "no"
    if isinstance(node, ast.Subscript):
        return _constant_bytes(project, module, node.value, depth + 1)
    if isinstance(node, ast.Name):
        values = _tree(project, module).bindings(node)
        return _any_constant([_constant_bytes(project, module, x, depth + 1) for x in values])
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in ("self", "cls"):
        tree = _tree(project, module)
        cls = next((p for p in tree.up(node) if isinstance(p, ast.ClassDef)), None)
        for st in cls.body if cls is not None else ():
            if isinstance(st, (ast.Assign, ast.AnnAssign)) and st.value is not None \
                    and node.attr in _idents(st.targets if isinstance(st, ast.Assign) else [st.target]) \
                    and _constant_bytes(project, module, st.value, depth + 1) != "no":
                return "maybe"  # a subclass or instance may override it
    return "no"


def _static_material(project, module, node, rel, line, out: _Out, what: str, severity: str = "high") -> None:
    state = _constant_bytes(project, module, node)
    if state != "no":
        out.add("PY-CRY-004", severity, f"Static {what}",
                f"A fixed {what} is readable by anyone with the source and repeats across every message. "
                "Keep keys in a secrets manager and generate IVs, nonces and salts at random.",
                rel, line, "REVIEW" if state == "maybe" else None)


def _aes_mode(project: PyProject, module: str, node) -> str:
    """"ecb", "ok" or "unknown"."""
    states = set()
    todo = list(_values_of(project, module, node)) if node is not None else [None]
    while todo:
        x = todo.pop()
        if isinstance(x, ast.IfExp):
            todo += [x.body, x.orelse]
            continue
        q = _lib(project, module, x)
        if q.startswith("Crypto.Cipher.AES.MODE_"):
            states.add("ecb" if q.endswith(".MODE_ECB") else "ok")
            continue
        v = read_value(project, module, x) if x is not None else None
        if v is not None and v.state == "const" and isinstance(v.value, int):
            states.add("ecb" if v.value == 1 else "ok")
        else:
            states.add("unknown")
    return "ecb" if "ecb" in states else "unknown" if "unknown" in states else "ok"


def _ciphers(project: PyProject, tree: _Tree, site, q: str, rel: str, out: _Out) -> None:
    call, module, line = site.call, site.module, site.call.lineno
    last = q.rsplit(".", 1)[-1]

    def weak(confidence=None):
        out.add("PY-CRY-003", "high", "Weak cipher or mode",
                "DES, 3DES, RC4, RC2, Blowfish, IDEA, CAST5, SEED and ECB mode do not protect data. "
                "Use AES-GCM or ChaCha20-Poly1305.", rel, line, confidence)

    if q.startswith(_PRIM) and ".algorithms." in q:
        if last in _WEAK_ALGS:
            weak()
        _static_material(project, module, _arg(call, 0, "key"), rel, line, out, "encryption key")
        if last == "ChaCha20":
            _static_material(project, module, _arg(call, 1, "nonce"), rel, line, out, "nonce")
    elif q.startswith(_PRIM) and ".modes." in q:
        if last == "ECB":
            weak()
        elif last in ("CBC", "CTR", "GCM", "CFB", "OFB"):
            _static_material(project, module, _arg(call, 0, "initialization_vector", "nonce"), rel, line, out,
                             "IV or nonce")
    elif q.startswith("cryptography.") and last in _AEADS:
        _static_material(project, module, _arg(call, 0, "key"), rel, line, out, "encryption key")
    elif q.startswith("Crypto.Cipher.") and last == "new" and ".PKCS1" not in q:
        if q in _WEAK_CIPHERS:
            weak()
        elif q == "Crypto.Cipher.AES.new":
            mode = _arg(call, 1, "mode")
            state = "unknown" if mode is None else _aes_mode(project, module, mode)
            if state != "ok":
                weak(None if state == "ecb" else "REVIEW")
        _static_material(project, module, _arg(call, 0, "key"), rel, line, out, "encryption key")
        for iv in (_arg(call, 2, "iv", "IV"), _kw(call, "nonce"), _kw(call, "initial_value")):
            _static_material(project, module, iv, rel, line, out, "IV or nonce")

    # AEAD `.encrypt(nonce, data, associated_data)`, positional or by keyword
    if (isinstance(call.func, ast.Attribute) and call.func.attr == "encrypt"
            and (len(call.args) == 3 or _kw(call, "nonce") is not None)
            and any((b or "").startswith("cryptography") for b in project._bindings.get(module, {}).values())):
        _static_material(project, module, _arg(call, 0, "nonce"), rel, line, out, "IV or nonce")


def _kdf_salt(project: PyProject, site, q: str, rel: str, out: _Out) -> None:
    pos = {"hashlib.pbkdf2_hmac": 2, "hashlib.scrypt": None, "Crypto.Protocol.KDF.PBKDF2": 1,
           "Crypto.Protocol.KDF.scrypt": 1}
    if q in pos:
        salt = _arg(site.call, pos[q], "salt")
    elif q.startswith(_PRIM) and q.rsplit(".", 1)[-1] in ("PBKDF2HMAC", "Scrypt"):
        salt = _arg(site.call, 2 if q.endswith("PBKDF2HMAC") else 0, "salt")
    else:
        return
    _static_material(project, site.module, salt, rel, site.call.lineno, out, "KDF salt", "medium")


_KEYGEN = {
    _PRIM + "primitives.asymmetric.rsa.generate_private_key": (1, "key_size"),
    _PRIM + "primitives.asymmetric.dsa.generate_private_key": (0, "key_size"),
    "Crypto.PublicKey.RSA.generate": (0, "bits"),
    "Crypto.PublicKey.DSA.generate": (0, "bits"),
    "rsa.newkeys": (0, "nbits"),
}
_PKCS1V15 = _PRIM + "primitives.asymmetric.padding.PKCS1v15"


def _asymmetric(project: PyProject, site, q: str, rel: str, out: _Out) -> None:
    call, module, line = site.call, site.module, site.call.lineno
    if q in _KEYGEN:
        pos, name = _KEYGEN[q]
        node = _arg(call, pos, name)
        v = read_value(project, module, node) if node is not None else None
        if v is not None and v.state == "const" and isinstance(v.value, int):
            if v.value < 2048:
                out.add("PY-CRY-005", "high", "RSA/DSA key under 2048 bits",
                        "Keys below 2048 bits can be factored. Use at least 2048.", rel, line)
        elif node is not None or _splat(call):
            out.add("PY-CRY-005", "medium", "RSA/DSA key size could not be read",
                    "Confirm the key size is at least 2048 bits.", rel, line, "REVIEW")
    padded = False
    if isinstance(call.func, ast.Attribute) and call.func.attr in ("encrypt", "decrypt"):
        for a in list(call.args) + [k.value for k in call.keywords]:
            padded |= any(isinstance(x, ast.Call) and _lib(project, module, x.func) == _PKCS1V15
                          for x in _values_of(project, module, a))
    if padded or q == "Crypto.Cipher.PKCS1_v1_5.new":
        out.add("PY-CRY-005", "medium", "PKCS#1 v1.5 encryption padding",
                "PKCS#1 v1.5 encryption is open to padding oracle attacks. Use OAEP.", rel, line)


def crypto_calls(project: PyProject) -> list:
    from checks.py.rules_session import password_hashing  # imports this module
    # a password hashed with a fast hash is reported once, as PY-SESS-002 (high): only that call's
    # PY-CRY-001 gives way, another weak hash on the same line keeps its own
    hashed: set = set()
    password_hashing(project, hashed)
    out = _Out()
    for site in call_sites(project):
        tree = _tree(project, site.module)
        rel = project.module(site.module).pf.rel
        func = site.call.func
        q = _lib(project, site.module, func)
        if isinstance(func, ast.Name) and not q:  # `h = hashlib.md5; h(x)`
            refs = [_lib(project, site.module, x) for x in tree.bindings(func) if x is not None]
            q = next((r for r in refs if r in _WEAK_HASH or r.startswith("random.")), "")
        if q:
            if id(site.call) not in hashed:
                _weak_hash(project, tree, site, q, rel, out)
            _weak_random(project, site, q, rel, out)
            _kdf_salt(project, site, q, rel, out)
        _ciphers(project, tree, site, q, rel, out)
        _asymmetric(project, site, q, rel, out)
    return out.list()


# -- TLS ------------------------------------------------------------------------------------------

_VERBS = {"get", "post", "put", "patch", "delete", "head", "options", "request", "send", "stream", "ws_connect"}
_HTTP_RECEIVER = {"session", "sessions", "client", "http", "requests", "httpx", "s", "sess"}
_OFF = {"false", "0", "no", "off", ""}
_PATHS = ("certifi.where", "os.path.", "ssl.create_default_context", "pathlib.")
_MISSING_HOST = {f"paramiko.{m}{n}" for m in ("", "client.") for n in ("AutoAddPolicy", "WarningPolicy")}


def _imports(project: PyProject, module: str, *libs: str) -> bool:
    bound = list(project._bindings.get(module, {}).values()) + list(project._stars.get(module, ()))
    return any(b.split(".")[0] in libs for b in bound)


def _http_receiver(node) -> bool:
    d = _dotted(node) or (_dotted(node.func) if isinstance(node, ast.Call) else "")
    return any(s in _HTTP_RECEIVER for s in _segments(d.rsplit(".", 1)[-1]))


def _verify_state(project: PyProject, module: str, node) -> str:
    """"off", "ok" or "unknown" for a `verify=` value."""
    v = read_value(project, module, node)
    if v.state == "env":
        return "ok"
    if v.state == "const":
        x = v.value
        if isinstance(x, str):
            return "off" if x.strip().lower() in _OFF else "ok"
        return "ok" if x is None or x else "off"
    values = _values_of(project, module, node)
    if all(isinstance(x, ast.Call) and _lib(project, module, x.func).startswith(_PATHS) for x in values):
        return "ok"
    return "unknown"


def _cert_state(project: PyProject, module: str, node) -> str:
    """"off", "ok" or "unknown" for `verify_mode` / `cert_reqs`."""
    states = set()
    for x in _values_of(project, module, node):
        q = _lib(project, module, x)
        if q.startswith("ssl.CERT_"):
            states.add("off" if q == "ssl.CERT_NONE" else "ok")
            continue
        v = read_value(project, module, x)
        if v.state == "env" or (v.state == "const" and v.value is None):
            states.add("ok")
        elif v.state == "const":
            off = v.value in (0, False) or str(v.value).upper() in ("CERT_NONE", "NONE")
            states.add("off" if off else "ok")
        else:
            states.add("unknown")
    return "off" if "off" in states else "unknown" if "unknown" in states else "ok"


def _keywords(project: PyProject, module: str, call: ast.Call) -> Iterator[tuple]:
    """The call's keywords, including those of a readable `**{...}` dict."""
    for k in call.keywords:
        if k.arg is not None:
            yield k.arg, k.value
            continue
        for d in _values_of(project, module, k.value):
            if isinstance(d, ast.Dict):
                for key, value in zip(d.keys, d.values):
                    if isinstance(key, ast.Constant) and isinstance(key.value, str):
                        yield key.value, value


class _Tls:
    def __init__(self, project: PyProject, out: _Out):
        self.project, self.out = project, out

    def add(self, rel: str, line: int, what: str, severity: str = "high", confidence: Optional[str] = None):
        self.out.add("PY-CRY-006", severity, f"TLS or host verification disabled ({what})",
                     "Without verification an attacker on the network path can read and change the traffic, "
                     "credentials included.", rel, line, confidence)

    def judge(self, state: str, rel: str, line: int, what: str) -> None:
        if state != "ok":
            self.add(rel, line, what, confidence="REVIEW" if state == "unknown" else None)

    def call(self, site, rel: str) -> None:
        project, module, call, line = self.project, site.module, site.call, site.call.lineno
        q = _lib(project, module, call.func)
        attr = call.func.attr if isinstance(call.func, ast.Attribute) else ""
        lib = q.startswith(("requests.", "httpx."))
        http = _imports(project, module, "requests", "httpx")
        verb = attr in _VERBS
        aio = q.startswith("aiohttp.") or (verb and (_imports(project, module, "aiohttp")
                                                     or _http_receiver(call.func.value)))
        for name, value in _keywords(project, module, call):
            if name == "verify":
                if attr == "decode" or q.startswith(("jwt.", "jose.")):
                    continue  # token signature checks are PY-SESS-001
                state = _verify_state(project, module, value)
                applies = lib or (verb and (http or _http_receiver(call.func.value)))
                if applies or (state == "off" and (http or verb)):
                    self.judge(state, rel, line, "verify")
            elif name in ("ssl", "verify_ssl") and aio:
                v = read_value(project, module, value)
                if v.state == "const" and v.value is False:
                    self.add(rel, line, name)
                elif v.state == "unknown" and (name == "verify_ssl" or "verify" in _segments(_dotted(value))):
                    self.add(rel, line, name, confidence="REVIEW")
            elif name == "cert_reqs":
                self.judge(_cert_state(project, module, value), rel, line, "cert_reqs")

    def module(self, mod) -> None:
        project, name, rel = self.project, mod.name, mod.pf.rel
        tree = _tree(project, name)
        http = _imports(project, name, "requests", "httpx")
        for node in tree.nodes:
            if isinstance(node, (ast.Name, ast.Attribute)) and isinstance(node.ctx, ast.Load):
                q = _lib(project, name, node)
                if q == "ssl._create_unverified_context":
                    self.add(rel, node.lineno, "unverified SSL context")
                elif q == "ssl.CERT_NONE" and not isinstance(tree.parents.get(id(node)), ast.Compare):
                    self.add(rel, node.lineno, "CERT_NONE")
                elif q in _MISSING_HOST:
                    self.add(rel, node.lineno, "unknown SSH host keys accepted", "medium")
            elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                for t in (node.targets if isinstance(node, ast.Assign) else [node.target]):
                    if (http and isinstance(t, ast.Subscript) and isinstance(t.slice, ast.Constant)
                            and t.slice.value == "verify"):  # options built up for `**kwargs`
                        self.judge(_verify_state(project, name, node.value), rel, node.lineno, "verify")
                    if not isinstance(t, ast.Attribute):
                        continue
                    if t.attr == "verify_mode":
                        self.judge(_cert_state(project, name, node.value), rel, node.lineno, "verify_mode")
                    elif t.attr == "check_hostname":
                        v = read_value(project, name, node.value)
                        if v.state == "const" and not v.value:
                            self.add(rel, node.lineno, "check_hostname")
                        elif v.state == "unknown":
                            self.add(rel, node.lineno, "check_hostname", confidence="REVIEW")
                    elif t.attr == "verify" and (http or _http_receiver(t.value)):
                        self.judge(_verify_state(project, name, node.value), rel, node.lineno, "verify")


def tls_calls(project: PyProject) -> list:
    out = _Out()
    tls = _Tls(project, out)
    for site in call_sites(project):
        tls.call(site, project.module(site.module).pf.rel)
    for mod in app_modules(project):
        tls.module(mod)
    return out.list()
