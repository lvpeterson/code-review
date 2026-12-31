"""RB-SEC-001: secrets written into files that production uses
(`secret_findings`). Certain for a value of a real key shape and for a Rails
key file that git tracks; any other literal under a secret-sounding name is
REVIEW. The value is never put into a finding."""
from __future__ import annotations

import fnmatch
import os
import re

from checks.repo_files import _tracked
from checks.secrets import DESCRIBING_ENDINGS, is_placeholder
from core.fsutil import read_text_safe
from core.models import Finding
from languages.ruby.engine.config import app_roots, file_stmts, rackup_files
from languages.ruby.engine.config_values import evaluate, truth
from languages.ruby.engine.findings import rb_finding
from languages.ruby.engine.frontend import parse_source
from languages.ruby.engine.ir import Block, Expr, Stmt
from languages.ruby.engine.project import RubyProject
from languages.ruby.engine.yaml_reader import Node, yaml_tree

_SHAPES = re.compile(
    r"(?:sk|rk)_live_[0-9A-Za-z]{16,}|(?:AKIA|ASIA)[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|glpat-[0-9A-Za-z_-]{20,}"
    r"|xox[baprs]-[0-9A-Za-z-]{10,}|AIza[0-9A-Za-z_-]{35}|SG\.[\w-]{22}\.[\w-]{43}")
# A PEM or OpenSSH key, its line breaks real or written as `\n`; the group is the start of its body.
_PRIVATE_KEY = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----"
                          r"(?:\s|\\+[rn]|(?:Proc-Type|DEK-Info|Version|Comment):[^\n\\]*)*([A-Za-z0-9+/]{16,})")
_PASSWORD_NAME = re.compile(r"(?i)(?:password|passwd|pwd|passphrase|secret)$")
# Under such a name any literal counts, unless it names a field, a type, a translation or is a mask.
_NOT_PLAIN = re.compile(r"(?i)[*.x_-]+|\[.*\]|filtered|redacted|hidden|input|text|string|boolean|field|pass|"
                        r"[a-z_]+(?:\.[a-z_]+)+")
_COMPARES = {"==", "!=", "===", "eql?", "equal?", "secure_compare", "fixed_length_secure_compare"}
_BASIC_AUTH = ("authenticate_or_request_with_http_basic", "authenticate_with_http_basic")
_NAME = re.compile(r"(?i)password|passwd|secret|token|pepper|credential|"
                   r"(?:api|access|private|auth|encryption|signing)_?key")
_NOT_A_VALUE = re.compile(
    rf"(?i)(?:_|-)(?:{DESCRIBING_ENDINGS}|names|fields|params|key_name|url|uri|dir|subject|label|title|text|"
    r"messages?|reason|actions?|timeout|expiration|suffix|class|column|attribute|method|strategy|options|endpoint|"
    r"regexp|format|algorithm|salt_name|cookie|within|for|in|env)$")
_ACTION = re.compile(r"[a-z][a-z_/]*#[a-z_]+[!?]?")       # `controller#action` of a route
_QUERY = re.compile(r"\?[a-z_]+=[a-z_,&=]*")              # added to an address
_WORD = re.compile(r"[a-z]+(?:_[a-z]+)*")
# One part of a path: words, a parameter, a version, a file name. A random value (base64 may start with "/") has others.
_PATH_PART = re.compile(r"[:*]?(?:[A-Z]?[a-z]+|[A-Z]{2,5})(?:[-_.][A-Za-z]?[a-z]*|[A-Z][a-z]{2,})*\d{0,2}(?:\.[a-z]{1,4}\d?)?|\d{0,4}")
_DUMMY = re.compile(r"(?i)change|replace|example|dummy|placeholder|your|x{4,}|test|fake|sample|todo|insert|_here")
# Words a stand-in is made of: only a value made of nothing else is dropped, "Contest2024!x" is not.
_STAND_IN = sorted(("change changeme replace overwrite me this that with your my our the a an own real actual some new goes here "
                    "example dummy placeholder test testing fake sample todo fixme insert put enter secret password "
                    "passwd token key keybase api app value not in production prod none null default super long random "
                    "string very xxxx xxx x").split(), key=len, reverse=True)
_SETTING_WORDS = {"read", "write", "none", "enabled", "disabled", "required", "optional", "inherit", "always", "never"}
_FILLER = re.compile(r"EXAMPLE|(?i:x{6,})|(\w)\1{7,}")
_HEX_KEYS = re.compile(r"(?i)^(?:secret_key_base|secret_token|secret_key|pepper)$")
_SKIP_PARTS = {"spec", "test", "tests", "db", "examples", "example", "fixtures", "dummy", "doc", "docs"}


def _is_path(value: str) -> bool:
    return value.startswith("/") and all(map(_PATH_PART.fullmatch, value.split("/")))


def _stand_in(value: str) -> bool:
    """Is the whole value an obvious placeholder?"""
    for part in re.split(r"[-_. <>\[\]]+|\d+", value.lower()):
        while part:
            word = next((w for w in _STAND_IN if part.startswith(w)), None)
            if word is None:
                return False
            part = part[len(word):]
    return True


def _literal(name: str, value: str, in_app: bool = False) -> str | None:
    """"certain", "review" or None for a literal `value` written under `name`. `in_app`: in a controller, model or
    view, where only something shaped like a key or a password counts, unless the name says password."""
    key = _PRIVATE_KEY.search(value)
    if key:                                             # a real body often holds long runs of one letter
        return None if re.fullmatch(r"(.)\1*|.*(?i:x{6,}).*", key.group(1)) else "certain"
    if _SHAPES.search(value):
        return None if _FILLER.search(value) else "certain"
    if "/" in name:                                     # a path, as in `get "/:token" => ...`
        return None
    random = re.fullmatch(r"[0-9a-fA-F]{32,}", value)
    plain = bool(_PASSWORD_NAME.search(name))
    if not plain and (_ACTION.fullmatch(value) or _QUERY.fullmatch(value)):
        return None
    if not (plain or _NAME.search(name)) or (_NOT_A_VALUE.search(name) and not random):
        return None
    if len(value) < (1 if plain else 4) or re.search(r"\s", value) or is_placeholder(value) or _stand_in(value) \
            or value.lower() in _SETTING_WORDS or (plain and _NOT_PLAIN.fullmatch(value)) \
            or _is_path(value) or value.startswith(("sk_test_", "pk_", "http://", "https://")) or "<%" in value or "#{" in value:
        return None
    if not re.search(r"\d", value) and re.search(r"(?i)password|passwd|pwd|passphrase|secret|token|key", value):
        return None                                   # a label, a parameter or a header name
    if in_app and not plain and (re.fullmatch(r"[a-z][a-z0-9]*(?:_[a-z0-9]+)+", value)
                                 or not re.search(r"[\d!@#$%^&*+=~?|]", value)):
        return None                                   # a word, not a key or a password
    if _HEX_KEYS.match(name) and random and not _DUMMY.search(value):
        return "certain"
    return "review"


_URL_PASSWORD = re.compile(r"[a-z][\w+.-]*://[^/:@\s]*:([^@/\s]+)@")
_ERB = re.compile(r"<%=?-?(.*?)-?%>", re.S)
_SAME_VALUE = ("to_s", "to_str", "freeze", "strip", "chomp", "presence", "dup", "squish")


def _joined(e: Expr) -> str | None:
    """The string of a literal, or of literals added together."""
    if e.kind == "str":
        return str(e.value)
    if e.kind == "call" and e.name == "+" and e.receiver is not None and len(e.args) == 1:
        a, b = _joined(e.receiver), _joined(e.args[0])
        return None if a is None or b is None else a + b
    return None


def _signing_key(e: Expr) -> Expr | None:
    """The argument of a known call that is the key itself, whatever it is called."""
    if e.receiver is None or e.receiver.kind != "const":
        return None
    owner = str(e.receiver.value).removeprefix("::")
    if (owner == "JWT" and e.name in ("encode", "decode")) or \
            (owner in ("OpenSSL::HMAC", "HMAC") and e.name in ("digest", "hexdigest", "base64digest")):
        return e.args[1] if len(e.args) > 1 else None
    if owner in ("ActiveSupport::MessageVerifier", "ActiveSupport::MessageEncryptor") and e.name == "new" and e.args:
        return e.args[0]
    return None


def _env(e: Expr) -> bool:
    if e.kind == "call" and e.name == "to_h" and e.receiver is not None:
        e = e.receiver
    return e.kind == "const" and str(e.value) == "ENV"


def _basic_block(e: Expr) -> Block | None:
    """The block that checks an HTTP basic login, when `e` takes one."""
    def rack(x):
        return x is not None and x.kind == "const" and str(x.value).endswith("Rack::Auth::Basic")

    if e.name in _BASIC_AUTH or (e.name == "use" and e.args and rack(e.args[0])) \
            or (e.name == "new" and rack(e.receiver)):
        return e.block
    return None


def _mentions(e: Expr | None, name: str) -> bool:
    if e is None:
        return False
    if e.kind == "lvar" and e.value == name:
        return True
    return any(_mentions(x, name) for x in [e.receiver, *e.args, *e.kwargs.values(), *e.parts])


def _refuses(stmts: list[Stmt]) -> bool:
    return any(s.expr is not None and s.expr.kind in ("false", "nil") for s in stmts)


class _Scan:
    def __init__(self, project: RubyProject):
        self.project, self.found = project, {}
        self.at = None                  # the line in a YAML file, while its ERB is read
        self.loose = False              # inside a method body: not a statement of its class
        self.redefined = any(m.name == "http_basic_authenticate_with" for info in project.classes.values()
                             for d in info.defs for m in d.methods)

    def add(self, file: str, line: int, level: str | None, what: str, noun: str | None = None) -> None:
        if level is None:
            return
        line = self.at or line
        if (self.found.get((file, line)) or (None,))[0] != "certain":
            self.found[(file, line)] = level, what, noun

    def text(self, rel: str, line: int, name: str, value: str, what: str, fallback: bool = False) -> None:
        if "\n" in value and "\n" not in value.strip():
            value = value.strip()                   # a one-line heredoc
        url = _URL_PASSWORD.match(value)
        if url:
            name, value = "password", url.group(1)
        if _ACTION.fullmatch(value) and re.search(r"(?:^|/)config/routes(?:\.rb$|/)", rel):
            return
        level = _literal(name, value, "app" in rel.split("/")[:-1])
        if fallback and level and not (_SHAPES.search(value) or _PRIVATE_KEY.search(value)):
            level = "review"            # production may set the variable
        self.add(rel, line, level, what)

    def decided(self, cond: Expr | None) -> bool | None:
        return truth(self.project, cond)

    # -- HTTP basic logins ----------------------------------------------------------
    def basic_with(self, rel: str, e: Expr, fallback: bool) -> None:
        """`http_basic_authenticate_with password: "..."`: the literal is the password that is checked."""
        value = e.kwargs.get("password")
        if value is None or not _joined(value):
            return
        sure = not (fallback or self.loose or self.redefined or {"if", "unless"} & {k.rstrip(":") for k in e.kwargs}) \
            and "controllers" in rel.split("/")[:-1]
        self.add(rel, value.line, "certain" if sure else "review", "`http_basic_authenticate_with`", "password")

    def _literals(self, e: Expr | None) -> bool:
        """Does `e` hold, or can it fall back to, a non-empty string?"""
        if e is None:
            return False
        if any(isinstance(x, str) and x for x in evaluate(self.project, e).options()):
            return True
        if e.kind == "call" and e.receiver is not None and e.name in ("[]", "dig", "fetch"):
            return any(map(self._literals, e.args[1:])) if e.name == "fetch" else False
        return any(map(self._literals, [e.receiver, *e.args, *e.kwargs.values()]))

    def compare(self, rel: str, e: Expr, password: str | None, unsure: bool) -> None:
        operands = e.args[:2] if "secure_compare" in e.name else [e.receiver, *e.args[:1]]
        if len(operands) != 2 or None in operands:
            return
        pairs = (operands, operands[::-1])

        def bare(x):
            while x.kind == "call" and x.name in _SAME_VALUE and x.receiver is not None and not x.args:
                x = x.receiver
            return x.value if x.kind == "lvar" else None

        for x, y in pairs:
            if password and bare(x) == password and _joined(y) is not None:
                if _joined(y):
                    self.add(rel, e.line, "review" if unsure or e.name == "!=" else "certain",
                             "The HTTP basic login check", "password")
                return
        for x, y in pairs:
            if (password is None or _mentions(x, password)) and self._literals(y):
                self.add(rel, e.line, "review", "The HTTP basic login check", "password")
                return

    def basic(self, rel: str, block: Block, unsure: bool) -> None:
        params = block.params
        password = params[1] if len(params) == 2 and not any(c in params[1] for c in "*&:") else None

        def expr(e: Expr | None, unsure: bool) -> None:
            if e is None:
                return
            if e.kind == "call":
                unsure = unsure or e.name in ("!", "not")
                if e.name in _COMPARES:
                    self.compare(rel, e, password, unsure)
                if e.block is not None:
                    stmts(e.block.body, unsure)
            for x in [e.receiver, *e.args, *e.kwargs.values(), *e.parts]:
                expr(x, unsure)

        def stmts(body: list[Stmt], unsure: bool) -> None:
            for s in body:
                if s.kind == "if":
                    got = self.decided(s.cond)
                    # a comparison that leads to `false` refuses that value
                    expr(s.cond, unsure or s.negated or _refuses(s.then))
                    if got is None:
                        doubt = unsure or not any(_mentions(s.cond, p) for p in params)
                        stmts(s.then + s.orelse, doubt)
                    else:
                        stmts(s.then if got != s.negated else s.orelse, unsure)
                    continue
                expr(s.expr, unsure)
                expr(s.cond, unsure)
                stmts(s.then + s.orelse + s.ensure, unsure or s.kind != "begin")
                for r in s.rescues:
                    stmts(r.body, True)

        stmts(block.body, unsure)

    # -- Ruby ------------------------------------------------------------------
    def stmts(self, rel: str, stmts: list[Stmt], fallback: bool = False) -> None:
        for s in stmts:
            if s.kind == "if":
                got = self.decided(s.cond)
                self.expr(rel, s.cond, "")
                if got is None:
                    self.stmts(rel, s.then + s.orelse, True)
                else:
                    self.stmts(rel, s.then if got != s.negated else s.orelse, fallback)
                continue
            name = ""
            t = s.target
            if t is not None:
                if t.kind == "call":
                    name = t.name
                    if name == "[]" and t.args and t.args[0].kind in ("str", "sym"):
                        name = str(t.args[0].value)
                elif t.kind in ("const", "lvar", "ivar", "gvar", "cvar"):
                    name = str(t.value).split("::")[-1].lstrip("@$")
            self.expr(rel, s.expr, name, fallback or s.op == "||=")
            self.expr(rel, s.cond, "")
            self.stmts(rel, s.then + s.orelse + s.ensure, fallback or s.kind in ("case", "loop"))
            for r in s.rescues:
                self.stmts(rel, r.body, True)

    def expr(self, rel: str, e: Expr | None, name: str, fallback: bool = False) -> None:
        if e is None:
            return
        if e.kind == "str":
            self.text(rel, e.line, name, str(e.value), f"`{name}`" if name else "a string", fallback)
            return
        if e.kind == "other" and e.value == "conditional" and len(e.args) == 3:
            got = self.decided(e.args[0])
            for branch in e.args[1:] if got is None else [e.args[1 if got else 2]]:
                self.expr(rel, branch, name, fallback or got is None)
            return
        call = e.kind == "call"
        if call and e.name == "+" and _joined(e) is not None:
            self.text(rel, e.line, name, _joined(e), f"`{name}`" if name else "a string", fallback)
            return
        if call and e.name == "http_basic_authenticate_with" and e.receiver is None:
            self.basic_with(rel, e, fallback)
        key = _signing_key(e) if call else None
        if key is not None:
            while key.kind == "call" and key.name in ("*", *_SAME_VALUE) and key.receiver is not None:
                key = key.receiver
            if _joined(key):
                shape = _literal("", _joined(key))
                self.add(rel, key.line, "review" if fallback or shape != "certain" else "certain", f"`{e.name}`", "signing key")
        if call and _basic_block(e) is not None:
            self.basic(rel, _basic_block(e), fallback)
        if call and e.name in ("||", "or") and e.args:
            self.expr(rel, e.receiver, name, fallback)
            self.expr(rel, e.args[0], name, True)
            return
        if call and e.name in _SAME_VALUE and e.receiver is not None and not e.args:
            self.expr(rel, e.receiver, name, fallback)
            return
        if call and e.name == "fetch" and e.receiver is not None:
            if len(e.args) > 1 and (e.receiver.kind == "const" or _env(e.receiver)):
                self.expr(rel, e.args[1], name, True)
                return
            body = e.block.body if e.block is not None else []
            if body and _env(e.receiver) and body[-1].kind == "expr":
                self.stmts(rel, body[:-1], True)
                self.expr(rel, body[-1].expr, name, True)
                return
        if call and e.name == "set" and len(e.args) == 2 and e.args[0].kind == "sym":
            self.expr(rel, e.args[1], str(e.args[0].value), fallback)
        for key, v in e.kwargs.items():
            self.expr(rel, v, str(key).strip("\"'").rstrip(":"), fallback)
        self.expr(rel, e.receiver, "")
        inner = name if e.kind in ("array", "other", "interp") else ""
        words = e.kind == "array" and len(e.args) > 1 and not re.search(r"(?i)passw|pwd|secret", name)
        for a in e.args:
            if words and a.kind == "str" and _WORD.fullmatch(str(a.value)):
                continue                    # `TOKENS = %w[year month]`: a list of names
            if not (call and e.name in ("[]", "fetch", "set")):
                self.expr(rel, a, inner, fallback)
        for p in e.parts:                   # inside an interpolated string only a key shape counts
            self.expr(rel, p, "" if e.kind == "interp" else inner)
        if e.block is not None:
            self.stmts(rel, e.block.body, fallback)

    def file(self, rel: str, fir) -> None:
        top, inner = file_stmts(fir)
        for c in fir.classes:                       # `included do ... end` of a concern
            top += c.concern_included
            inner += [s for m in c.concern_class_methods for s in m.body]
        self.stmts(rel, top)
        self.loose = True
        self.stmts(rel, inner)
        self.loose = False

    def ruby(self) -> None:
        for rel, fir in sorted({**self.project.files, **rackup_files(self.project)}.items()):
            parts = rel.split("/")
            if _SKIP_PARTS & set(parts[:-1]):
                continue
            if "config/environments/" in rel and parts[-1] != "production.rb":
                continue
            self.file(rel, fir)

    # -- YAML --------------------------------------------------------------------
    def yaml(self, root: str) -> None:
        for name, sections in (("secrets.yml", ("production", "shared")), ("database.yml", ("production",)),
                               ("cable.yml", ("production",)), ("storage.yml", None)):
            rel = f"{root}config/{name}"
            text = read_text_safe(self.project.root / rel)
            if text:
                self.yaml_text(rel, text, sections)

    def yaml_text(self, rel: str, text: str, sections: tuple | None) -> None:
        """`sections` None: every section but the local ones."""
        tree = yaml_tree(text)
        for key in sections or [k for k in tree if k not in ("test", "development", "local")]:
            if key in tree:
                self._yaml_node(rel, key, tree[key], set())

    def _yaml_node(self, rel: str, key: str, node: Node, seen: set) -> None:
        if id(node) in seen:
            return
        seen.add(id(node))
        secret = bool(_NAME.search(key) or _PASSWORD_NAME.search(key)) and not _NOT_A_VALUE.search(key)
        unread = node.unread
        if node.value is not None:
            if "<%" in node.value:
                self.at = node.line
                for code in _ERB.findall(node.value):
                    for s in parse_source(code).top:
                        self.expr(rel, s.expr, key)
                self.at = None
            else:
                self.text(rel, node.line, key, node.value, f"`{key}`")
                unread = unread or ("\n" in node.value.strip() and (rel, node.line) not in self.found)
        if unread and secret:
            self.project.gap(rel, node.line, "ruby secrets: a YAML value under a secret name could not be read")
        for item in node.items:                     # a list: its entries are written under the same name
            self._yaml_node(rel, key, item, seen)
        for k, child in node.children.items():
            self._yaml_node(rel, k, child, seen)

    # -- key files -----------------------------------------------------------------
    def key_files(self, root: str, out: list[Finding]) -> None:
        base = self.project.root / root
        keys = [root + "config/master.key"]
        folder = base / "config" / "credentials"
        if folder.is_dir():
            keys += [f"{root}config/credentials/{p.name}" for p in sorted(folder.glob("*.key"))
                     if p.stem not in ("development", "test")]
        tracked = _tracked(self.project.root)
        ignore = read_text_safe(self.project.root / ".gitignore").splitlines()
        ignore += read_text_safe(base / ".gitignore").splitlines() if root else []
        for rel in keys:
            if not (self.project.root / rel).is_file():
                continue
            if tracked is not None:
                if rel not in tracked:
                    continue
                certain, how = True, "is tracked by git"
            elif os.path.lexists(self.project.root / ".git"):
                certain, how = False, "is present and git's file list could not be read"
            else:
                if _ignored(rel[len(root):], ignore):
                    continue
                certain, how = False, "is in the tree and .gitignore does not list it"
            out.append(rb_finding("RB-SEC-001", "high", "Rails credentials key committed",
                                  f"The key that decrypts the credentials file {how}. Rotate the secrets in it.",
                                  rel, 1, confidence=None if certain else "REVIEW"))


def _ignored(rel: str, lines: list[str]) -> bool:
    for line in lines:
        pattern = line.strip()
        if not pattern or pattern.startswith(("#", "!")):
            continue
        anchored = "/" in pattern.rstrip("/")
        pattern = pattern.strip("/")
        if fnmatch.fnmatch(rel if anchored else rel.rsplit("/", 1)[-1], pattern) \
                or rel.startswith(pattern + "/"):
            return True
    return False


def secret_findings(project: RubyProject) -> list[Finding]:
    scan, out = _Scan(project), []
    scan.ruby()
    for root in app_roots(project) or [""]:
        scan.yaml(root)
        scan.key_files(root, out)
    for (file, line), (level, what, noun) in sorted(scan.found.items()):
        shaped = level == "certain"
        noun = noun or ("key" if shaped else "value under a secret-sounding name")
        out.append(rb_finding(
            "RB-SEC-001", "high" if shaped else "medium", "Secret written into the code",
            f"{what} holds a literal {noun} in a file that "
            "production uses. Load it from the environment or the encrypted credentials and rotate it.",
            file, line, confidence=None if shaped else "REVIEW"))
    return out
