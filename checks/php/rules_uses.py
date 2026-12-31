"""The other dangerous uses: the rules of what the value engine found beyond SQL, commands, code and includes
(`rules_taint` asks `level` and `rule_of`), and what is found by reading the code itself (`scan`): loose comparisons
of secrets, XML switches, archives that are unpacked, an upload judged by its `type`, and line patterns for code that
was not read.
"""
from __future__ import annotations

import re
from collections import namedtuple

from checks.php.flow import Hit
from checks.php.parse import _preorder
from checks.php.project import _CLASSES, _INCLUDES, Project
from checks.php.sinks import lead
from checks.php.tables import OWN_REPLY, REPLY, SUPERGLOBALS, XML_FLAGS, Use
from checks.php.values import PLAIN, TAINTED, const_text, is_built, judge, safe_for
from core.models import Finding

Rule = namedtuple("Rule", "check_id title phrase severity")     # the severity of a certain finding

RULES = {
    Use.PATH_READ: Rule("PATH-001", "Path traversal", "the path of a file that is read", "high"),
    Use.PATH_WRITE: Rule("PATH-001", "Path traversal", "the path of a file that is written or removed", "high"),
    Use.UPLOAD: Rule("PHP-UPL-001", "Unsafe file upload", "the name under which an uploaded file is kept", "medium"),
    Use.SERIAL: Rule("DESER-001", "Unsafe deserialization", "data that is unserialized", "high"),
    Use.PHAR: Rule("DESER-001", "Unsafe deserialization through a phar:// path",
                   "a path that may name a phar archive, which PHP 7 unserializes", "high"),
    Use.URL: Rule("SSRF-001", "Server-side request forgery", "the address of an outbound request", "high"),
    Use.XML: Rule("XML-001", "XML external entities", "XML parsed with entities or a DTD switched on", "high"),
    Use.HEADER: Rule("REDIRECT-001", "Open redirect", "the address the browser is sent to", "medium"),
    Use.LDAP: Rule("PHP-INJ-003", "LDAP injection", "part of an LDAP filter", "high"),
    Use.XPATH: Rule("PHP-INJ-003", "XPath injection", "part of an XPath expression", "high"),
    Use.MONGO: Rule("PHP-INJ-003", "MongoDB operator injection", "a value of a MongoDB filter", "high"),
    Use.VARS: Rule("PHP-INJ-004", "Variable overwrite", "the names of variables", "high"),
    Use.TEMPLATE: Rule("PHP-INJ-005", "Template injection", "the source of a template", "high"),
    Use.LOG: Rule("PHP-LOG-001", "Log injection", "part of a log message", "medium"),
    Use.REGEX: Rule("PHP-RES-002", "Regular expression from the client", "a regular expression", "medium"),
    Use.SORT: Rule("SORT-001", "Client chooses the sort order or column", "a column or direction of a query",
                   "medium"),
}
CONSUME = Rule("PHP-CONSUME-001", "Unchecked reply of an outbound call", "", "medium")
CMP = Rule("PHP-CMP-001", "Loose comparison of a secret", "", "high")
LOWER = {"high": "medium", "medium": "low"}
_RAISED = {"medium": "high", "low": "medium"}
_PUBLIC = re.compile(r"(?:^|/)(?:public|public_html|htdocs|www|wwwroot|webroot|uploads?|images?|media)/", re.I)
# an address that stays on this site, whatever follows: not on the list of safe forms, so never certain
_RELATIVE = re.compile(r"(?:/(?![/\\])[^\s]|[?#]|\.{1,2}/|[\w.~-]+[/?#]|[\w-]+\.php)")
_OWN_ADDRESS = re.compile(r"HTTP_HOST|PHP_SELF|REQUEST_URI")
_PATHS = frozenset({Use.PATH_READ, Use.PATH_WRITE, Use.UPLOAD, Use.PHAR})


def reply_only(hit: Hit) -> bool:
    """Whether only replies of outbound calls, and nothing the client sends, reach the call."""
    bad = [(leaf, soft) for leaf, soft in judge(hit.value, hit.use) if leaf.state == TAINTED]
    certain = [leaf for leaf, soft in bad if not soft] or [leaf for leaf, _ in bad]
    return bool(certain) and all((leaf.source or "").startswith(REPLY) for leaf in certain)


def own_reply_only(hit: Hit) -> bool:
    """Whether what certainly reaches the call is only what servers of the app's own choice replied."""
    certain = [leaf for leaf, soft in judge(hit.value, hit.use) if leaf.state == TAINTED and not soft]
    return bool(certain) and all((leaf.source or "").startswith(OWN_REPLY) for leaf in certain)


def _based(value) -> bool:
    """Whether every way to the address begins with something that is neither written here nor the client's."""
    if value.either:
        return all(_based(choice) for choice in value.parts if choice.state == TAINTED)
    if not value.parts:
        return False
    first = value.parts[0]
    if first.either and all(choice.const is not None for choice in first.parts):
        return False        # every base is written here, and the walk has judged each
    return first.state != TAINTED and first.const is None


def _doubtful(hit: Hit, bad: list) -> bool:
    """A request value arrives, but what the code does with it may be enough."""
    use, value = hit.use, hit.value
    leaves = [leaf for leaf, soft in bad if leaf.state == TAINTED and not soft]
    if use in (Use.PATH_READ, Use.PATH_WRITE):
        if use is Use.PATH_WRITE and all("num" in leaf.marks for leaf in leaves):
            return True
        # `basename` keeps the path inside the folder
        return all("base" in leaf.marks for leaf in leaves) and (use is Use.PATH_READ
                                                                 or safe_for(value, Use.PATH_READ))
    if use is Use.MONGO:
        return hit.kind == "guess"
    if use is Use.VARS:
        return hit.kind == "flags" or is_built(value)
    if use is Use.SORT:
        return hit.kind != ""
    if use in (Use.URL, Use.HEADER):
        start = lead(value)
        if start and _RELATIVE.match(start):
            return True
        if _based(value):
            return True         # an address the program set, which may or may not end in "/"
        return use is Use.HEADER and all(_OWN_ADDRESS.search(leaf.source or "") for leaf in leaves)
    return use is Use.LOG and reply_only(hit)


def _stored(bad: list) -> bool:
    """A path from a database record or from date(): counted, not listed."""
    return all(leaf.marks & {"record", "dated"} for leaf, _ in bad)


def _made_up(leaf) -> bool:
    return bool(leaf.marks & {"generated", "measure"})


_REMOVES = re.compile(r"delete|unlink|rmdir|directory", re.I)     # what stores nothing under the name it is given


def guessed(hit: Hit, bad: list) -> bool:
    """Whether a file is stored under a name with an extension that was guessed from the content of an upload."""
    return (hit.use in (Use.PATH_WRITE, Use.UPLOAD) and not _REMOVES.search(hit.call)
            and any("guessed" in leaf.marks for leaf, _ in bad))


def level(hit: Hit) -> str | None:
    """"certain", "review", "counted" (only in a note) or None."""
    bad = judge(hit.value, hit.use)
    if hit.use in _PATHS:       # a name that the program made up is nobody else's
        bad = [(leaf, soft) for leaf, soft in bad
               if leaf.state == TAINTED or "generated" not in leaf.marks or guessed(hit, [(leaf, soft)])]
    if not bad:
        return None
    if hit.use in (Use.PATH_READ, Use.PATH_WRITE) and _stored(bad):
        return "counted"
    certain = any(leaf.state == TAINTED and not soft for leaf, soft in bad)
    soft = any(leaf.state == TAINTED and soft for leaf, soft in bad)
    if hit.use is Use.PHAR:     # it needs an archive on the server and a class to abuse: always to be checked
        return "review" if certain or soft else "counted"
    if certain:
        return "review" if _doubtful(hit, bad) else "certain"
    if soft or guessed(hit, bad):
        return "review"
    if hit.use is Use.LOG:
        return None if all(_made_up(leaf) for leaf, _ in bad) else "counted"
    if hit.use in (Use.SERIAL, Use.TEMPLATE, Use.XML):
        return "review"
    if hit.use is Use.MONGO:
        return "counted"
    lost = any("lost" in leaf.marks for leaf, _ in bad)
    return "review" if is_built(hit.value) or lost else "counted"


def severity_of(rule: Rule, hit: Hit, certain: bool) -> str:
    out = rule.severity if certain else LOWER[rule.severity]
    if rule.check_id == "PHP-UPL-001" and _PUBLIC.search(const_text(hit.value).replace(" ", "")):
        return _RAISED[out]
    if rule.check_id == "DESER-001" and hit.kind == "classes" and certain:
        return LOWER[out]
    return out


# ---------------------------------------------------------------- read from the code itself

_SECRET = re.compile(r"(?:pass(?:word|wd|phrase)?|pwd|token|hash|secret|api_?key|signature|hmac|digest|otp)"
                     r"(?:_?hash)?$", re.I)
_NOT_SECRET = re.compile(r"confirm|repeat|retype|again|verif|field|type|algo|name|length|len$|count|2$|^(?:has|is|need|"
                         r"show|require)_?|(?:by|com|over|sur)pass$|^c_?(?:pass|pwd)", re.I)
_HASHES = frozenset({"md5", "sha1", "hash", "hash_hmac", "crypt"})
_EQUAL = frozenset({"==", "!=", "<>"})
_REQUEST_READ = re.compile(r"(?:\$request\b|request\(\)|\$this->request\b|Request::|Input::)")
_SHORT = 400            # bytes of a node whose text is looked at
_SCOPES = frozenset({"function_definition", "method_declaration", "anonymous_function", "arrow_function",
                     "anonymous_class", *_CLASSES})
_TOPICS = re.compile(rb"(?i)md5|sha1|crypt|pass|pwd|token|hash|secret|key|signature|hmac|digest|otp|extractTo|substituteEntities|"
                     rb"resolveExternals|libxml_disable|setParserProperty|\[.type.\]|getClientMimeType")


def _operator(node) -> str:
    operator = node.child_by_field_name("operator")
    if operator is not None:
        return operator.type.lower()
    return next((c.type.lower() for c in node.children if not c.is_named), "")


def _named(node) -> list:
    return [c for c in node.named_children if c.type != "comment"] if node is not None else []


class _Scope:
    """One function, or the top of a file, read as written."""

    def __init__(self, project: Project, file, func, out: list):
        self.tree, self.file, self.out = file.tree, file, out
        self.nodes: list = []
        skip_to = 0
        for node, depth in _preorder(func.node):
            if node.start_byte < skip_to:
                continue
            if depth and node.type in _SCOPES:
                skip_to = node.end_byte
            elif node.is_named and node.type != "comment" and not (self.tree.unread and self.tree.is_unread(node)):
                self.nodes.append(node)
        self.from_client: set = set()

    def text(self, node) -> str:
        """The text of a node, or its start when it is long."""
        if node is None:
            return ""
        return self.tree.text[node.start_byte:min(node.end_byte, node.start_byte + _SHORT)].decode("utf-8", "replace")

    def found(self, rule: Rule, node, certain: bool, text: str) -> None:
        self.out.append(Finding(check_id=rule.check_id, severity=rule.severity if certain else LOWER[rule.severity],
                                title=rule.title, description=text, file=self.file.rel,
                                line=node.start_point[0] + 1, confidence=None if certain else "REVIEW"))

    def called(self, node) -> str:
        written = node.child_by_field_name("function") or node.child_by_field_name("name")
        return self.text(written).rpartition("\\")[2].lower() if written is not None else ""

    def arguments(self, node) -> list:
        found = node.child_by_field_name("arguments") or next((c for c in _named(node) if c.type == "arguments"), None)
        return [_named(a)[-1] for a in _named(found) if a.type == "argument" and _named(a)]

    # ------------------------------------------------------------ comparisons

    def client(self, node) -> bool:
        """Whether this is, as written, something the client sends."""
        for _ in range(8):
            if node is None:
                return False
            if node.type == "function_call_expression" and self.called(node) in _HASHES | {"trim", "strtolower"}:
                node = next(iter(self.arguments(node)), None)
            elif node.type == "parenthesized_expression":
                node = next(iter(_named(node)), None)
            else:
                break
        if node.type == "variable_name":
            name = self.text(node)[1:]
            return name in SUPERGLOBALS or name in self.from_client
        if node.type == "subscript_expression":
            while node is not None and node.type == "subscript_expression":
                node = next(iter(_named(node)), None)
            return node is not None and self.client(node)
        return node.type in ("member_call_expression", "scoped_call_expression", "function_call_expression",
                             "member_access_expression") and bool(_REQUEST_READ.match(self.text(node)))

    def secret(self, node) -> str | None:
        """The name of what is compared, when it names a password, a token or a hash."""
        while node is not None and node.type == "parenthesized_expression":
            node = next(iter(_named(node)), None)
        if node is None:
            return None
        name = ""
        if node.type == "variable_name":
            name = self.text(node)[1:]
        elif node.type == "subscript_expression":
            parts = _named(node)
            if len(parts) == 2 and parts[1].type in ("string", "encapsed_string"):
                name = self.text(parts[1])[1:-1]
        elif node.type in ("member_access_expression", "nullsafe_member_access_expression"):
            name = self.text(node.child_by_field_name("name"))
        elif node.type == "function_call_expression" and self.called(node) in _HASHES:
            return "hash"
        elif node.type in ("function_call_expression", "member_call_expression", "scoped_call_expression"):
            args, called = self.arguments(node), self.called(node)
            if args and args[0].type == "string" and _REQUEST_READ.match(self.text(node)):
                name = self.text(args[0])[1:-1].replace("-", "_")       # a header: X-Api-Key
            elif args and args[0].type == "string" and node.type == "function_call_expression" \
                    and called in ("env", "getenv", "config"):
                name = self.text(args[0])[1:-1].rpartition(".")[2]
            elif called == "bearertoken":
                name = called
        if name == "pw":
            name = "password"
        return name if _SECRET.search(name) and not _NOT_SECRET.search(name) else None

    def confirms(self, node) -> bool:
        return node is not None and bool(re.search(r"confirm|repeat|retype|again|verif|(?:pass\w*|pwd)_?2\b|"
                                                   r"\bc_?(?:pass|pwd)", self.text(node), re.I))

    def trivial(self, node) -> bool:
        """A constant that a secret is not: empty, a flag, a number, one sign, a token of the tokenizer."""
        if node.type in ("null", "boolean", "integer", "float", "array_creation_expression"):
            return True
        if node.type in ("string", "encapsed_string"):
            return len(self.text(node)) < 6 and "$" not in self.text(node)
        return node.type in ("name", "qualified_name") and self.text(node).startswith(("T_", "PHP_", "PASSWORD_"))

    def compared(self, node, a, b, how: str) -> None:
        names = [self.secret(a), self.secret(b)]
        if not any(names) or self.trivial(a) or self.trivial(b) or self.confirms(a) or self.confirms(b):
            return
        sides = [self.client(a), self.client(b)]
        name = next(n for n in names if n)
        certain = sides[0] != sides[1]
        tail = "request data is compared with it" if certain else "check where the two sides come from"
        risk = ("before PHP 8 gives NULL for an array, and NULL == 0 is true" if "strcmp" in how else
                "treats different texts such as '0e1' and '0e2' as equal (and before PHP 8 text and the number 0)")
        self.found(CMP, node, certain, f"'{name[:40]}' is compared {how}, which {risk}; {tail}. Use hash_equals() or "
                   "password_verify().")

    def comparisons(self) -> None:
        for node in self.nodes:
            if node.type == "assignment_expression":
                left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
                if left is not None and left.type == "variable_name" and self.client(right):
                    self.from_client.add(self.text(left)[1:])
        for node in self.nodes:
            if node.type == "binary_expression" and _operator(node) in _EQUAL:
                a, b = node.child_by_field_name("left"), node.child_by_field_name("right")
                for one, other in ((a, b), (b, a)):
                    if one.type == "function_call_expression" and self.called(one) in ("strcmp", "strcasecmp"):
                        args = self.arguments(one)
                        if len(args) == 2 and self.text(other) == "0":
                            self.compared(node, args[0], args[1], "with strcmp() and ==")
                        break
                else:
                    self.compared(node, a, b, f"with {_operator(node)}")
            elif node.type == "unary_op_expression" and _operator(node) == "!":
                inner = next(iter(_named(node)), None)
                if inner is not None and inner.type == "function_call_expression" \
                        and self.called(inner) in ("strcmp", "strcasecmp") and len(self.arguments(inner)) == 2:
                    self.compared(node, *self.arguments(inner), "with !strcmp()")
            elif node.type == "function_call_expression" and self.called(node) == "in_array":
                args = self.arguments(node)
                if len(args) > 1 and not (len(args) > 2 and self.text(args[2]).lower() == "true"):
                    if self.secret(args[0]) or self.secret(args[1]):
                        self.compared(node, args[0], args[1], "by in_array() without true as third argument")
            elif node.type == "switch_statement":
                condition = node.child_by_field_name("condition")
                for case in _named(node.child_by_field_name("body")):
                    label = case.child_by_field_name("value")
                    if condition is not None and label is not None:
                        self.compared(node, condition, label, "by switch")
                        break

    # ------------------------------------------------------------ XML, archives, uploads

    def switches(self) -> None:
        xml = Rule("XML-001", "XML external entities", "", "high")
        for node in self.nodes:
            what = None
            if node.type == "assignment_expression":
                left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
                if left is not None and left.type == "member_access_expression" \
                        and self.text(left.child_by_field_name("name")) in ("substituteEntities", "resolveExternals") \
                        and self.text(right).lower() == "true":
                    what = self.text(left.child_by_field_name("name")) + " = true"
            elif node.type in ("function_call_expression", "member_call_expression"):
                args, name = self.arguments(node), self.called(node)
                if name == "libxml_disable_entity_loader" and args and self.text(args[0]).lower() == "false":
                    what = "libxml_disable_entity_loader(false)"
                elif name == "setparserproperty" and len(args) > 1 and self.text(args[1]).lower() == "true" \
                        and re.search(r"SUBST_ENTITIES|LOADDTD|DEFAULTATTRS|VALIDATE", self.text(args[0])):
                    what = f"setParserProperty({self.text(args[0])[:40]}, true)"
            if what:
                self.found(xml, node, False, f"{what} lets XML that is parsed load external entities. Check that no "
                           "XML from outside is parsed here.")

    def archives(self) -> None:
        opened = []
        for node in self.nodes:
            if node.type in ("member_call_expression", "object_creation_expression"):
                cls = self.text(node) if node.type == "object_creation_expression" else ""
                if self.called(node) == "open" or re.match(r"new\s+\\?Phar", cls):
                    opened += self.arguments(node)[:1]
        for node in self.nodes:
            if node.type != "member_call_expression" or self.called(node) != "extractto":
                continue
            names = " ".join(self.text(a) for a in opened)
            checked = any(n.type == "member_call_expression" and self.called(n) in ("getnameindex", "statindex")
                          for n in self.nodes)
            upload = re.search(r"_FILES|->file\(|getPathname|getRealPath", names)
            if opened and "$" not in names:
                continue
            certain = bool(upload) and not checked
            what = "an uploaded archive" if upload else "an archive that may come from outside"
            self.found(RULES[Use.PATH_WRITE], node, certain, f"extractTo() unpacks {what}: the names inside it choose "
                       "which files are written, and a script among them may then be run.")

    def upload_types(self) -> None:
        moves = [n for n in self.nodes if n.type in ("function_call_expression", "member_call_expression")
                 and self.called(n) in ("move_uploaded_file", "storeas", "move")]
        if not moves:
            return
        types = {self.text(n.child_by_field_name("left")) for n in self.nodes if n.type == "assignment_expression"
                 and re.search(r"_FILES.*\[.type.\]|getClientMimeType", self.text(n.child_by_field_name("right")))}

        def judged_by_type(node) -> bool:
            written = self.text(node)
            return bool(re.search(r"_FILES\b.{0,60}\[.type.\]|getClientMimeType", written)) \
                or any(name in written for name in types)

        conditions = [n for n in self.nodes if n.type == "binary_expression" and _operator(n) in _EQUAL | {"===", "!=="}
                      or n.type == "function_call_expression" and self.called(n) in ("in_array", "preg_match")
                      or n.type == "switch_statement" and n.child_by_field_name("condition") is not None]
        by_type = any(judged_by_type(n.child_by_field_name("condition") if n.type == "switch_statement" else n)
                      for n in conditions)
        content = re.compile(r"finfo|mime_content_type|getimagesize|exif_imagetype|pathinfo|getMimeType|explode|"
                             r"extension", re.I)
        if by_type and not any(content.search(self.text(n)) for n in self.nodes if n.type.endswith("call_expression")):
            self.found(RULES[Use.UPLOAD], moves[0], False, "The type of the upload is judged by what the client says "
                       "it is ($_FILES[..]['type']), and the content is not looked at.")


# ---------------------------------------------------------------- code that was not read

_PATTERNS = (
    ("SQLI-001", "SQL injection", r"\b(?:mysqli?_query|pg_query)\s*\([^;]*\$\w+[^;,()]*(?:\.|\))|"
                                  r"\b(?:mysqli?_query|pg_query)\s*\([^;]*['\"]\s*\.\s*\$|->(?:query|exec|whereRaw)"
                                  r"\s*\([^;]*(?:\.\s*\$|\$\w+\s*\.)"),
    ("CMD-001", "Command injection", r"(?<![\w>$:])(?:exec|system|passthru|shell_exec|popen|proc_open)\s*\([^;]*\$"),
    ("PHP-INJ-001", "Code injection", r"(?<![\w>$:])(?:eval|assert|create_function)\s*\([^;]*\$"),
    ("PHP-INJ-002", "File inclusion", r"(?<![\w>$:])(?:include|require)(?:_once)?\b[^;]*\$"),
    ("DESER-001", "Unsafe deserialization", r"(?<![\w>$:])unserialize\s*\([^;]*\$"),
    ("PATH-001", "Path traversal", r"(?<![\w>$:])(?:readfile|fopen|file_get_contents|file_put_contents|unlink)\s*\("
                                   r"[^;]*\$"),
    ("PHP-UPL-001", "Unsafe file upload", r"(?<![\w>$:])move_uploaded_file\s*\([^;]*\$"),
    ("SSRF-001", "Server-side request forgery", r"(?<![\w>$:])curl_init\s*\(\s*\$|CURLOPT_URL\s*(?:,|=>)\s*[^;]*\$"),
    ("REDIRECT-001", "Open redirect", r"(?<![\w>$:])header\s*\([^;]*\$"),     # the text is looked at too
    ("PHP-INJ-004", "Variable overwrite", r"(?<![\w>$:])(?:extract\s*\(\s*\$|parse_str\s*\(\s*\$[^;,]*\))"),
    ("PHP-INJ-003", "LDAP injection", r"(?<![\w>$:])ldap_(?:search|list|read)\s*\([^;]*\$"),
    ("PHP-RES-002", "Regular expression from the client", r"(?<![\w>$:])preg_\w+\s*\(\s*\$"),
    ("PHP-CMP-001", "Loose comparison of a secret", r"\$\w*(?:password|passwd|token|hash)\b['\"\]]*\s*(?:==|!=)(?!=)"
                                                    r"(?!\s*(?:''|\"\"|null\b))"),
    ("XML-001", "XML external entities", r"\bLIBXML_(?:NOENT|DTDLOAD|DTDATTR|DTDVALID)\b"),
    ("SORT-001", "Client chooses the sort order or column", r"->orderBy(?:Desc)?\s*\(\s*\$"),
    ("PHP-XSS-001", "Cross-site scripting", r"(?<![\w>$:])(?:echo|print)\b[^;]*\$_(?:GET|POST|REQUEST|COOKIE)\b"),
)
_PATTERNS = tuple((check_id, title, re.compile(pattern, re.I)) for check_id, title, pattern in _PATTERNS)
# what is no code: comments, and the text of strings. `mark` opens a heredoc, which keeps none of its lines.
_NOT_CODE = re.compile(rb"""(?P<comment>(?://|\#(?!\[))(?:(?!\?>)[^\n])*|/\*.*?(?:\*/|\Z))"""
                       rb"""|<<<[ \t]*["']?(?P<mark>\w{1,64})["']?"""
                       rb"""|(?P<string>'[^'\\]*(?:\\.[^'\\]*)*(?:'|\\?\Z)|"[^"\\]*(?:\\.[^"\\]*)*(?:"|\\?\Z))""", re.S)
_OPEN = re.compile(rb"<\?(?:php\b|=)?", re.I)
_LINE_LIMIT = 1_000


def _code_only(text: bytes) -> bytes:
    """The text with everything that is not PHP code blanked, line ends kept. The quotes of a string stay."""
    out = bytearray(re.sub(rb"[^\n]", b" ", text))
    at, size = 0, len(text)
    close, skipped = -1, _NOT_CODE.search(text)     # the next of each, looked for again only when passed
    while at < size:
        found = _OPEN.search(text, at)
        if not found:
            break
        at = found.end()
        while at < size:
            if close < at:
                close = text.find(b"?>", at)
                close = size if close < 0 else close
            if skipped and skipped.start() < at:
                skipped = _NOT_CODE.search(text, at)
            if skipped and skipped.start() < close:
                out[at:skipped.start()] = text[at:skipped.start()]
                if skipped["string"] is not None:
                    out[skipped.start()] = out[skipped.end() - 1] = skipped["string"][0]
                at = skipped.end()
                if skipped["mark"] is not None:     # without its end marker, the rest of the file is the string
                    end = re.compile(rb"\n[ \t]*" + skipped["mark"] + rb"\b").search(text, at)
                    at = end.end() if end else size
                continue
            out[at:close] = text[at:close]
            at = close + 2
            break
    return bytes(out)


def _unread(project: Project, out: list) -> None:
    spans: dict = {}
    for rel, span in project.unread:
        spans.setdefault(rel, []).append(span)
    for rel, found in spans.items():
        file = project.files.get(rel)
        if file is None:
            continue
        tree = file.tree
        code = bytearray(_code_only(tree.text))
        for start, end in zip(*tree._good):     # functions that were read are followed, not matched
            code[start:end] = re.sub(rb"[^\n]", b" ", bytes(code[start:end]))
        lines, written = bytes(code).split(b"\n"), tree.text.split(b"\n")
        wanted = sorted({n for span in found for n in range(span.start_line, min(span.end_line, len(lines)) + 1)})
        for number in wanted:
            line = lines[number - 1][:_LINE_LIMIT].decode("utf-8", errors="replace")
            if not line.strip():
                continue
            for check_id, title, pattern in _PATTERNS:
                if not pattern.search(line):
                    continue
                if check_id == "REDIRECT-001" and not re.search(rb"(?i)location\s*:|url\s*=",
                                                                written[number - 1][:_LINE_LIMIT]):
                    continue
                out.append(Finding(check_id=check_id, severity="medium", title=title,
                                   description="A dangerous call in code that could not be read, so that nothing "
                                               "about its values is known. Check it by hand.",
                                   file=rel, line=number, confidence="REVIEW"))


def merged(followed: list, read: list) -> list:
    """Both kinds of findings, one for a rule and a line where the two readings meet: the certain one, else the one
    read from the code."""
    by_line: dict = {(f.check_id, f.file, f.line): f for f in read}
    kept, replaced = [], set()
    for f in followed:
        key = (f.check_id, f.file, f.line)
        other = by_line.get(key)
        if other is None:
            kept.append(f)
        elif f.confidence is None and other.confidence is not None:
            kept.append(f)
            replaced.add(key)
    return kept + [f for key, f in by_line.items() if key not in replaced]


def scan(project: Project) -> list[Finding]:
    """The findings that need no following of values."""
    out: list = []
    for rel in sorted(project.files):
        file = project.files[rel]
        if not _TOPICS.search(file.tree.text):
            continue
        for func in file.funcs:
            if func.unread and func.node.type != "program":
                continue
            with project.failed.only("looking for uses that need no following of values",
                                     f"{func.file}:{func.node.start_point[0] + 1}"):
                scope = _Scope(project, file, func, out)
                scope.comparisons()
                scope.switches()
                scope.archives()
                scope.upload_types()
    _unread(project, out)
    seen: dict = {}
    for f in out:
        key = (f.check_id, f.file, f.line)
        if key not in seen or seen[key].confidence == "REVIEW" and f.confidence is None:
            seen[key] = f
    return list(seen.values())
