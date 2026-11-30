"""Gradle build-file reading: one tokenizer for Groovy and Kotlin, statements, accounting.

Build files are only read, never executed. Nothing here raises: text that cannot be matched
(an unterminated string, an unbalanced bracket) marks the scan as unbalanced and is still
accounted for, but nothing in it is certain.

Accounting is by token: every string literal (also inside `${...}`), group/name map and
`project`/`projects.`/`findProject` token outside comments is claimed exactly once as certain,
uncertain, unresolved or excluded for a named reason (see `BuildScan.ledger`).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field, replace

Dep = tuple[str, str, "str | None"]


# -- tokens ---------------------------------------------------------------------------------

@dataclass(eq=False)
class Token:
    kind: str          # id str num nl op open close semi block
    text: str
    pos: int
    end: int
    name: str = ""     # id: the name (without backticks)
    value: str = ""    # str: raw content between the delimiters
    masked: str = ""   # str: content with every interpolation replaced by "\x00"
    form: str = ""     # str: single double triple-single triple-double slashy dollar-slashy
    interp: bool = False
    inner: list = field(default_factory=list)      # str: tokens of the code inside ${...}
    snippets: list = field(default_factory=list)   # str: raw text of each interpolation
    index: int = -1    # block: index into Stmt.blocks


@dataclass
class Lexed:
    tokens: list
    balanced: bool


_OPS = sorted(["..<", "==~", "<=>", ">>>", "?.", "?:", "*.", "..", "->", "::", "=~", "==", "!=", "<=",
               ">=", "&&", "||", "+=", "-=", "*=", "/=", "%=", "++", "--", "<<", ">>", "**", "&=",
               "|=", "^="], key=len, reverse=True)
_ID = re.compile(r"[^\W\d]\w*")
_NUM = re.compile(r"\d\w*(?:\.\d\w*)?")
_PAIR = {"(": ")", "[": "]", "{": "}"}
_EXPR_KW = frozenset({"return", "in", "is", "as", "case", "when", "if", "while", "else", "and", "or",
                      "not", "throw", "yield"})
# form -> (opener, closer, interpolates, multiline)
_FORMS = {"single": ("'", "'", False, False), "double": ('"', '"', True, False),
          "triple-single": ("'''", "'''", False, True), "triple-double": ('"""', '"""', True, True),
          "slashy": ("/", "/", True, False), "dollar-slashy": ("$/", "/$", True, True)}


def _expr_start(prev: Token | None) -> bool:
    if prev is None or prev.kind in ("nl", "semi", "open", "op"):
        return True
    return prev.kind == "id" and prev.name in _EXPR_KW


class _Lexer:
    def __init__(self, text: str, kotlin: bool) -> None:
        self.t = text
        self.n = len(text)
        self.kotlin = kotlin
        self.ok = True

    def _string(self, i: int, form: str) -> tuple[Token, int]:
        t, n = self.t, self.n
        opener, closer, interp_ok, multiline = _FORMS[form]
        raw_triple = self.kotlin and form == "triple-double"   # Kotlin raw: no escapes
        j = i + len(opener)
        start = j
        masked: list[str] = []
        snippets: list[str] = []
        inner: list[Token] = []
        interp = False
        end_value = None
        while j < n:
            if t.startswith(closer, j):
                end_value = j
                j += len(closer)
                break
            c = t[j]
            if c == "\n" and not multiline:
                self.ok = False
                end_value = j
                break
            if form == "dollar-slashy" and t.startswith(("$$", "$/"), j):
                masked.append(t[j:j + 2])
                j += 2
                continue
            if c == "\\" and not raw_triple and form != "dollar-slashy" and (
                    form != "slashy" or t.startswith("\\/", j)):
                masked.append(t[j:j + 2])
                j += 2
                continue
            if c == "$" and interp_ok:
                if t.startswith("${", j):
                    toks, k = self.lex(j + 2, True)
                    if k < n and t[k] == "}":
                        snippets.append(t[j:k + 1])
                        inner.extend(toks)
                        masked.append("\x00")
                        interp = True
                        j = k + 1
                        continue
                    self.ok = False
                    j = k
                    end_value = k
                    break
                m = _ID.match(t, j + 1)
                if m:
                    k = m.end()
                    if not self.kotlin:
                        while k < n and t[k] == "." and (m2 := _ID.match(t, k + 1)):
                            k = m2.end()
                    snippets.append(t[j:k])
                    masked.append("\x00")
                    interp = True
                    j = k
                    continue
            masked.append(c)
            j += 1
        else:
            self.ok = False
            end_value = n
        if end_value is None:
            end_value = j
        tok = Token("str", t[i:j], i, j, value=t[start:end_value], masked="".join(masked),
                    form=form, interp=interp, inner=inner, snippets=snippets)
        return tok, j

    def _slashy(self, i: int, prev: Token | None) -> tuple[Token, int] | None:
        t = self.t
        if t.startswith("$/", i):
            return self._string(i, "dollar-slashy") if _expr_start(prev) else None
        after = t[i + 1:i + 2]
        if not (_expr_start(prev) or (prev is not None and prev.kind == "id" and i > 0
                                      and t[i - 1] in " \t" and after not in (" ", "\t", "\n", "=", "\r", ""))):
            return None
        eol = t.find("\n", i)
        line = t[i + 1:eol if eol >= 0 else self.n]
        k = 0
        while k < len(line):
            if line[k] == "\\" and line[k + 1:k + 2] == "/":
                k += 2
                continue
            if line[k] == "/":
                break
            k += 1
        else:
            return None
        if k == 0:
            return None
        ok = self.ok
        tok, j = self._string(i, "slashy")
        self.ok = ok and self.ok
        return tok, j

    def lex(self, i: int, nested: bool) -> tuple[list[Token], int]:
        t, n = self.t, self.n
        toks: list[Token] = []
        stack: list[Token] = []
        if i == 0 and t.startswith("#!"):
            e = t.find("\n")
            i = n if e < 0 else e
        while i < n:
            c = t[i]
            if c == "\n":
                toks.append(Token("nl", "\n", i, i + 1))
                i += 1
                continue
            if c in " \t\r\f\v":
                i += 1
                continue
            if c == "\\" and t[i + 1:i + 3] in ("\n", "\r\n") or (c == "\\" and t[i + 1:i + 2] == "\n"):
                i += 2 if t[i + 1] == "\n" else 3
                continue
            if t.startswith("//", i):
                e = t.find("\n", i)
                i = n if e < 0 else e
                continue
            if t.startswith("/*", i):
                e = t.find("*/", i + 2)
                if e < 0:
                    self.ok = False
                    end = n
                else:
                    end = e + 2
                if "\n" in t[i:end]:
                    toks.append(Token("nl", "\n", i, i))
                i = end
                continue
            prev = toks[-1] if toks else None
            if c in "\"'":
                if t.startswith(c * 3, i) and not (self.kotlin and c == "'"):
                    form = "triple-double" if c == '"' else "triple-single"
                else:
                    form = "double" if c == '"' else "single"
                tok, i = self._string(i, form)
                toks.append(tok)
                continue
            if not self.kotlin and (c == "/" or t.startswith("$/", i)):
                got = self._slashy(i, prev)
                if got:
                    toks.append(got[0])
                    i = got[1]
                    continue
            if c == "`":
                e = t.find("`", i + 1)
                nl = t.find("\n", i + 1)
                if e > 0 and (nl < 0 or e < nl):
                    toks.append(Token("id", t[i:e + 1], i, e + 1, name=t[i + 1:e]))
                    i = e + 1
                    continue
            m = _ID.match(t, i)
            if m:
                toks.append(Token("id", m.group(0), i, m.end(), name=m.group(0)))
                i = m.end()
                continue
            m = _NUM.match(t, i) if c.isdigit() else None
            if m:
                toks.append(Token("num", m.group(0), i, m.end()))
                i = m.end()
                continue
            if c in "([{":
                tok = Token("open", c, i, i + 1)
                toks.append(tok)
                stack.append(tok)
                i += 1
                continue
            if c in ")]}":
                if c == "}" and nested and not stack:
                    return toks, i
                toks.append(Token("close", c, i, i + 1))
                if stack and _PAIR[stack[-1].text] == c:
                    stack.pop()
                else:
                    self.ok = False
                i += 1
                continue
            if c == ";":
                toks.append(Token("semi", ";", i, i + 1))
                i += 1
                continue
            for op in _OPS:
                if t.startswith(op, i):
                    break
            else:
                op = c
            toks.append(Token("op", op, i, i + len(op)))
            i += len(op)
        if stack or nested:
            self.ok = False
        return toks, i


def tokenize(text: str, kotlin: bool = False) -> Lexed:
    """Tokens of Groovy or Kotlin build text (comments dropped). Never raises."""
    lexer = _Lexer(text, kotlin)
    toks, _ = lexer.lex(0, False)
    return Lexed(toks, lexer.ok)


# -- statements -------------------------------------------------------------------------------

@dataclass(eq=False)
class Block:
    start: int
    end: int
    stmts: list
    closed: bool


@dataclass(eq=False)
class Stmt:
    toks: list            # a nested `{...}` is one "block" token (index into blocks)
    blocks: list
    controlled: bool = False


_CONTROL = frozenset({"if", "else", "for", "while", "when", "switch", "try", "catch", "finally", "do"})
_NEEDS_PAREN = frozenset({"if", "for", "while", "when", "switch", "catch"})


def _is_open(t: Token, ch: str | None = None) -> bool:
    return t.kind == "open" and (ch is None or t.text == ch)


def _match(T: list, i: int) -> int | None:
    """Index of the `)`/`]` closing the `(`/`[` at T[i] (statement-level brackets only)."""
    depth = 0
    for j in range(i, len(T)):
        t = T[j]
        if t.kind == "open" and t.text in "([":
            depth += 1
        elif t.kind == "close" and t.text in ")]":
            depth -= 1
            if depth == 0:
                return j
    return None


def _control_prefix_end(T: list) -> int:
    k = 0
    while k < len(T) and T[k].kind == "id" and T[k].name in _CONTROL:
        kw = T[k].name
        k += 1
        if kw in _NEEDS_PAREN and k < len(T) and _is_open(T[k], "("):
            m = _match(T, k)
            k = len(T) if m is None else m + 1
    return k


def _needs_body(cur: list) -> bool:
    k = 0
    while k < len(cur) and cur[k].kind == "id" and cur[k].name == "else":
        k += 1
    if k and k == len(cur):
        return True
    if cur and cur[-1].kind == "id" and cur[-1].name in ("else", "try", "do", "finally"):
        return True
    if k >= len(cur) or cur[k].kind != "id" or cur[k].name not in _CONTROL:
        return False
    kw = cur[k].name
    if kw in ("try", "finally", "do"):
        return k + 1 == len(cur)
    if kw in _NEEDS_PAREN:
        if k + 1 >= len(cur):
            return True
        if _is_open(cur[k + 1], "("):
            m = _match(cur, k + 1)
            return m is not None and m == len(cur) - 1
    return False


def _continues(cur: list, tokens: list, i: int) -> bool:
    """True when the newline at tokens[i] does not end the statement `cur`."""
    last = cur[-1]
    if last.kind == "op" and last.text not in ("++", "--"):
        return True
    n = len(tokens)
    j = i + 1
    while j < n and tokens[j].kind == "nl":
        j += 1
    if _needs_body(cur):
        return True
    if j >= n:
        return False
    nxt = tokens[j]
    if nxt.kind == "op" and nxt.text not in ("!", "@", "++", "--", "~"):
        return True
    if _is_open(nxt, "{"):
        return True
    return nxt.kind == "id" and nxt.name in ("else", "catch", "finally")


def _parse(tokens: list, i: int, nested: bool) -> tuple[list, int, bool]:
    n = len(tokens)
    out: list[Stmt] = []
    cur: list[Token] = []
    blocks: list[Block] = []
    depth = 0

    def finish() -> None:
        nonlocal cur, blocks
        if cur:
            controlled = cur[0].kind == "id" and cur[0].name in _CONTROL
            out.append(Stmt(cur, blocks, controlled))
        cur = []
        blocks = []

    while i < n:
        t = tokens[i]
        k = t.kind
        if k == "open" and t.text == "{":
            sub, j, closed = _parse(tokens, i + 1, True)
            end = tokens[j - 1].end if closed else (tokens[j - 1].end if j > i + 1 else t.end)
            blocks.append(Block(t.pos, end, sub, closed))
            cur.append(Token("block", "{}", t.pos, end, index=len(blocks) - 1))
            i = j
            continue
        if k == "close" and t.text == "}":
            if nested:
                finish()
                return out, i + 1, True
            i += 1
            continue
        if k == "open":
            depth += 1
            cur.append(t)
        elif k == "close":
            depth = max(0, depth - 1)
            cur.append(t)
        elif k == "nl":
            if depth == 0 and cur and not _continues(cur, tokens, i):
                finish()
        elif k == "semi":
            if depth == 0:
                finish()
            else:
                cur.append(t)
        else:
            cur.append(t)
        i += 1
    finish()
    return out, i, False


def build_tree(tokens: list) -> list:
    return _parse(tokens, 0, False)[0]


# -- scan results --------------------------------------------------------------------------------

@dataclass
class Claim:
    kind: str                       # "dep" | "ref" | "unres"
    certain: bool
    heads: tuple[str, ...]          # normalised heads of the enclosing blocks
    placed: bool                    # True: owned by `heads`; False: a leftover (declaring module + below)
    pos: int
    dep: Dep | None = None
    ref: tuple[str, str] | None = None   # ("path"|"typed", value)
    text: str = ""
    receiver: str | None = None     # project path named as the receiver (`project(':x').dependencies`)


@dataclass
class ApplyFrom:
    heads: tuple[str, ...]
    written: str
    literal: str | None


@dataclass
class BuildScan:
    claims: list
    nonlit: list
    aliases: list
    applies: list
    war: bool
    balanced: bool
    ledger: dict = field(default_factory=dict)   # token pos -> "certain"|"uncertain"|"unresolved"|"excluded:<reason>"
    duplicates: int = 0                          # tokens claimed more than once (a bug when non-zero)


@dataclass
class Settings:
    includes: list = field(default_factory=list)    # (path tuple, default dir)
    remaps: dict = field(default_factory=dict)      # path tuple -> literal dir
    renames: dict = field(default_factory=dict)     # path tuple -> literal build file name
    included: list = field(default_factory=list)    # includeBuild directories as written
    issues: list = field(default_factory=list)


_PLAIN = re.compile(r"[A-Za-z0-9_.\-]+")
_LETTER = re.compile(r"[A-Za-z]")
_CERTAIN_CONFIGS = frozenset({"implementation", "api", "compile", "runtime", "runtimeOnly"})
_EXCL_BLOCKS = frozenset({"buildscript", "plugins", "pluginManagement", "constraints", "resolutionStrategy",
                          "modules", "components"})
_EXCL_STMT = frozenset({"exclude", "force", "forcedModules", "substitute"})
_NOTE_SKIP = frozenset({"attribute", "attributes", "because", "version", "capabilities",
                        "requireCapability", "exclude", "println", "print", "it"})
_NONDEP_CALLS = frozenset({"files", "fileTree", "gradleApi", "localGroovy", "kotlin", "embeddedKotlin",
                           "testFixtures", "gradleTestKit"})
_DECL = frozenset({"def", "val", "var", "final", "fun", "class", "const", "lateinit", "private", "public",
                   "protected", "static", "import", "package", "interface", "object", "enum"})
_TASK_ORDER = frozenset({"dependsOn", "mustRunAfter", "shouldRunAfter", "finalizedBy"})
_ASSIGN = frozenset({"=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^="})
_MAP_KEYS = frozenset({"group", "name", "version", "classifier", "ext"})
_REF_RECEIVERS = frozenset({"dependencies", "projectDir", "buildFileName"})
_OK_CONFIGS = frozenset({"default", "runtimeElements", "apiElements"})
_IGNORED_HEADS = frozenset({"buildscript", "plugins", "pluginManagement"})
_PROJECT_HEAD = re.compile(r"""^project\(["']:?([\w:.\-/]*)["']\)$""")


def is_test_config(cfg: str) -> bool:
    return (cfg.startswith(("test", "androidTest"))
            or cfg.endswith(("TestImplementation", "TestRuntimeOnly", "TestCompileOnly"))
            or cfg == "classpath")


def camel(segment: str) -> str:
    parts = [p for p in re.split(r"[-_]", segment) if p]
    return "".join(p if k == 0 else p[:1].upper() + p[1:] for k, p in enumerate(parts))


def classify_heads(outer: tuple[str, ...]) -> tuple[str, str]:
    """How a dependencies block nested in the `outer` block heads is owned."""
    if any(h in _IGNORED_HEADS for h in outer):
        return "ignore", ""
    if not outer:
        return "own", ""
    if outer == ("allprojects",):
        return "allprojects", ""
    if outer == ("subprojects",):
        return "subprojects", ""
    if len(outer) == 1:
        m = _PROJECT_HEAD.match(outer[0])
        if m:
            return "project", m.group(1)
    return "other", ""


def _unmask(part: str, tok: Token, offset: int) -> str:
    out = []
    k = offset
    for ch in part:
        if ch == "\x00":
            out.append(tok.snippets[k] if k < len(tok.snippets) else "")
            k += 1
        else:
            out.append(ch)
    return "".join(out)


def _coord(tok: Token) -> tuple[str, Dep | None, bool]:
    """Read a string as a dependency notation.

    ("dep", dep, certain) for literal group and artifact (the version may interpolate);
    ("udep", dep with group "", False) for a literal artifact whose group interpolates;
    ("nonlit", None, False) for an interpolated string that is not one; ("none", ...) otherwise."""
    m = tok.masked
    ext = ""
    if "@" in m:
        m, ext = m.rsplit("@", 1)
    parts = m.split(":")
    other = "nonlit" if tok.interp else "none"
    if not 2 <= len(parts) <= 4 or "/" in m or " " in m or "\t" in m or "\n" in m:
        return other, None, False
    g, a = parts[0], parts[1]
    ver = parts[2] if len(parts) > 2 else ""
    clf = parts[3] if len(parts) > 3 else ""
    if _PLAIN.fullmatch(g) and _PLAIN.fullmatch(a) and _LETTER.search(g + a):
        version = _unmask(ver, tok, (g + a).count("\x00")) or None
        ok = not ("\x00" in clf or "\x00" in ext or clf.lower() in ("tests", "test") or ext.lower() == "pom")
        return "dep", (g, a, version), ok
    if "\x00" in g and _PLAIN.fullmatch(a) and _LETTER.search(a):
        version = _unmask(ver, tok, g.count("\x00") + 0) or None
        return "udep", ("", a, version), False
    return other, None, False


def _chain(T: list, lo: int = 0) -> tuple[list[str], int]:
    names: list[str] = []
    i = lo
    while i < len(T) and T[i].kind == "id":
        names.append(T[i].name)
        i += 1
        if i + 1 < len(T) and T[i].kind == "op" and T[i].text in (".", "?.", "*.") and T[i + 1].kind == "id":
            i += 1
            continue
        break
    return names, i


def _split_commas(T: list, lo: int, hi: int) -> list[tuple[int, int]]:
    out = []
    depth = 0
    start = lo
    for i in range(lo, hi):
        t = T[i]
        if t.kind == "open" and t.text in "([":
            depth += 1
        elif t.kind == "close" and t.text in ")]":
            depth = max(0, depth - 1)
        elif t.kind == "op" and t.text == "," and depth == 0:
            out.append((start, i))
            start = i + 1
    out.append((start, hi))
    return [(a, b) for a, b in out if b > a]


def _as_pair(T: list, lo: int, hi: int):
    """(key, key token, value lo, value hi) for `key: value` / `key = value`."""
    if hi - lo >= 3 and T[lo].kind in ("id", "str") and T[lo + 1].kind == "op" and T[lo + 1].text in (":", "="):
        k = T[lo]
        if k.kind == "id":
            return k.name, k, lo + 2, hi
        if not k.interp:
            return k.value, k, lo + 2, hi
    return None


def _plain_str(T: list, lo: int, hi: int) -> Token | None:
    if hi - lo == 1 and T[lo].kind == "str" and not T[lo].interp:
        return T[lo]
    return None


def _src(text: str, T: list, lo: int, hi: int) -> str:
    if hi <= lo:
        return ""
    return " ".join(text[T[lo].pos:T[hi - 1].end].split())


def _simple_ref(T: list, lo: int, hi: int) -> bool:
    """`ver`, `versions.sec`: a name or dotted names."""
    if hi <= lo or T[lo].kind != "id":
        return False
    names, i = _chain(T, lo)
    return i == hi


def _project_args(T: list, lo: int, hi: int):
    """Arguments of project(...) between lo and hi (exclusive of the brackets):
    (path, configuration ok) when the path is one plain string, else None."""
    parts = _split_commas(T, lo, hi)
    if not parts or len(parts) > 2:
        return None
    path = None
    cfg_ok = True
    for idx, (a, b) in enumerate(parts):
        pair = _as_pair(T, a, b)
        if pair:
            key, _, va, vb = pair
            tok = _plain_str(T, va, vb)
            if key == "path" and tok is not None and path is None:
                path = tok.value
            elif key == "configuration":
                cfg_ok = cfg_ok and tok is not None and tok.value in _OK_CONFIGS
            else:
                return None
            continue
        tok = _plain_str(T, a, b)
        if tok is None:
            return None
        if idx == 0:
            path = tok.value
        else:
            cfg_ok = cfg_ok and tok.value in _OK_CONFIGS
    return None if path is None else (path, cfg_ok)


def _has_assign(T: list) -> bool:
    depth = 0
    for t in T:
        if t.kind == "open" and t.text in "([":
            depth += 1
        elif t.kind == "close" and t.text in ")]":
            depth = max(0, depth - 1)
        elif depth == 0 and t.kind == "op" and t.text in _ASSIGN:
            return True
    return False


@dataclass
class _Ctx:
    heads: tuple = ()
    mode: str = "general"          # "general" | "deps"
    placed: bool = False
    nested: bool = False           # inside a nested block, a control statement or a wrapper
    excluded: str | None = None
    exempt: bool = False           # configuration body of one dependency
    receiver: str | None = None


@dataclass
class _Parsed:
    ops: list = field(default_factory=list)
    clean: bool = True


class _Analyzer:
    def __init__(self, text: str) -> None:
        self.text = text
        self.claims: list[Claim] = []
        self.nonlit: list[str] = []
        self.aliases: set[str] = set()
        self.applies: list[ApplyFrom] = []
        self.war = False
        self.ledger: dict[int, str] = {}
        self.dups = 0

    # -- bookkeeping --------------------------------------------------------------------------
    def _mark(self, toks: list, status: str) -> None:
        for t in toks:
            if t.pos in self.ledger:
                self.dups += 1
            else:
                self.ledger[t.pos] = status

    def _inner(self, toks: list, ctx: _Ctx) -> None:
        """Account for the code inside `${...}` of the string tokens in `toks`."""
        for t in toks:
            if t.kind == "str" and t.inner:
                self.leftover(Stmt(t.inner, [], False), 0, len(t.inner), ctx)

    def _claim(self, kind: str, ctx: _Ctx, certain: bool, toks: list, pos: int, **kw) -> None:
        self._inner(toks, ctx)
        if ctx.excluded:
            self._mark(toks, "excluded:" + ctx.excluded)
            return
        status = "unresolved" if kind == "unres" else ("certain" if certain else "uncertain")
        self._mark(toks, status)
        self.claims.append(Claim(kind, certain, ctx.heads, ctx.placed, pos, receiver=ctx.receiver, **kw))

    def src(self, T: list, lo: int, hi: int) -> str:
        return _src(self.text, T, lo, hi)

    # -- walking ------------------------------------------------------------------------------
    def walk(self, stmts: list, ctx: _Ctx) -> None:
        for st in stmts:
            if st.controlled and not ctx.excluded:
                self._controlled(st, ctx)
            else:
                self.analyze(st, ctx)

    def _controlled(self, st: Stmt, ctx: _Ctx) -> None:
        T = st.toks
        if ctx.mode == "general":
            c2 = replace(ctx, nested=True, heads=ctx.heads + ("?control",))
        else:
            c2 = replace(ctx, nested=True)
        cuts = [0]
        depth = 0
        for i, t in enumerate(T):
            if t.kind == "open" and t.text in "([":
                depth += 1
            elif t.kind == "close" and t.text in ")]":
                depth = max(0, depth - 1)
            elif depth == 0 and i > 0 and t.kind == "id" and t.name in ("else", "catch", "finally"):
                cuts.append(i)
        cuts.append(len(T))
        for a, b in zip(cuts, cuts[1:]):
            k = _control_prefix_end(T[a:b]) + a
            if k > a:
                self.leftover(st, a, k, c2)
            if k < b:
                self.analyze(Stmt(T[k:b], st.blocks, False), c2)

    def analyze(self, st: Stmt, ctx: _Ctx) -> None:
        T = st.toks
        if not T:
            return
        if ctx.excluded:
            self.leftover(st, 0, len(T), ctx)
            return
        if T[0].kind == "id":
            names, ci = _chain(T)
        elif T[0].kind == "str" and len(T) > 1 and _is_open(T[1], "("):
            names, ci = [T[0].value], 1
        else:
            names, ci = [], 0
        if ctx.mode == "deps":
            self._aliases(T)
        if names == ["plugins"] and ctx.heads == () and ctx.mode == "general":
            self.war = self.war or any(self._has_war(b.stmts) for b in st.blocks)
        reason = self._exclusion(T, names, ctx)
        if reason:
            self.leftover(st, 0, len(T), replace(ctx, excluded=reason))
            return
        if names == ["apply"]:
            self._apply(st, ci, ctx)
        ai = self._add_index(T, ctx)
        if ai is not None:
            self._add(st, ctx, ai)
            return
        if ctx.mode == "general":
            dh = self._deps_head(T)
            if dh is not None:
                extra, receiver = dh
                self.leftover(st, 0, len(T) - 1, ctx)
                c2 = _Ctx(heads=ctx.heads + extra, mode="deps", placed=True, receiver=receiver)
                self.walk(st.blocks[T[-1].index].stmts, c2)
                return
            self.leftover(st, 0, len(T), ctx)
            return
        self._dep_statement(st, ctx, names, ci)

    def _exclusion(self, T: list, names: list, ctx: _Ctx) -> str | None:
        if not names:
            return None
        first = names[0]
        if first in _EXCL_BLOCKS and (first == "resolutionStrategy" or any(t.kind == "block" for t in T)):
            return first
        if names[-1] in _EXCL_STMT:
            return f"{names[-1]} statement"
        if ctx.mode == "deps" and len(names) == 1 and is_test_config(first):
            return "test configuration"
        return None

    def _has_war(self, stmts: list) -> bool:
        for st in stmts:
            for t in st.toks:
                if (t.kind == "id" and t.name == "war") or (t.kind == "str" and t.masked == "war"):
                    return True
            if any(self._has_war(b.stmts) for b in st.blocks):
                return True
        return False

    def _aliases(self, T: list) -> None:
        for i, t in enumerate(T):
            if t.kind == "id" and t.name == "libs" and i + 2 < len(T) and T[i + 1].text == "." \
                    and T[i + 2].kind == "id" and T[i + 2].name != "plugins" \
                    and (i == 1 or (T[i - 1].text == "(" and (i == 2 or T[i - 2].name in (
                        "platform", "enforcedPlatform")))):
                names = ["libs"]
                j = i + 1
                while j + 1 < len(T) and T[j].text == "." and T[j + 1].kind == "id":
                    names.append(T[j + 1].name)
                    j += 2
                self.aliases.add(".".join(names))

    def _deps_head(self, T: list):
        if not T or T[-1].kind != "block":
            return None
        H = T[:-1]
        n = len(H)
        if n == 1 and H[0].kind == "id" and H[0].name == "dependencies":
            return (), None
        if n == 3 and H[2].kind == "id" and H[2].name == "dependencies" and H[1].text in (".", "?.") \
                and H[0].kind == "id":
            return (() if H[0].name == "project" else (H[0].name,)), None
        if n == 6 and H[0].kind == "id" and H[0].name == "project" and _is_open(H[1], "(") \
                and H[2].kind == "str" and H[3].text == ")" and H[4].text == "." \
                and H[5].kind == "id" and H[5].name == "dependencies":
            if H[2].interp:
                return ("project(?)",), None
            path = H[2].value
            return (f"project('{path[1:] if path.startswith(':') else path}')",), path
        return None

    # -- apply / add ----------------------------------------------------------------------------
    def _apply(self, st: Stmt, ci: int, ctx: _Ctx) -> None:
        T = st.toks
        lo, hi = ci, len(T)
        if lo < hi and _is_open(T[lo], "("):
            m = _match(T, lo)
            if m is not None:
                lo, hi = lo + 1, m
        for a, b in _split_commas(T, lo, hi):
            pair = _as_pair(T, a, b)
            if not pair:
                continue
            key, _, va, vb = pair
            if key == "from":
                tok = _plain_str(T, va, vb)
                literal = tok.value if tok is not None and tok.value.strip() and "\\" not in tok.value else None
                self.applies.append(ApplyFrom(ctx.heads, self.src(T, va, vb), literal))
            elif key == "plugin":
                tok = _plain_str(T, va, vb)
                if tok is not None and tok.value == "war":
                    self.war = True

    def _add_index(self, T: list, ctx: _Ctx) -> int | None:
        for i, t in enumerate(T):
            if t.kind != "id" or t.name != "add" or i + 1 >= len(T):
                continue
            if i == 0 and ctx.mode == "deps":
                return 0
            if i >= 2 and T[i - 1].kind == "op" and T[i - 1].text in (".", "?.") \
                    and T[i - 2].kind == "id" and T[i - 2].name == "dependencies":
                return i
        return None

    def _receiver(self, T: list, ai: int) -> tuple[str | None, str | None]:
        """(head, project path) of the receiver of `<receiver>.dependencies.add`."""
        if ai < 2:
            return None, None
        prefix = T[:ai - 2]
        if not prefix:
            return None, None
        if prefix[-1].text not in (".", "?."):
            return None, None
        core = prefix[:-1]
        if len(core) == 1 and core[0].kind == "id":
            return (None, None) if core[0].name == "project" else (core[0].name, None)
        if len(core) == 4 and core[0].kind == "id" and core[0].name == "project" and _is_open(core[1], "(") \
                and core[2].kind == "str" and core[3].text == ")" and not core[2].interp:
            path = core[2].value
            return f"project('{path[1:] if path.startswith(':') else path}')", path
        return "?", None

    def _add(self, st: Stmt, ctx: _Ctx, ai: int) -> None:
        T = st.toks
        head, path = self._receiver(T, ai)
        c2 = replace(ctx, placed=True, heads=ctx.heads + ((head,) if head else ()),
                     receiver=path or ctx.receiver)
        lo, hi = ai + 1, len(T)
        rest_from = hi
        if lo < hi and _is_open(T[lo], "("):
            m = _match(T, lo)
            if m is not None:
                rest_from = m + 1
                lo, hi = lo + 1, m
        if ai > 0:
            self.leftover(st, 0, ai, replace(ctx, placed=False, receiver=None, nested=True))
        items = _split_commas(T, lo, hi)
        if items:
            start = items[0][0]
            if len(items) >= 2:
                first = _plain_str(T, *items[0])
                if first is not None and is_test_config(first.value):
                    self.leftover(st, lo, len(T), replace(c2, excluded="test configuration"))
                    return
                self.leftover(st, items[0][0], items[0][1], c2)
                start = items[0][1] + 1
            parsed = self._items(st, start, hi, c2)
            self._run(st, parsed.ops, c2, False, True)
        if rest_from < len(T):
            self.leftover(st, rest_from, len(T), c2)

    # -- dependency statements ----------------------------------------------------------------------
    def _dep_statement(self, st: Stmt, ctx: _Ctx, names: list, ci: int) -> None:
        T = st.toks
        if (not names or names[0] in _DECL or _has_assign(T) or names[0] in _TASK_ORDER
                or names[0].startswith("evaluationDependsOn") or len(names) > 1 or names[0] in _NOTE_SKIP):
            self.leftover(st, 0, len(T), ctx)
            return
        name = names[0]
        lo, hi = ci, len(T)
        body = None
        if hi > lo and T[hi - 1].kind == "block":
            body = hi - 1
            hi -= 1
        form_ok = True
        if hi > lo and _is_open(T[lo], "("):
            m = _match(T, lo)
            if m == hi - 1:
                lo, hi = lo + 1, m
            else:
                form_ok = False
        if hi > lo and _is_open(T[lo], "[") and _match(T, lo) == hi - 1:
            lo, hi = lo + 1, hi - 1
        parsed = self._items(st, lo, hi, ctx)
        has_items = any(op[0] in ("dep", "ref", "unres") for op in parsed.ops)
        certain = (ctx.mode == "deps" and not ctx.nested and name in _CERTAIN_CONFIGS and parsed.clean
                   and form_ok and has_items)
        self._run(st, parsed.ops, ctx, certain, not ctx.exempt)
        if body is not None:
            c2 = replace(ctx, nested=True, exempt=has_items)
            self.walk(st.blocks[T[body].index].stmts, c2)

    def _run(self, st: Stmt, ops: list, ctx: _Ctx, certain: bool, note: bool) -> None:
        T = st.toks
        for op in ops:
            k = op[0]
            if k == "dep":
                _, dep, ok, toks = op
                self._claim("dep", ctx, certain and ok, toks, toks[0].pos, dep=dep)
            elif k == "ref":
                _, ref, ok, toks = op
                self._claim("ref", ctx, certain and ok, toks, toks[0].pos, ref=ref)
            elif k == "unres":
                _, text, toks = op
                self._claim("unres", ctx, False, toks, toks[0].pos, text=text)
            elif k == "nonlit":
                if note and not ctx.excluded:
                    self.nonlit.append(op[1])
            else:  # scan
                _, lo, hi, text, noted = op
                before = len(self.ledger)
                self.leftover(st, lo, hi, ctx)
                if noted and note and not ctx.excluded and len(self.ledger) == before:
                    self.nonlit.append(text)

    def _items(self, st: Stmt, lo: int, hi: int, ctx: _Ctx) -> _Parsed:
        T = st.toks
        P = _Parsed()
        acc: list = []
        seen: set[str] = set()

        def flush() -> None:
            if acc:
                self._map(st, list(acc), P)
                acc.clear()
                seen.clear()

        for a, b in _split_commas(T, lo, hi):
            pair = _as_pair(T, a, b)
            if pair:
                if pair[0] in seen:
                    flush()
                seen.add(pair[0])
                acc.append((pair, a, b))
                continue
            flush()
            self._item(st, a, b, P, ctx)
        flush()
        return P

    def _merge_uncertain(self, P: _Parsed, inner: _Parsed) -> None:
        for op in inner.ops:
            if op[0] in ("dep", "ref"):
                op = (op[0], op[1], False, op[3])
            P.ops.append(op)
        P.clean = False

    def _item(self, st: Stmt, lo: int, hi: int, P: _Parsed, ctx: _Ctx) -> None:
        T = st.toks
        n = hi - lo
        t0 = T[lo]
        if n == 1 and t0.kind == "str":
            kind, dep, ok = _coord(t0)
            if kind == "dep":
                P.ops.append(("dep", dep, ok, [t0]))
                P.clean = P.clean and ok
            elif kind == "udep":
                P.ops.append(("dep", dep, False, [t0]))
                P.ops.append(("nonlit", self.src(T, lo, hi)))
                P.clean = False
            else:
                if kind == "nonlit":
                    P.ops.append(("nonlit", self.src(T, lo, hi)))
                P.clean = False
                if t0.inner:
                    P.ops.append(("scan", lo, hi, "", False))
            return
        if n == 1 and (t0.kind == "num" or (t0.kind == "id" and t0.name in ("true", "false", "null"))):
            P.clean = False
            return
        if t0.kind == "id" and n >= 3 and _is_open(T[lo + 1], "(") and _match(T, lo + 1) == hi - 1:
            if t0.name in ("project", "findProject"):
                self._project_item(st, lo, hi, P)
                return
            if t0.name in ("platform", "enforcedPlatform"):
                self._merge_uncertain(P, self._items(st, lo + 2, hi - 1, ctx))
                return
            if t0.name in _NONDEP_CALLS:
                P.clean = False
                P.ops.append(("scan", lo, hi, "", False))
                return
        if t0.kind == "id" and t0.name == "projects" and n >= 3 and n % 2 == 1:
            ids = []
            for j in range(lo + 1, hi, 2):
                if T[j].kind == "op" and T[j].text == "." and T[j + 1].kind == "id":
                    ids.append(T[j + 1].name)
                else:
                    ids = []
                    break
            if ids:
                P.ops.append(("ref", ("typed", ".".join(ids)), True, [t0]))
                return
        if t0.kind == "id" and t0.name == "libs" and n >= 3 and T[lo + 1].text == ".":
            P.clean = False
            return
        if _is_open(t0, "[") and _match(T, lo) == hi - 1:
            self._merge_uncertain(P, self._items(st, lo + 1, hi - 1, ctx))
            return
        P.clean = False
        P.ops.append(("scan", lo, hi, self.src(T, lo, hi), True))

    def _project_item(self, st: Stmt, lo: int, hi: int, P: _Parsed) -> None:
        T = st.toks
        tok = T[lo]
        strs = [t for t in T[lo + 2:hi - 1] if t.kind == "str"]
        text = self.src(T, lo, hi)
        got = _project_args(T, lo + 2, hi - 1) if tok.name == "project" else None
        if got is None:
            P.clean = False
            P.ops.append(("unres", text, [tok] + strs))
            return
        P.ops.append(("ref", ("path", got[0]), got[1], [tok] + strs))

    def _map(self, st: Stmt, acc: list, P: _Parsed) -> None:
        T = st.toks
        d = {pair[0]: (pair[2], pair[3], pair[1]) for pair, _, _ in acc}
        ilo, ihi = acc[0][1], acc[-1][2]
        text = self.src(T, ilo, ihi)

        def plain(key: str) -> Token | None:
            v = d.get(key)
            return _plain_str(T, v[0], v[1]) if v else None

        if "group" not in d and "name" not in d:
            P.clean = False
            P.ops.append(("scan", ilo, ihi, text, False))
            return
        g, nm = plain("group"), plain("name")
        extra = set(d) - _MAP_KEYS
        ok = not extra
        version = None
        scans: list[tuple[int, int]] = []
        dv = d.get("version")
        if dv:
            vt = _plain_str(T, dv[0], dv[1]) if T[dv[0]].kind == "str" and dv[1] - dv[0] == 1 else None
            if vt is not None:
                version = _unmask(vt.masked, vt, 0) or None
            elif not _simple_ref(T, dv[0], dv[1]):
                ok = False
                scans.append((dv[0], dv[1]))
        for key, bad in (("classifier", ("tests", "test")), ("ext", ("pom",))):
            v = d.get(key)
            if v:
                tok = plain(key)
                if tok is None or tok.value.lower() in bad:
                    ok = False
                if tok is None:
                    scans.append((v[0], v[1]))
        for key in extra:
            scans.append((d[key][0], d[key][1]))
        for key in ("version", "classifier", "ext"):
            if key in d and (d[key][0], d[key][1]) not in scans:
                scans.append((d[key][0], d[key][1]))
        if g is not None and nm is not None and _PLAIN.fullmatch(g.value) and _PLAIN.fullmatch(nm.value):
            P.ops.append(("dep", (g.value, nm.value, version), ok, [g, nm]))
            P.clean = P.clean and ok
        else:
            P.clean = False
            if "name" in d and nm is not None and _PLAIN.fullmatch(nm.value):
                P.ops.append(("dep", ("", nm.value, version), False, [nm]))
                if "group" in d:
                    P.ops.append(("nonlit", text))
                    gv = d["group"]
                    scans.append((gv[0], gv[1]))
            elif "name" in d:
                P.ops.append(("nonlit", text))
                scans.append((d["name"][0], d["name"][1]))
                if "group" in d:
                    scans.append((d["group"][0], d["group"][1]))
            else:
                scans.append((d["group"][0], d["group"][1]))
        for a, b in scans:
            P.ops.append(("scan", a, b, "", False))

    # -- accounting of everything else --------------------------------------------------------------
    def leftover(self, st: Stmt, lo: int, hi: int, ctx: _Ctx) -> None:
        T = st.toks
        self._maps(st, lo, hi, ctx)
        i = lo
        while i < hi:
            t = T[i]
            if t.kind == "str":
                self._str(t, ctx)
            elif t.kind == "block":
                self._block(st, i, ctx)
            elif t.kind == "id":
                nxt = T[i + 1] if i + 1 < hi else None
                if t.name in ("project", "findProject") and nxt is not None and _is_open(nxt, "("):
                    m = _match(T, i + 1)
                    self._ref(st, i, m if m is not None and m < hi else hi - 1, ctx)
                elif t.name == "projects" and nxt is not None and nxt.text == "." and i + 2 < hi \
                        and T[i + 2].kind == "id":
                    j = i + 2
                    ids = [T[j].name]
                    while j + 2 < hi and T[j + 1].text == "." and T[j + 2].kind == "id":
                        ids.append(T[j + 2].name)
                        j += 2
                    self._typed(st, i, ids, ctx)
            i += 1

    def _str(self, t: Token, ctx: _Ctx) -> None:
        kind, dep, _ = _coord(t)
        if t.pos not in self.ledger and kind in ("dep", "udep"):
            self._claim("dep", ctx, False, [t], t.pos, dep=dep)
        else:
            self._inner([t], ctx)

    def _block(self, st: Stmt, i: int, ctx: _Ctx) -> None:
        T = st.toks
        blk = st.blocks[T[i].index]
        if ctx.excluded:
            c2 = ctx
        elif ctx.mode == "deps":
            c2 = replace(ctx, nested=True, exempt=False)
        else:
            head = "".join("{}" if x.kind == "block" else x.text for x in T[:i])
            c2 = replace(ctx, heads=ctx.heads + (head,), receiver=None)
        self.walk(blk.stmts, c2)

    def _maps(self, st: Stmt, lo: int, hi: int, ctx: _Ctx) -> None:
        T = st.toks
        found = []
        for i in range(lo, hi - 2):
            t = T[i]
            key = t.name if t.kind == "id" else (t.value if t.kind == "str" and not t.interp else None)
            if key not in ("group", "name", "version") or T[i + 1].kind != "op" or T[i + 1].text not in (":", "="):
                continue
            if i > lo and T[i - 1].kind == "op" and T[i - 1].text in (".", "?.", "*."):
                continue
            depth = 0
            j = i + 2
            while j < hi:
                u = T[j]
                if u.kind == "open" and u.text in "([":
                    depth += 1
                elif u.kind == "close" and u.text in ")]":
                    depth -= 1
                    if depth < 0:
                        break
                elif u.kind == "op" and u.text == "," and depth == 0:
                    break
                j += 1
            found.append((key, i + 2, j))
        maps: list[dict] = []
        cur: dict = {}
        for key, a, b in found:
            if key in cur:
                maps.append(cur)
                cur = {}
            cur[key] = (a, b)
        if cur:
            maps.append(cur)
        for m in maps:
            if "group" not in m or "name" not in m:
                continue
            g = _plain_str(T, *m["group"])
            n = _plain_str(T, *m["name"])
            if (g is not None and g.pos in self.ledger) or (n is not None and n.pos in self.ledger):
                continue
            if n is None or not _PLAIN.fullmatch(n.value):
                continue
            ver = None
            if "version" in m:
                vt = _plain_str(T, *m["version"])
                if vt is not None:
                    ver = _unmask(vt.masked, vt, 0) or None
            if g is not None and _PLAIN.fullmatch(g.value):
                self._claim("dep", ctx, False, [g, n], g.pos, dep=(g.value, n.value, ver))
            else:
                self._claim("dep", ctx, False, [n], n.pos, dep=("", n.value, ver))

    def _ref_reason(self, T: list, i: int, end: int) -> str | None:
        if end + 2 < len(T) and T[end + 1].kind == "op" and T[end + 1].text in (".", "?.") \
                and T[end + 2].kind == "id" and T[end + 2].name in _REF_RECEIVERS:
            return "receiver"
        if i == _control_prefix_end(T) and end + 1 < len(T) and T[end + 1].kind == "block":
            return "block head"
        for t in T[:i]:
            if t.kind == "id" and (t.name in _TASK_ORDER or t.name.startswith("evaluationDependsOn")):
                return "task ordering"
        return None

    def _ref(self, st: Stmt, i: int, end: int, ctx: _Ctx) -> None:
        T = st.toks
        tok = T[i]
        strs = [t for t in T[i + 2:end] if t.kind == "str"]
        reason = None if ctx.excluded else self._ref_reason(T, i, end)
        if ctx.excluded or reason:
            self._inner(strs, ctx)
            self._mark([tok] + strs, "excluded:" + (ctx.excluded or reason))
            return
        got = _project_args(T, i + 2, end) if tok.name == "project" else None
        if got is not None:
            self._claim("ref", ctx, False, [tok] + strs, tok.pos, ref=("path", got[0]))
        else:
            self._claim("unres", ctx, False, [tok] + strs, tok.pos, text=self.src(T, i, end + 1))

    def _typed(self, st: Stmt, i: int, ids: list, ctx: _Ctx) -> None:
        T = st.toks
        tok = T[i]
        if ctx.excluded:
            self._mark([tok], "excluded:" + ctx.excluded)
            return
        reason = None
        for t in T[:i]:
            if t.kind == "id" and (t.name in _TASK_ORDER or t.name.startswith("evaluationDependsOn")):
                reason = "task ordering"
        if reason:
            self._mark([tok], "excluded:" + reason)
            return
        self._claim("ref", ctx, False, [tok], tok.pos, ref=("typed", ".".join(ids)))


def scan_build(text: str, kotlin: bool = False) -> BuildScan:
    """Read one Gradle build (or applied) script. Never raises."""
    lexed = tokenize(text, kotlin)
    stmts = build_tree(lexed.tokens)
    a = _Analyzer(text)
    a.walk(stmts, _Ctx())
    if not lexed.balanced:
        for c in a.claims:
            c.certain = False
            c.placed = False
        a.ledger = {k: ("uncertain" if v == "certain" else v) for k, v in a.ledger.items()}
    return BuildScan(a.claims, a.nonlit, sorted(a.aliases), a.applies, a.war, lexed.balanced,
                     a.ledger, a.dups)


# -- settings files ---------------------------------------------------------------------------------

def _all_stmts(stmts: list):
    for st in stmts:
        yield st
        for b in st.blocks:
            yield from _all_stmts(b.stmts)


def scan_settings(text: str, kotlin: bool = False) -> Settings:
    """Includes, projectDir remaps, build file renames and includeBuild of a settings file."""
    out = Settings()
    lexed = tokenize(text, kotlin)

    def issue(msg: str) -> None:
        if msg not in out.issues:
            out.issues.append(msg)

    for st in _all_stmts(build_tree(lexed.tokens)):
        T = st.toks
        n = len(T)
        for i, t in enumerate(T):
            if t.kind != "id":
                continue
            prev = T[i - 1] if i else None
            if t.name in ("include", "includeBuild"):
                if prev is not None and prev.kind == "op" and prev.text in (".", "?.") \
                        and not (i >= 2 and T[i - 2].name == "settings"):
                    continue
                lo, hi = i + 1, n
                for j in range(lo, n):
                    if T[j].kind == "id" and T[j].name == "else":
                        hi = j
                        break
                if lo < hi and _is_open(T[lo], "("):
                    m = _match(T, lo)
                    if m is not None:
                        lo, hi = lo + 1, m
                items = _split_commas(T, lo, hi)
                if not items:
                    continue
                if t.name == "include":
                    for a, b in items:
                        tok = _plain_str(T, a, b)
                        if tok is None:
                            issue("include with a non-literal argument not resolved")
                            continue
                        parts = tuple(p for p in tok.value.split(":") if p)
                        if parts:
                            out.includes.append((parts, "/".join(parts)))
                else:
                    tok = _plain_str(T, *items[0])
                    if tok is None:
                        issue("includeBuild with a non-literal argument not resolved; "
                              "composite-build substitution is not modelled")
                    else:
                        out.included.append(tok.value)
                        issue(f"includeBuild '{tok.value}': composite-build substitution is not modelled")
            elif t.name in ("projectDir", "buildFileName") and prev is not None and prev.text == "." \
                    and i + 1 < n and T[i + 1].kind == "op" and T[i + 1].text == "=":
                prefix = T[:i - 1]
                path = None
                if len(prefix) >= 1 and prefix[-1].kind == "id" and prefix[-1].name == "rootProject" \
                        and t.name == "buildFileName":
                    path = ()
                elif len(prefix) >= 4 and prefix[-4].kind == "id" and prefix[-4].name == "project" \
                        and _is_open(prefix[-3], "(") and prefix[-2].kind == "str" \
                        and not prefix[-2].interp and prefix[-1].text == ")":
                    path = tuple(p for p in prefix[-2].value.split(":") if p)
                rhs_lo = i + 2
                value = None
                if path is not None and t.name == "buildFileName":
                    tok = _plain_str(T, rhs_lo, n)
                    value = tok.value if tok is not None and tok.value else None
                elif path is not None:
                    R = T[rhs_lo:]
                    k = 0
                    if R and R[0].kind == "id" and R[0].name == "new":
                        k = 1
                    if len(R) == 4 and R[0].name == "file" and _is_open(R[1], "(") and R[2].kind == "str" \
                            and not R[2].interp and R[3].text == ")":
                        value = R[2].value
                    elif len(R) == k + 6 and R[k].name == "File" and _is_open(R[k + 1], "(") \
                            and R[k + 2].name == "settingsDir" and R[k + 3].text == "," \
                            and R[k + 4].kind == "str" and not R[k + 4].interp and R[k + 5].text == ")":
                        value = R[k + 4].value
                if value is None or path is None:
                    if t.name == "projectDir":
                        issue("projectDir remap not understood; project locations may be wrong")
                    else:
                        issue("buildFileName with a non-literal value not resolved; build files may be wrong")
                elif t.name == "projectDir":
                    out.remaps[path] = value
                else:
                    out.renames[path] = value
    return out
