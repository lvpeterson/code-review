"""Gradle build-file reading: one tokenizer for Groovy and Kotlin, statements, accounting.

Build files are only read, never executed. Nothing here raises: text that cannot be matched
(an unterminated string, an unbalanced bracket, nesting deeper than `_MAX_DEPTH`) marks the scan
as unbalanced and is still accounted for, but nothing in it is certain.

Accounting is by token: every string literal (also inside `${...}`), group/name map and
`project`/`projects.`/`findProject` token outside comments is claimed exactly once as certain,
uncertain, unresolved or excluded for a named reason (see `BuildScan.ledger`).

EXCLUSION TABLE. This table is the only place where something is excluded from accounting; the
code looks every exclusion up here (`_MATCH` has one matcher per row). An exclusion covers only the
tokens of its exact shape (a block, or the call's own arguments): never a longer chain such as
`x.name { }` or `name.foo(...) { }`, never the rest of the statement and never a block the
statement contains. The same name in another context is not excluded: what it holds stays
uncertain. In unbalanced text only the complete `test configuration` statement is excluded.
`module(...)` needs no row of its own: it occurs only in a `modules { }` block and in the arguments
of `substitute` and `exclude`, all covered below. There is no row for `pluginManagement { }` (settings files
carry no dependencies, and in a build file it is not excluded: what it holds stays uncertain) and none for
`classpath` (it sits inside `buildscript { }`, which is excluded as a whole; elsewhere it is an unknown
configuration, so uncertain).

 name                      kind           exact shape                                         allowed context
 ------------------------- -------------- --------------------------------------------------- --------------------------------------
 plugins                   block          `plugins { }` (bare name, no arguments)             top level of a script
 buildscript               block          `buildscript { }`                                   top level; directly in allprojects,
                                                                                              subprojects or project(':x') blocks
 constraints               block          `constraints { }`, `dependencies.constraints { }`   directly in `dependencies { }`; the
                                                                                              dotted form anywhere
 components                block          `components { }`                                    directly in `dependencies { }`
 modules                   block          `modules { }`                                       directly in `dependencies { }`
 force statement           call           `resolutionStrategy.force ARGS`,                    the first inside a `configurations`
                                          `configurations.<n>.resolutionStrategy.force ARGS`  block; the second anywhere; the bare
                                          and the bare `force ARGS` directly in a             `force ARGS` only directly in the block
                                          `resolutionStrategy { }` block
 forcedModules statement   assignment     `resolutionStrategy.forcedModules = RHS` (same      same as `force statement`
                                          chains, bare form in a block)
 (`resolutionStrategy { }` itself is a transparent head, not a row: what it holds is read, so an
 `eachDependency` with `useTarget` or a `dependencySubstitution` inside it is recorded.)
 substitute statement      call           `substitute ARGS` (with a `.using(...)` tail);      inside a `dependencySubstitution { }`
                                          a `project(...)` or `projects.x` in it is NOT
                                          excluded: it is an uncertain project edge
 exclude statement         call           `exclude ARGS`, `configurations.<n>.exclude ARGS`   the bare form in a dependency's own
                                                                                              closure or a `configurations` block;
                                                                                              the dotted form anywhere
 test configuration        configuration  `<test config> ARGS` (Kotlin: `"<cfg>"(ARGS)`),    directly or nested in `dependencies { }`
                                          `add("<test config>", ARGS)`
 block head                reference      `project(':x') { }` as the start of a statement     anywhere
 receiver                  reference      `project(':x').dependencies|projectDir|             anywhere; the call must start the chain
                                          buildFileName|apply|pluginManager`                  (or follow rootProject/project/this)
 task ordering             reference      references inside the own arguments of              anywhere
                                          `dependsOn|mustRunAfter|shouldRunAfter|finalizedBy`
 evaluationDependsOn       reference      references inside the own arguments of              anywhere
                                          `evaluationDependsOn`
"""
from __future__ import annotations

import operator
import re
from bisect import bisect_left
from dataclasses import dataclass, field, replace
from functools import lru_cache

Dep = tuple[str, str, "str | None"]

_MAX_DEPTH = 64        # nesting of brackets and `${` code; deeper text is read as unbalanced
_MAX_STMT = 3000       # tokens in one statement; a longer one is accounted for but not understood
_SPAN_LIMIT = 200      # tokens a project(...) argument list may span
_MAX_APPLY_TOKENS = 200   # `apply` tokens in one statement; a statement with more is read flat


@dataclass(frozen=True)
class Exclusion:
    name: str
    kind: str       # block | call | assignment | configuration | reference
    shape: str
    context: str


EXCLUSIONS = (
    Exclusion("plugins", "block", "plugins { }", "top level of a script"),
    Exclusion("buildscript", "block", "buildscript { }",
              "top level, or directly in allprojects, subprojects or a project block"),
    Exclusion("constraints", "block", "constraints { } | dependencies.constraints { }",
              "directly in dependencies { }; the dotted form anywhere"),
    Exclusion("components", "block", "components { }", "directly in dependencies { }"),
    Exclusion("modules", "block", "modules { }", "directly in dependencies { }"),
    Exclusion("force statement", "call", "resolutionStrategy.force ARGS", "configurations block"),
    Exclusion("forcedModules statement", "assignment", "resolutionStrategy.forcedModules = RHS",
              "configurations block"),
    Exclusion("substitute statement", "call",
              "substitute ARGS (a project(...) reference in it is an uncertain edge, never excluded)",
              "dependencySubstitution block"),
    Exclusion("exclude statement", "call", "exclude ARGS | configurations.<name>.exclude ARGS",
              "dependency closure or configurations block"),
    Exclusion("test configuration", "configuration", "<test config> ARGS | add('<test config>', ARGS)",
              "dependencies block"),
    Exclusion("block head", "reference", "project(':x') { }", "start of a statement"),
    Exclusion("receiver", "reference", "project(':x').dependencies|projectDir|buildFileName|apply|pluginManager",
              "the call starts the chain"),
    Exclusion("task ordering", "reference", "dependsOn|mustRunAfter|shouldRunAfter|finalizedBy ARGS",
              "own arguments only"),
    Exclusion("evaluationDependsOn", "reference", "evaluationDependsOn ARGS", "own arguments only"),
)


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
    seq: int = 0       # order of creation; strictly increasing along any token list
    mate: object = None    # open: the matching close token
    closed: bool = True    # str: the closing delimiter was found


@dataclass
class Lexed:
    tokens: list
    balanced: bool
    deep: bool = False     # nesting deeper than _MAX_DEPTH: the tokens are flat, do not build a tree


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
_SEQ = operator.attrgetter("seq")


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
        self.seq = 0
        self.depth = 0
        self.deep = False

    def _add(self, toks: list, tok: Token) -> None:
        tok.seq = self.seq
        self.seq += 1
        toks.append(tok)

    def _skip_braces(self, k: int) -> int:
        """Index of the `}` closing the `${` whose code starts at k (string-unaware), or n."""
        t, n = self.t, self.n
        depth = 1
        while k < n:
            c = t[k]
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    return k
            k += 1
        return n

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
        closed = False
        while j < n:
            if t.startswith(closer, j):
                end_value = j
                closed = True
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
                    if self.depth >= _MAX_DEPTH:
                        self.deep = True
                        self.ok = False
                        toks, k = [], self._skip_braces(j + 2)
                    else:
                        self.depth += 1
                        toks, k = self.lex(j + 2, True)
                        self.depth -= 1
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
                    form=form, interp=interp, inner=inner, snippets=snippets, closed=closed)
        return tok, j

    def _slashy(self, i: int, prev: Token | None) -> tuple[Token, int] | None:
        t = self.t
        if t.startswith("$/", i):
            return self._string(i, "dollar-slashy") if _expr_start(prev) else None
        after = t[i + 1:i + 2]
        if not (_expr_start(prev) or (prev is not None and prev.kind == "id" and i > 0
                                      and t[i - 1] in " \t" and after not in (" ", "\t", "\n", "=", "\r", ""))):
            return None
        # the closing slash is the next unescaped one on the same line; `find` bounded by that slash
        # keeps this linear (copying the rest of a long line per candidate was quadratic)
        j = i + 1
        while True:
            e = t.find("/", j)
            if e < 0:
                return None
            if e > i + 1 and t[e - 1] == "\\":
                j = e + 1
                continue
            break
        if e == i + 1 or t.find("\n", i + 1, e) >= 0:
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
                self._add(toks, Token("nl", "\n", i, i + 1))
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
                if t.find("\n", i, end) >= 0:
                    self._add(toks, Token("nl", "\n", i, i))
                i = end
                continue
            prev = toks[-1] if toks else None
            if c in "\"'":
                if t.startswith(c * 3, i) and not (self.kotlin and c == "'"):
                    form = "triple-double" if c == '"' else "triple-single"
                else:
                    form = "double" if c == '"' else "single"
                tok, i = self._string(i, form)
                self._add(toks, tok)
                continue
            if not self.kotlin and (c == "/" or t.startswith("$/", i)):
                got = self._slashy(i, prev)
                if got:
                    self._add(toks, got[0])
                    i = got[1]
                    continue
            if c == "`":
                e = t.find("`", i + 1)
                nl = t.find("\n", i + 1)
                if e > 0 and (nl < 0 or e < nl):
                    self._add(toks, Token("id", t[i:e + 1], i, e + 1, name=t[i + 1:e]))
                    i = e + 1
                    continue
            m = _ID.match(t, i)
            if m:
                self._add(toks, Token("id", m.group(0), i, m.end(), name=m.group(0)))
                i = m.end()
                continue
            m = _NUM.match(t, i) if c.isdigit() else None
            if m:
                self._add(toks, Token("num", m.group(0), i, m.end()))
                i = m.end()
                continue
            if c in "([{":
                tok = Token("open", c, i, i + 1)
                self._add(toks, tok)
                stack.append(tok)
                self.depth += 1
                if self.depth > _MAX_DEPTH:
                    self.deep = True
                    self.ok = False
                i += 1
                continue
            if c in ")]}":
                if c == "}" and nested and not stack:
                    return toks, i
                tok = Token("close", c, i, i + 1)
                self._add(toks, tok)
                if stack and _PAIR[stack[-1].text] == c:
                    stack.pop().mate = tok
                    self.depth -= 1
                else:
                    self.ok = False
                i += 1
                continue
            if c == ";":
                self._add(toks, Token("semi", ";", i, i + 1))
                i += 1
                continue
            for op in _OPS:
                if t.startswith(op, i):
                    break
            else:
                op = c
            self._add(toks, Token("op", op, i, i + len(op)))
            i += len(op)
        self.depth -= len(stack)
        if stack or nested:
            self.ok = False
        return toks, i


def gradle_plugin_ids(text: str, kotlin: bool = False) -> tuple[list[str], bool]:
    """(literal ids, whether an id is not a literal) of the plugin declarations of a build file: `gradlePlugin { }`,
    `configure<GradlePluginDevelopmentExtension> { }` (also qualified), `extensions.configure(...)` of that type or of
    "gradlePlugin", and `the<GradlePluginDevelopmentExtension>()`. An id is literal only when its whole value is one
    string with no interpolation: `id = "x"`, `id "x"`, `id("x")`, `id.set("x")`. A declaration in which no id can be
    read counts as a non-literal id."""
    T = tokenize(text, kotlin).tokens
    n = len(T)
    ids: list[str] = []
    wild = False
    for i, t in enumerate(T):
        anchor = (t.kind == "id" and t.name in ("gradlePlugin", "GradlePluginDevelopmentExtension")) or (
            t.kind == "str" and t.value == "gradlePlugin" and any(
                x.kind == "id" and x.name == "configure" for x in T[max(0, i - 4):i]))
        if not anchor:
            continue
        k = i - 1
        while k >= 0 and T[k].kind not in ("nl", "semi"):
            k -= 1
        if k + 1 < n and T[k + 1].kind == "id" and T[k + 1].name == "import":
            continue
        end, depth = n, 0
        inside_call = False                    # `configure("gradlePlugin") { ... }`: the call's `)` ends no region
        up = 0
        for k in range(i - 1, -1, -1):
            x = T[k]
            if x.kind in ("nl", "semi") and up == 0:
                break
            if x.kind == "close" and x.text == ")":
                up += 1
            elif x.kind == "open" and x.text == "(":
                if up == 0:
                    inside_call = True
                    break
                up -= 1
        for k in range(i + 1, n):
            x = T[k]
            if x.kind == "open":
                depth += 1
            elif x.kind == "close":
                if depth == 0:
                    if inside_call:
                        inside_call = False
                        continue
                    end = k
                    break
                depth -= 1
            elif depth == 0 and x.kind in ("nl", "semi"):
                end = k
                break
        seen = False
        for k in range(i + 1, end):
            u = T[k]
            if not (u.kind == "id" and u.name == "id") or (T[k - 1].kind == "op" and T[k - 1].text in (".", "?.")):
                continue
            seen = True
            m = k + 1
            if m + 1 < end and T[m].kind == "op" and T[m].text == "." and T[m + 1].kind == "id" and T[m + 1].name == "set":
                m += 2
            if m < end and T[m].kind == "op" and T[m].text == "=":
                m += 1
            elif m < end and _is_open(T[m], "("):
                m += 1
            expr: list = []
            depth = 0
            while m < end:
                x = T[m]
                if x.kind == "open":
                    depth += 1
                elif x.kind == "close":
                    if depth == 0:
                        break
                    depth -= 1
                elif depth == 0 and x.kind in ("nl", "semi"):
                    break
                expr.append(x)
                m += 1
            if len(expr) == 1 and expr[0].kind == "str" and not expr[0].interp and expr[0].closed and expr[0].value:
                ids.append(expr[0].value)
            else:
                wild = True
        if not seen:
            wild = True
    return ids, wild


def _strip_bom(text: str) -> str:
    return text[1:] if text.startswith("﻿") else text


def tokenize(text: str, kotlin: bool = False) -> Lexed:
    """Tokens of Groovy or Kotlin build text (comments dropped). Never raises.

    A leading byte order mark is dropped first: token positions are relative to the stripped text."""
    lexer = _Lexer(_strip_bom(text), kotlin)
    toks, _ = lexer.lex(0, False)
    return Lexed(toks, lexer.ok and not lexer.deep, lexer.deep)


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
    cache: dict = field(default_factory=dict)


_CONTROL = frozenset({"if", "else", "for", "while", "when", "switch", "try", "catch", "finally", "do"})
_NEEDS_PAREN = frozenset({"if", "for", "while", "when", "switch", "catch"})


def _is_open(t: Token, ch: str | None = None) -> bool:
    return t.kind == "open" and (ch is None or t.text == ch)


def _match(T: list, i: int) -> int | None:
    """Index of the `)`/`]` closing the `(`/`[` at T[i] (statement-level brackets only)."""
    mate = T[i].mate
    if mate is None:
        return None
    j = bisect_left(T, mate.seq, i + 1, len(T), key=_SEQ)
    return j if j < len(T) and T[j] is mate else None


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


def _continues(cur: list, tokens: list, j: int) -> bool:
    """True when the newline run that ends before tokens[j] does not end the statement `cur`."""
    if cur[0].kind == "id" and cur[0].name in ("import", "package"):
        return False                       # an import or package line always ends at its newline
    last = cur[-1]
    if last.kind == "op" and last.text not in ("++", "--"):
        postfix = last.text == "?" or (last.text == "!" and len(cur) >= 2 and cur[-2].kind == "op"
                                       and cur[-2].text == "!" and cur[-2].end == last.pos)
        if not postfix:                    # `!!` and `?` after a value are postfix: no continuation
            return True
    if _needs_body(cur):
        return True
    if j >= len(tokens):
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
            cur.append(Token("block", "{}", t.pos, end, index=len(blocks) - 1, seq=t.seq))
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
            j = i + 1
            while j < n and tokens[j].kind == "nl":
                j += 1
            if depth == 0 and cur and not _continues(cur, tokens, j):
                finish()
            i = j          # the whole run of newlines is decided once (a long run was quadratic)
            continue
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
    kind: str                       # "dep" | "ref" | "unres" | "alias" (a version-catalog accessor in `text`)
    certain: bool
    heads: tuple[str, ...]          # normalised heads of the enclosing blocks
    placed: bool                    # True: owned by `heads`; False: a leftover (declaring module + below)
    pos: int
    dep: Dep | None = None
    ref: tuple[str, str] | None = None   # ("path"|"typed", value)
    text: str = ""
    receiver: str | None = None     # project path named as the receiver (`project(':x').dependencies`)
    excl: list = field(default_factory=list)       # own edge exclusions: (group, artifact, certain, line)
    shared: list | None = None      # exclusions from the body of the statement (shared by its items)
    gexcl: tuple | None = None      # kind "gexcl": (group, artifact, line) of a module-wide exclusion


@dataclass
class ApplyFrom:
    heads: tuple[str, ...]
    written: str
    literal: str | None
    receiver: str | None = None     # None: this module, ":": the root project, a path, "?": unreadable
    base: str | None = None         # the literal is relative to: None (the applying module), "root" (rootDir), "project"


@dataclass
class PluginUse:
    """A plugin applied by id (`id 'x'`, `apply plugin: 'x'`), by catalog alias or by class."""
    heads: tuple[str, ...]
    kind: str                       # "id" | "alias" | "class"
    value: str | None               # the id, `libs.plugins.x`, or the class name; None when not literal
    receiver: str | None = None


@dataclass
class WarClaim:
    """The `war` plugin applied (`plugins { war }`, `apply plugin: 'war'`, `apply<WarPlugin>()`)."""
    heads: tuple[str, ...]
    certain: bool
    receiver: str | None = None
    pos: int = 0


@dataclass
class BuildScan:
    claims: list
    nonlit: list
    aliases: list
    applies: list
    wars: list
    balanced: bool
    ledger: dict = field(default_factory=dict)   # token pos -> "certain"|"uncertain"|"unresolved"|"excluded:<reason>"
    duplicates: int = 0                          # tokens claimed more than once (a bug when non-zero)
    issues: list = field(default_factory=list)   # notes the caller prefixes with the file name
    excls: list = field(default_factory=list)    # module-wide exclusion claims (kind "gexcl"), placed like claims
    plugins: list = field(default_factory=list)  # PluginUse: the plugins this script applies
    unread_tasks: list = field(default_factory=list)  # (packaging task, line) named in a form not read


@dataclass
class Settings:
    includes: list = field(default_factory=list)    # (path tuple, default dir)
    remaps: dict = field(default_factory=dict)      # path tuple -> literal dir
    renames: dict = field(default_factory=dict)     # path tuple -> literal build file name
    included: list = field(default_factory=list)    # includeBuild directories as written
    issues: list = field(default_factory=list)
    catalogs: list = field(default_factory=list)    # version catalog names other than `libs`
    # catalog name -> the toml path it is read from (relative to the settings dir), None when that cannot be told;
    # "*": some catalog declaration was not understood
    catalog_files: dict = field(default_factory=dict)
    balanced: bool = True
    apply_tokens: int = 0                           # `apply` tokens (not in comments or strings): each is an issue
    applies: list = field(default_factory=list)     # ApplyFrom of the settings file (scripts it applies)


_PLAIN = re.compile(r"[A-Za-z0-9_.\-]+")
_LETTER = re.compile(r"[A-Za-z]")
_CERTAIN_CONFIGS = frozenset({"implementation", "api", "compile", "runtime", "runtimeOnly"})
_NOTE_SKIP = frozenset({"attribute", "attributes", "because", "version", "capabilities",
                        "requireCapability", "exclude", "println", "print", "it"})
_NONDEP_CALLS = frozenset({"files", "fileTree", "gradleApi", "localGroovy", "kotlin", "embeddedKotlin",
                           "testFixtures", "gradleTestKit"})
_DECL = frozenset({"def", "val", "var", "final", "fun", "class", "const", "lateinit", "private", "public",
                   "protected", "static", "import", "package", "interface", "object", "enum"})
_TASK_ORDER = frozenset({"dependsOn", "mustRunAfter", "shouldRunAfter", "finalizedBy"})
_TASK_ROWS = {**{n: "task ordering" for n in _TASK_ORDER}, "evaluationDependsOn": "evaluationDependsOn"}
_ASSIGN = frozenset({"=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^="})
# Heads whose `exclude` is a file filter (a task's or a source set's file spec), not a dependency exclusion.
_FILE_SPEC_HEADS = frozenset({
    "jar", "bootJar", "war", "bootWar", "shadowJar", "test", "integrationTest", "processResources",
    "processTestResources", "copy", "sync", "zip", "tar", "javadoc", "sourceSets", "fileTree", "jacoco",
    "jacocoTestReport", "jacocoTestCoverageVerification", "checkstyle", "spotless", "pmd", "ktlint",
    # nested in them
    "main", "java", "kotlin", "groovy", "resources", "from", "into", "format", "target", "classDirectories"})
_FILE_SPEC_TYPES = r"(?:Jar|War|Copy|Sync|Zip|Tar|Test|Javadoc|ProcessResources|BootJar|BootWar|ShadowJar|Checkstyle|Pmd)"
# `compileJava`, `compile<Name>Kotlin`, `checkstyle<Name>` and the like: the whole name of a compile or analysis task
_NAMED_SPEC_TASK = r"(?:compile(?:[A-Z]\w*)?(?:Java|Kotlin|Groovy)|(?:checkstyle|pmd|spotbugs|jacoco)[A-Z]\w*)"
_FILE_SPEC_TASK = re.compile(_NAMED_SPEC_TASK)
_FILE_SPEC_TYPED = re.compile(
    r"^(?:project\.)?tasks\.(?:withType|named|register|create|getByName)\b.*?(?:\b" + _FILE_SPEC_TYPES
    + r"\b|[\"'](?:jar|bootJar|war|bootWar|shadowJar|test|integrationTest|processResources|processTestResources|copy|sync"
    r"|zip|tar|javadoc|" + _NAMED_SPEC_TASK + r")[\"'])|^task\w*\(.*?\btype\s*[:=]\s*" + _FILE_SPEC_TYPES + r"\b")
_DEP_HEADS = ("dependencies", "configurations", "resolutionStrategy")


def _file_spec_head(h: str) -> bool:
    if "{}" in h:
        return False            # a block inside the head: the statement is something longer than `name { }`
    base = h.split("(")[0].split("<")[0].split("{")[0].strip()
    last = base.split(".")[-1]
    return last in _FILE_SPEC_HEADS or bool(_FILE_SPEC_TASK.fullmatch(last) or _FILE_SPEC_TYPED.match(h))


_DECL_KEYWORDS = frozenset({"def", "val", "var", "final"})


def _declared_names(tokens: list) -> set[str]:
    """Every name the file declares anywhere, from tokens: `def`/`val`/`var` (also destructured and without a value),
    typed locals, function and closure or lambda parameters, `for` variables. A name declared anywhere in the file is
    never taken for a file-spec task: scope is ignored on purpose."""
    out: set[str] = set()
    work = [tokens]
    while work:
        T = work.pop()
        n = len(T)
        for i, t in enumerate(T):
            if t.kind == "str":
                if t.inner:
                    work.append(t.inner)
                continue
            nxt = T[i + 1] if i + 1 < n else None
            if t.kind == "id" and t.name in _DECL_KEYWORDS | {"fun"} and nxt is not None:
                j = i + 1
                while j < n and T[j].kind == "id" and T[j].name in _DECL_KEYWORDS:
                    j += 1
                if j < n and _is_open(T[j], "(") and t.name != "fun":
                    m = _match(T, j)
                    out.update(x.name for x in T[j + 1:m if m is not None else n] if x.kind == "id")
                elif j < n and T[j].kind == "id":
                    out.add(T[j].name)
                    if j + 1 < n and T[j + 1].kind == "id":
                        out.add(T[j + 1].name)                  # `final Type name`
                    if j + 1 < n and _is_open(T[j + 1], "("):    # a function: its parameters
                        m = _match(T, j + 1)
                        out.update(x.name for x in T[j + 2:m if m is not None else n] if x.kind == "id")
            elif t.kind == "op" and t.text == "->":
                k = i - 1
                while k >= 0 and (T[k].kind == "id" or (T[k].kind in ("open", "close") and T[k].text in "()")
                                  or (T[k].kind == "op" and T[k].text in (",", ":", "?", "<", ">", "."))):
                    if T[k].kind == "id":
                        out.add(T[k].name)
                    k -= 1
            elif t.kind == "id" and t.name == "for" and nxt is not None and _is_open(nxt, "("):
                k = i + 2
                while k < n and not (T[k].kind == "id" and T[k].name == "in") and not (T[k].kind == "op" and T[k].text == ":"):
                    if T[k].kind == "id":
                        out.add(T[k].name)
                    k += 1
                    if k - i > 12:
                        break
            elif (t.kind == "id" and t.name[:1].isupper() or (t.kind == "op" and t.text == ">")) and nxt is not None \
                    and nxt.kind == "id" and nxt.name not in ("in", "as", "is", "else", "if") and i + 2 <= n:
                after = T[i + 2] if i + 2 < n else None
                if after is None or after.kind in ("nl", "semi", "close") or (after.kind == "op" and after.text in ("=", ",", ":")):
                    out.add(nxt.name)                            # a typed local: `Configuration copy`
    return out


def _words(text: str) -> set[str]:
    """The lower-case words of a text; identifiers split at lower-to-upper changes, digits, `_` and `-`."""
    text = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", text)
    text = re.sub(r"(?<=[A-Za-z])(?=\d)|(?<=\d)(?=[A-Za-z])", " ", text)
    return {w.lower() for w in re.split(r"[^A-Za-z]+", text) if w}


# `withDependencies { }` bodies: a body adds nothing only when it is empty or when every statement has the form
#   [receiver "."] verb args      receiver: it | this | dependencies | a declared parameter;  verb: add | addLater | addAll
# with arguments made only of strings, numbers, names, property chains and a few known calls. Anything else removes
# or may remove dependencies, so it counts as a removal.
_WD_VERBS = frozenset({"add", "addLater", "addAll"})
_WD_CALLS = frozenset({"create", "project", "module", "platform", "enforcedPlatform", "provider", "of"})
_WD_ARG_OPS = frozenset({".", "?.", ",", ":", "+"})
_WD_RECEIVERS = frozenset({"it", "this", "dependencies"})
_WD_PARAM_OPS = frozenset({".", ",", ":", "<", ">", "?"})


def _wd_args_ok(T: list, lo: int, hi: int) -> bool:
    """True when T[lo:hi] holds only what a `withDependencies` argument may hold (see above)."""
    depth = 0
    prev = None
    last = None                                 # the token before this one, newlines skipped
    for k in range(lo, hi):
        t = T[k]
        if t.kind == "open" and t.text == "(" and last is not None and last.kind in ("str", "close"):
            return False                        # `it."clear"()`, `(it.clear)()`: a call the grammar cannot name
        if t.kind != "nl":
            last = t
        if t.kind == "nl":
            if depth == 0:
                return False
            prev = None
            continue
        if t.kind in ("block", "semi"):
            return False
        if t.kind == "op":
            if t.text not in _WD_ARG_OPS:
                return False
        elif t.kind == "open":
            if t.text not in "([":
                return False
            depth += 1
        elif t.kind == "close":
            depth -= 1
            if depth < 0:
                return False
        else:
            if prev is not None and prev.kind in ("id", "str", "num", "close"):
                return False                    # two values side by side: a command call or a cast
            if t.kind == "str":
                if t.inner and not _wd_args_ok(t.inner, 0, len(t.inner)):
                    return False
            elif t.kind == "id":
                nxt = next((T[x] for x in range(k + 1, hi) if T[x].kind != "nl"), None)
                if nxt is not None and _is_open(nxt, "(") and t.name not in _WD_CALLS:
                    return False
        prev = t
    return depth == 0


def _wd_statement_ok(T: list, params: frozenset) -> bool:
    n = len(T)
    if n == 0:
        return True
    i = 0
    if n >= 3 and T[0].kind == "id" and T[0].name in _WD_RECEIVERS | params and T[1].kind == "op" and T[1].text == ".":
        i = 2
    if i >= n or T[i].kind != "id" or T[i].name not in _WD_VERBS or i + 1 >= n:
        return False
    j = i + 1
    if _is_open(T[j], "("):
        m = _match(T, j)
        return m is not None and m == n - 1 and _wd_args_ok(T, j, n)
    if T[j].kind in ("str", "id", "num") or _is_open(T[j], "["):
        return _wd_args_ok(T, j, n)
    return False


def _only_adds(stmts: list) -> bool:
    """True when the body of a `withDependencies` is empty or every statement of it has the grammar form above."""
    params: frozenset = frozenset()
    for k, st in enumerate(stmts):
        T = list(st.toks)
        if st.blocks or any(t.kind == "block" for t in T):
            return False
        if k == 0:
            arrow = next((x for x, t in enumerate(T) if t.kind == "op" and t.text == "->"), None)
            if arrow is not None:
                head = T[:arrow]
                if not head or not all(t.kind == "id" or (t.kind == "op" and t.text in _WD_PARAM_OPS)
                                       or (t.kind in ("open", "close") and t.text in "()") for t in head):
                    return False
                params = frozenset(t.name for t in head if t.kind == "id")
                T = T[arrow + 1:]
                while T and T[0].kind == "nl":
                    T = T[1:]
        if not _wd_statement_ok(T, params):
            return False
    return True


# -- file filters on the packaged app ------------------------------------------------------------------------------------------------
# A filter is harmless only when its patterns are literals that match none of the security jars (or, for a shadow jar, the
# security classes) that the packaged app holds. Everything else that can drop files counts as a removal.
_PKG_PACKS = re.compile(r"\b(?:runtimeClasspath|compileClasspath|configurations|zipTree)\b")
_PKG_DIRS = ("boot-inf/lib/", "web-inf/lib/", "web-inf/lib-provided/", "lib/", "")
_PKG_JARS = ("spring-boot-starter-security", "spring-security-core", "spring-security-config", "spring-security-web",
             "spring-boot-autoconfigure", "spring-boot-security")
_PKG_CLASSES = ("org/springframework/security/web/filterchainproxy.class",
                "org/springframework/boot/autoconfigure/security/servlet/securityautoconfiguration.class")
_PKG_VERSIONS = ("-5.8.0", "-6.2.0", "-6.5.1", "-7.0.0", "-10.1.0", "")
_PKG_LISTERS = frozenset({"listOf", "setOf", "mutableListOf", "mutableSetOf", "arrayListOf", "arrayOf", "hashSetOf", "linkedSetOf"})


@lru_cache(maxsize=None)
def _pkg_subjects(classes: bool) -> tuple[str, ...]:
    """Lower-case paths of the security jars (and classes) in a packaged app, with every parent directory."""
    files: list[str] = []
    for d in _PKG_DIRS:
        for n in _PKG_JARS:
            files += [f"{d}{n}{v}.jar" for v in _PKG_VERSIONS]
    if classes:
        files += list(_PKG_CLASSES)
    out: dict[str, None] = {}
    for f in files:
        parts = f.split("/")
        for k in range(1, len(parts)):
            out["/".join(parts[:k])] = None
        out[f] = None
    return tuple(out)


@lru_cache(maxsize=None)
def _seg_regex(p: str):
    return re.compile("".join("[^/]*" if c == "*" else "[^/]" if c == "?" else re.escape(c) for c in p), re.S)


def _ant_match(ps: list, ss: list) -> bool:
    memo: dict = {}

    def go(i: int, j: int) -> bool:
        key = (i, j)
        if key in memo:
            return memo[key]
        if i == len(ps):
            r = j == len(ss)
        elif ps[i] == "**":
            r = any(go(i + 1, k) for k in range(j, len(ss) + 1))
        elif j == len(ss):
            r = False
        else:
            r = _seg_regex(ps[i]).fullmatch(ss[j]) is not None and go(i + 1, j + 1)
        memo[key] = r
        return r

    return go(0, 0)


def _names_a_version(text: str) -> bool:
    """A literal with a digit that names Spring Security or Boot's jars: a version that is not in the table."""
    return any(c.isdigit() for c in text) and any(w in text for w in ("security", "autoconfigure", "spring-boot"))


def _broad(p: str) -> bool:
    """A pattern for every jar, or for a whole `lib` directory."""
    parts = [x for x in p.split("/") if x]
    if parts and parts[-1] == "*.jar":
        return True
    while parts and parts[-1] in ("*", "**"):
        parts.pop()
    return bool(parts) and parts[-1] == "lib"


_PKG_VERSION = re.compile(r"-\d[\w.\-*?]*(?=\.jar$)")


@lru_cache(maxsize=4096)
def _pattern_hits(pattern: str, classes: bool) -> bool:
    """True when the Ant pattern matches one of the security jars (or classes) of a packaged app. `*` and `?` stay in one
    segment, `**` crosses segments, a trailing `/` means `/**`, a pattern without `/` meets file and directory names alone,
    and a leading `/` or `./` is dropped. So do a pattern that names a version of those jars and one for all of `lib`.
    A version in a `.jar` name is also tried as one of the table."""
    p = pattern.strip().lower().replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    p = re.sub(r"/+", "/", p).lstrip("/")
    if not p:
        return False
    if p.endswith("/"):
        p += "**"
    if _names_a_version(p) or _broad(p):
        return True
    subjects = _pkg_subjects(classes)
    for v in dict.fromkeys((p, _PKG_VERSION.sub("-6.2.0", p))):
        if "/" not in v:
            rx = _seg_regex(v)
            if any(rx.fullmatch(x.rsplit("/", 1)[-1]) for x in subjects):
                return True
        else:
            parts = v.split("/")
            if any(_ant_match(parts, x.split("/")) for x in subjects):
                return True
    return False


def _lit(t: Token) -> str:
    v = t.value
    return v if t.form in ("slashy", "dollar-slashy") else v.replace("\\\\", "\\")


def _closure_hits(stmts: list, classes: bool, only: str | None = None) -> bool:
    """A file-filter closure: True (it may drop a security jar) unless its whole body compares `name`, `file.name` or `path`
    (also through `it.` or the closure's parameter) with one literal, and the comparison matches none of the paths.
    With `only`, the answer is whether the comparison matches that one name."""
    unread = only is None                   # what a closure that cannot be read answers
    body = [s for s in stmts if s.toks]
    if len(body) != 1 or body[0].blocks or body[0].controlled:
        return unread
    T = list(body[0].toks)
    if any(t.kind in ("block", "semi") for t in T):
        return unread
    param = None
    arrow = next((k for k, t in enumerate(T) if t.kind == "op" and t.text == "->"), None)
    if arrow is not None:
        if arrow != 1 or T[0].kind != "id":
            return unread
        param = T[0].name
        T = T[2:]
        while T and T[0].kind == "nl":
            T = T[1:]
    chain: list[str] = []
    k = 0
    while k < len(T) and T[k].kind == "id":
        chain.append(T[k].name)
        if k + 2 <= len(T) - 1 and T[k + 1].kind == "op" and T[k + 1].text == "." and T[k + 2].kind == "id":
            k += 2
            continue
        k += 1
        break
    rest = T[k:]
    if not chain:
        return unread
    mode = None
    lit = None
    if len(rest) == 2 and rest[0].kind == "op" and rest[0].text in ("==", "=~") and rest[1].kind == "str" and not rest[1].interp:
        mode, lit = ("eq" if rest[0].text == "==" else "find"), _lit(rest[1])
        subject = chain
    elif chain[-1] in ("endsWith", "startsWith", "contains", "matches") and len(chain) >= 2:
        subject = chain[:-1]
        if len(rest) == 3 and _is_open(rest[0], "(") and rest[1].kind == "str" and not rest[1].interp and rest[2].kind == "close":
            mode, lit = chain[-1], _lit(rest[1])
        elif len(rest) == 1 and rest[0].kind == "str" and not rest[0].interp:
            mode, lit = chain[-1], _lit(rest[0])
    if mode is None or lit is None:
        return unread
    if subject and subject[0] in ("it", param):
        subject = subject[1:]
    if subject in (["name"], ["file", "name"]):
        whole = False
    elif subject == ["path"]:
        whole = True
    else:
        return unread
    lit = lit.lower()
    if only is None and _names_a_version(lit):
        return True
    for s in _pkg_subjects(classes) if only is None else (only,):
        s = s if whole else s.rsplit("/", 1)[-1]
        if mode == "eq" and s == lit or mode == "endsWith" and s.endswith(lit) or mode == "startsWith" and s.startswith(lit) \
                or mode == "contains" and lit in s:
            return True
        if mode in ("matches", "find"):
            try:
                if (re.fullmatch if mode == "matches" else re.search)(lit, s, re.I):
                    return True
            except re.error:
                return unread
    return False


def _pkg_item_hits(st, a: int, b: int, classes: bool) -> bool:
    """One argument of a packaging file filter: a literal pattern, a list of them, or a closure."""
    T = st.toks
    tok = _plain_str(T, a, b)
    if tok is not None:
        return _pattern_hits(_lit(tok), classes)
    if b - a == 1 and T[a].kind == "block":
        return _closure_hits(st.blocks[T[a].index].stmts, classes)
    if _is_open(T[a], "[") and _match(T, a) == b - 1:
        return any(_pkg_item_hits(st, x, y, classes) for x, y in _split_commas(T, a + 1, b - 1))
    if b - a >= 3 and T[a].kind == "id" and T[a].name in _PKG_LISTERS and _is_open(T[a + 1], "(") and _match(T, a + 1) == b - 1:
        return any(_pkg_item_hits(st, x, y, classes) for x, y in _split_commas(T, a + 2, b - 1))
    return True


def _pkg_args_hit(st, lo: int, hi: int, classes: bool) -> bool:
    """The own arguments T[lo:hi] of `exclude`, `setExcludes` and the like on a packaging task."""
    T = st.toks
    if any(t.kind == "block" for t in T[hi:]) or (lo >= hi and lo < len(T) and T[lo].kind == "block"):
        if lo >= hi and lo == len(T) - 1 and T[lo].kind == "block":
            return _closure_hits(st.blocks[T[lo].index].stmts, classes)
        return True
    return any(_pkg_item_hits(st, a, b, classes) for a, b in _split_commas(T, lo, hi))


# -- the statements of a packaging block ------------------------------------------------------------------------------------------
# A statement of a task that packages the app is harmless only when it is on the list in `_Analyzer._pkg_ok`. Everything else
# is an uncertain wildcard exclusion with a note: what it does to the packaged jars is not known.
_PKG_STRONG_TASKS = frozenset({"bootJar", "bootWar", "shadowJar", "war"})
_PKG_STRONG_TYPES = frozenset({"BootJar", "BootWar", "ShadowJar", "War"})
_PKG_ARCHIVE_TYPE = re.compile(r"(?:\w*(?:Jar|War|Zip|ArchiveTask)|AbstractCopyTask|Copy)")
_PKG_LOOKUPS = frozenset({"named", "getByName", "findByName", "getByPath", "findByPath", "getting", "registering", "creating",
                          "existing", "register", "create", "maybeCreate", "replace", "withType", "getAt"})
_PKG_ALL_TASKS = frozenset({"all", "configureEach", "matching", "each", "forEach", "whenTaskAdded", "whenObjectAdded", "findAll"})
_PKG_PASS = frozenset({"configure", "configureEach", "with", "apply", "run", "also", "let", "all", "each", "forEach", "matching",
                       "findAll", "named", "withType", "get", "getOrNull", "first", "single"})
_PKG_PICKS = frozenset({"matching", "findAll", "find", "filter"})            # their block chooses tasks, it configures none
_PKG_NOT_TASKS = frozenset({"configurations", "publishing", "publications", "sourceSets", "dependencies", "artifacts",
                            "components", "plugins", "pluginManager", "repositories", "distributions"})
_PKG_RECEIVERS = frozenset({"it", "this", "delegate", "task", "project", "rootSpec", "mainSpec"})
_PKG_PROPS = frozenset({"archiveFileName", "archiveBaseName", "archiveVersion", "archiveClassifier", "archiveExtension",
                        "archiveAppendix", "destinationDirectory", "baseName", "classifier", "version", "enabled", "mainClass",
                        "mainClassName", "duplicatesStrategy", "zip64", "preserveFileTimestamps", "reproducibleFileOrder",
                        "group", "description", "loaderImplementation"})
_PKG_CALLS = frozenset({"dependsOn", "mustRunAfter", "finalizedBy", "rename", "requiresUnpack", "onlyIf", "outputs", "inputs"})
_PKG_IGNORED = frozenset({"mergeServiceFiles", "transform", "relocate", "append", "layered", "launchScript"})
# names that drop or replace content: not allowed inside a value of a harmless statement either
_PKG_DANGER = frozenset({"include", "includes", "setIncludes", "exclude", "excludes", "setExcludes", "getExcludes", "classpath",
                         "setClasspath", "getClasspath", "providedClasspath", "setProvidedClasspath", "setProperty", "eachFile",
                         "minimize", "dependencies", "configurations"})
_PKG_MUTATORS = frozenset({"add", "addAll", "clear", "remove", "removeAll", "removeIf", "retainAll", "from", "set", "setFrom",
                           "plus", "leftShift", "exclude", "include"})
_PKG_SOURCE_FILTERS = frozenset({"filter", "findAll", "filterNot", "reject", "grep", "find", "minus", "subtract", "exclude",
                                 "remove", "removeAll", "removeIf", "retainAll", "takeWhile", "dropWhile", "drop", "take",
                                 "matching", "split", "first", "single"})
_PKG_WORDS = frozenset({"new", "as", "instanceof", "in", "return", "to", "and", "or"})       # may stand beside a value
_PKG_LITERAL_SOURCE = frozenset({"file", "files", "projectDir", "rootDir", "project", "rootProject", "layout",
                                 "projectDirectory", "dir", "buildDirectory", "buildDir"})


@dataclass
class _PkgRef:
    """A statement's reference to a task that packages the app."""
    weak: bool                  # the plain `jar` or a custom `Jar`: it counts only when it packs dependencies
    classes: bool               # it merges classes (shadow-like)
    blocks: list                # "block" tokens that configure the task
    rest: int | None            # index of the first member used on the task (`bootJar.include`), else None
    name: str | None            # the bare name it starts with, when it starts with one
    alias: str | None = None    # the variable the statement declares
    params: frozenset = frozenset()     # the variable of a `for` loop over packaging tasks


@dataclass
class _PkgEnv:
    classes: bool
    params: frozenset = frozenset()
    child: bool | None = None   # None: the task itself; else a child spec, True when its sources are literal paths
    manifest: bool = False


@dataclass
class _Seg:
    name: str
    at: int
    types: list                 # names in `<...>` and in the arguments
    strings: list               # literal strings in the arguments
    blocks: list                # indices of the blocks in the arguments and behind the segment


def _is_op(t: Token, *texts: str) -> bool:
    return t.kind == "op" and t.text in texts


def _pkg_segment(T: list, i: int, command: bool) -> tuple[_Seg | None, int]:
    """One `name<types>(args)[index] {block}` of a chain that starts at T[i], and the index behind it. With `command`, a
    looked-up name may take its arguments without brackets (`tasks.named 'bootJar', { }`)."""
    n = len(T)
    if i >= n or T[i].kind not in ("id", "str"):
        return None, i
    seg = _Seg(T[i].name if T[i].kind == "id" else T[i].value, i, [], [], [])
    j = i + 1

    def take(a: int, b: int) -> None:
        for k in range(a, b):
            if T[k].kind == "id":
                seg.types.append(T[k].name)
            elif T[k].kind == "str" and not T[k].interp:
                seg.strings.append(T[k].value)
            elif T[k].kind == "block":
                seg.blocks.append(k)

    if j < n and _is_op(T[j], "<"):
        depth, k = 0, j
        while k < n and (T[k].kind == "id" or (T[k].kind == "op" and (set(T[k].text) <= {"<", ">"} or T[k].text in (".", ",", "?", "*")))):
            if T[k].kind == "op":
                depth += T[k].text.count("<") - T[k].text.count(">")
            k += 1
            if depth <= 0:
                break
        if depth <= 0:
            take(j, k)
            j = k
    if command and seg.name in _PKG_LOOKUPS and j < n and T[j].kind in ("str", "id"):
        end = n - 1 if T[n - 1].kind == "block" else n
        take(j, end)
        j = end
    while j < n:
        t = T[j]
        if t.kind == "open" and t.text in "([":
            m = _match(T, j)
            if m is None:
                break
            take(j + 1, m)
            j = m + 1
        elif t.kind == "block":
            seg.blocks.append(j)
            j += 1
        elif _is_op(t, "!", "!!", "?"):
            j += 1
        else:
            break
    return seg, j


def _pkg_by_name(name: str, aliases: dict) -> tuple[bool, bool] | None:
    """(weak, merges classes) for a task name (or an alias of a packaging task), else None."""
    name = name.rsplit(":", 1)[-1]
    if name in _PKG_STRONG_TASKS:
        return False, name == "shadowJar"
    if name == "jar":
        return True, True
    return aliases.get(name)


def _pkg_by_types(types: list, collection: bool) -> tuple[bool, bool] | None | str:
    """(weak, merges classes) for the task types named; "other" when only types of another kind are; None for no type."""
    typed = [t for t in types if t[:1].isupper()]
    if not typed:
        return None
    for t in typed:
        if t in _PKG_STRONG_TYPES:
            return False, t == "ShadowJar"
    for t in typed:
        if collection and _PKG_ARCHIVE_TYPE.fullmatch(t):
            return False, t not in ("BootWar", "War")
        if t == "Jar":
            return True, True
    return "other"


def _pkg_ref(T: list, in_tasks: bool, aliases: dict) -> _PkgRef | None:
    """The reference to a packaging task at the start of the statement T, or None."""
    n = len(T)
    if n > 2 and T[0].kind == "id" and T[0].name == "for" and _is_open(T[1], "("):
        m = _match(T, 1)
        if m is not None and m + 1 < n:          # `for (t in [bootJar, war]) { }`
            inner = [t.name if t.kind == "id" else t.value for t in T[2:m] if t.kind in ("id", "str")]
            refs = [r for r in (_pkg_by_name(x, aliases) for x in inner) if r is not None]
            if refs:
                block = T[m + 1].kind == "block"
                stop = next((k for k, t in enumerate(T[2:m], 2) if _is_op(t, ":") or (t.kind == "id" and t.name == "in")), 2)
                return _PkgRef(all(r[0] for r in refs), any(r[1] for r in refs), [m + 1] if block else [],
                               None if block else m + 1, None, None,
                               frozenset(t.name for t in T[2:stop] if t.kind == "id"))
    i = _control_prefix_end(T)
    alias = None
    if i + 2 < n and T[i].kind == "id" and (T[i].name in _DECL_KEYWORDS or (T[i].name[:1].isupper() and T[i + 1].kind == "id")):
        eq = next((k for k in range(i + 1, n) if _is_op(T[k], "=") or (T[k].kind == "id" and T[k].name == "by")), None)
        if eq is None or T[i + 1].kind != "id":
            return None
        alias, i = T[i + 1].name, eq + 1
    if i >= n:
        return None
    blocks_from = lambda a: [k for k in range(a, n) if T[k].kind == "block"]
    found: tuple[bool, bool] | None = None
    blocks: list = []
    name = None
    head = T[i].name if T[i].kind == "id" else None
    if head == "task" and i + 1 < n and T[i + 1].kind != "op":
        types = [T[k + 2].name for k in range(i + 1, n - 2) if T[k].kind == "id" and T[k].name == "type" and _is_op(T[k + 1], ":", "=")
                 and T[k + 2].kind == "id"]
        k = next((k for k in range(i + 1, n - 2) if T[k].kind == "id" and T[k].name == "type" and _is_op(T[k + 1], ":", "=")), None)
        if k is not None:                       # `type: org...bundling.Jar`
            names, _ = _chain(T, k + 2)
            types = names[-1:]
        got = _pkg_by_types(types, False)
        if got is None:
            got = next((r for r in (_pkg_by_name(T[k].name if T[k].kind == "id" else T[k].value, aliases)
                                    for k in (i + 1, i + 2) if k < n and T[k].kind in ("id", "str")) if r is not None), None)
        if got is None or got == "other":
            return None
        return _PkgRef(got[0], got[1], blocks_from(i + 1), None, None, alias)
    wrapped = _is_open(T[i], "[") or _is_open(T[i], "(")
    if not wrapped and head in _PKG_LISTERS | {"configure"}:
        wrapped = i + 1 < n and _is_open(T[i + 1], "(")
    if not wrapped and head in ("project", "tasks") and i + 3 < n and T[i + 2].kind == "id" and T[i + 2].name == "configure" \
            and _is_open(T[i + 3], "("):
        i += 2
        wrapped, head = True, "configure"
    if wrapped:                                 # `[bootJar, bootWar].each`, `configure(tasks.withType(Jar))`, `(x as BootJar).y`
        o = i if T[i].kind == "open" else i + 1
        m = _match(T, o)
        if m is None:
            return None
        inner = [t for t in T[o + 1:m] if t.kind in ("id", "str")]
        refs = [r for r in (_pkg_by_name(t.name if t.kind == "id" else t.value, aliases) for t in inner) if r is not None]
        typed = _pkg_by_types([t.name for t in inner if t.kind == "id"], True)
        if typed is not None and typed != "other":
            refs.append(typed)
        if not refs:
            return None
        found = (all(r[0] for r in refs), any(r[1] for r in refs))
        blocks = [k for k in range(o + 1, m) if T[k].kind == "block" and head == "configure" and m + 1 == n]
        i = m + 1
        while i < n and T[i].kind == "block":
            blocks.append(i)
            i += 1
        if i < n and _is_op(T[i], ".", "?."):
            i += 1
    command = True
    first = True
    while i < n:
        seg, j = _pkg_segment(T, i, command)
        if seg is None:
            break
        if found is None:
            if first and seg.name in _PKG_NOT_TASKS:
                return None
            if seg.name in ("project", "rootProject", "this", "delegate", "it", "tasks"):
                if seg.name == "tasks":
                    in_tasks = True
                    if seg.strings:
                        found = _pkg_by_name(seg.strings[0], aliases)
                        if found is None:
                            return None
            elif seg.name in _PKG_LOOKUPS:
                typed = _pkg_by_types(seg.types, seg.name == "withType")
                if typed == "other":
                    return None
                named = next((r for r in (_pkg_by_name(s, aliases) for s in seg.strings) if r is not None), None)
                found = typed if typed is not None else named
                if found is None:
                    return None
            elif in_tasks and seg.name in _PKG_ALL_TASKS:
                found = (False, True)
            else:
                found = _pkg_by_name(seg.name, aliases)
                if found is None:
                    return None
                if first:
                    name = seg.name
            if found is not None and seg.name not in _PKG_PICKS:
                blocks += seg.blocks
        elif seg.name in _PKG_PASS:
            if seg.name == "withType":
                typed = _pkg_by_types(seg.types, True)
                if typed == "other":
                    return None
            if seg.name not in _PKG_PICKS:
                blocks += seg.blocks
        else:
            return _PkgRef(found[0], found[1], blocks, seg.at, name, alias)
        first = False
        i = j
        if i < n and _is_op(T[i], ".", "?.", "*."):
            i += 1
        elif i < n and T[i].kind == "id" and T[i].name == "as":
            i = _chain(T, i + 1)[1]
            while i < n and T[i].kind == "close":
                i += 1
            if i < n and _is_op(T[i], ".", "?."):
                i += 1
        else:
            break
    if found is None:
        return None
    return _PkgRef(found[0], found[1], blocks, None, name, alias)


def _pkg_safe(st, lo: int, hi: int, blocks: bool = True) -> bool:
    """True when T[lo:hi], a value or the arguments of a harmless statement, neither drops content nor hides a command
    chain (`from x exclude y`). With `blocks`, the closures in it are read too."""
    T = st.toks
    prev = None
    for k in range(lo, hi):
        t = T[k]
        if t.kind == "block":
            if blocks:
                for s in _walk_stmts(st.blocks[t.index].stmts):
                    a = 1 if len(s.toks) > 1 and s.toks[0].kind == "id" and s.toks[0].name in _DECL_KEYWORDS else 0
                    if not _pkg_safe(s, a, len(s.toks), False):
                        return False
        elif t.kind == "str" and t.inner:
            if not _pkg_safe(Stmt(t.inner, st.blocks), 0, len(t.inner), False):
                return False
        elif t.kind in ("id", "str", "num"):
            if prev is not None and (prev.kind in ("str", "num", "close") or (prev.kind == "id" and prev.name not in _PKG_WORDS)) \
                    and not (t.kind == "id" and t.name in _PKG_WORDS):
                return False
            if t.kind == "id":
                nxt = T[k + 1] if k + 1 < len(T) else None
                if t.name in _PKG_DANGER and nxt is not None:
                    if nxt.kind in ("block", "str", "id", "num") or _is_open(nxt, "(") or _is_op(nxt, *_ASSIGN, "<<"):
                        return False
                    if _is_op(nxt, ".", "?.") and k + 2 < len(T) and T[k + 2].kind == "id" and T[k + 2].name in _PKG_MUTATORS:
                        return False
                if t.name in _PKG_MUTATORS - {"add", "addAll", "from", "set", "plus"} and nxt is not None \
                        and (nxt.kind == "block" or _is_open(nxt, "(")):
                    return False
        prev = t
    return True


def _pkg_literals(T: list, lo: int, hi: int, names: frozenset = frozenset()) -> bool:
    """True when T[lo:hi] holds only literal strings, numbers, brackets, `,`, `+` and the given names (with `.`)."""
    for t in T[lo:hi]:
        if t.kind == "str":
            if t.interp and not names:
                return False
        elif t.kind == "id":
            if t.name not in names:
                return False
        elif t.kind == "op":
            if t.text not in ((",", "+", ".") if names else (",", "+")):
                return False
        elif t.kind not in ("num", "open", "close"):
            return False
    return True


def _pkg_sources(T: list, i: int) -> tuple[int, int]:
    """The range of the arguments of `from`/`into` at T[i], without a trailing closure."""
    n = len(T)
    j = i + 1
    if j < n and _is_open(T[j], "("):
        m = _match(T, j)
        return (j + 1, m) if m is not None else (j + 1, n)
    k = j
    while k < n and T[k].kind != "block":
        k += 1
    return j, k


def _pkg_literal_froms(stmts: list) -> bool:
    """True when every `from` in the statements (nested ones too) takes literal paths."""
    for s in _walk_stmts(stmts):
        for i, t in enumerate(s.toks):
            if t.kind == "id" and t.name == "from":
                a, b = _pkg_sources(s.toks, i)
                if a >= b or not _pkg_literals(s.toks, a, b, _PKG_LITERAL_SOURCE):
                    return False
    return True


def _pkg_keeps_jars(stmts: list) -> bool:
    """True when a `filter`/`findAll` closure over the sources surely keeps every security jar."""
    body = [s for s in stmts if s.toks]
    if len(body) != 1 or body[0].blocks:
        return False
    T = body[0].toks
    names = [t.name for t in T if t.kind == "id"]
    if names[-1:] in (["exists"], ["isFile"]) and names[:-1] in ([], ["it"]):
        return all(t.kind == "id" or t.kind in ("open", "close") or _is_op(t, ".") for t in T)
    jars = [s.rsplit("/", 1)[-1] for s in _pkg_subjects(False) if s.endswith(".jar")]
    return all(_closure_hits(stmts, False, j) for j in jars)


def _pkg_source_filtered(st, lo: int, hi: int) -> bool:
    """True when the sources of a `from` (T[lo:hi] and their closures) may be filtered before they are packed."""
    work = [(st, lo, hi)]
    while work:
        s, a, b = work.pop()
        T = s.toks
        for k in range(a, b):
            t = T[k]
            if t.kind == "block":
                work += [(x, 0, len(x.toks)) for x in s.blocks[t.index].stmts]
                continue
            nxt = T[k + 1] if k + 1 < len(T) else None
            if _is_op(t, "-", "-="):
                return True
            if t.kind == "id" and t.name in _PKG_SOURCE_FILTERS and nxt is not None and (nxt.kind == "block" or _is_open(nxt, "(")):
                block = nxt if nxt.kind == "block" else None
                if block is None and k + 3 < len(T) and T[k + 2].kind == "block" and T[k + 3].kind == "close":
                    block = T[k + 2]
                if t.name in ("filter", "findAll") and block is not None and _pkg_keeps_jars(s.blocks[block.index].stmts):
                    continue
                return True
    return False


# -- the net under the packaging reader ----------------------------------------------------------------------------------
# The reader above knows the usual ways to configure a task that packages the app. A build can name such a task in any
# other way (an alias, a loop, a closure or a helper passed by variable), and then nothing is recorded. So every mention of
# a packaging task has to be in one of the forms below; any other one leaves the packaged jars unknown.
_NET_STRONG = frozenset({"bootJar", "bootWar", "shadowJar", "war", "BootJar", "BootWar", "ShadowJar", "War",
                         "AbstractArchiveTask", "AbstractCopyTask"})
_NET_NAMES = _NET_STRONG | {"jar", "Jar"}
_NET_SAFE_MEMBERS = _PKG_PROPS | {"archiveFile", "archivePath", "archiveName", "destinationDir", "outputs", "temporaryDir",
                                  "name", "path", "didWork", "manifest", "dependsOn", "mustRunAfter", "shouldRunAfter",
                                  "finalizedBy"}
_NET_REF_VERBS = frozenset({"shadow", "sign", "dependsOn", "mustRunAfter", "shouldRunAfter", "finalizedBy", "setDependsOn", "artifact",
                            "archives", "add", "from", "files", "file"})
_NET_ORDER_KEYS = frozenset({"dependsOn", "mustRunAfter", "shouldRunAfter", "finalizedBy"})
_NET_EACH = frozenset({"all", "configureEach", "each", "forEach", "whenTaskAdded", "whenObjectAdded", "withType"})
_NET_NEW = frozenset({"register", "create", "registering", "creating"})
_NET_LOOKUPS = _NET_NEW | {"named", "getByName", "findByName", "getByPath", "findByPath", "getAt", "withType"}
# a string 'jar' or 'war' beside one of these is a plugin id or a file type, not a task
_NET_VALUE_KEYS = frozenset({"plugin", "ext", "type", "extension", "classifier", "packaging", "artifactType",
                             "archiveExtension", "module"})
_NET_VALUE_CALLS = frozenset({"id", "apply", "withId", "withPlugin", "hasPlugin", "endsWith", "packaging", "println",
                              "print", "lifecycle", "info"})
# what may be said in the block of a plain or custom `Jar`
_NET_JAR_VERBS = _PKG_PROPS | _PKG_CALLS | _PKG_IGNORED | frozenset({
    "from", "into", "with", "manifest", "attributes", "metaInf", "exclude", "excludes", "setExcludes", "include", "includes",
    "setIncludes", "filesMatching", "filesNotMatching", "eachFile", "expand", "filter", "doFirst", "doLast",
    "shouldRunAfter", "println", "print", "logger", "setEnabled", "entryCompression", "includeEmptyDirs", "dirMode",
    "fileMode", "destinationDir", "archiveName", "configurations", "sourceSets"})
# what the sources of `from` and `with` in such a block may be made of
_NET_SOURCES = frozenset({
    "configurations", "runtimeClasspath", "compileClasspath", "runtime", "sourceSets", "main", "test", "output", "allSource",
    "allJava", "resources", "java", "kotlin", "srcDirs", "srcDir", "classesDirs", "resourcesDir", "get", "getByName",
    "named", "collect", "map", "flatMap", "findAll", "filter", "it", "this", "isDirectory", "isFile", "exists", "name",
    "extension", "path", "endsWith", "zipTree", "file", "files", "fileTree", "projectDir", "rootDir", "project",
    "rootProject", "layout", "projectDirectory", "buildDirectory", "buildDir", "dir", "asFile", "asFileTree", "singleFile",
    "javadoc", "destinationDir", "classes", "tasks", "if", "else", "return", "as", "File", "include", "includes",
    "exclude", "excludes", "into", "from", "matching", "resolve", "to", "in"})
_NET_TASK_SOURCE = re.compile(r"(?:compile|process|generate|dokka)\w*")


def _net_text(t: Token) -> str:
    return t.name if t.kind == "id" else t.value if t.kind == "str" else ""


# -- names the build declares --------------------------------------------------------------------------------------------
_MAKERS = frozenset({"task", "register", "create", "registering", "creating", "maybeCreate", "replace"})
_KINDS = ("strong", "weak", "zip")           # strongest first


@dataclass
class BuildNames:
    """Names a build declares: its own packaging tasks (and the variables that hold them), by kind."""
    tasks: dict = field(default_factory=dict)       # name -> "strong" / "weak" (a plain Jar) / "zip"
    methods: set = field(default_factory=set)       # functions the build declares
    closures: set = field(default_factory=set)      # variables and `ext` properties that hold a closure

    def add(self, name: str, kind: str) -> None:
        if name in _NET_NAMES or name in ("", "it", "this", "project", "tasks"):
            return
        old = self.tasks.get(name)
        if old is None or _KINDS.index(kind) < _KINDS.index(old):
            self.tasks[name] = kind

    def merge(self, other: "BuildNames") -> None:
        for name, kind in other.tasks.items():
            self.add(name, kind)
        self.methods |= other.methods
        self.closures |= other.closures

    def named(self, *kinds: str) -> frozenset:
        return frozenset(n for n, k in self.tasks.items() if k in kinds)


def _made_task(T: list, j: int) -> tuple[str, list]:
    """(literal task name or "", the type names) of the task made by `task` / `register` / `create` at T[j]."""
    n = len(T)
    seg, _ = _pkg_segment(T, j, True)
    types, strings = list(seg.types), list(seg.strings)
    if T[j].name == "task":
        types, strings = seg.types[:], seg.strings[:]
        if j + 1 < n and T[j + 1].kind in ("id", "str"):
            other = _pkg_segment(T, j + 1, False)[0]
            types += other.types
            strings = [_net_text(T[j + 1])] + other.strings
        for k in range(j + 1, n - 2):
            if _net_text(T[k]) == "type" and _is_op(T[k + 1], ":", "="):
                types += _chain(T, k + 2)[0][-1:]
    return (strings[0] if strings else ""), types


def _note_names(T: list, out: BuildNames) -> None:
    for j, t in enumerate(T):
        if t.kind != "id" or t.name not in _MAKERS:
            continue
        name, types = _made_task(T, j)
        if _PKG_STRONG_TYPES.intersection(types):
            kind = "strong"
        elif "Jar" in types:
            kind = "weak"
        elif "Zip" in types or "Tar" in types:
            kind = "zip"
        else:
            continue
        out.add(name, kind)
        eq = next((k for k in range(j) if _is_op(T[k], "=") or _net_text(T[k]) == "by"), None)
        if eq:                                  # `val fat by tasks.registering(X::class)`, `def f = tasks.register(...)`
            v = 1 if T[0].kind == "id" and T[0].name in _DECL_KEYWORDS else eq - 1
            if T[v].kind == "id":
                out.add(T[v].name, kind)


_NOT_A_TYPE = frozenset({"task", "if", "for", "while", "switch", "catch", "new", "return"})
_CLOSURE_MAKERS = frozenset({"Action", "closureOf", "delegateClosureOf", "KotlinClosure1", "KotlinClosure2", "extra"})


def _note_callables(T: list, in_ext: bool, out: BuildNames) -> None:
    n = len(T)
    words = [_net_text(t) for t in T]
    for k in range(n - 2):                      # `def slim(t) {`, `String slim(t) {`, `fun BootJar.slim() = ...`
        if T[k].kind != "id" or not _is_open(T[k + 1], "("):
            continue
        m = _match(T, k + 1)
        if m is None or m + 1 >= n:
            continue
        body = T[m + 1].kind == "block" or words[m + 1] == "throws"
        if "fun" in words[:k] and (body or _is_op(T[m + 1], "=", ":")):
            out.methods.add(T[k].name)
        elif body and k and (T[k - 1].kind == "id" and T[k - 1].name not in _NOT_A_TYPE or _is_op(T[k - 1], ">")
                             or T[k - 1].kind == "close"):
            out.methods.add(T[k].name)
    if words[:2] == ["ext", ""] and n > 3 and words[2] == "set" or words[:1] == ["set"] and in_ext:
        for k in range(n - 1):                  # `ext.set('slim', { })`
            if _is_open(T[k], "(") and T[k + 1].kind == "str" and any(t.kind == "block" for t in T[k:]):
                out.closures.add(T[k + 1].value)
                break
    eq = next((k for k, t in enumerate(T) if _is_op(t, "=") or (t.kind == "id" and t.name == "by")), None)
    if not eq or eq + 1 >= n:
        return
    holds = T[eq + 1].kind == "block" or (words[eq + 1] in _CLOSURE_MAKERS and any(t.kind == "block" for t in T[eq:])) \
        or any(t.kind == "op" and t.text == "&" for t in T[eq:])
    if not holds:
        return
    if T[0].kind == "id" and T[0].name in _DECL_KEYWORDS and n > 1 and T[1].kind == "id":
        out.closures.add(T[1].name)
    elif in_ext or {"ext", "extra"}.intersection(words[:eq]) or T[0].name[:1].isupper() if T[0].kind == "id" else False:
        k = eq - 1
        while k >= 0 and T[k].kind == "close":
            k -= 1
        if k >= 0 and T[k].kind in ("id", "str"):
            out.closures.add(_net_text(T[k]))


def build_names(text: str, kotlin: bool = False) -> BuildNames:
    """The names one build or applied script declares. Never raises on odd input; a too deep file declares none."""
    lexed = tokenize(_strip_bom(text), kotlin)
    return BuildNames() if lexed.deep else _names_of(build_tree(lexed.tokens))


def _names_of(tree: list) -> BuildNames:
    """The names declared in the statements. A statement too long to be read declares none."""
    out = BuildNames()
    work = [(s, False) for s in tree]
    while work:
        st, in_ext = work.pop()
        if not st.toks:
            continue
        if len(st.toks) <= _MAX_STMT:
            _note_names(st.toks, out)
            _note_callables(st.toks, in_ext, out)
        in_ext = in_ext or _net_text(st.toks[0]) in ("ext", "extra")
        work += [(s, in_ext) for t in st.toks if t.kind == "block" for s in st.blocks[t.index].stmts]
    return out


_COMPUTING = frozenset({"named", "getByName", "findByName", "getByPath", "findByPath", "getAt"})
_ARCHIVE_NAMES = frozenset({"archiveExtension", "extension", "archiveFileName", "archiveName"})
_GETTING = {"Jar": "jar", "BootJar": "bootJar", "War": "war", "BootWar": "bootWar", "ShadowJar": "shadowJar"}


class _Net:
    def __init__(self, declared: set, judged: set, catalogs: frozenset, custom: BuildNames) -> None:
        self.strong = _NET_STRONG | custom.named("strong")
        self.names = _NET_NAMES | custom.named("strong", "weak")
        self.zips = custom.named("zip")
        self.declared = declared
        self.judged = judged          # first-token positions of the statements the packaging reader judged
        self.catalogs = catalogs
        self.found: list[tuple[str, int]] = []      # (task name, position)

    def walk(self, stmts: list, plugins: bool = False) -> None:
        work = [(s, plugins, False) for s in reversed(stmts)]
        while work:
            st, inside, in_tasks = work.pop()
            if not st.toks:
                continue
            self.computed(st.toks, in_tasks)
            self.statement(st, inside)
            inside = inside or _bare(st.toks, "plugins")
            in_tasks = in_tasks or _net_text(st.toks[0]) == "tasks"
            inner = [Stmt(t.inner, st.blocks) for t in st.toks if t.kind == "str" and t.inner]
            inner += [s for t in st.toks if t.kind == "block" for s in st.blocks[t.index].stmts]
            work += [(s, inside, in_tasks) for s in reversed(inner)]

    def mentions(self, T: list, plugins: bool) -> list[int]:
        out = []
        for i, t in enumerate(T):
            if t.kind == "id":
                if t.name not in self.names or (plugins and t.name == "war"):
                    continue
            elif t.kind == "str" and not t.interp:
                if t.value.rsplit(":", 1)[-1] not in self.names or (t.value in ("jar", "war") and self.value_string(T, i)):
                    continue
                if t.value.rsplit(":", 1)[-1] not in _NET_NAMES and t.value.rfind(":") > 0 and not t.value.startswith(":"):
                    continue                                # `'com.example:agent'` is a dependency, not the task `agent`
            else:
                continue
            prev = T[i - 1] if i else None
            nxt = T[i + 1] if i + 1 < len(T) else None
            if nxt is not None and _is_op(nxt, ":") and (prev is None or _is_op(prev, ",") or _is_open(prev)):
                continue                                    # a map key
            if t.kind == "id":
                root = i
                while root >= 2 and _is_op(T[root - 1], ".", "?.") and T[root - 2].kind == "id":
                    root -= 2
                if root != i and T[root].name in self.catalogs | {"components"}:
                    continue                                # `libs.x.jar`, `components.war`
            if self.only_read(T, i) or (t.kind == "id" and self.declares(T, i)):
                continue
            out.append(i)
        return out

    @staticmethod
    def declares(T: list, i: int) -> bool:
        """`jar` or `war` as the name of a variable or parameter that does not hold a task."""
        if T[i].name not in ("jar", "war"):
            return False
        if any(_is_op(t, "->") for t in T[i + 1:]):
            return all(t.kind == "id" or _is_op(t, ",") or t.kind in ("open", "close") for t in T[:i])
        if T[0].kind != "id" or T[0].name not in _DECL_KEYWORDS | {"fun"}:
            return False
        if i and (_is_op(T[i - 1], ",") or _is_open(T[i - 1], "(")) and i + 1 < len(T) \
                and (_is_op(T[i + 1], ",") or T[i + 1].kind == "close"):
            return True
        eq = next((k for k, t in enumerate(T) if _is_op(t, "=")), len(T))
        return i < eq and not any(_net_text(t) == "by" for t in T) \
            and not any(_net_text(t) in _NET_NAMES | {"tasks"} for t in T[eq:])

    @staticmethod
    def value_string(T: list, i: int) -> bool:
        k = i - 1
        if k >= 0 and _is_open(T[k], "("):
            k -= 1
            if k >= 2 and T[k].kind == "id" and T[k].name == "set" and _is_op(T[k - 1], "."):
                k -= 2
                return T[k].kind == "id" and T[k].name in _NET_VALUE_KEYS
        elif k >= 0 and _is_op(T[k], ":", "=", "==", "!="):
            k -= 1
            return k >= 0 and _net_text(T[k]) in _NET_VALUE_KEYS
        return k >= 0 and T[k].kind == "id" and T[k].name in _NET_VALUE_CALLS

    @staticmethod
    def only_read(T: list, i: int) -> bool:
        """`bootJar.archiveFile`, `tasks.named('jar').get().enabled`: a property that changes no packaged jar."""
        n, j = len(T), i + 1
        while j < n and (T[j].kind == "close" or _is_op(T[j], "!!", "?")):
            j += 1
        while j + 1 < n and _is_op(T[j], ".", "?."):
            if T[j + 1].kind != "id":
                return False
            if T[j + 1].name != "get":
                return T[j + 1].name in _NET_SAFE_MEMBERS
            j += 2
            while j < n and T[j].kind in ("open", "close"):
                j += 1
        return False

    # -- the forms -------------------------------------------------------------
    def statement(self, st: Stmt, plugins: bool) -> None:
        T = st.toks
        if T[0].kind == "id" and T[0].name in ("import", "package"):
            return
        self.all_tasks(T)
        self.blocks = st.blocks
        self.zip_artifact(T)
        hits = self.mentions(T, plugins)
        if not hits:
            return
        arrow = next((k for k, t in enumerate(T) if _is_op(t, "->")), None)
        i = 0 if arrow is None else arrow + 1
        i += _control_prefix_end(T[i:])
        if i < len(T) and self.form(st, i, hits):
            return
        self.found.append((_net_text(T[hits[0]]).rsplit(":", 1)[-1], T[hits[0]].pos))

    def computed(self, T: list, in_tasks: bool) -> None:
        """A task looked up by a name that is not a literal, then configured or kept: it may be a packaging task."""
        n = len(T)
        if n > _MAX_STMT:
            return
        for i, t in enumerate(T):
            if t.kind != "id":
                continue
            end = None                          # the index behind a lookup with a computed name
            if t.name == "tasks" and i + 2 < n and _is_open(T[i + 1], "["):
                m = _match(T, i + 1)
                if m is not None and not (m == i + 3 and T[i + 2].kind == "str" and not T[i + 2].interp):
                    end = m + 1
            elif t.name == "tasks" and i + 2 < n and _is_op(T[i + 1], ".") and T[i + 2].kind == "str" and T[i + 2].interp:
                end = i + 3
            elif t.name in _COMPUTING and (in_tasks and (not i or not _is_op(T[i - 1], "."))
                                           or i >= 2 and _is_op(T[i - 1], ".", "?.") and _net_text(T[i - 2]) == "tasks"):
                end = self.computed_call(T, i)
            if end is not None and self.configured(T, i, end):
                self.found.append(("(computed name)", t.pos))

    @staticmethod
    def computed_call(T: list, i: int) -> int | None:
        """The index behind `named(x)` and the like at T[i] when the name is not a literal string, else None."""
        seg, end = _pkg_segment(T, i, False)
        a, n = i + 1, len(T)
        if a < n and _is_op(T[a], "<"):
            while a < n and not _is_open(T[a], "("):
                a += 1
        if a >= n or _pkg_by_types(seg.types, False) == "other":
            return None                          # `named(x, Test)`: a task of another kind
        if _is_open(T[a], "("):
            m = _match(T, a)
            if m is None or m == a + 1:
                return None
            first, stop, a = a + 1, m + 1, m
        elif T[a].kind in ("id", "str"):
            first, stop = a, end = a, end
        else:
            return None
        literal = T[first].kind == "str" and not T[first].interp \
            and (first + 1 >= n or T[first + 1].kind in ("close", "block") or _is_op(T[first + 1], ","))
        return None if literal else stop

    def configured(self, T: list, i: int, end: int) -> bool:
        n = len(T)
        if self.only_read(T, end - 1):
            return False
        rest = end
        while rest < n and (T[rest].kind == "close" or _is_op(T[rest], "!!", "?")):
            rest += 1
        member = rest < n and (_is_op(T[rest], ".", "?.") or _net_text(T[rest]) == "as")
        if _net_text(T[0]) in ("if", "while"):
            return member                       # a block behind the condition is not a configuration of the task
        used = member or (rest < n and T[rest].kind == "block")
        return used or not any(_net_text(t) in _NET_REF_VERBS for t in T[:i])

    def zip_artifact(self, T: list) -> None:
        """A `Zip` or `Tar` task that names its file `.jar` / `.war`, or unpacks a packaging task's file: another artifact."""
        if len(T) > _MAX_STMT or not any(_net_text(t) in self.zips | {"Zip", "Tar"} for t in T):
            return
        work = [(T, self.blocks)]
        while work:
            toks, blocks = work.pop()
            for k, t in enumerate(toks):
                if t.kind == "block":
                    work += [(s.toks, s.blocks) for s in blocks[t.index].stmts]
                elif t.kind == "id" and t.name in _ARCHIVE_NAMES:
                    if any(x.kind == "str" and x.value.lower().rsplit(".", 1)[-1] in ("jar", "war") for x in toks[k + 1:k + 6]):
                        self.found.append(("Zip", t.pos))
                elif t.kind == "id" and t.name == "zipTree" and k + 1 < len(toks):
                    m = _match(toks, k + 1) if _is_open(toks[k + 1], "(") else None
                    if any(_net_text(x) in self.names | _NET_STRONG for x in toks[k + 1:m or len(toks)]):
                        self.found.append(("Zip", t.pos))

    def all_tasks(self, T: list) -> None:
        """A closure held in a variable, or a loop, that reaches every task or every task of a type."""
        names = [t.name if t.kind == "id" else None for t in T]
        if "tasks" not in names:
            return
        first = names.index("tasks")
        for i in range(first + 1, len(T)):
            if names[i] not in _NET_EACH or not _is_op(T[i - 1], ".", "?."):
                continue
            a = i + 1
            if a < len(T) and _is_op(T[a], "<"):
                a = _pkg_segment(T, i, False)[1]
            if a >= len(T):
                continue
            if _is_open(T[a], "("):
                m = _match(T, a)
                args = names[a + 1:m] if m is not None else names[a + 1:]
            else:
                args = names[a:a + 1]
            if any(x and x[:1].islower() and x not in ("class", "java") for x in args):
                self.found.append(("tasks", T[first].pos))
        if names[0] == "for":
            for i, x in enumerate(names):
                if x == "tasks" and i and (_is_op(T[i - 1], ":") or names[i - 1] == "in") \
                        and i + 1 < len(T) and T[i + 1].kind == "close":
                    self.found.append(("tasks", T[i].pos))

    def form(self, st: Stmt, i: int, hits: list[int]) -> bool:
        T, n = st.toks, len(st.toks)
        lead = self.head(T, i)
        if lead is not None:
            end, strength, new = lead
            if strength and end == n:
                return all(h < end for h in hits)
            if strength and end == n - 1 and T[end].kind == "block":
                return all(h < end for h in hits) and self.block(st, T[end], strength)
            if strength and end < n and _is_op(T[end], ".", "?.") and not new:
                if strength == "weak" and not self.jar_statements([Stmt(T[end + 1:], st.blocks)]):
                    return False
                return T[i].pos in self.judged or strength == "weak"
        if self.own_name(T, i) or self.grouped(st, i, hits):
            return True
        if T[i].pos in self.judged:
            return True
        return all(self.argument(T, i, h) for h in hits)

    @staticmethod
    def own_name(T: list, i: int) -> bool:
        """`val bootJar: BootJar by tasks`: the variable has the task's name, so each use of it is a mention too."""
        words = [_net_text(t) for t in T[i:]]
        return len(words) > 3 and words[0] in ("val", "var") and words[1] in _NET_NAMES \
            and words[-2:] == ["by", "tasks"] and all(_is_op(t, ":", ".") for t in T[i + 2:-2] if t.kind == "op")

    def block(self, st: Stmt, tok: Token, strength: str) -> bool:
        stmts = st.blocks[tok.index].stmts
        if strength == "weak":
            return self.jar_statements(stmts)
        return all(not s.toks or s.toks[0].pos in self.judged for s in stmts)

    def head(self, T: list, i: int) -> tuple[int, str, bool] | None:
        """(index behind it, "strong" / "weak" / "", it makes a new task) for a task looked up or made at T[i]."""
        n, j, declares = len(T), i, False
        if T[j].kind == "id" and T[j].name in _DECL_KEYWORDS:
            if j + 3 >= n or not (_is_op(T[j + 2], "=") or _net_text(T[j + 2]) == "by"):
                return None
            j, declares = j + 3, True
        while j + 2 < n and T[j].kind == "id" and T[j].name in ("project", "tasks") and _is_op(T[j + 1], "."):
            j += 2
        if j >= n or T[j].kind != "id":
            return None
        name = T[j].name
        names: list = []
        if name == "getting":
            seg, end = _pkg_segment(T, j, False)
            var = _net_text(T[i + 1]) if declares else ""
            if not var or [_GETTING[x] for x in seg.types if x in _GETTING] != [var]:
                return None                             # only a variable with the task's own name
            names, new = seg.types, True
        elif name == "task" and not declares:
            seg, end = _pkg_segment(T, j, False)
            if j + 1 < n and T[j + 1].kind in ("id", "str"):
                _, end = _pkg_segment(T, j + 1, False)
            names = seg.types[:1]                       # `task<Jar>("x")`
            for k in range(j + 1, min(end, n) - 2):
                if _net_text(T[k]) == "type" and _is_op(T[k + 1], ":", "="):
                    names += _chain(T, k + 2)[0][-1:]
            new = True
        elif name == "tasks" and j + 1 < n and _is_open(T[j + 1], "["):
            m = _match(T, j + 1)
            if m != j + 3 or T[j + 2].kind != "str":
                return None
            names, end, new = [T[j + 2].value], m + 1, False
        elif name in _NET_LOOKUPS:
            seg, end = _pkg_segment(T, j, True)
            if any(x[:1].islower() and x not in ("class", "java", "type", "name") for x in seg.types):
                return None                             # a closure or an action held in a variable
            names, new = seg.types + seg.strings, name in _NET_NEW
        elif name in self.names:
            names, end, new = [name], j + 1, False
        else:
            return None
        if declares and not new:
            return None
        if end > j + 1 and T[end - 1].kind == "block":
            end -= 1
        while end + 1 < n and _is_op(T[end], ".") and _net_text(T[end + 1]) in ("configure", "configureEach", "get") \
                and end + 2 < n and (T[end + 2].kind == "block" or (_is_open(T[end + 2], "(") and end + 3 < n
                                                                    and T[end + 3].kind in ("close", "block"))):
            end += 2
            while end < n and T[end].kind in ("open", "close"):
                end += 1
        while end < n and _is_op(T[end], "!", "!!", "?"):
            end += 1
        names = [x.rsplit(":", 1)[-1] for x in names]
        strength = "strong" if self.strong.intersection(names) else "weak" \
            if ({"Jar"} | self.names - _NET_STRONG).intersection(names) else ""
        return end, strength, new

    def grouped(self, st: Stmt, i: int, hits: list[int]) -> bool:
        """`[bootJar, bootWar].each { }` and `configure(tasks.withType(Jar)) { }`."""
        T, n = st.toks, len(st.toks)
        if n < i + 3 or T[n - 1].kind != "block":
            return False
        if _is_open(T[i], "["):
            o = i
        elif _net_text(T[i]) == "configure" and _is_open(T[i + 1], "("):
            o = i + 1
        else:
            return False
        m = _match(T, o)
        if m is None or not all(o < h < m for h in hits):
            return False
        tail = [_net_text(t) for t in T[m + 1:n - 1] if t.kind not in ("open", "close")]
        if tail != ([] if o != i else ["", "each"]) and tail != ([] if o != i else ["", "forEach"]):
            return False
        if any(t.kind == "id" and t.name[:1].islower() and t.name not in self.names | _NET_LOOKUPS | {"tasks", "project"}
               for t in T[o + 1:m]):
            return False
        strong = any(_net_text(T[h]) in self.strong for h in hits)
        return self.block(st, T[n - 1], "strong" if strong else "weak")

    def argument(self, T: list, i: int, h: int) -> bool:
        """The mention at T[h] only hands the task on to ordering, copying or publishing."""
        n, k = len(T), h - 1
        while k >= i:                       # back over `(`, `tasks.named(`, `tasks[` and earlier references
            t = T[k]
            if t.kind == "id" and t.name in _NET_REF_VERBS:
                break
            if t.kind == "id" and k + 1 < n and _is_op(T[k + 1], ":"):
                if t.name in _NET_ORDER_KEYS:
                    break
            elif not (t.kind in ("open", "close", "str") or _is_op(t, ",", ".", ":") or
                      (t.kind == "id" and t.name in self.names | _NET_LOOKUPS | {"tasks", "project", "get"})):
                return False
            k -= 1
        if k < i:
            return False
        j = h + 1
        while j < n:
            t = T[j]
            if t.kind in ("close", "block") or _is_op(t, ",", ">") or _is_op(t, "::"):
                return True
            if _is_op(t, ".") and j + 1 < n and _net_text(T[j + 1]) in ("get", "class"):
                j += 2
                while j < n and t.kind == "op" and T[j].kind == "open" and j + 1 < n and T[j + 1].kind == "close":
                    j += 2
                continue
            return False
        return True

    # -- plain and custom jars -------------------------------------------------
    def jar_statements(self, stmts: list) -> bool:
        """A plain `jar` or custom `Jar` can leave the security jars out only by what it packs, or by code elsewhere:
        every statement is a known one and every source of `from` and `with` is spelled out."""
        work = [(s, frozenset({"it"})) for s in stmts]
        while work:
            st, params = work.pop()
            T, n = st.toks, len(st.toks)
            if not n:
                continue
            arrow = next((k for k, t in enumerate(T) if _is_op(t, "->")), None)
            i = 0
            if arrow is not None:
                params = params | {t.name for t in T[:arrow] if t.kind == "id"}
                i = arrow + 1
            i += _control_prefix_end(T[i:])
            while i + 2 < n and _net_text(T[i]) in ("it", "this", "project") and _is_op(T[i + 1], "."):
                i += 2
            if i >= n:
                continue
            head = _net_text(T[i])
            if T[i].kind == "block":
                work += [(s, params) for s in st.blocks[T[i].index].stmts]
                continue
            if any(t.kind == "id" and t.name in self.declared and t.name not in params and k + 1 < n
                   and _is_open(T[k + 1], "(") and k + 2 < n and _net_text(T[k + 2]) in ("it", "this", "delegate")
                   for k, t in enumerate(T[i:], i)):
                return False                            # a function or closure of the build may change the jar
            assigns = any(_is_op(t, *_ASSIGN) for t in T[i + 1:])
            if not (head in _NET_JAR_VERBS or head in _DECL_KEYWORDS or head in ("return", "else") or assigns):
                return False
            copied = i                              # blocks before this one are sources, not statements
            for k in range(i, n):
                if T[k].kind == "id" and T[k].name in ("from", "with") and k + 1 < n and not _is_op(T[k + 1], *_ASSIGN):
                    a, b = _pkg_sources(T, k)
                    if a >= b:                              # `from { }`: the closure is the source
                        e = b + 1 if b < n and T[b].kind == "close" else b
                        a, b = e, min(e + 1, n)
                    if k == i:
                        copied = b
                    if not self.sources(st, a, b, params):
                        return False
            if head in ("from", "into", "with", "metaInf", "doFirst", "else", "try", "") or head in _CONTROL:
                work += [(s, params) for t in T[copied:] if t.kind == "block" for s in st.blocks[t.index].stmts]
        return True

    def sources(self, st: Stmt, lo: int, hi: int, params: frozenset) -> bool:
        work = [(st.toks, st.blocks, lo, hi, params)]
        while work:
            T, blocks, a, b, known = work.pop()
            arrow = next((k for k in range(a, b) if _is_op(T[k], "->")), None)
            if arrow is not None:
                known = known | {t.name for t in T[a:arrow] if t.kind == "id"}
                a = arrow + 1
            for k in range(a, b):
                t = T[k]
                if t.kind == "block":
                    work += [(s.toks, s.blocks, 0, len(s.toks), known) for s in blocks[t.index].stmts]
                elif t.kind == "str" and t.inner:
                    work.append((t.inner, blocks, 0, len(t.inner), known))
                elif t.kind == "id":
                    if k + 1 < len(T) and _is_op(T[k + 1], ":") and k and (_is_op(T[k - 1], ",") or _is_open(T[k - 1])):
                        continue
                    member = k >= 2 and _is_op(T[k - 1], ".", "?.")
                    if member:
                        if t.name not in _NET_SOURCES and _net_text(T[k - 2]) not in ("configurations", "sourceSets", "tasks"):
                            return False
                    elif k >= 2 and _is_open(T[k - 1], "(") and _net_text(T[k - 2]) == "zipTree" and k + 1 < len(T) \
                            and T[k + 1].kind == "close" and t.name not in self.declared:
                        continue                        # `zipTree(x)`: one archive, nothing is filtered
                    elif t.name not in known and t.name not in ("sourceSets", "configurations") and (
                            t.name in self.declared
                            or t.name not in _NET_SOURCES and not _NET_TASK_SOURCE.fullmatch(t.name)):
                        return False
        return True


_PKG_SECURITY = "org.springframework.security"
_EXT_RECEIVERS = frozenset({"ext", "extra"})


def _calls_helper(T: list, k: int, names: BuildNames) -> bool:
    """True when T[k], a name the build declares as a function or closure, may be handed the task there: it is called
    with arguments, or (a closure) passed on as a value."""
    name, n = T[k].name, len(T)
    prev = T[k - 1] if k else None
    nxt = T[k + 1] if k + 1 < n else None
    if prev is not None and prev.kind == "id" and prev.name in _DECL_KEYWORDS | {"fun"}:
        return False
    if nxt is not None and _is_op(nxt, ":", "="):
        return False
    a = k + 1
    if nxt is not None and _is_op(nxt, ".") and k + 2 < n and _net_text(T[k + 2]) in ("call", "doCall"):
        a = k + 3
    if a < n and _is_open(T[a], "("):
        m = _match(T, a)
        return m is None or m > a + 1 or (m + 1 < n and T[m + 1].kind == "block")
    if a < n and (T[a].kind in ("str", "num", "block") or (T[a].kind == "id" and T[a].name not in _PKG_WORDS)):
        return True
    if name not in names.closures or (nxt is not None and _is_op(nxt, ".")):
        return False
    return not (prev is not None and _is_op(prev, ".", "?.") and (k < 2 or _net_text(T[k - 2]) not in _EXT_RECEIVERS))


def _renames_security(T: list, k: int) -> bool:
    """`rename` or `relocate` at T[k] whose pattern is not a literal, or may move a security jar or class."""
    n = len(T)
    a = k + 1
    if a < n and _is_open(T[a], "("):
        a += 1
    if a >= n or T[a].kind != "str" or T[a].interp or (a + 1 < n and _is_op(T[a + 1], "+", ".")):
        return a < n and not _is_op(T[a], *_ASSIGN)
    pattern = _lit(T[a])
    if any(w in pattern.lower() for w in ("spring-security", "spring-boot-starter-security")):
        return True
    if T[k].name == "relocate":
        p = pattern.replace("/", ".").strip(".")
        return _PKG_SECURITY.startswith(p) or p.startswith(_PKG_SECURITY)
    if not (re.search(r"[*+?()\[\]{}|^$\\.]", pattern) or any(w in pattern.lower() for w in ("spring", "security", "jar"))):
        return False                            # a plain short word, as in `rename 'a', 'b'`
    try:
        rx = re.compile(pattern)
    except re.error:
        return True
    return any(rx.search(x.rsplit("/", 1)[-1]) for x in _pkg_subjects(False) if x.endswith(".jar"))


def _pkg_unsafe_call(st, names: BuildNames) -> int | None:
    """The position of the first helper call, `rename` or `relocate` in a packaging statement (its blocks and `${}` code
    included) that may change what is packaged."""
    helpers = names.methods | names.closures
    work = [(st.toks, st.blocks)]
    while work:
        T, blocks = work.pop()
        if len(T) > _MAX_STMT:
            return T[0].pos
        for k, t in enumerate(T):
            if t.kind == "block":
                work += [(s.toks, s.blocks) for s in blocks[t.index].stmts]
            elif t.kind == "str" and t.inner:
                work.append((t.inner, blocks))
            elif t.kind == "id":
                if t.name in ("rename", "relocate") and _renames_security(T, k):
                    return t.pos
                if t.name in helpers and _calls_helper(T, k, names):
                    return t.pos
    return None


def _dep_head(h: str) -> bool:
    return h.split("(")[0].split(".")[0].split("<")[0].strip() in _DEP_HEADS


_FACT_NAMES = frozenset({"exclude", "transitive", "isTransitive", "setTransitive", "substitute", "useTarget",
                         "withDependencies"})
_OWN_TASKS = frozenset({"jar", "bootJar", "war", "bootWar", "shadowJar", "test", "integrationTest", "processResources",
                        "processTestResources", "copy", "sync", "zip", "tar", "javadoc"})
_REMOVERS = frozenset({"removeAll", "removeIf", "clear", "remove", "retainAll"})
_TRANSITIVE_NAMES = frozenset({"transitive", "isTransitive", "setTransitive"})
# configurations whose exclusions reach the runtime classpath; test-only and compile-only ones never do
_CERTAIN_CFG = frozenset({"all", "configureEach", "runtimeClasspath", "implementation", "api", "compile",
                          "runtime", "runtimeOnly"})
_COMPILE_ONLY_CFG = frozenset({"compileOnly", "compileOnlyApi", "compileClasspath", "annotationProcessor"})
_MAP_KEYS = frozenset({"group", "name", "version", "classifier", "ext"})
_REF_RECEIVERS = frozenset({"dependencies", "projectDir", "buildFileName", "apply", "pluginManager"})
_OK_CONFIGS = frozenset({"default", "runtimeElements", "apiElements"})
_PROJECT_HEAD = re.compile(r"""^project\(["'](:?[\w:.\-/]*)["']\)$""")   # the path keeps its leading colon
# a quoted coordinate in raw text: the quotes are only looked at (never consumed), so a stray quote
# cannot hide the literal after it
_RAW_COORD = re.compile(r"""(?<=['"])([^'"\s:@\\]{1,200}:[^'"\s:\\]{1,200}(?::[^'"\s\\]{0,200})?)(?=['"])""")
_RAW_REF = re.compile(r"""\b(?:project|findProject)\s*\(\s*(?:path\s*[:=]\s*)?(['"])(:?[\w:.\-/]*)\1""")
_RAW_TYPED = re.compile(r"\bprojects((?:\.[A-Za-z_]\w*)+)")
_RAW_MAP = re.compile(r"""\b(?:group|name)\s*[:=]\s*(['"])([A-Za-z0-9_.\-]+)\1\s*,\s*(?:group|name)\s*[:=]\s*(['"])([A-Za-z0-9_.\-]+)\3""")


def is_test_config(cfg: str) -> bool:
    return (cfg.startswith(("test", "androidTest"))
            or cfg.endswith(("TestImplementation", "TestRuntimeOnly", "TestCompileOnly")))


def camel(segment: str) -> str:
    parts = [p for p in re.split(r"[-_]", segment) if p]
    return "".join(p if k == 0 else p[:1].upper() + p[1:] for k, p in enumerate(parts))


def classify_heads(outer: tuple[str, ...]) -> tuple[str, str]:
    """How a dependencies block nested in the `outer` block heads is owned."""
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


def _project_prefix(T: list, i: int) -> bool:
    """`T[i]` is written `rootProject.<T[i]>` or `project.<T[i]>`."""
    return i >= 2 and T[i - 2].kind == "id" and T[i - 2].name in ("rootProject", "project")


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
    if hi - lo > _SPAN_LIMIT:
        return None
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
    params: tuple = ()             # names of the project parameter of an enclosing `allprojects { p -> }`
    owners: tuple = ()             # (name, head text) of the dependency statements whose body this is
    span: tuple | None = None      # (start, end) of the innermost enclosing block, in the text
    edge: list | None = None       # the exclusions of the dependency whose body this is (a sink for test configs)
    edge_certain: bool = True      # False below a control statement or a nested block of that body


@dataclass
class _Parsed:
    ops: list = field(default_factory=list)
    clean: bool = True


# -- exclusion matchers (one per row of EXCLUSIONS) -------------------------------------------------
# Statement rows: (analyzer, stmt, names, ci, ctx) -> (lo, hi) token range to exclude, or None.
# Reference rows: (analyzer, stmt, i, end) -> True, i being the `project` token and end its `)`.

def _top(c: _Ctx) -> bool:
    return c.mode == "general" and not c.heads and not c.nested


def _buildscript_ctx(c: _Ctx) -> bool:
    if c.mode != "general" or c.nested:
        return False
    h = c.heads
    return h == () or h in (("allprojects",), ("subprojects",)) or (len(h) == 1 and bool(_PROJECT_HEAD.match(h[0])))


def _cfg_ctx(c: _Ctx) -> bool:
    h = c.heads
    if c.mode != "general" or not h:
        return False
    last = h[-1]
    return last == "configurations" or last.startswith("configurations.") or (len(h) >= 2 and h[-2] == "configurations")


def _direct_deps(c: _Ctx) -> bool:
    return c.mode == "deps" and not c.nested and not c.exempt


def _bare(T: list, name: str) -> bool:
    return len(T) == 2 and T[0].kind == "id" and T[0].name == name and T[1].kind == "block"


def _call_args(T: list, ci: int):
    """Own arguments of the call whose name ends before T[ci]: (lo, hi) excluding a trailing block,
    or None when something else follows the call (a longer chain) or T[ci] cannot start arguments."""
    n = len(T)
    end = n - 1 if n > ci and T[n - 1].kind == "block" else n
    if ci >= end:
        return ci, ci
    t = T[ci]
    if _is_open(t, "("):
        m = _match(T, ci)
        return (ci, end) if m is not None and m == end - 1 else None
    if t.kind == "op":
        return None
    return ci, end


def _x_plugins(a, st, names, ci, c):
    return (0, len(st.toks)) if _bare(st.toks, "plugins") and _top(c) else None


def _x_buildscript(a, st, names, ci, c):
    return (0, len(st.toks)) if _bare(st.toks, "buildscript") and _buildscript_ctx(c) else None


def _x_constraints(a, st, names, ci, c):
    T = st.toks
    if _bare(T, "constraints") and _direct_deps(c):
        return 0, len(T)
    if names == ["dependencies", "constraints"] and len(T) == 4 and T[3].kind == "block" and c.mode == "general":
        return 0, len(T)
    return None


def _x_components(a, st, names, ci, c):
    return (0, len(st.toks)) if _bare(st.toks, "components") and _direct_deps(c) else None


def _x_modules(a, st, names, ci, c):
    return (0, len(st.toks)) if _bare(st.toks, "modules") and _direct_deps(c) else None


def _strategy_chain(names: list, last: str, c: _Ctx) -> bool:
    """`resolutionStrategy.<last>` in a configurations block, `configurations.<n>.resolutionStrategy.<last>`
    anywhere, or the bare `<last>` directly inside a `resolutionStrategy { }` block (itself in a configurations
    block, or the dotted `configurations.<n>.resolutionStrategy { }` head). `resolutionStrategy { }` is not
    excluded: it is a transparent head."""
    if (names == ["resolutionStrategy", last] and _cfg_ctx(c)) or (
            len(names) == 4 and names[0] == "configurations" and names[2:] == ["resolutionStrategy", last]):
        return True
    h = c.heads
    if names != [last] or not h or c.mode != "general":
        return False
    if h[-1] == "resolutionStrategy":
        return _cfg_ctx(replace(c, heads=h[:-1]))
    parts = h[-1].split(".")
    return len(parts) == 3 and parts[0] == "configurations" and parts[2] == "resolutionStrategy" \
        and all(_ID.fullmatch(x) for x in parts)


def _x_force(a, st, names, ci, c):
    return _call_args(st.toks, ci) if _strategy_chain(names, "force", c) else None


def _x_forced_modules(a, st, names, ci, c):
    T = st.toks
    if _strategy_chain(names, "forcedModules", c) and ci < len(T) and T[ci].kind == "op" \
            and T[ci].text in ("=", "+="):
        return ci + 1, len(T)
    return None


def _x_substitute(a, st, names, ci, c):
    if names == ["substitute"] and c.mode == "general" and c.heads \
            and c.heads[-1].rsplit(".", 1)[-1] == "dependencySubstitution":
        return ci, len(st.toks)
    return None


def _x_exclude(a, st, names, ci, c):
    ok = (names == ["exclude"] and (c.exempt or _cfg_ctx(c))) or (
        len(names) == 3 and names[0] == "configurations" and names[2] == "exclude")
    return _call_args(st.toks, ci) if ok else None


def _add_test_span(a, st, ctx):
    """Own arguments of `add("<test config>", ...)` (a dependency handler call), or None."""
    T = st.toks
    ai = a._add_index(T, ctx)
    if ai is None:
        return None
    lo, hi = ai + 1, len(T)
    if lo < hi and _is_open(T[lo], "("):
        m = _match(T, lo)
        if m is None:
            return None
        hi = m + 1
        items = _split_commas(T, lo + 1, m)
    else:
        items = _split_commas(T, lo, hi)
    if len(items) < 2:
        return None
    first = _plain_str(T, *items[0])
    if first is not None and is_test_config(first.value):
        return lo, hi
    return None


def _x_test_config(a, st, names, ci, c):
    T = st.toks
    if c.mode == "deps" and len(names) == 1 and is_test_config(names[0]):
        if a.unbalanced:    # only a complete statement: the name and its one literal on the same line
            rest = T[ci:]
            plain = (len(rest) == 1 and rest[0].kind == "str" and not rest[0].interp) or (
                len(rest) == 3 and _is_open(rest[0], "(") and rest[1].kind == "str" and not rest[1].interp
                and rest[2].text == ")")
            return (ci, len(T)) if plain else None
        return _call_args(T, ci)
    if a.unbalanced:
        return None
    return _add_test_span(a, st, c)


def _chain_starts(T: list, i: int) -> bool:
    """True when the `project` token at T[i] starts its chain (or follows rootProject/project/this)."""
    if i == 0 or not (T[i - 1].kind == "op" and T[i - 1].text in (".", "?.")):
        return True
    return (i >= 2 and T[i - 2].kind == "id" and T[i - 2].name in ("rootProject", "project", "this")
            and (i == 2 or not (T[i - 3].kind == "op" and T[i - 3].text in (".", "?."))))


def _r_block_head(a, st, i, end):
    T = st.toks
    return i == _control_prefix_end(T) and end + 1 < len(T) and T[end + 1].kind == "block"


def _r_receiver(a, st, i, end):
    T = st.toks
    return (end + 2 < len(T) and T[end + 1].kind == "op" and T[end + 1].text in (".", "?.")
            and T[end + 2].kind == "id" and T[end + 2].name in _REF_RECEIVERS and _chain_starts(T, i))


def _r_task_ordering(a, st, i, end):
    return a._task_cover(st)[i] == "task ordering"


def _r_evaluation_depends_on(a, st, i, end):
    return a._task_cover(st)[i] == "evaluationDependsOn"


_MATCH = {
    "plugins": _x_plugins, "buildscript": _x_buildscript,
    "constraints": _x_constraints, "components": _x_components, "modules": _x_modules,
    "force statement": _x_force,
    "forcedModules statement": _x_forced_modules, "substitute statement": _x_substitute,
    "exclude statement": _x_exclude, "test configuration": _x_test_config,
    "block head": _r_block_head, "receiver": _r_receiver,
    "task ordering": _r_task_ordering, "evaluationDependsOn": _r_evaluation_depends_on,
}
assert set(_MATCH) == {row.name for row in EXCLUSIONS}, "every exclusion row needs exactly one matcher"
_STMT_ROWS = tuple(r for r in EXCLUSIONS if r.kind != "reference")
_REF_ROWS = tuple(r for r in EXCLUSIONS if r.kind == "reference")


_ROOT_DIRS = frozenset({("rootDir",), ("rootProject", "projectDir"), ("rootProject", "rootDir"), ("settingsDir",)})


def _dotted(T: list, lo: int, hi: int) -> list[str] | None:
    """The names of `a.b.c` between lo and hi, or None when that range is anything else."""
    if hi <= lo or (hi - lo) % 2 == 0:
        return None
    names = []
    for k in range(lo, hi):
        t = T[k]
        if (k - lo) % 2 == 0 and t.kind == "id":
            names.append(t.name)
        elif (k - lo) % 2 == 1 and t.kind == "op" and t.text in (".", "?."):
            continue
        else:
            return None
    return names


def _base_of(names: list[str] | None) -> str | None:
    """"root" for `rootDir` and its spellings, "project" for `projectDir`, else None."""
    if not names:
        return None
    names = list(names)
    while len(names) > 1 and names[0] in ("project", "this"):
        names = names[1:]
    if tuple(names) in _ROOT_DIRS:
        return "root"
    return "project" if names == ["projectDir"] else None


def _interp_base(tok: Token) -> tuple[str, str] | None:
    """(path, base) of `"$rootDir/x"`, `"${projectDir}/x"`, `"$rootProject.projectDir/x"`: an interpolation that
    starts the string, names a directory and is followed by one literal path."""
    m = tok.masked
    if not tok.interp or not tok.snippets or m.count("\x00") != 1 or not m.startswith("\x00") or tok.form == "slashy":
        return None
    snip = tok.snippets[0]
    inner = snip[2:-1] if snip.startswith("${") and snip.endswith("}") else (snip[1:] if snip.startswith("$") else None)
    if inner is None or not all(_ID.fullmatch(part) for part in inner.strip().split(".")):
        return None
    base = _base_of(inner.strip().split("."))
    rest = m[1:]
    if base is None or len(rest) < 2 or not rest.startswith("/") or "\\" in rest or "\n" in rest:
        return None
    return rest[1:], base


_WAR_IDS = frozenset({"war", "org.gradle.war"})


def _is_war_id(t: Token) -> bool:
    return (t.kind == "id" and t.name in _WAR_IDS) or (t.kind == "str" and not t.interp and t.value in _WAR_IDS)


class _Analyzer:
    def __init__(self, text: str, catalogs=frozenset({"libs"}), balanced: bool = True) -> None:
        self.text = text
        self.catalogs = frozenset(catalogs) | {"libs"}
        self.unbalanced = not balanced
        self.claims: list[Claim] = []
        self.nonlit: list[str] = []
        self.aliases: set[str] = set()
        self.applies: list[ApplyFrom] = []
        self.wars: list[WarClaim] = []
        self.issues: list[str] = []
        self.ledger: dict[int, str] = {}
        self.dups = 0
        self._apply_seen: set[int] = set()
        self._fact_seen: set[int] = set()
        self._pkg_done: set[int] = set()      # statements of packaging blocks already judged
        self._pkg_alias: dict = {}             # variable -> (weak, merges classes) of the task it holds
        self.unread_tasks: list[tuple[str, int]] = []       # (packaging task, line) mentioned in a form not read
        self.excls: list[Claim] = []
        self.plugins: list[PluginUse] = []
        self.declared: set[str] = set()
        self._single: int | None = None       # position of the string of a single-string `exclude 'g:a'` just read
        self._excl_str: set[int] = set()
        self._newlines: list[int] | None = None

    # -- bookkeeping --------------------------------------------------------------------------
    def _issue(self, msg: str) -> None:
        if msg not in self.issues:
            self.issues.append(msg)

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

    def _claim(self, kind: str, ctx: _Ctx, certain: bool, toks: list, pos: int, **kw) -> Claim | None:
        self._inner(toks, ctx)
        if ctx.excluded:
            self._mark(toks, "excluded:" + ctx.excluded)
            return None
        status = "unresolved" if kind == "unres" else ("certain" if certain else "uncertain")
        self._mark(toks, status)
        claim = Claim(kind, certain, ctx.heads, ctx.placed, pos, receiver=ctx.receiver, **kw)
        if kind == "dep" and toks and toks[0].kind == "str" and "@" in toks[0].masked:
            claim.excl.append((None, None, True, self._line(toks[0].pos)))      # `g:a:1@jar`: artifact only
        self.claims.append(claim)
        return claim

    def _line(self, pos: int) -> int:
        """1-based line of a text position."""
        if self._newlines is None:
            self._newlines = [i for i, ch in enumerate(self.text) if ch == "\n"]
        return bisect_left(self._newlines, pos) + 1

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
            c2 = replace(ctx, nested=True, heads=ctx.heads + ("?control",), edge_certain=False)
        else:
            c2 = replace(ctx, nested=True, edge_certain=False)
        if T[0].kind == "id" and T[0].name == "for" and not ctx.excluded and not self.unbalanced:
            self._pkg_check(st, c2)             # the header of a loop over packaging tasks is read with its body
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
        if ctx.mode == "deps":
            self._aliases(T)
        if not ctx.excluded:
            self._facts(st, ctx)
            self._module_replacement(st, ctx)
        elif ctx.excluded in ("modules", "components"):
            self._module_replacement(st, ctx)
            self._component_rules(st, ctx)
        if ctx.excluded:
            self.leftover(st, 0, len(T), ctx)
            return
        if len(T) > _MAX_STMT:
            self._issue(f"a statement longer than {_MAX_STMT} tokens was not read; its contents are uncertain")
            self._apply_calls(st, ctx)
            self.leftover(st, 0, len(T), replace(ctx, nested=True))
            return
        if T[0].kind == "id":
            names, ci = _chain(T)
        elif T[0].kind == "str" and len(T) > 1 and _is_open(T[1], "("):
            names, ci = [T[0].value], 1
        else:
            names, ci = [], 0
        self._apply_calls(st, ctx)
        if _bare(T, "plugins"):
            self._plugins_war(st, ctx)
            if not ctx.heads:      # nested (`gradlePlugin`, `protobuf`, `pluginManagement`): applies nothing
                self._plugins_uses(st, ctx)
        hit = self._exclusion(st, names, ci, ctx)
        if hit:
            self._apply_exclusion(st, ctx, *hit)
            return
        ai = self._add_index(T, ctx)
        if ai is not None:
            self._aliases(T)
            self._add(st, ctx, ai)
            return
        if ctx.mode == "general":
            dh = self._deps_head(T, ctx.params)
            if dh is not None:
                extra, receiver = dh
                self.leftover(st, 0, len(T) - 1, ctx)
                c2 = _Ctx(heads=ctx.heads + extra, mode="deps", placed=True, receiver=receiver)
                self.walk(st.blocks[T[-1].index].stmts, c2)
                return
            self.leftover(st, 0, len(T), ctx)
            return
        self._dep_statement(st, ctx, names, ci)

    def _exclusion(self, st: Stmt, names: list, ci: int, ctx: _Ctx):
        for row in _STMT_ROWS:
            if self.unbalanced and row.name != "test configuration":
                continue
            span = _MATCH[row.name](self, st, names, ci, ctx)
            if span is not None:
                return row, span
        return None

    def _apply_exclusion(self, st: Stmt, ctx: _Ctx, row: Exclusion, span: tuple[int, int]) -> None:
        T = st.toks
        lo, hi = span
        n = len(T)
        if lo > 0:
            self.leftover(st, 0, lo, ctx)
        self.leftover(st, lo, hi, replace(ctx, excluded=row.name))
        if hi >= n:
            return
        if hi == n - 1 and T[hi].kind == "block":
            if row.kind == "configuration":
                # the body of a test or buildscript dependency: its exclusions never reach the runtime classpath
                self.walk(st.blocks[T[hi].index].stmts,
                          replace(ctx, nested=True, exempt=True, edge=[], edge_certain=True))
            elif ctx.mode == "deps":
                self.walk(st.blocks[T[hi].index].stmts, replace(ctx, nested=True, exempt=False))
            else:
                self._block(st, hi, ctx)
        else:
            self.leftover(st, hi, n, ctx)

    # -- aliases -------------------------------------------------------------------------------
    def _aliases(self, T: list) -> None:
        work = [T]
        while work:
            toks = work.pop()
            for i, t in enumerate(toks):
                if t.kind == "str" and t.inner:
                    work.append(t.inner)
                    continue
                if t.kind != "id" or t.name not in self.catalogs:
                    continue
                if i and toks[i - 1].kind == "op" and toks[i - 1].text in (".", "?.", "*.") and not _project_prefix(toks, i):
                    continue
                if not (i + 2 < len(toks) and toks[i + 1].kind == "op" and toks[i + 1].text == "."
                        and toks[i + 2].kind == "id") or toks[i + 2].name in ("plugins", "versions"):
                    continue
                names = [t.name]
                j = i + 1
                while j + 1 < len(toks) and toks[j].kind == "op" and toks[j].text == "." and toks[j + 1].kind == "id":
                    names.append(toks[j + 1].name)
                    j += 2
                self.aliases.add(".".join(names))

    def _accessor(self, T: list, i: int, hi: int) -> tuple[str, int] | None:
        """(`libs.x.y`, the index after it) for the catalog accessor at `T[i]`, or None. A trailing call
        (`.get()`, `.asProvider()`) is not part of the alias."""
        names = [T[i].name]
        j = i + 1
        while j + 1 < hi and T[j].kind == "op" and T[j].text == "." and T[j + 1].kind == "id":
            names.append(T[j + 1].name)
            j += 2
        if j < hi and _is_open(T[j], "(") and len(names) > 1:
            names.pop()
            j -= 2
        if len(names) < 2 or names[1] in ("plugins", "versions"):
            return None
        return ".".join(names), j

    def _alias_text(self, text: str, name: str) -> str:
        """A catalog name that the file also declares as a variable may not be the catalog."""
        return f"{text} (a local `{name}`)" if name in self.declared else text

    def _catalog_item(self, st: Stmt, lo: int, hi: int, P: _Parsed) -> None:
        T = st.toks
        t0 = T[lo]
        got = self._accessor(T, lo, hi)
        if got is None:
            dynamic = _is_open(T[lo + 1], "[") or any(
                t.kind == "id" and t.name in ("findLibrary", "findBundle") for t in T[lo:hi])
            if dynamic:
                P.ops.append(("alias", self.src(T, lo, hi), False, [t0]))
            P.clean = False
            return
        text, end = got
        rest = [t.name if t.kind == "id" else t.text for t in T[end:hi]]
        while rest[:1] == ["."] and rest[1:2] in (["get"], ["asProvider"]) and rest[2:4] == ["(", ")"]:
            rest = rest[4:]
        ok = not rest and t0.name not in self.declared
        P.ops.append(("alias", self._alias_text(text, t0.name), ok, [t0]))
        P.clean = P.clean and ok
        if rest:
            P.ops.append(("scan", end, hi, "", False))

    def _deps_head(self, T: list, params: tuple = ()):
        if not T or T[-1].kind != "block":
            return None
        H = T[:-1]
        n = len(H)
        if n == 1 and H[0].kind == "id" and H[0].name == "dependencies":
            return (), None
        if n == 3 and H[2].kind == "id" and H[2].name == "dependencies" and H[1].text in (".", "?.") \
                and H[0].kind == "id":
            return (() if H[0].name == "project" or H[0].name in params else (H[0].name,)), None
        if n == 6 and H[0].kind == "id" and H[0].name == "project" and _is_open(H[1], "(") \
                and H[2].kind == "str" and H[3].text == ")" and H[4].text == "." \
                and H[5].kind == "id" and H[5].name == "dependencies":
            if H[2].interp:
                return ("project(?)",), None
            path = H[2].value
            return (f"project('{path}')",), path
        return None

    # -- the war plugin and apply ------------------------------------------------------------------
    def _war(self, ctx: _Ctx, certain: bool, receiver: str | None, pos: int) -> None:
        certain = certain and not ctx.nested and "?control" not in ctx.heads and not self.unbalanced
        self.wars.append(WarClaim(ctx.heads, certain, receiver, pos))

    def _plugins_war(self, st: Stmt, ctx: _Ctx) -> None:
        """`war` inside a `plugins { }` block. Only the plain forms at the top of a script are certain."""
        T = st.toks
        top = _top(ctx)
        for s in st.blocks[T[1].index].stmts:
            toks = s.toks
            if not any(_is_war_id(t) for t in toks):
                continue
            rest: list = []
            plain = False
            if len(toks) == 1:
                plain = _is_war_id(toks[0])
            elif toks[0].kind == "id" and toks[0].name == "id":
                if toks[1].kind == "str" and _is_war_id(toks[1]):
                    plain, rest = True, toks[2:]
                elif len(toks) >= 4 and _is_open(toks[1], "(") and _is_war_id(toks[2]) and toks[3].text == ")":
                    plain, rest = True, toks[4:]
            if any(t.kind == "id" and t.name == "apply" for t in rest):
                plain = False          # `apply false`: declared, not applied
            self._war(ctx, plain and top, None, toks[0].pos)

    def _plugins_uses(self, st: Stmt, ctx: _Ctx) -> None:
        """Every plugin a `plugins { }` block applies: `id 'x'`, `id("x")`, `alias(libs.plugins.x)` and a Kotlin
        accessor such as `` `my-conv` ``. `apply false` declares a plugin without applying it."""
        T = st.toks
        for s in st.blocks[T[1].index].stmts:
            S = s.toks
            if not S or S[0].kind != "id":
                continue
            if any(t.kind == "id" and t.name == "apply" and k + 1 < len(S) and S[k + 1].kind == "id"
                   and S[k + 1].name == "false" for k, t in enumerate(S) if k):
                continue
            head = S[0].name
            if head == "id":
                tok = _plain_str(S, 1, 2) if len(S) > 1 else None
                if tok is None and len(S) > 3 and _is_open(S[1], "("):
                    tok = _plain_str(S, 2, 3)
                self.plugins.append(PluginUse(ctx.heads, "id", tok.value if tok is not None else None))
            elif head == "alias":
                lo = 2 if len(S) > 1 and _is_open(S[1], "(") else 1
                hi = lo
                while hi < len(S) and (S[hi].kind == "id" or (S[hi].kind == "op" and S[hi].text == ".")):
                    hi += 1
                names = _dotted(S, lo, hi)
                value = ".".join(names) if names and len(names) > 2 and names[1] == "plugins" else None
                self.plugins.append(PluginUse(ctx.heads, "alias", value))
            elif head not in ("kotlin", "version", "apply"):
                self.plugins.append(PluginUse(ctx.heads, "id", head))      # a Kotlin accessor: `my-conv`

    @staticmethod
    def _class_name(T: list, a: int, b: int) -> str | None:
        """The class a `apply plugin: X`, `X.class` or `X::class.java` names, or None for anything else."""
        names = []
        for t in T[a:b]:
            if t.kind == "id":
                if t.name not in ("class", "java"):
                    names.append(t.name)
            elif not (t.kind == "op" and t.text in (".", "::")):
                return None
        return ".".join(names) if names else None

    def _apply_receiver(self, T: list, i: int) -> str | None:
        """Receiver of the `apply` token at T[i]: None (this project), ":" (root), a path, "?" (unreadable)."""
        if i == 0:
            return None
        if not (T[i - 1].kind == "op" and T[i - 1].text in (".", "?.")):
            return "?"
        if i - 1 > 12:
            return "?"           # a receiver is at most `project(':x').pluginManager`: longer chains are unreadable
        R = T[:i - 1]
        if not R:
            return "?"
        if len(R) >= 4 and R[0].kind == "id" and R[0].name == "project" and _is_open(R[1], "(") \
                and R[2].kind == "str" and not R[2].interp and R[3].text == ")":
            tail = R[4:]
            ok = not tail or (len(tail) == 2 and tail[0].text in (".", "?.") and tail[1].kind == "id"
                              and tail[1].name == "pluginManager")
            return R[2].value if ok and R[2].value.strip(":") else (":" if ok else "?")
        words = []
        for k, t in enumerate(R):
            if k % 2 == 0 and t.kind == "id":
                words.append(t.name)
            elif k % 2 == 1 and t.kind == "op" and t.text in (".", "?."):
                continue
            else:
                return "?"
        if len(R) % 2 == 0:
            return "?"
        own = (["project"], ["this"], ["pluginManager"], ["project", "pluginManager"], ["this", "pluginManager"])
        if words in own:
            return None
        if words in (["rootProject"], ["rootProject", "pluginManager"]):
            return ":"
        return "?"

    def _is_war_plugin_ref(self, T: list, lo: int, hi: int) -> bool:
        return any(t.kind == "id" and t.name == "WarPlugin" for t in T[lo:hi])

    def _apply_calls(self, st: Stmt, ctx: _Ctx) -> None:
        T = st.toks
        n = len(T)
        if sum(1 for t in T if t.kind == "id" and t.name == "apply") > _MAX_APPLY_TOKENS:
            # too many to read one by one: the statement is read flat, and what it applies is unknown
            self._issue(f"a statement with more than {_MAX_APPLY_TOKENS} apply tokens was read flat; "
                        "what it applies is not followed")
            self.applies.append(ApplyFrom(ctx.heads, f"more than {_MAX_APPLY_TOKENS} apply tokens in one statement",
                                          None, "?"))
            self._war(ctx, False, "?", T[0].pos)
            return
        for i, t in enumerate(T):
            if t.kind != "id" or t.name != "apply" or t.pos in self._apply_seen or i + 1 >= n:
                continue
            nxt = T[i + 1]          # an `apply` anywhere in the statement counts; one that is not the start of
            lo = hi = blk = None    # the statement or a `.apply` has an unreadable receiver (uncertain)
            generic = None
            if _is_open(nxt, "("):
                m = _match(T, i + 1)
                lo, hi = i + 2, (m if m is not None else n)
            elif nxt.kind == "block":
                blk = nxt
            elif nxt.kind == "op" and nxt.text == "<":
                j = i + 2
                while j < min(n, i + 24) and not (T[j].kind == "op" and T[j].text == ">"):
                    j += 1
                generic = (i + 2, j)
                if j >= min(n, i + 24) and not (j < n and T[j].kind == "op" and T[j].text == ">"):
                    self.applies.append(ApplyFrom(ctx.heads, "apply with an unclosed type argument", None, "?"))
                if j + 1 < n and _is_open(T[j + 1], "("):
                    m = _match(T, j + 1)
                    lo, hi = j + 2, (m if m is not None else n)
            elif nxt.kind in ("id", "str") and not (i + 2 < n and T[i + 2].kind == "op" and T[i + 2].text in _ASSIGN):
                end = n - 1 if T[n - 1].kind == "block" else n
                lo, hi = i + 1, end
            else:
                continue
            self._apply_seen.add(t.pos)
            receiver = self._apply_receiver(T, i)
            if hi is not None and hi > lo + _SPAN_LIMIT:
                # a huge argument list is read only in part: say so, and mark what it may apply as unknown
                self.applies.append(ApplyFrom(ctx.heads, f"apply with more than {_SPAN_LIMIT} argument tokens",
                                              None, receiver))
                hi = lo + _SPAN_LIMIT
            if generic is not None and self._is_war_plugin_ref(T, *generic):
                self._war(ctx, True, receiver, t.pos)
            if generic is not None:
                cls = self._class_name(T, *generic)
                self.plugins.append(PluginUse(ctx.heads, "class" if cls else "id", cls, receiver))
            if lo is not None:
                self._apply_args(st, lo, hi, receiver, ctx, t.pos)
            if blk is not None:
                self._apply_block(st.blocks[blk.index], receiver, ctx, t.pos)

    def _from_value(self, T: list, va: int, vb: int) -> tuple[str | None, str | None]:
        """(path, base) of the value of `from`: a literal, `file('x')`, `rootProject.file('x')`, a string that
        starts with `$rootDir` or `$projectDir`, `new File(rootDir, 'x')` or `rootDir.resolve('x')`. The base is
        None (the module), "root" (rootDir) or "project" (projectDir); (None, None) when it cannot be read."""
        none = (None, None)
        tok = _plain_str(T, va, vb)
        if tok is not None:
            return (tok.value if tok.value.strip() and "\\" not in tok.value else None), None
        if vb - va == 1:
            return (_interp_base(T[va]) or none) if T[va].kind == "str" else none
        k = va + 1 if T[va].kind == "id" and T[va].name == "new" else va
        o = next((i for i in range(k, vb) if _is_open(T[i], "(")), None)
        if o is None or _match(T, o) != vb - 1:
            return none
        names = _dotted(T, k, o)
        if not names:
            return none
        args = _split_commas(T, o + 1, vb - 1)
        last = names[-1]
        if last == "file" and len(args) == 1 and names[:-1] in ([], ["project"], ["this"], ["rootProject"]):
            default = "root" if names[:-1] == ["rootProject"] else None
            a, b = args[0]
            inner = _plain_str(T, a, b)
            if inner is not None:
                return (inner.value if inner.value.strip() and "\\" not in inner.value else None), default
            return (_interp_base(T[a]) or none) if b - a == 1 and T[a].kind == "str" else none
        if last == "File" and names[:-1] == [] and len(args) == 2:
            base = _base_of(_dotted(T, *args[0]))
            inner = _plain_str(T, *args[1])
        elif last == "resolve" and len(names) >= 2 and len(args) == 1 and k == va:
            base = _base_of(names[:-1])
            inner = _plain_str(T, *args[0])
        else:
            return none
        if base is None or inner is None or not inner.value.strip() or "\\" in inner.value:
            return none
        return inner.value, base

    def _apply_args(self, st: Stmt, lo: int, hi: int, receiver, ctx: _Ctx, pos: int) -> None:
        T = st.toks
        pairs = []
        for a, b in _split_commas(T, lo, hi):
            pair = _as_pair(T, a, b)
            pairs.append((pair, a, b))
        for pair, a, b in pairs:
            if pair and pair[0] == "to":
                receiver = "?"
        for pair, a, b in pairs:
            if pair:
                key, _, va, vb = pair
                if key == "from":
                    lit, base = self._from_value(T, va, vb)
                    self.applies.append(ApplyFrom(ctx.heads, self.src(T, va, vb), lit, receiver, base))
                elif key in ("plugin", "id"):
                    self._apply_plugin(T, va, vb, receiver, ctx, pos)
                elif key != "to":
                    self._issue(f"apply argument not understood: {self.src(T, a, b)}")
            elif b - a == 1 and T[a].kind == "block":
                self._apply_block(st.blocks[T[a].index], receiver, ctx, pos)
            else:
                self._apply_plugin(T, a, b, receiver, ctx, pos)

    def _apply_plugin(self, T: list, a: int, b: int, receiver, ctx: _Ctx, pos: int) -> None:
        tok = _plain_str(T, a, b)
        if tok is not None:
            self.plugins.append(PluginUse(ctx.heads, "id", tok.value, receiver))
            if tok.value in _WAR_IDS:
                self._war(ctx, True, receiver, pos)
            return
        cls = self._class_name(T, a, b)
        self.plugins.append(PluginUse(ctx.heads, "class" if cls else "id", cls, receiver))
        if self._is_war_plugin_ref(T, a, b):
            self._war(ctx, True, receiver, pos)
            return
        self._war(ctx, False, receiver, pos)
        self._issue(f"apply argument not understood: {self.src(T, a, b)}")

    def _apply_block(self, blk: Block, receiver, ctx: _Ctx, pos: int) -> None:
        if any(s.toks and s.toks[0].kind == "id" and s.toks[0].name in ("to", "target") for s in blk.stmts):
            receiver = "?"
        for s in blk.stmts:
            S = s.toks
            if not S or S[0].kind != "id":
                continue
            n = len(S)
            lo, hi = 1, (n - 1 if S[n - 1].kind == "block" else n)
            if lo < hi and _is_open(S[lo], "("):
                m = _match(S, lo)
                if m is not None:
                    lo, hi = lo + 1, m
            name = S[0].name
            if name == "from" and lo < hi:
                lit, base = self._from_value(S, lo, hi)
                self.applies.append(ApplyFrom(ctx.heads, _src(self.text, S, lo, hi), lit, receiver, base))
            elif name in ("plugin", "type") and lo < hi:
                self._apply_plugin(S, lo, hi, receiver, ctx, pos)

    # -- exclusions and replacements (facts for the project model) ------------------------------------
    @staticmethod
    def _cfg_class(name: str | None) -> str:
        """How a configuration name counts: "certain" (the runtime classpath), "skip" (test-only and
        compile-only) or "uncertain" (any other or unreadable name)."""
        if name is None:
            return "uncertain"
        if name in _CERTAIN_CFG:
            return "certain"
        if is_test_config(name) or name in _COMPILE_ONLY_CFG:
            return "skip"
        return "uncertain"

    @staticmethod
    def _cfg_from_heads(heads: tuple) -> tuple[str | None, int | None]:
        """(configuration name or None when unreadable, index of the `configurations` head) of the
        innermost configuration block structure the statement sits in; (None, None) when it sits in none."""
        for k, h in enumerate(heads):
            if h == "configurations":
                rest = heads[k + 1:]
                return (rest[0] if len(rest) == 1 and _ID.fullmatch(rest[0]) else None), k
            if h.startswith("configurations."):
                name = h[len("configurations."):]
                return (name if len(heads) == k + 1 and _ID.fullmatch(name) else None), k
        return None, None

    @staticmethod
    def _owner_heads(heads: tuple) -> tuple:
        """The heads that own a configuration-level fact: everything outside the configuration blocks."""
        for k, h in enumerate(heads):
            if h == "configurations" or h.startswith("configurations.") \
                    or h.split(".", 1)[0] in ("resolutionStrategy", "eachDependency", "dependencySubstitution"):
                return heads[:k]
        return heads

    @staticmethod
    def _prefix(T: list, i: int) -> list[str] | None:
        """Names of the dotted chain that starts the statement and ends right before T[i] (empty when T[i]
        starts it), or None when T[i] is anywhere else (after an operator, a call or an index)."""
        names: list[str] = []
        j = i
        while j >= 2 and T[j - 1].kind == "op" and T[j - 1].text in (".", "?.", "*.") and T[j - 2].kind == "id":
            names.append(T[j - 2].name)
            j -= 2
        if j != 0:
            return None
        names.reverse()
        return names

    def _arg_range(self, T: list, i: int) -> tuple[int, int] | None:
        """Token range of the own arguments of the call whose name is T[i], or None when T[i] is not called."""
        n = len(T)
        j = i + 1
        if j >= n:
            return j, j
        t = T[j]
        if _is_open(t, "("):
            m = _match(T, j)
            return (j + 1, m) if m is not None else (j + 1, n)
        if t.kind == "block":
            return j, j
        if t.kind in ("op", "close", "semi", "nl"):
            return None
        return j, (n - 1 if T[n - 1].kind == "block" else n)

    def _exclude_args(self, T: list, lo: int, hi: int) -> tuple[str | None, str | None, bool]:
        """(group, module, certain) of the arguments of an `exclude` call; None means any."""
        self._single = None
        if lo >= hi:
            return None, None, False
        items = _split_commas(T, lo, hi)
        if len(items) == 1:
            a, b = items[0]
            if _is_open(T[a], "[") and _match(T, a) == b - 1:
                items = _split_commas(T, a + 1, b - 1)
        if len(items) == 1 and _as_pair(T, *items[0]) is None:
            only = _plain_str(T, *items[0])
            if only is not None and ":" in only.value:      # `exclude 'g:a'`: group and artifact in one string
                self._single = only.pos
                g, m = (x.strip() for x in only.value.split(":")[:2])
                return (None if g in ("", "*") else g), (None if m in ("", "*") else m), True
            if only is not None:
                return None, None, False                    # one string without a colon is not a valid exclusion: anything
        got: dict[str, str | None] = {}
        ok = True
        positional = 0
        for a, b in items:
            if b - a >= 4 and T[a].kind == "id" and T[a].name == "dependency" and _is_open(T[a + 1], "(") \
                    and _match(T, a + 1) == b - 1:
                inner = _plain_str(T, a + 2, b - 1)         # shadow's `exclude(dependency('g:a:1'))`
                parts = inner.value.split(":") if inner is not None else []
                if len(parts) >= 2 and parts[0].strip() and parts[1].strip():
                    got["group"] = None if parts[0] == "*" else parts[0]
                    got["module"] = None if parts[1] == "*" else parts[1]
                else:
                    ok = False
                continue
            pair = _as_pair(T, a, b)
            if pair:
                key, _, va, vb = pair
                slot = "group" if key == "group" else ("module" if key in ("module", "name") else None)
                tok = _plain_str(T, va, vb)
            else:
                slot = ("group", "module")[positional] if positional < 2 else None
                positional += 1
                tok = _plain_str(T, a, b)
            if slot is None or slot in got:
                ok = False
                continue
            if tok is not None and ":" in tok.value and not pair:
                return None, None, False            # `g:a` among other arguments: a coordinate cannot be a group or a module
            if tok is None or not tok.value.strip():
                ok = False
                got[slot] = None
            else:
                got[slot] = None if tok.value.strip() == "*" else tok.value.strip()
        if positional and positional < len(items):
            return None, None, False            # positional and named arguments mixed: nothing can be told apart
        if not got:
            ok = False
        return got.get("group"), got.get("module"), ok

    def _is_file_filter(self, T: list, i: int, rng: tuple[int, int], ctx: _Ctx) -> bool:
        """An `exclude` call is a file filter only when its arguments are not a map and the code around it says so:
        the innermost enclosing head is a known file-spec head, and no head is `dependencies`, `configurations`
        or `resolutionStrategy`. The text of the pattern decides nothing."""
        lo, hi = rng
        if ctx.mode == "deps" or ctx.edge is not None or any(_dep_head(h) for h in ctx.heads):
            return False
        for k in range(lo, hi):
            t = T[k]
            if (t.kind == "op" and t.text in (":", "=")) or (t.kind == "id" and t.name in ("mapOf", "group", "module")):
                return False
            if t.kind == "open" and t.text == "[" and any(x.kind == "op" and x.text == ":" for x in T[k:hi]):
                return False
        prefix = self._prefix(T, i)
        if prefix is None or (prefix and prefix[:1] == ["configurations"]):
            return False
        prefix = [n for n in prefix if n != "rootSpec"]          # `rootSpec.exclude(...)` is the task's own filter
        heads = [h for h in ctx.heads if h != "?control"]
        if prefix:
            names = prefix[1:] if prefix[0] == "project" and len(prefix) > 1 else prefix
            if names[0] in ("sourceSets", "tasks"):
                return not self._declared(names[0])
            return len(names) == 1 and (names[0] in _OWN_TASKS or bool(_FILE_SPEC_TASK.fullmatch(names[0]))) \
                and not self._declared(names[0])
        if not heads or not _file_spec_head(heads[-1]):
            return False
        base = heads[-1].split("(")[0].split("{")[0].strip()
        return not (_ID.fullmatch(base) and self._declared(base))

    # -- statements of packaging tasks -------------------------------------------------------------
    def _pkg_check(self, st: Stmt, ctx: _Ctx) -> None:
        """Judge the statement when it configures or changes a task that packages the app."""
        T = st.toks
        if not T or T[0].pos in self._pkg_done:
            return
        in_tasks = any(h.split("(")[0].split(".")[-1].strip() == "tasks" for h in ctx.heads)
        ref = _pkg_ref(T, in_tasks, self._pkg_alias)
        if ref is None:
            return
        pos = _pkg_unsafe_call(st, self.custom)
        if pos is not None:
            name = next((_net_text(t) for t in T if _net_text(t) in _NET_NAMES | set(self.custom.tasks)), "jar")
            self.unsafe.append((name, pos))
        if ref.alias is not None and ref.rest is None:
            self._pkg_alias[ref.alias] = (ref.weak, ref.classes)
        if ref.rest is not None and ref.name is not None and ref.name not in self._pkg_alias and self._declared(ref.name):
            return
        if ref.alias is not None and ref.rest is not None and _pkg_safe(st, ref.rest, len(T)):
            return                              # `def f = bootJar.archiveFile` reads the task
        env = _PkgEnv(ref.classes, ref.params)
        if ref.rest is not None and (not ref.weak or _PKG_PACKS.search(self.text)):
            self._pkg_done.add(T[0].pos)
            self._pkg_statement(st, ref.rest, env, ctx)
        if not ref.weak or _PKG_PACKS.search(self.text, T[0].pos, T[-1].end):
            for k in ref.blocks:
                self._pkg_body(st.blocks[T[k].index].stmts, env, ctx)

    def packaging_net(self, tree: list) -> None:
        """Every mention of a packaging task that no known form covers leaves the packaged jars unknown."""
        net = _Net(self.declared, self._pkg_done, self.catalogs, self.custom)
        net.walk(tree)
        found = self.unsafe + net.found
        if found:
            self._emit_global(_Ctx(), found[0][1], None, None, False, None)
        self.unread_tasks = list(dict.fromkeys((name, self._line(pos)) for name, pos in found))

    def _pkg_body(self, stmts: list, env: _PkgEnv, ctx: _Ctx) -> None:
        for st in stmts:
            T = st.toks
            if not T:
                continue
            self._pkg_done.add(T[0].pos)
            lo = 0
            arrow = next((k for k, t in enumerate(T) if _is_op(t, "->")), None)
            if arrow is not None and all(t.kind in ("id", "str", "num", "open", "close") or _is_op(t, ",", ".", ":", "<", ">", "?")
                                         for t in T[:arrow]):
                lo = arrow + 1                  # a closure parameter or a `when` branch
                env = replace(env, params=env.params | {t.name for t in T[:arrow] if t.kind == "id"})
            self._pkg_statement(st, lo, env, ctx)

    def _pkg_statement(self, st: Stmt, lo: int, env: _PkgEnv, ctx: _Ctx) -> None:
        T = st.toks
        if len(T) <= _MAX_STMT and self._pkg_ok(st, lo, env, ctx):
            return
        pos = T[min(lo, len(T) - 1)].pos
        first = self.text[pos:pos + 200].split("\n")[0].strip()[:120]
        self._issue(f"packaging block statement not read: {first}")
        self._emit_global(ctx, pos, None, None, False, None)

    def _pkg_mark(self, st: Stmt, lo: int) -> None:
        """The exclusions in T[lo:] and its blocks are file filters of a packaging task: no dependency record for them."""
        work = [(st, st.toks[lo:])]
        while work:
            s, toks = work.pop()
            for t in toks:
                if t.kind == "id" and t.name in _FACT_NAMES:
                    self._fact_seen.add(t.pos)
                elif t.kind == "block":
                    work += [(x, x.toks) for x in s.blocks[t.index].stmts]

    def _pkg_ok(self, st: Stmt, i: int, env: _PkgEnv, ctx: _Ctx) -> bool:
        """True when the statement T[i:] of a packaging block is on the list of statements that cannot remove content."""
        T = st.toks
        n = len(T)
        while i < n:
            t = T[i]
            if t.kind == "block":
                self._pkg_body(st.blocks[t.index].stmts, env, ctx)
                i += 1
                continue
            if t.kind == "id" and t.name in _CONTROL:
                j = i + 1
                if t.name in _NEEDS_PAREN and j < n and _is_open(T[j], "("):
                    m = _match(T, j)
                    if m is None or not _pkg_safe(st, j + 1, m):
                        return False
                    j = m + 1
                i = j
                continue
            if t.kind == "id" and (t.name in _DECL_KEYWORDS or (t.name[:1].isupper() and i + 2 < n and T[i + 1].kind == "id"
                                                               and _is_op(T[i + 2], "="))):
                return _pkg_safe(st, i + 2 if i + 2 < n else n, n)
            if t.kind == "id" and t.name in ("return", "break", "continue"):
                return _pkg_safe(st, i + 1, n)
            if T[n - 1].kind == "block":            # `anything.each { }`
                k = next((k for k in range(n - 2, i - 1, -1) if T[k].kind == "id" and T[k].name in ("each", "forEach")), None)
                if k is not None and (k == n - 2 or (k == n - 4 and _is_open(T[k + 1], "("))):
                    if not _pkg_safe(st, i, k):
                        return False
                    self._pkg_body(st.blocks[T[n - 1].index].stmts, env, ctx)
                    return True
            if t.kind == "id" and i + 2 < n and _is_op(T[i + 1], ".", "?.") and T[i + 2].kind in ("id", "str") \
                    and (t.name in _PKG_RECEIVERS or t.name in env.params or _pkg_by_name(t.name, self._pkg_alias) is not None):
                i += 2
                continue
            break
        if i >= n:
            return True
        t = T[i]
        j = i + 1
        nxt = T[j] if j < n else None
        if t.kind == "id":
            name = t.name
        elif t.kind == "str" and nxt is not None and _is_open(nxt, "("):
            name = t.value
        else:
            return False
        closure = st.blocks[T[n - 1].index].stmts if T[n - 1].kind == "block" else None
        if name in ("exclude", "setExcludes"):
            if nxt is not None and _is_op(nxt, ":"):
                return False
            rng = self._arg_range(T, i)
            self._pkg_mark(st, i)
            if rng is None:
                return False
            end = rng[1]
            if end < n and T[end].kind == "close":
                end += 1
            if end < n and _is_op(T[end], ".", "?."):
                return not _pkg_args_hit(Stmt(T[:end], st.blocks), rng[0], rng[1], env.classes) \
                    and self._pkg_ok(st, end + 1, env, ctx)
            return not _pkg_args_hit(st, rng[0], rng[1], env.classes)
        if name == "excludes":
            if nxt is not None and _is_op(nxt, "=", "+=", "<<"):
                end = n - 1 if closure is not None else n
                return end > j + 1 and not _pkg_item_hits(st, j + 1, end, env.classes)
            if nxt is not None and _is_op(nxt, ".") and j + 1 < n and T[j + 1].kind == "id" and T[j + 1].name in ("add", "addAll"):
                rng = self._arg_range(T, j + 1)
                return rng is not None and not _pkg_args_hit(st, rng[0], rng[1], env.classes)
            return False
        if name in ("include", "includes", "setIncludes"):
            return env.child is True and _pkg_safe(st, j, n)
        if name in _PKG_PROPS:
            return nxt is None or (nxt.kind != "block" and _pkg_safe(st, j, n))
        if name in _PKG_CALLS:
            return _pkg_safe(st, j, n)
        if name in ("println", "print"):
            return _pkg_literals(T, j, n)
        if name == "logger":
            return j + 2 < n and _is_op(T[j], ".") and T[j + 1].kind == "id" and _pkg_literals(T, j + 2, n)
        if name in _PKG_IGNORED:
            self._pkg_mark(st, i)
            return _pkg_safe(st, j, n, False)
        if name == "manifest" or (env.manifest and name in ("attributes", "from")):
            if nxt is not None and nxt.kind == "block" and j == n - 1:
                self._pkg_body(st.blocks[nxt.index].stmts, replace(env, manifest=True), ctx)
                return True
            if name == "manifest":
                return nxt is not None and _is_op(nxt, ".") and j + 1 < n and T[j + 1].kind == "id" \
                    and T[j + 1].name in ("attributes", "from") and _pkg_safe(st, j + 2, n)
            return _pkg_safe(st, j, n)
        if name in ("from", "into", "webInf", "doFirst", "doLast", "afterEvaluate", "filesMatching"):
            a, b = _pkg_sources(T, i)
            if not _pkg_safe(st, a, b):
                return False
            k = b + 1 if b < n and T[b].kind == "close" else b
            spec = None
            if k < n and T[k].kind == "block":
                spec = st.blocks[T[k].index].stmts
                k += 1
            if name == "from":
                if _pkg_source_filtered(st, a, b) or (a >= b and spec is not None and _pkg_source_filtered(st, k - 1, k)):
                    return False
            if spec is not None:
                if name == "from" and a >= b:                       # `from { }`: the closure is the source itself
                    if not _pkg_safe(st, k - 1, k):
                        return False
                elif name in ("from", "into", "webInf"):
                    literal = _pkg_literal_froms(spec) and env.child is not False
                    if name == "from":
                        literal = literal and _pkg_literals(T, a, b, _PKG_LITERAL_SOURCE)
                    self._pkg_body(spec, replace(env, child=literal), ctx)
                elif name == "filesMatching":
                    self._pkg_mark(st, i)
                    for s in _walk_stmts(spec):
                        if any(x.kind == "id" and x.name in _PKG_DANGER - {"configurations", "dependencies"} for x in s.toks):
                            return False
                else:
                    self._pkg_body(spec, env, ctx)
            if k < n:
                return _is_op(T[k], ".", "?.") and self._pkg_ok(st, k + 1, env, ctx)
            return True
        return False

    def _conditional(self, ctx: _Ctx) -> bool:
        return "?control" in ctx.heads or (ctx.nested and ctx.edge is None)

    def _emit_global(self, ctx: _Ctx, pos: int, g: str | None, m: str | None, certain: bool,
                     owner: tuple | None) -> None:
        """A module-wide exclusion. `owner` are the heads that own it, or None when it cannot be placed
        (then it lands, uncertain, on the declaring module and the modules below)."""
        placed = owner is not None
        self.excls.append(Claim("gexcl", certain and placed and not self._conditional(ctx), owner or (), placed, pos,
                                gexcl=(g, m, self._line(pos))))

    def _record(self, ctx: _Ctx, T: list, i: int, g: str | None, m: str | None, ok: bool) -> None:
        """Place one exclusion found at the token T[i] (an `exclude`, `transitive = false`, ...)."""
        pos = T[i].pos
        prefix = self._prefix(T, i)
        bare = prefix is not None and (not prefix or prefix in (["it"], ["delegate"], ["this"]))
        in_dm = bare and self._in_dependency_management(ctx)
        key = self._dm_entry_key(ctx) if in_dm else None
        if key:
            self.excls.append(Claim("eexcl", False, (), False, pos, text=key, gexcl=(g, m, self._line(pos))))
        if bare and ctx.edge is not None:
            ctx.edge.append((g, m, ok and ctx.edge_certain and not in_dm, self._line(pos)))
            if in_dm:           # the dependency management plugin: it applies transitively as well
                self._emit_global(ctx, pos, g, m, False, None)
            return
        name: str | None = None
        owner: tuple | None = None
        if prefix is not None and prefix[:1] == ["configurations"]:
            name = prefix[1] if len(prefix) == 2 else None
            owner = self._owner_heads(ctx.heads)
        elif bare:
            name, k = self._cfg_from_heads(ctx.heads)
            if k is not None and ctx.mode == "general":
                owner = ctx.heads[:k]
        if owner is None:
            self._emit_global(ctx, pos, g, m, False, None)
            return
        cls = self._cfg_class(name)
        if cls == "skip":
            return
        self._emit_global(ctx, pos, g, m, ok and cls == "certain", owner)

    def _facts(self, st: Stmt, ctx: _Ctx) -> None:
        """Record the exclusions and replacements of one statement: `exclude`, `transitive = false`,
        `substitute` and `useTarget`. Each token is read once, wherever it is; one that cannot be placed
        becomes an uncertain exclusion on the declaring module (nothing is dropped silently)."""
        if self.unbalanced:
            return
        T = st.toks
        self._pkg_check(st, ctx)
        for i, t in enumerate(T):
            if t.kind != "id" or t.name not in _FACT_NAMES or t.pos in self._fact_seen:
                continue
            self._fact_seen.add(t.pos)
            name = t.name
            if name == "exclude":
                nxt = T[i + 1] if i + 1 < len(T) else None
                if nxt is not None and nxt.kind == "op" and nxt.text == ":":
                    # a map key (`fileTree(dir: d, exclude: [...])`): a file filter unless it is read as a dependency's
                    if ctx.mode != "deps" and not any(_dep_head(h) for h in ctx.heads):
                        continue
                    self._record(ctx, T, i, None, None, False)
                    continue
                rng = self._arg_range(T, i)
                if rng is None:
                    self._record(ctx, T, i, None, None, False)
                    continue
                g, m, ok = self._exclude_args(T, *rng)
                if self._single is not None:
                    self._excl_str.add(self._single)
                if self._is_file_filter(T, i, rng, ctx):
                    continue
                self._record(ctx, T, i, g, m, ok)
            elif name in _TRANSITIVE_NAMES:
                value = self._transitive_value(T, i)
                if value is None:
                    continue            # a read, not a setting
                if value == "true":
                    continue
                self._record(ctx, T, i, None, None, value == "false")
            elif name == "substitute":
                g, m = self._substituted(T, i)
                self._emit_global(ctx, t.pos, g, m, False, self._owner_heads(ctx.heads))
            elif name == "useTarget":
                self._emit_global(ctx, t.pos, None, None, False, self._owner_heads(ctx.heads))
            elif name == "withDependencies":
                if self._with_dependencies_removes(st, i):
                    self._emit_global(ctx, t.pos, None, None, False, None)
        work = [t.inner for t in T if t.kind == "str" and t.inner]
        while work:                 # code inside `${...}`: whatever it excludes cannot be placed, so it is uncertain
            for t in work.pop():
                if t.kind == "str":
                    if t.inner:
                        work.append(t.inner)
                elif t.kind == "id" and t.name in _FACT_NAMES and t.pos not in self._fact_seen:
                    self._fact_seen.add(t.pos)
                    self._emit_global(ctx, t.pos, None, None, False, None)

    def _module_replacement(self, st: Stmt, ctx: _Ctx) -> None:
        """`modules { module('g:a') { replacedBy('x:y') } }`: g:a is replaced, so it may be gone (uncertain)."""
        T = st.toks
        if self.unbalanced or len(T) < 2 or T[0].kind != "id" or T[0].name != "module" or T[-1].kind != "block"                 or T[0].pos in self._fact_seen:
            return
        self._fact_seen.add(T[0].pos)
        if not any(any(x.kind == "id" and x.name == "replacedBy" for x in b.toks) for b in st.blocks[T[-1].index].stmts):
            return
        g = m = None
        if len(T) == 5 and _is_open(T[1], "(") and T[2].kind == "str" and not T[2].interp and T[3].text == ")":
            parts = T[2].value.split(":")
            if len(parts) >= 2 and _PLAIN.fullmatch(parts[0]) and _PLAIN.fullmatch(parts[1]):
                g, m = parts[0], parts[1]
        self._emit_global(ctx, T[0].pos, g, m, False, ctx.heads if ctx.placed else None)

    def _component_rules(self, st: Stmt, ctx: _Ctx) -> None:
        """Inside `components { }`: a `withDependencies { }` that removes dependencies. (Outside `components`
        every `withDependencies` is recorded by `_facts`.) Other component rules add nothing."""
        T = st.toks
        for i, t in enumerate(T if not self.unbalanced else ()):
            if t.kind == "id" and t.name == "withDependencies" and t.pos not in self._fact_seen:
                if self._with_dependencies_removes(st, i):
                    self._fact_seen.add(t.pos)
                    self._emit_global(ctx, t.pos, None, None, False, ctx.heads if ctx.placed else None)

    def _with_dependencies_removes(self, st: Stmt, i: int) -> bool:
        """True when the `withDependencies` at st.toks[i] removes dependencies, or its body cannot be read (a variable,
        a method reference). A body that only adds dependencies adds nothing."""
        T = st.toks
        j = i + 1
        blocks: list = []
        if j < len(T) and T[j].kind == "block":
            blocks = [T[j]]
        elif j < len(T) and _is_open(T[j], "("):
            m = _match(T, j)
            inside = T[j + 1:m] if m is not None else T[j + 1:]
            if len(inside) == 1 and inside[0].kind == "block":      # `withDependencies({ ... })`: nothing else is read
                blocks = [inside[0]]
        if not blocks:
            return True
        return not all(_only_adds(st.blocks[b.index].stmts) for b in blocks)

    def _declared(self, name: str) -> bool:
        """True when the file declares a variable or parameter of that name anywhere (from tokens)."""
        return name in self.declared

    def _in_dependency_management(self, ctx: _Ctx) -> bool:
        return any(h.split("(")[0].strip() == "dependencyManagement" for h in ctx.heads)

    @staticmethod
    def _dm_entry_key(ctx: _Ctx) -> str | None:
        """`x:y` of `dependencySet(group: 'x', ...) { entry('y') { ... } }`, or None when it cannot be read."""
        o = ctx.owners
        if len(o) < 2 or o[-1][0] != "entry" or o[-2][0] != "dependencySet":
            return None
        entry = re.match(r"""^entry\s*\(?\s*["']([^"'$]+)["']\s*\)?,?$""", o[-1][1])
        group = re.search(r"""\bgroup\s*[:=]\s*["']([^"'$]+)["']""", o[-2][1]) \
            or re.match(r"""^dependencySet\s*\(\s*["']([^"':$]+)[:"']""", o[-2][1])
        return f"{group.group(1)}:{entry.group(1)}" if entry and group else None

    def _transitive_value(self, T: list, i: int) -> str | None:
        """"false", "true" or "?" for `transitive = v`, `transitive v`, `isTransitive = v`, `setTransitive(v)`;
        None when the token is not a setting."""
        n = len(T)
        name = T[i].name
        if i + 1 >= n:
            return None
        nxt = T[i + 1]
        if nxt.kind == "op" and nxt.text == "=":
            val = T[i + 2:]
        elif _is_open(nxt, "(") and name == "setTransitive":
            m = _match(T, i + 1)
            val = T[i + 2:m] if m is not None else T[i + 2:]
        elif name == "transitive" and nxt.kind in ("id", "str", "num"):
            val = T[i + 1:]
        else:
            return None
        if val and val[-1].kind == "block":
            val = val[:-1]
        if len(val) == 1 and val[0].kind == "id" and val[0].name in ("true", "false"):
            return val[0].name
        return "?"

    def _substituted(self, T: list, i: int) -> tuple[str | None, str | None]:
        """(group, artifact) of the `module('g:a')` that `substitute` replaces; (None, None) for any other form."""
        j = i + 1
        if j < len(T) and _is_open(T[j], "("):
            j += 1
        if j + 3 < len(T) and T[j].kind == "id" and T[j].name == "module" and _is_open(T[j + 1], "(") \
                and T[j + 2].kind == "str" and not T[j + 2].interp and T[j + 3].text == ")":
            parts = T[j + 2].value.split(":")
            if len(parts) >= 2 and _PLAIN.fullmatch(parts[0]) and _PLAIN.fullmatch(parts[1]):
                return parts[0], parts[1]
        return None, None

    # -- add ------------------------------------------------------------------------------------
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

    def _receiver(self, T: list, ai: int, params: tuple = ()) -> tuple[str | None, str | None]:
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
            return (None, None) if core[0].name == "project" or core[0].name in params else (core[0].name, None)
        if len(core) == 4 and core[0].kind == "id" and core[0].name == "project" and _is_open(core[1], "(") \
                and core[2].kind == "str" and core[3].text == ")" and not core[2].interp:
            path = core[2].value
            return f"project('{path}')", path
        return "?", None

    def _add(self, st: Stmt, ctx: _Ctx, ai: int) -> None:
        T = st.toks
        head, path = self._receiver(T, ai, ctx.params)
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
                self.leftover(st, items[0][0], items[0][1], c2)
                start = items[0][1] + 1
            parsed = self._items(st, start, hi, c2)
            edge: list = []
            self._run(st, parsed.ops, c2, False, True, edge)
            if rest_from == len(T) - 1 and T[rest_from].kind == "block" and any(
                    op[0] in ("dep", "ref", "unres", "alias") for op in parsed.ops):
                self.walk(st.blocks[T[rest_from].index].stmts,
                          replace(c2, nested=True, exempt=True, edge=edge, edge_certain=True))
                return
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
        has_items = any(op[0] in ("dep", "ref", "unres", "alias") for op in parsed.ops)
        certain = (ctx.mode == "deps" and not ctx.nested and name in _CERTAIN_CONFIGS and parsed.clean
                   and form_ok and has_items)
        edge: list = []
        self._run(st, parsed.ops, ctx, certain, not ctx.exempt, edge)
        if body is not None:
            owners = ctx.owners + ((name, self.src(T, 0, body)),)
            if has_items:
                c2 = replace(ctx, nested=True, exempt=True, edge=edge, edge_certain=True, owners=owners)
            elif ctx.edge is not None:      # a call inside the body of a dependency: what it excludes is uncertain
                c2 = replace(ctx, nested=True, exempt=False, edge_certain=False, owners=owners)
            else:
                c2 = replace(ctx, nested=True, exempt=False, owners=owners)
            self.walk(st.blocks[T[body].index].stmts, c2)

    def _run(self, st: Stmt, ops: list, ctx: _Ctx, certain: bool, note: bool, edge: list | None = None) -> None:
        T = st.toks
        last: Claim | None = None
        for op in ops:
            k = op[0]
            if k == "dep":
                _, dep, ok, toks = op
                last = self._claim("dep", ctx, certain and ok, toks, toks[0].pos, dep=dep, shared=edge)
            elif k == "ref":
                _, ref, ok, toks = op
                last = self._claim("ref", ctx, certain and ok, toks, toks[0].pos, ref=ref, shared=edge)
            elif k == "alias":
                _, text, ok, toks = op
                last = self._claim("alias", ctx, certain and ok, toks, toks[0].pos, text=text, shared=edge)
            elif k == "unres":
                _, text, toks = op
                last = self._claim("unres", ctx, False, toks, toks[0].pos, text=text, shared=edge)
            elif k == "ext":
                if last is not None:        # `ext: 'jar'` in a map: the artifact alone, no transitive dependencies
                    last.excl.append((None, None, True, self._line(op[1])))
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
            if op[0] in ("dep", "ref", "alias"):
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
        if t0.kind == "id" and t0.name in ("rootProject", "project") and n >= 3 and T[lo + 1].text == "." \
                and T[lo + 2].kind == "id" and T[lo + 2].name in self.catalogs:
            self._catalog_item(st, lo + 2, hi, P)
            return
        if t0.kind == "id" and t0.name in self.catalogs and n >= 2 and (T[lo + 1].text == "." or _is_open(T[lo + 1], "[")):
            self._catalog_item(st, lo, hi, P)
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
        extra = sorted(set(d) - _MAP_KEYS)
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
            if "ext" in d:
                P.ops.append(("ext", d["ext"][2].pos))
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
                if t.pos not in self.ledger:
                    self._catalog_leftover(T, i, hi, ctx)
                if t.name in ("project", "findProject") and nxt is not None and _is_open(nxt, "("):
                    m = _match(T, i + 1)
                    self._ref(st, i, m if m is not None and m < hi else None, ctx)
                elif t.name == "projects" and nxt is not None and nxt.text == "." and i + 2 < hi \
                        and T[i + 2].kind == "id":
                    j = i + 2
                    ids = [T[j].name]
                    while j + 2 < hi and T[j + 1].text == "." and T[j + 2].kind == "id":
                        ids.append(T[j + 2].name)
                        j += 2
                    self._typed(st, i, ids, ctx)
            i += 1

    def _catalog_leftover(self, T: list, i: int, hi: int, ctx: _Ctx) -> None:
        """A catalog accessor outside a plain dependency notation: an uncertain dependency, as a quoted
        coordinate there is."""
        t = T[i]
        if t.name in ("findLibrary", "findBundle") and i + 1 < hi and _is_open(T[i + 1], "("):
            end = _match(T, i + 1)
            end = end + 1 if end is not None and end < hi else min(i + 6, hi)
            self._claim("alias", ctx, False, [t], t.pos, text=self.src(T, i, end))
            return
        if t.name not in self.catalogs:
            return
        if i and T[i - 1].kind == "op" and T[i - 1].text in (".", "?.", "*.") and not _project_prefix(T, i):
            return
        got = self._accessor(T, i, hi)
        if got is not None:
            self._claim("alias", ctx, False, [t], t.pos, text=self._alias_text(got[0], t.name))

    def _raw_coords(self, text: str, base: int, ctx: _Ctx) -> None:
        """Quoted coordinates in raw text that the lexer did not read as strings (slashy and multi-line
        strings, cut-off or desynchronised text): each one is an uncertain dependency."""
        for m in _RAW_COORD.finditer(text):
            pos = base + m.start() - 1
            if pos in self.ledger:
                continue
            content = m.group(1)
            tok = Token("str", content, pos, pos + len(content) + 2, value=content, masked=content, form="raw")
            kind, dep, _ = _coord(tok)
            if kind != "dep" and "$" in content:
                parts = content.split(":")
                if len(parts) >= 2 and _PLAIN.fullmatch(parts[1]) and _LETTER.search(parts[1]):
                    kind, dep = "dep", ("", parts[1], None)
            if kind == "dep":
                self._claim("dep", ctx, False, [tok], pos, dep=dep)

    def _str(self, t: Token, ctx: _Ctx) -> None:
        if t.pos in self._excl_str and t.pos not in self.ledger:
            self._mark([t], "excluded:exclude statement")      # the `g:a` of `exclude 'g:a'` is no dependency
            return
        kind, dep, _ = _coord(t)
        if t.pos not in self.ledger and kind in ("dep", "udep"):
            self._claim("dep", ctx, False, [t], t.pos, dep=dep)
        else:
            self._inner([t], ctx)
        if (t.form in ("slashy", "dollar-slashy", "triple-single", "triple-double") or not t.closed) \
                and len(t.value) > 3:
            self._raw_coords(t.value, t.pos + len(_FORMS[t.form][0]), ctx)

    def _block(self, st: Stmt, i: int, ctx: _Ctx) -> None:
        T = st.toks
        blk = st.blocks[T[i].index]
        if ctx.excluded:
            c2 = ctx
        elif ctx.mode == "deps":
            c2 = replace(ctx, nested=True, exempt=False, edge_certain=False)
        else:
            head = "".join("{}" if x.kind == "block" else x.text for x in T[:i])
            params: tuple = ()
            if head in ("allprojects", "subprojects") and blk.stmts:
                head, stmts, params = self._block_param(head, blk.stmts)
                blk = Block(blk.start, blk.end, stmts, blk.closed)
            c2 = replace(ctx, heads=ctx.heads + (head,), receiver=None, edge_certain=False, params=ctx.params + params,
                         span=(blk.start, blk.end))
        self.walk(blk.stmts, c2)

    def _block_param(self, head: str, stmts: list) -> tuple[str, list, tuple]:
        """`allprojects { p -> ... }`: (head, statements, parameter names). A block with one plain parameter that
        is never reassigned is the plain block, and `p.dependencies { }` is its own `dependencies { }`. Any other
        parameter form, or a reassigned parameter, gives the block an unplaceable head: its contents stay uncertain."""
        first = stmts[0]
        T0 = first.toks
        depth = 0
        arrow = None
        for j, t in enumerate(T0):
            if t.kind == "op" and t.text == "->" and depth == 0:
                arrow = j
                break
            if t.kind == "open" and t.text == "(":
                depth += 1
            elif t.kind == "close" and t.text == ")":
                depth = max(0, depth - 1)
            elif not (t.kind == "id" or (t.kind == "op" and t.text == ",")):
                break
        if arrow is None:
            return head, stmts, ()
        if arrow != 1 or T0[0].kind != "id" or self._reassigned(stmts, T0[0].name):
            return head + "(?params)", stmts, ()
        rest = T0[2:]
        if not rest:
            return head, stmts[1:], (T0[0].name,)
        controlled = rest[0].kind == "id" and rest[0].name in _CONTROL
        return head, [Stmt(rest, first.blocks, controlled)] + stmts[1:], (T0[0].name,)

    @staticmethod
    def _reassigned(stmts: list, name: str) -> bool:
        """True when `name` is assigned or declared again anywhere in the statements (nested blocks too)."""
        for st in _walk_stmts(stmts):
            T = st.toks
            for i, t in enumerate(T):
                if t.kind != "id" or t.name != name:
                    continue
                prev = T[i - 1] if i else None
                if prev is not None and prev.kind == "op" and prev.text in (".", "?.", "*."):
                    continue
                if prev is not None and prev.kind == "id" and prev.name in ("def", "val", "var"):
                    return True
                nxt = T[i + 1] if i + 1 < len(T) else None
                if nxt is not None and nxt.kind == "op" and nxt.text in _ASSIGN:
                    return True
        return False

    def _maps(self, st: Stmt, lo: int, hi: int, ctx: _Ctx) -> None:
        T = st.toks
        found: list[list] = []          # [key, value start, value end]
        stack: list[list[int]] = [[]]   # per bracket level: the entries waiting for their value end

        def resolve(level: list[int], j: int) -> None:
            for idx in level:
                found[idx][2] = j
            level.clear()

        for i in range(lo, hi):
            t = T[i]
            if t.kind == "open" and t.text in "([":
                stack.append([])
            elif t.kind == "close" and t.text in ")]":
                resolve(stack[-1], i)
                if len(stack) > 1:
                    stack.pop()
            elif t.kind == "op" and t.text == ",":
                resolve(stack[-1], i)
            if i >= hi - 2:
                continue
            key = t.name if t.kind == "id" else (t.value if t.kind == "str" and not t.interp else None)
            if key not in ("group", "name", "version") or T[i + 1].kind != "op" or T[i + 1].text not in (":", "="):
                continue
            if i > lo and T[i - 1].kind == "op" and T[i - 1].text in (".", "?.", "*."):
                continue
            found.append([key, i + 2, hi])
            stack[-1].append(len(found) - 1)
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

    def _task_cover(self, st: Stmt) -> list:
        """Per token: the row ("task ordering" / "evaluationDependsOn") whose call's own arguments hold it."""
        cover = st.cache.get("task")
        if cover is not None:
            return cover
        T = st.toks
        n = len(T)
        cover = [None] * n
        budget = 20 * n + 100
        if not self.unbalanced:
            for j, t in enumerate(T):
                if t.kind != "id" or t.name not in _TASK_ROWS or j + 1 >= n:
                    continue
                if j and not (T[j - 1].kind == "op" and T[j - 1].text in (".", "?.")):
                    continue
                nxt = T[j + 1]
                if _is_open(nxt, "("):
                    m = _match(T, j + 1)
                    if m is None:
                        continue
                    lo, hi = j + 2, m
                elif nxt.kind in ("op", "close", "semi", "nl"):
                    continue
                else:
                    lo, hi = j + 1, (n - 1 if T[n - 1].kind == "block" else n)
                row = _TASK_ROWS[t.name]
                for k in range(lo, hi):
                    budget -= 1
                    if budget < 0:
                        break
                    if cover[k] is None:
                        cover[k] = row
        st.cache["task"] = cover
        return cover

    def _ref_reason(self, st: Stmt, i: int, end: int) -> str | None:
        if self.unbalanced:
            return None
        for row in _REF_ROWS:
            if _MATCH[row.name](self, st, i, end):
                return row.name
        return None

    def _ref(self, st: Stmt, i: int, end: int | None, ctx: _Ctx) -> None:
        T = st.toks
        tok = T[i]
        if ctx.excluded == "substitute statement":
            ctx = replace(ctx, excluded=None)      # a project reference in `substitute` is an uncertain edge
        if end is None or end - i > _SPAN_LIMIT:
            # unclosed or very long: only the `project` token is claimed; the strings are read on their own
            if ctx.excluded:
                self._mark([tok], "excluded:" + ctx.excluded)
            else:
                self._claim("unres", ctx, False, [tok], tok.pos, text=self.src(T, i, min(i + 6, len(T))))
            return
        # strings already claimed by an enclosing project(...) call are not claimed again
        strs = [t for t in T[i + 2:end] if t.kind == "str" and t.pos not in self.ledger]
        reason = None if ctx.excluded else self._ref_reason(st, i, end)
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
        if ctx.excluded == "substitute statement":
            ctx = replace(ctx, excluded=None)
        if ctx.excluded:
            self._mark([tok], "excluded:" + ctx.excluded)
            return
        if not self.unbalanced and self._task_cover(st)[i]:
            self._mark([tok], "excluded:" + self._task_cover(st)[i])
            return
        self._claim("ref", ctx, False, [tok], tok.pos, ref=("typed", ".".join(ids)))

    # -- flat scans (nesting too deep): accounting only ---------------------------------------------------
    def flat(self, tokens: list) -> None:
        self.leftover(Stmt(tokens, [], False), 0, len(tokens), _Ctx())

    def raw_exclusions(self, tokens: list) -> None:
        """Unbalanced or too deep text: every `exclude`, `transitive`, `isTransitive`, `setTransitive`,
        `substitute` and `useTarget` token is one uncertain module-wide exclusion (nothing is placed)."""
        work = [tokens]
        found: list[Token] = []
        while work:
            for t in work.pop():
                if t.kind == "str":
                    if t.inner:
                        work.append(t.inner)
                elif t.kind == "id" and t.name in _FACT_NAMES:
                    found.append(t)
        for t in sorted(found, key=lambda x: x.pos):
            self.excls.append(Claim("gexcl", False, (), False, t.pos, gexcl=(None, None, self._line(t.pos))))

    def raw(self, text: str) -> None:
        """Everything the lexer may have cut off or never read: quoted coordinates, project references,
        typed accessors and group/name maps in the raw text, each an uncertain claim."""
        ctx = _Ctx()
        self._raw_coords(text, 0, ctx)
        for m in _RAW_REF.finditer(text):
            pos = m.start()
            if pos not in self.ledger:
                tok = Token("id", "project", pos, pos + 1, name="project")
                self._claim("ref", ctx, False, [tok], pos, ref=("path", m.group(2)))
        for m in _RAW_TYPED.finditer(text):
            pos = m.start()
            if pos not in self.ledger:
                tok = Token("id", "projects", pos, pos + 1, name="projects")
                self._claim("ref", ctx, False, [tok], pos, ref=("typed", m.group(1)[1:]))
        for m in _RAW_MAP.finditer(text):
            first, second = m.start(2) - 1, m.start(4) - 1      # the quotes of the two values
            if first in self.ledger or second in self.ledger:
                continue
            vals = {}
            for key in ("group", "name"):
                km = re.search(r"\b" + key + r"""\s*[:=]\s*['"]([A-Za-z0-9_.\-]+)['"]""", m.group(0))
                if km:
                    vals[key] = km.group(1)
            if len(vals) == 2:
                tok = Token("str", m.group(0), first, first + 1, value=m.group(0), masked=m.group(0))
                tok2 = Token("str", m.group(0), second, second + 1, value=m.group(0), masked=m.group(0))
                self._claim("dep", ctx, False, [tok, tok2], first, dep=(vals["group"], vals["name"], None))


def scan_build(text: str, kotlin: bool = False, catalogs=("libs",), names: BuildNames | None = None) -> BuildScan:
    """Read one Gradle build (or applied) script. Never raises.

    `catalogs` are the version catalog names whose `<name>.x.y` accessors are aliases; `names` are those declared by
    the other scripts of the project."""
    text = _strip_bom(text)
    lexed = tokenize(text, kotlin)
    a = _Analyzer(text, frozenset(catalogs), lexed.balanced)
    a.declared = _declared_names(lexed.tokens)
    a.unsafe = []
    a.custom = BuildNames()
    if lexed.deep:
        a.issues.append(f"nesting is deeper than {_MAX_DEPTH} levels; the file is read as unbalanced")
        a.flat(lexed.tokens)
    else:
        tree = build_tree(lexed.tokens)
        a.custom = _names_of(tree)
        if names is not None:
            a.custom.merge(names)
        for name, kind in a.custom.tasks.items():
            if kind != "zip":
                a._pkg_alias[name] = (kind == "weak", True)
        a.walk(tree, _Ctx())
        if lexed.balanced:
            a.packaging_net(tree)
    if not lexed.balanced:
        a.raw(text)        # the lexer may have lost sync: whatever it never read as a token is still seen
        a.raw_exclusions(lexed.tokens)
    if not lexed.balanced:
        for c in a.claims:
            c.certain = False
            c.placed = False
        a.ledger = {k: ("uncertain" if v == "certain" else v) for k, v in a.ledger.items()}
    return BuildScan(a.claims, a.nonlit, sorted(a.aliases), a.applies, a.wars, lexed.balanced,
                     a.ledger, a.dups, a.issues, a.excls, a.plugins, a.unread_tasks)


# -- settings files ---------------------------------------------------------------------------------

def _walk_stmts(stmts: list):
    stack = [list(reversed(stmts))]
    while stack:
        level = stack[-1]
        if not level:
            stack.pop()
            continue
        st = level.pop()
        yield st
        children = [s for b in reversed(st.blocks) for s in reversed(b.stmts)]
        if children:
            stack.append(children)


def _catalog_source(name: str, block: list, out: Settings) -> None:
    """Note where the catalog `name` is read from: `from(files("path"))`. Anything else that could add or
    replace aliases leaves it unknown; `version(...)` and `plugin(...)` cannot."""
    paths: list = []
    other = False
    for s in block:
        S = s.toks
        head = S[0].name if S and S[0].kind == "id" else ""
        if head in ("version", "plugin") and not s.blocks:
            continue
        words = [t.name for t in S if t.kind == "id"]
        strs = [t for t in S if t.kind == "str"]
        if head == "from" and words == ["from", "files"] and len(strs) == 1 and not strs[0].interp and not s.blocks:
            paths.append(strs[0].value)
        else:
            other = True
    if other or len(paths) > 1 or (name in out.catalog_files and paths):
        out.catalog_files[name] = None
    elif paths:
        out.catalog_files[name] = paths[0]


def _catalog_names(stmts: list, out: Settings, issue) -> None:
    understood = 0
    for st in _walk_stmts(stmts):
        T = st.toks
        if not T or T[-1].kind != "block":
            continue
        names, ci = _chain(T)
        if not names or names[-1] != "versionCatalogs" or ci != len(T) - 1:
            continue
        understood += 1
        for s in st.blocks[T[-1].index].stmts:
            S = s.toks
            if not S or S[0].kind != "id":
                continue
            if S[0].name in ("create", "maybeCreate", "register") and len(S) >= 4 and _is_open(S[1], "("):
                tok = _plain_str(S, 2, 3) if S[3].text == ")" else None
                if tok is None:
                    tok = S[2] if S[2].kind == "str" and not S[2].interp else None
                if tok is not None and tok.value:
                    if tok.value != "libs" and tok.value not in out.catalogs:
                        out.catalogs.append(tok.value)
                    if S[-1].kind == "block":
                        _catalog_source(tok.value, s.blocks[S[-1].index].stmts, out)
                    elif S[-1].text != ")" or sum(t.kind == "id" for t in S) > 1:
                        out.catalog_files[tok.value] = None
                else:
                    issue("a version catalog with a non-literal name is not resolved")
            elif len(S) == 2 and S[1].kind == "block" and S[0].name not in ("create", "maybeCreate", "register"):
                if S[0].name != "libs" and S[0].name not in out.catalogs:
                    out.catalogs.append(S[0].name)
                _catalog_source(S[0].name, s.blocks[S[1].index].stmts, out)
            else:
                out.catalog_files["*"] = None
    return understood


def scan_settings(text: str, kotlin: bool = False) -> Settings:
    """Includes, projectDir remaps, build file renames, includeBuild and version catalogs of a settings file."""
    out = Settings()
    text = _strip_bom(text)
    lexed = tokenize(text, kotlin)
    out.balanced = lexed.balanced
    work = [lexed.tokens]
    while work:
        for t in work.pop():
            if t.kind == "str":
                if t.inner:
                    work.append(t.inner)
            elif t.kind == "id" and t.name == "apply":
                out.apply_tokens += 1
    if out.apply_tokens:
        out.applies = scan_build(text, kotlin).applies

    def issue(msg: str) -> None:
        if msg not in out.issues:
            out.issues.append(msg)

    if lexed.deep:
        issue(f"nesting is deeper than {_MAX_DEPTH} levels; the file is read as unbalanced")
        return out
    tree = build_tree(lexed.tokens)
    understood = _catalog_names(tree, out, issue)
    words: list = []
    for st in _walk_stmts(tree):
        words += st.toks
    if sum(t.kind == "id" and t.name == "versionCatalogs" for t in words) > understood:
        out.catalog_files["*"] = None
    for i, t in enumerate(words):   # `defaultLibrariesExtensionName = "deps"` renames the `libs` accessor
        if t.kind == "id" and t.name == "defaultLibrariesExtensionName":
            named = next((x for x in words[i + 1:i + 5] if x.kind == "str" and not x.interp), None)
            if named is None:
                out.catalog_files["*"] = None
            else:
                out.catalogs.append(named.value)
                out.catalog_files[named.value] = out.catalog_files.get("libs", "gradle/libs.versions.toml")
    for st in _walk_stmts(tree):
        T = st.toks
        n = len(T)
        for i, t in enumerate(T):
            if t.kind != "id":
                continue
            prev = T[i - 1] if i else None
            if t.name in ("include", "includeBuild", "includeFlat"):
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
                elif t.name == "includeFlat":
                    shown = []
                    for a, b in items:
                        tok = _plain_str(T, a, b)
                        shown.append(f"'{tok.value}'" if tok is not None else _src(text, T, a, b))
                    issue(f"includeFlat {', '.join(shown)}: modules beside the build directory are not "
                          "modelled; project references to them stay unresolved")
                else:
                    tok = _plain_str(T, *items[0])
                    if tok is None:
                        issue("includeBuild with a non-literal argument not resolved; "
                              "composite-build substitution is not modelled")
                    else:
                        out.included.append(tok.value)
                        issue(f"includeBuild '{tok.value}': composite-build substitution is not modelled")
            elif t.name in ("projectDir", "buildFileName") and prev is not None and prev.kind == "op" \
                    and prev.text in (".", "?.") and i + 1 < n and T[i + 1].kind == "op" and T[i + 1].text == "=":
                prefix = T[:i - 1]
                while prefix and prefix[-1].kind == "op" and prefix[-1].text == "!":
                    prefix = prefix[:-1]           # findProject(':a')!!.projectDir
                path = None
                if len(prefix) >= 1 and prefix[-1].kind == "id" and prefix[-1].name == "rootProject" \
                        and t.name == "buildFileName":
                    path = ()
                elif len(prefix) >= 4 and prefix[-4].kind == "id" and prefix[-4].name in ("project", "findProject") \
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
