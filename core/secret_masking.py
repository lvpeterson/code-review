"""Hides secrets in the HTML report. Only strings are changed: no Finding, Route or ScanResult is written to.

Two layers. ``recognise`` finds a secret by the name it is given to, by the call or command it is given to, by its
shape, or by looking random, in any line or text. The findings add the rest and fail closed: for a rule that fires on a
secret, every literal of the flagged statement is hidden, and every literal given to a name the statement uses.
Whatever either layer hides on a finding's statement or on a shown line is a known secret, and is hidden wherever else it shows.

Where it cannot be told where a secret ends, more is hidden, not less. Every pass is linear in its text, and the
search for known secrets does not depend on how many there are.
"""
from __future__ import annotations

import bisect
import functools
import re

from checks.secrets import _DEFAULT_CREDS, _SECRET_NAME, _keep_name, is_placeholder

STARS = "****"


def mask(value: str) -> str:
    """The first four characters of a long value, two of a middling one, none of a short one. Never the length."""
    if len(value) >= 16:
        return value[:4] + STARS
    if len(value) >= 12:
        return value[:2] + STARS
    return STARS


# ── names ───────────────────────────────────────────────────────────────────

# a cheap look: only a text that holds one of these can give a value to a secret-sounding name
_FRAGMENT = re.compile(r"(?i)pass|pswd|pwd|pw|secret|token|salt|cred|key|pepper|licen")
_SECRET_PHRASE = re.compile(r"(?i)" + _SECRET_NAME)
_OTHER_SUFFIX = re.compile(
    r"(?:Url|URL|Uri|URI|Path|File|Type|Name|Field|Label|Message|Error|Msg|Regex|Pattern|Column|Header|Param|Endpoint"
    r"|Length|Policy|Validators?|Hashers?|Exception|Warning|View|Form|Serializer|Expiry|Expiration|Timeout|Id|ID)$"
    r"|(?i:_(?:url|uri|endpoint|validators|hashers|error|message|msg|label|column|input|view|form|exception|timeout"
    r"|hint|prompt|class|backends|words|names|fields|params|patterns?|re))$|(?i:tokeni[sz])")
_NAMED = re.compile(r"(?s)(?P<name>.*)")
_NAME_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")
_SECRET_WORDS = frozenset("pass pw pwd passwd password passwords passphrase secret secrets token tokens salt cred creds "
                          "credential credentials requirepass pepper apikey secretkey privatekey pswd passcode".split())
_SECRET_ENDINGS = ("pass", "pw", "pwd", "passwd", "password", "secret", "token", "salt", "passphrase")
_NOT_PASS = frozenset("compass bypass surpass trespass overpass underpass encompass".split())
# what stands before "key" in a key that signs or encrypts
_KEY_USES = frozenset("signing sign encryption encrypt encrypting decryption decrypt crypto cipher aes hmac jwt master "
                      "private secret api access auth license licence session app verification shared storage account "
                      "consumer client application logged in nonce priv stripe subscription".split())


@functools.lru_cache(maxsize=20000)
def _secret_name(name: str) -> bool:
    name = name[-200:]
    if not _FRAGMENT.search(name) or _OTHER_SUFFIX.search(name) or name.startswith(("Allow", "allow")):
        return False
    words = [w.lower() for w in _NAME_WORD.findall(name)]
    found = _SECRET_PHRASE.search(name) is not None
    for i, word in enumerate(words):
        if found:
            break
        found = word in _SECRET_WORDS or word.endswith(_SECRET_ENDINGS) and word not in _NOT_PASS \
            or word.startswith(("passw", "secret", "credential"))
        if not found and word.endswith(("key", "keys")):
            use = word[:word.rindex("key")] or (words[i - 1] if i else "")
            found = use in _KEY_USES
    return found and _keep_name(_NAMED.match(name))


# ── literals ────────────────────────────────────────────────────────────────

_OPENER = (r"""(?:(?<!\w)(?:[nN]?[qQ](?=')|[rRbBuUfF]{1,3}(?=["'])|[NL](?=["'])|\$@(?=")|@\$(?=")|[@$](?=["'])))?"""
           r"""(?:\"\"\"|'''|\\"|\\'|"|'|`)|%[qQwW][{(\[<|]|<<<?[~-]?(?P<hq>["']?)(?P<here>[A-Za-z_]\w{0,60})(?P=hq)""")
_LITERAL = re.compile(_OPENER)
_BODIES = {
    '"': re.compile(r'(?:\\[\s\S]|""|[^"\\\n])*'),
    "'": re.compile(r"(?:\\[\s\S]|''|[^'\\\n])*"),
    "`": re.compile(r"(?:\\[\s\S]|[^`\\])*"),
}
_DOUBLED = re.compile(r"""''[^\s'),;:+|&.\]}]|\"\"[^\s"),;:+|&.\]}]""")
_VERBATIM = re.compile(r'(?:""|[^"])*')
_PAIRS = {"{": "}", "(": ")", "[": "]", "<": ">"}
_LONGEST = 20000   # how far a value is followed


def _read_literal(text: str, at: int):
    """(content start, content end, position after) of the literal that opens at ``at``, or None."""
    m = _LITERAL.match(text, at)
    if not m:
        return None
    start = m.end()
    token = m.group()
    if m.group("here"):
        line = text.find("\n", start)
        if line < 0:
            return start, start, start
        pos = line + 1
        while pos < len(text):
            end = text.find("\n", pos)
            end = len(text) if end < 0 else end
            if text[pos:end].strip().rstrip(";,)") == m.group("here"):
                return line + 1, max(line + 1, pos - 1), end
            pos = end + 1
        return line + 1, len(text), len(text)
    if token[0] == "%":
        close = _PAIRS.get(token[-1], token[-1])
    elif token.endswith("'") and token[:-1][-1:] in ("q", "Q") and start < len(text):
        close = _PAIRS.get(text[start], text[start]) + "'"
        start += 1
    elif token.endswith(('"""', "'''")):
        close = token[-3:]
    elif token.endswith(('\\"', "\\'")):
        close = token[-2:]
        line = text.find("\n", start)
        end = text.find(close, start, len(text) if line < 0 else line)
        if end < 0:
            end = len(text) if line < 0 else line
            return start, end, end
        return start, end, end + 2
    else:
        quote = token[-1]
        if quote == "`":
            # it runs over lines only where a value can start: a lone backtick in prose ends with its line
            line = text.find("\n", start)
            if line >= 0 and text.find("`", start, line) < 0 \
                    and text[max(0, at - 20):at].rstrip(" \t")[-1:] not in ("", "\n", "=", "(", ",", ":", "+", "[", "{",
                                                                          "?", "|", "&"):
                return start, line, line
        if token in ("'", '"') and _DOUBLED.match(text, at):         # a value in doubled quotes, in a string that holds code
            line = text.find("\n", start)
            end = text.find(token * 2, start + 1, len(text) if line < 0 else line)
            if end > 0:
                return start + 1, end, end + 2
        body = _VERBATIM if "@" in token else _BODIES[quote]
        end = body.match(text, start).end()
        if text.startswith(quote, end):
            return start, end, end + 1
        line = text.find("\n", start)                       # not closed: the rest of the line
        end = len(text) if line < 0 else line
        return start, end, end
    end = text.find(close, start, start + _LONGEST)
    if end < 0:
        end = min(len(text), start + _LONGEST)
        return start, end, end
    return start, end, end + len(close)


_TOKEN = re.compile(r"(?P<ws>[ \t\r]+)|(?P<nl>\n)|(?P<lit>" + _OPENER + r")"
                    r"|(?P<comment>(?://|/\*|#(?!\{)|--(?=[ \t]))[^\n]*)"
                    r"|(?P<open>[(\[{])|(?P<close>[)\]}])|(?P<sep>[;,])|(?P<word>\w+)|(?P<other>[\s\S])")
_CONTINUES = frozenset("+.|&=\\,?:(")
_AFTER_LITERAL = "\0"


class _Lit:
    __slots__ = ("start", "end", "after", "prev", "before", "word")

    def __init__(self, start, end, after, prev, before, word):
        self.start, self.end, self.after = start, end, after
        self.prev, self.before, self.word = prev, before, word   # last mark, the mark before it, last word


def _expression(text: str, at: int, statement: bool = False):
    """(literals, end) of the expression at ``at``. With ``statement``, "," and ";" do not end it."""
    depth, seen, found = 0, False, []
    prev, before, word = "", "", ""
    stop = min(len(text), at + _LONGEST)
    while at < stop:
        m = _TOKEN.match(text, at)
        kind = m.lastgroup
        if kind in ("here", "hq"):
            kind = "lit"
        value = m.group()
        if kind in ("ws", "comment"):
            at = m.end()
            continue
        if kind == "nl":
            if depth <= 0 and seen and prev not in _CONTINUES:
                rest = text[at + 1:at + 200].lstrip()
                if not rest.startswith(("+", ".", "|", "&", "?", ":")):
                    break
            at = m.end()
            continue
        if kind == "lit":
            start, end, after = _read_literal(text, at)
            found.append(_Lit(start, end, after, prev, before, word))
            seen, at = True, max(after, at + 1)
            prev, before = _AFTER_LITERAL, prev
            continue
        if kind == "open":
            depth += 1
        elif kind == "close":
            if depth == 0 and not statement:
                break
            depth -= 1
        elif kind == "sep" and depth <= 0 and not statement:
            break
        elif kind == "word":
            word, seen = value, True
        before, prev = prev, value[-1]
        at = m.end()
    return found, at


# ── which literals of a value are not a secret ──────────────────────────────

_SAFE_KEYS = frozenset("""name type id algorithm algorithms alg encoding charset issuer audience expiresin expires_in
    runtime handler image region family arn role filename function_name providername method url uri path host user
    username username_field identity usernamefield""".split())
_PLAIN_VALUE = re.compile(
    r"(?i)^(?:utf-?(?:8|16|32)(?:le|be)?|ascii|us-ascii|latin-?1|iso-8859-1|aes|des|desede|rsa|ec|hs(?:256|384|512)"
    r"|rs(?:256|384|512)|hmac-?sha-?\d+|sha-?\d+|md5|pbkdf2\w*|aes/\w+/\w+|jks|pkcs12|sunjce|bc|bcfips|x\.509|hex"
    r"|base64|bearer|basic|token|required|optional|enabled|disabled|application/[\w.+-]+|text/[\w.+-]+)\s*$")
_DOTTED = re.compile(r"^[a-z_]+(?:\.[a-z_]\w*)+\.[A-Za-z_]\w*$")
_ROUTE = re.compile(r"^/[a-z_\-/<>{}:.]*$|^[\w\-./]*\.(?:html|htm|json|txt|pem|key|crt|yml|yaml|ejs|jsp)$")
_GETTERS = re.compile(r"(?i)^(?:getenv|env|environ|get|getstring|getproperty|getenvironmentvariable|lookupenv|config"
                      r"|fetch|lookup|var|secret|getparameter|getsecret|getsecretvalue|setting)$")
_PROMPTS = frozenset(("input", "getpass", "prompt"))
# calls that look for the literal in another text, or take it apart: it is not the value
_TEXT_CALLS = frozenset(("compile", "strip", "lstrip", "rstrip", "split", "rsplit", "startswith", "endswith", "join"))

_REF = (r"(?:\$\{\{?\s?[A-Za-z_][\w.\-]{0,100}\s?\}?\}|\$\([A-Za-z_][\w.\-]{0,100}\)|\{\{\s?[\w.\- |()]{1,100}\s?\}\}"
        r"|(?:var|local)\.[A-Za-z_][\w.\-]{0,100}|%\([A-Za-z_]\w{0,60}\)s|%[sdr]|\{[0-9]?\}"
        r"|%[A-Z_][A-Z0-9_]{1,60}%|\$(?:env:)?[A-Z_][A-Z0-9_]{1,60}|\$\{[A-Za-z_]\w{0,60}:?[-?=]?\}"
        r"|\$\{[A-Za-z_]\w{0,60}:?\?[^{}$\n]{0,200}\})")
# a value that is all one reference, or all one of the obvious stand-ins
_STAND_IN = re.compile(
    r"(?:(?i:bearer|basic|token) )?" + _REF + r"|[*]{3,}|[xX]{3,}|(?i:true|false|null|none|nil|undefined|example|dummy"
    r"|placeholder|redacted|your[_\-]?(?:password|secret|token|api[_\-]?key|key)(?:[_\-]here)?)"
    r"|<(?i:(?:your|my|the|a)[\w \-]{0,40}|password|secret|token|key|redacted|hidden)>|\.\.\.")
_REFERENCE_PARTS = re.compile(_REF)


def _nothing(value: str) -> bool:
    """A value that holds no secret: empty, or all of it one reference or one of the obvious stand-ins."""
    stripped = value.strip()
    if not stripped or _STAND_IN.fullmatch(stripped):
        return True
    if stripped.endswith(STARS) and len(stripped) <= 8:
        return True
    if "$" in stripped or "{" in stripped or "%" in stripped:        # "${A}:${B}": nothing but references
        rest = _REFERENCE_PARTS.sub("", stripped)
        return rest != stripped and not rest.strip(" :/-_.@,")
    return False


_PROSE_ARGUMENTS = frozenset(("description", "help_text", "help", "label", "message", "verbose_name"))
_INTEGRITY = re.compile(r"sha(?:256|384|512)-[A-Za-z0-9+/]{40,200}={0,2}")


def _values(text: str, literals: list, strict: bool = False, setter: bool = False):
    """The spans of the literals that are a secret, when they are the value of a secret-sounding name."""
    spans, key = [], ""
    for lit in literals:
        value = text[lit.start:lit.end]
        rest = text[lit.after:lit.after + 40].lstrip()
        if _nothing(value) or _PLAIN_VALUE.match(value) or _DOTTED.match(value):
            continue
        if len(value.strip()) < 3 and not re.search(r"\w", value):
            continue                              # a string's closing quote read as an opening one
        if not strict and (
                lit.prev == "=" and lit.word in _PROSE_ARGUMENTS and value.count(" ") >= 2
                # the name of a field, not its value: ["password"], PASSWORD = "Password"
                or lit.prev == "[" and re.fullmatch(r"[a-z_]+", value) and _secret_name(value)):
            continue
        if lit.prev == "=" and lit.before in ("=", "!"):
            continue                                                        # compared with something else
        if lit.prev == "(" and lit.word in _TEXT_CALLS and not strict:
            continue
        if lit.prev == "[":
            opener = text.rfind("[", max(0, lit.start - 80), lit.start)
            if opener > 0 and (text[opener - 1].isalnum() or text[opener - 1] in "_)]") and rest.startswith("]"):
                continue                                                    # environ["X"]
        if (rest.startswith("=>") or rest.startswith(":") and not rest.startswith("::")) \
                and lit.prev in ("{", ",", "("):
            key = value.lower()
            continue
        if lit.prev == ":" and lit.before == _AFTER_LITERAL and key in _SAFE_KEYS:
            continue
        if lit.prev in ("=", ":", ">") and lit.before != _AFTER_LITERAL and lit.word.lower() in _SAFE_KEYS:
            head = text[max(0, lit.start - 60):lit.start]
            if re.search(r"(?i)\b" + re.escape(lit.word) + r"\s{0,3}(?:=>|=|:)\s{0,3}[rbuf@$N]{0,2}[\"'`]?$", head):
                continue
        if lit.prev == "(" and re.match(r"^[A-Za-z_][\w.:/\-]*$", value):
            name_like = re.match(r"^[A-Z][A-Z0-9_]*$|^[a-z_.:/\-]+$|^[a-z]+(?:[A-Z][a-z]+)+$", value)
            if rest.startswith(",") and name_like and _secret_name(value):
                continue                                                    # put("password", ...)
            if _GETTERS.match(lit.word) and (name_like or _secret_name(value)):
                continue
            if not setter and not strict and name_like and _secret_name(value) and value.islower():
                continue                                                    # @RequestParam("password")
        if not strict and (lit.word in _PROMPTS and lit.prev == "(" or _ROUTE.match(value)):
            continue
        spans.append((lit.start, lit.end))
    return spans


# ── layer A: recognisers ────────────────────────────────────────────────────

_KINDS = {
    **dict.fromkeys("py pyw pyi js jsx ts tsx mjs cjs mts cts java kt kts scala groovy go cs vb php phtml inc rb erb "
                    "rake c h cpp hpp cc swift rs pl lua dart ex exs json".split(), "code"),
    **dict.fromkeys("sql pks pkb pls plsql pck prc fnc trg vw".split(), "sql"),
    **dict.fromkeys("tf tfvars hcl".split(), "tf"),
    **dict.fromkeys("xml config html htm cshtml vbhtml aspx ascx asax master jsp xhtml vue csproj props pom xaml svg "
                    "resx wsdl".split(), "markup"),
    **dict.fromkeys("sh bash zsh ksh ps1 psm1 bat cmd".split(), "shell"),
    "properties": "properties",
    **dict.fromkeys("md markdown rst".split(), "text"),                  # prose
}


def kind_of(filename: str) -> str:
    name = filename.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if name.startswith(("dockerfile", "makefile")) or name.endswith(".dockerfile"):
        return "shell"
    return _KINDS.get(name.rsplit(".", 1)[-1] if "." in name else "", "config")


_IDENT = re.compile(r"[A-Za-z_$@][\w$@]*(?:[.\-][\w$@]+)*")
_CLOSERS = re.compile(r"""(?:\\?["'`]|\]|\(\)|\))*""")
_TYPED = re.compile(
    r"(?:[ \t]*:[ \t]*|[ \t]+(?:As[ \t]+)?)(?:\[\]|\*)?[A-Za-z_][\w.]{0,60}"
    r"(?:[ \t]?\([\w, ]{0,20}\)|\[[\w, .\[\]]{0,60}\]|<[\w, .<>?\[\]]{0,60}>)?\??(?:[ \t]+(?:NOT[ \t]+NULL|CONSTANT))?"
    r"(?:[ \t]{0,3}\|[ \t]{0,3}[\w.]{1,40}(?:\[\])?){0,4}"
    r"(?:[ \t]*|\s{0,80}(?=:=))(?P<op>:?=)(?![=>])")          # PL/SQL may give the value on the next line
_OPERATOR = re.compile(r"[ \t]*(?P<op>:=|\?=|=>|===|!==|==|!=|<>|\+=|\.=|\?\?=|\|\|=|=|:(?![:=])|\?\?|\|\|"
                       r"|(?<=[ \t])(?:not[ \t]{1,3})?in(?=[ \t]{0,3}[\[({]))")
_PROPERTY = re.compile(r"[ \t]{0,3}\{[^{}\n]{0,60}\}[ \t]{0,3}(?P<op>=)")   # a C# property with a first value
_SPACES = re.compile(r"[ \t]*")
_LINE_HEAD = re.compile(r"""^[ \t]*(?:export[ \t]+|-[ \t]+|ENV[ \t]+|ARG[ \t]+|set[ \t]+|setx[ \t]+|\$env:)?"""
                        r"""["']?(?:[\w.\-]*[.:])?$""")
_BARE_LINE = re.compile(r"[^\n]*")
_BARE_WORD = re.compile(r"""[^\s;&|"'`)<>]*""")
_DEFINES = re.compile(r"\b(?:def|function|func|fn|fun|sub|class)[ \t]+$")
_NOT_A_CALL = re.compile(r"(?:Error|Exception|Warning|Field|View|Form|Serializer|Validator|Input|Widget|required"
                         r"|_required|Required|Mapping)$")


class _Text:
    """A text and the places of its lines and quotes."""

    def __init__(self, text: str):
        self.text = text
        self.breaks = [m.start() for m in re.finditer("\n", text)]
        self._quotes = None

    def line_start(self, at: int) -> int:
        i = bisect.bisect_left(self.breaks, at)
        return self.breaks[i - 1] + 1 if i else 0

    def odd_quotes(self, quote: str, start: int, end: int) -> bool:
        if self._quotes is None:
            self._quotes = {q: [] for q in "\"'`"}
            for m in re.finditer(r"""\\[\s\S]|["'`]""", self.text):
                if len(m.group()) == 1:
                    self._quotes[m.group()].append(m.start())
        places = self._quotes[quote]
        return (bisect.bisect_left(places, end) - bisect.bisect_left(places, start)) % 2 == 1


# words of a setting, and version numbers: a bare value that is one of these says nothing
_SETTING = re.compile(r"(?i)read|write|inherit|required|optional|[\^~]?v?\d{1,4}(?:\.\d{1,6}){2}(?:-[a-z]+\.?\d*)?")


def _bare(spans: list, text: str, start: int, end: int) -> None:
    value = text[start:end].rstrip()
    if value and not _nothing(value) and value[0] not in "*&!?" and value not in ("~", "{}", "[]") \
            and not _SETTING.fullmatch(value):
        spans.append((start, start + len(value)))


def _block(spans: list, info: _Text, name_at: int, value_at: int) -> None:
    """The indented lines under a YAML key whose value is a block or a list."""
    text = info.text
    indent = len(text[info.line_start(name_at):name_at]) - len(text[info.line_start(name_at):name_at].lstrip(" -"))
    pos = text.find("\n", value_at)
    listing = text[value_at:value_at + 1] not in ("|", ">")
    while 0 <= pos < len(text) - 1:
        end = text.find("\n", pos + 1)
        line = text[pos + 1:len(text) if end < 0 else end]
        body = line.lstrip()
        if body:
            depth = len(line) - len(body)
            if depth < indent or depth == indent and not (listing and body.startswith("- ")):
                break
            if listing and not body.startswith("- "):
                if text[value_at:value_at + 1] == "\n" and not re.search(r":(?:\s|$)", body):
                    _bare(spans, text, pos + 1 + depth, pos + 1 + len(line))        # the value on the next line
                break
            skip = 2 if listing else 0
            _bare(spans, text, pos + 1 + depth + skip, pos + 1 + len(line))
        pos = end


# the call that a value starts with
_MADE = re.compile(r"(?:new[ \t]+)?(?:\w{1,60}\.){0,6}(\w{1,80})\(")
# a value under ":" that has another value to fall back on
_HAS_FALLBACK = re.compile(r"""[^\n,;{}]{0,200}?(?:\|\||\?\?|\bor\b|\belse\b|\?(?![.>]))[^\n,;{}]{0,100}?["'`]""")


_WITH_PREFIX = re.compile(r"\{[\w@.\-]{1,30}\}[^\s{},]")      # {noop}value: how Spring says a password is stored


def _assignments(info: _Text, kind: str, spans: list, paired: list) -> None:
    """A secret-sounding name given a value, or called with one."""
    text = info.text
    done = 0                                   # values up to here have been read
    called = 0
    for m in _IDENT.finditer(text):
        name = m.group()
        if not _secret_name(name):
            continue
        before = bisect.bisect_right(paired, (m.start(), len(text))) - 1
        if before >= 0 and m.start() < paired[before][1]:
            continue                                    # one of several names that are given values together
        at = m.end()
        if text.startswith("(", at):
            if at >= called and not _NOT_A_CALL.search(name) \
                    and not _DEFINES.search(text, max(0, m.start() - 16), m.start()):
                literals, called = _expression(text, at)
                setter = re.search(r"(?:^|\.)(?:set|with)", name) is not None
                spans.extend(_values(text, literals, setter=setter))
        closers = _CLOSERS.match(text, at)
        op = None if closers.group() else _TYPED.match(text, at)
        op = op or _OPERATOR.match(text, closers.end()) or _PROPERTY.match(text, at)
        if not op:
            continue
        mark = op.group("op")
        value_at = _SPACES.match(text, op.end()).end()
        first = text[value_at:value_at + 1]
        # where the name starts: the quote of a quoted key is part of it, not a string around it
        head = m.start()
        if closers.group()[:1] in ("\"", "'", "`") and text[head - 1:head] == closers.group()[:1]:
            head -= 1
        if head != m.start():
            made = _MADE.match(text, value_at)
            if made and _NOT_A_CALL.search(made.group(1)):
                continue                        # "token": ValidationError("..."): a message about it
        quote = first if first in ("\"", "'", "`") else ""
        if quote and not closers.group().endswith(quote) \
                and re.match(r"[ \t]*(?:[),;+\]}.]|$)", text[value_at + 1:value_at + 8]) \
                and info.odd_quotes(quote, info.line_start(head), head):
            continue                                              # the quote closes a string: "password: " + x
        quoted = _LITERAL.match(text, value_at) is not None
        if not quoted and kind == "code" and first not in ("", "\n", "(", "[", "{") \
                and any(info.odd_quotes(q, info.line_start(head), head) for q in "\"'`"):
            continue                        # "NAME=value" inside a string: the string's end is not a new literal
        if kind == "text":
            # in prose a backtick after ":" opens a piece of code, and `Password=` is a name alone
            if quoted and not (quote == "`" and (mark == ":" or text[m.start() - 1:m.start()] == "`")):
                start, end, _ = _read_literal(text, value_at)
                spans.extend(_values(text, [_Lit(start, end, end + 1, "=", "", name)]))
            continue
        if kind in ("config", "properties", "shell") and not quoted \
                and (first not in ("(", "[", "{") or _WITH_PREFIX.match(text, value_at)):
            line_start = info.line_start(m.start())
            at_head = m.start() - line_start < 200 and _LINE_HEAD.match(text[line_start:m.start()])
            tight = op.start("op") == at and value_at == op.end()
            if at_head and kind != "shell":
                if first in ("", "\n", "|", ">"):
                    _block(spans, info, m.start(), value_at)
                elif value_at >= done:
                    done = end = _BARE_LINE.match(text, value_at).end()
                    comment = re.compile(r"[ \t]#").search(text, value_at, end)
                    _bare(spans, text, value_at, comment.start() if comment else end)
                continue
            in_flow = kind != "shell" and mark == ":" \
                and text[max(0, m.start() - 4):m.start()].rstrip(" \"'").endswith(("{", ","))
            if tight or in_flow or at_head and mark in ("=", ":", ":=", "?="):
                if value_at >= done:
                    done = _BARE_WORD.match(text, value_at).end()
                    _bare(spans, text, value_at, done)
                continue
        if mark == ":" and not quoted and first not in ("(", "[", "{"):
            next_line = re.compile(r"\s{0,200}[\"'`]").match(text, value_at) if first == "\n" else None
            if not next_line and not re.compile(r"(?:new[ \t]+)?[\w.]{1,80}\(").match(text, value_at) \
                    and not _HAS_FALLBACK.match(text, value_at):
                continue
        if value_at < done:
            continue
        literals, done = _expression(text, value_at)
        spans.extend((a, b) for a, b in _values(text, literals)
                     # PASSWORD_RESET = "password_reset": a constant that only says its own name
                     if not (name.isupper() and text[a:b].replace("_", "").lower() == name.replace("_", "").lower()))


# a secret-named setting that is looked up, followed by what stands in when it is not set
_FALLBACK = re.compile(
    r"""(?:(?:(?<!\w)(?i:getenv|lookupenv|getproperty|getenvironmentvariable|getstring|env|env\.fetch|environ\.get|config"""
    r"""|get|var)[ \t]{0,3}\(|(?<!\w)(?:ENV|env|environ|_ENV|_SERVER|[Cc]onfig(?:uration)?|cfg|conf|[Ss]ettings|opts"""
    r"""|options)[ \t]{0,3}\[)[ \t]{0,3}(?P<q>["'])(?P<name>[\w.\-:]{1,100})(?P=q)[ \t]{0,3}[\]),]"""
    r"""|(?<!\w)(?:process\.env|import\.meta\.env)\.(?P<attr>\w{1,100}))"""
    r"""(?:(?<=,)|(?:[ \t]{0,3}[\])]){0,4}(?:[ \t]{0,3}[!=]==?[ \t]{0,3}(?:null|nil|None|false))?)"""
    r"""\s{0,40}(?P<op>or\b|\|\||\?\?|\?:|\?(?![.>])|,"""
    r"""|\.[ \t]{0,3}(?:orElse|orElseGet|unwrap_or\w{0,10}|or_else|ifBlank|ifEmpty)\b)""")
# calls whose later arguments stand in for an earlier one
_FIRST_OF = re.compile(r"(?:\bcmp\.Or|requireNonNullElse|firstNonNull|firstNonBlank|defaultIfBlank|defaultIfEmpty"
                       r"|(?i:\bcoalesce))[ \t]{0,3}\(")


def _fallbacks(text: str, spans: list) -> None:
    done = 0
    for m in _FALLBACK.finditer(text):
        if m.end() < done or not _secret_name(m.group("name") or m.group("attr")):
            continue
        if m.group("op") == "," and not _FIRST_OF.search(text, max(0, m.start() - 60), m.start()):
            continue
        literals, done = _expression(text, m.end())
        spans.extend(_values(text, literals))


_TARGET = (r"""(?:[$@*&]{0,2}[A-Za-z_]\w{0,60}(?:(?:\.|->)\w{1,60}|\[[ \t]{0,3}["']?\w{0,60}["']?[ \t]{0,3}\]){0,5})""")
# several names given values in one statement
_TUPLE = re.compile(
    r"(?m)(?:^|[;{])[ \t]*(?:(?:export|const|let|var|val|final|auto|my)[ \t]+)?(?:list[ \t]{0,3})?(?:[(\[][ \t]{0,3})?"
    r"(?P<names>" + _TARGET + r"(?:[ \t]{0,3},[ \t]{0,3}" + _TARGET + r"){1,11})[ \t]{0,3}[)\]]?"
    r"(?:[ \t]+(?:string|\[\]byte))?[ \t]{0,3}(?::=|=(?![=>~]))[ \t]*")
_WRAPPED = re.compile(r"(?:array[ \t]{0,3})?[(\[]")
_STATEMENT_OVER = re.compile(r"[)\]][ \t\r]*(?:;|#|//|\n|$)")
_STILL_OPEN = re.compile(r"\s{0,80}[)\]}]")
_CALLED = re.compile(r"\w[ \t]?\(")
_DEFAULTED = re.compile(r"(?<![=!<>:])=(?![=>~])")
# { "Password", value }: an entry of a C# dictionary, not an array of names
_DICT_ENTRY = re.compile(r"""(?:^|(?<=[{,]))(?:\s{0,80}(?://[^\n]{0,200}\n|\#[^\n]{0,200}\n|/\*[^*]{0,200}\*/)){0,5}\s{0,80}\{\s{0,40}"(?P<name>[\w.\-:]{1,100})"\s{0,40},""")


def _entries(text: str, spans: list) -> None:
    done = 0
    for m in _DICT_ENTRY.finditer(text):
        if m.start() >= done and _secret_name(m.group("name")):
            literals, done = _expression(text, m.end())
            if re.compile(r"\s{0,80}(?:\}|$)").match(text, done) or literals and re.compile(
                    r"\s{0,80}/\*[^*\n]{0,200}\*/\s{0,80}\}").match(text, literals[-1].after):
                spans.extend(_values(text, literals))



def _values_in_turn(text: str, at: int):
    """([(literals, source)], end) of the values that "," separates from ``at`` on."""
    found = []
    while len(found) < 12:
        literals, end = _expression(text, at)
        found.append((literals, text[at:end]))
        if not text.startswith(",", end):
            return found, end
        at = end + 1
    return found, at


def _together(text: str, spans: list) -> list:
    """"a, b = x, y": names and values go together by position. Where that cannot be told, every literal on the right is
    hidden if one of the names is secret. Returns the places of the names that are certainly dealt with here: the others
    ("{ user, password = 'x', port = 1 }" is a list of names with defaults) are read as "name = value" as well."""
    paired, done = [], 0
    for m in _TUPLE.finditer(text):
        if m.start("names") < done:
            continue
        names = [re.findall(r"[A-Za-z_]\w*", target)[-1] for target in m.group("names").split(",")]
        secret = [_secret_name(name) for name in names]
        if not any(secret):
            continue
        values = None
        wrapped = _WRAPPED.match(text, m.end())
        if wrapped:
            values, done = _values_in_turn(text, wrapped.end())
            if not _STATEMENT_OVER.match(text, done):
                values = None
        if values is None:
            values, done = _values_in_turn(text, m.end())
            if len(values) != len(names) and _STILL_OPEN.match(text, done):
                continue                                    # parameters or arguments: a bracket is still open
        if len(values) == len(names) and not any(_CALLED.search(_QUOTED_TEXT.sub('""', v)) for _, v in values):
            values = [value for value, is_secret in zip(values, secret) if is_secret]
        spans.extend(_values(text, [lit for literals, _ in values for lit in literals]))
        if all(literals and not _DEFAULTED.search(_QUOTED_TEXT.sub('""', source)) for literals, source in values):
            paired.append(m.span("names"))
    return paired


# the name of a setting, where it is looked up: a subscript, or the first argument of a getter
_LOOKUP = re.compile(
    r"""(?:(?<!\w)(?i:getenv|lookupenv|getproperty|getenvironmentvariable|env|env::var|environ\.get|env\.fetch|config"""
    r"""|config\.get|getstring|getsecret|getparameter)[ \t]{0,3}\(|(?<!\w)(?:get|fetch)[ \t]{0,3}\((?=\s{0,40}["'][A-Z][A-Z0-9]*_)"""
    r"""|(?<=[\w)\]])\[)\s{0,40}(?P<q>["'])(?P<name>[A-Za-z_][\w.\-:/]{0,99})(?P=q)(?=\s{0,40}[\]),])""")


def _unnamed(text: str, spans: list) -> list:
    """The spans without those that are the name of a setting: a name is never a secret."""
    names = set()
    for m in _LOOKUP.finditer(text):
        name = m.group("name")
        if not (_TOKENS.search(name) or _JWT.search(name) or any(map(_random_part, _PART.findall(name)))):
            names.add(m.span("name"))
    if not names:
        return spans
    return [(a, b) for a, b in spans if _quoted_span(text, a, b) not in names]


_REVERSED = re.compile(r"(?:===|!==|==|!=|\.equals(?:IgnoreCase)?[ \t]{0,3}\()[ \t]{0,3}(?P<name>" + _IDENT.pattern + ")")
# request.getHeader("X-Api-Key").equals("value"), and the other way round
_LOOKED_UP = r"""[(\[]\s{0,60}(?P<q>["'])(?P<name>[\w.\-]{1,100})(?P=q)\s{0,60}(?:,[ \t]{0,3}(?:""|''|None|null)[ \t]{0,3})?[)\]]"""
_EQUALS = r"""\s{0,60}(?:===?|!==?|\.\s{0,3}(?:[eE]quals(?:IgnoreCase)?|contentEquals)[ \t]{0,3}\()\s{0,60}"""
# what may stand between the looked up value and the comparison: .trim(), .ToString(), ?? ''), as string)
_ADDED = r"""(?:\s{0,60}\??\.\w{1,40}\([ \t]{0,3}\)|[ \t]{0,3}(?:\?\?|\|\|)[ \t]{0,3}(?:""|'')[ \t]{0,3}\)|[ \t]{1,3}as[ \t]{1,3}string[ \t]{0,3}\)){0,3}"""
# request.getHeaders().getFirst, ((HttpServletRequest) req).getHeader, $request->header, req.headers?.
_REACHED_BY = r"""(?:\(\([\w.]{1,80}\)[ \t]{0,3}[\w.]{1,80}\)|[\w.$?]|->|\([ \t]{0,3}\)){0,120}"""
_COMPARED = re.compile(_LOOKED_UP + _ADDED + _EQUALS + r"""(?=[@$brf]?["'`])""")
_COMPARED_WITH = re.compile(r"""["'`]""" + _EQUALS + _REACHED_BY + _LOOKED_UP)
_NAME_FIRST = re.compile(r"""(?<![\w.])(?P<call>[\w.]{1,80})[ \t]{0,3}\(\s{0,20}:?(?P<q>["']?)(?P<name>[\w.\-:]{1,100})(?P=q)"""
                         r"""[ \t]{0,3},""")
_MESSAGE_CALL = re.compile(r"(?i)(?:error|flash|log|print|assert\w*|warn|info|debug|label|field|column|route|validator"
                           r"|message|render\w*|require\w*)$")
_NAME_VALUE = re.compile(
    r"""(?i)\b(?:name|key)["']?[ \t]{0,3}[:=][ \t]{0,3}["']?(?P<name>[\w.\-]{1,100})["']?[ \t]{0,3}(?:,\s{0,40}"""
    r"""|\r?\n[ \t]{0,40})["']?value(?:From)?["']?[ \t]{0,3}[:=][ \t]{0,3}""")
_DOCKER_ENV = re.compile(r"(?m)^[ \t]*(?:ENV|ARG)[ \t]+(?P<name>[\w.\-]{1,100})[ \t]+(?P<value>[^\s=\"']\S*)")
_TAG = re.compile(r"""<(?P<tag>[A-Za-z_][\w.:\-]*)(?P<attrs>\s(?:[^<>"']|"[^"\n]{0,4000}"|'[^'\n]{0,4000}'){0,500})?>""")
_ATTR = re.compile(r"""(?P<name>(?<![\w.:\-])[\w.:\-]{1,100})\s{0,3}=\s{0,3}"""
                   r"""(?:""(?P<dd>[^"\s=][^"\n]{0,4000})""|\\"(?P<e>[^"\\\n]{0,4000})\\["]"""
                   r"""|"(?P<d>[^"]{0,4000})"|'(?P<s>[^']{0,4000})')""")
_ELEMENT = re.compile(r"\s{0,200}(?:<!\[CDATA\[(?P<cdata>[\s\S]{0,4000}?)\]\]>|(?P<text>[^<]{1,4000})(?=</))")
_NEXT_VALUE = re.compile(r"\s{0,200}<value>(?P<text>[^<]{1,4000})</")
_VALUE_ATTRS = frozenset(("value", "connectionstring", "content", "default", "defaultvalue", "data"))


def _quoted_as(attribute) -> str:
    """The group that holds an attribute's value: quoted plainly, or with the quotes of a string around the markup."""
    return next(group for group in ("dd", "e", "d", "s") if attribute.group(group) is not None)


def _markup(info: _Text, spans: list) -> None:
    text = info.text

    def add(start, end):
        if not _nothing(text[start:end]):
            spans.append((start, end))

    for m in _TAG.finditer(text):
        attrs = m.group("attrs") or ""
        named = _secret_name(m.group("tag").rsplit(":", 1)[-1])
        if attrs:
            found = list(_ATTR.finditer(text, m.start("attrs"), m.end("attrs")))
            keyed = any(a.group("name").lower() in ("key", "name", "id", "type", "property")
                        and _secret_name(a.group(_quoted_as(a))) for a in found)
            if keyed:
                named = True
                for a in found:
                    if a.group("name").lower() in _VALUE_ATTRS:
                        add(*a.span(_quoted_as(a)))
        if not named or attrs.rstrip().endswith("/"):
            continue
        body = _ELEMENT.match(text, m.end())
        if body:
            group = "cdata" if body.group("cdata") is not None else "text"
            add(body.start(group), body.end(group))
        else:
            body = _NEXT_VALUE.match(text, m.end())
            if body:
                add(body.start("text"), body.end("text"))


_SQL_IDENTIFIED = re.compile(r"(?i)\bIDENTIFIED\s{1,20}(?:BY(?:\s{1,20}(?:PASSWORD|VALUES))?|WITH\s{1,20}\w{1,60}\s{1,20}"
                             r"(?:BY|AS))\s{1,20}")
_SQL_KEYWORD = re.compile(r"(?i)\b(?:PASSWORD|OLD_PASSWORD|SECRET|PASSPHRASE)[ \t]{1,20}(?=N?')")
_SQL_PROCEDURE = re.compile(r"(?i)\bsp_(?:addlogin|password|addlinkedsrvlogin|addapprole|setapprole)\b")
_SQL_WORD = re.compile(r"[^\s;,()\"']+")


def _sql(info: _Text, kind: str, spans: list) -> None:
    text = info.text
    for m in _SQL_IDENTIFIED.finditer(text):
        literal = _read_literal(text, m.end())
        if literal:
            if not _nothing(text[literal[0]:literal[1]]):
                spans.append(literal[:2])
            continue
        word = _SQL_WORD.match(text, m.end())
        if word and not (kind == "text" and re.fullmatch(r"[A-Za-z][a-z]*[.:]?|[A-Z]+", word.group())) \
                and word.group() not in ("the", "a", "an", "its", "their", "this"):
            _bare(spans, text, m.end(), word.end())
    for m in _SQL_KEYWORD.finditer(text):
        literal = _read_literal(text, m.end())
        start, end = literal[0], literal[1]
        if not _nothing(text[start:end]) and not (info.odd_quotes("'", info.line_start(m.start()), m.start())
                                                  and re.match(r"[ \t]*(?:[),;+]|$)", text[m.end() + 1:m.end() + 8])):
            spans.append((start, end))
    done = 0
    for m in _SQL_PROCEDURE.finditer(text):
        if m.end() < done:                                  # this line has been read
            continue
        line = text.find("\n", m.end())
        line = len(text) if line < 0 else line
        done, pos = line, m.end()
        while True:
            opener = _LITERAL.search(text, pos, line)
            if not opener:
                break
            start, end, pos = _read_literal(text, opener.start())
            if not _nothing(text[start:end]):
                spans.append((start, end))


_TOKENS = re.compile(
    r"(?:(?<![A-Za-z0-9])|(?<=\\[nrt]))(?:(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA)[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{16,}"
    r"|github_pat_\w{20,}|gl(?:pat|rt|dt|ptt|soat)-[0-9A-Za-z_\-]{16,}|xox[baprse]-[0-9A-Za-z\-]{10,}"
    r"|AIza[0-9A-Za-z_\-]{30,}|(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{10,}|npm_[A-Za-z0-9]{30,}"
    r"|sk-(?:proj-|ant-|svcacct-)?[A-Za-z0-9_\-]{32,}|SG\.[\w\-]{16,}\.[\w\-]{16,})")
_JWT = re.compile(r"(?:(?<![\w\-])|(?<=\\[nrt]))eyJ[\w\-]{4,}\.[\w\-]{4,}(?:\.[\w\-]*)?")
_CONNECTION = re.compile(r"(?i)(?<![\w$])(?:Password|Pwd|AccountKey|SharedAccessKey|SharedAccessSignature)"
                         r"(?P<eq>[ \t]{0,3}=[ \t]{0,3})(?P<value>\{[^}\n]{0,500}\}|[^;\"'`\n]+)")
_AUTHORITY = re.compile(r"//([^\s\"'`]*)")
# what may follow the "@" of a login: a host, perhaps with a port
_HOST = re.compile(r"(?:\[[0-9A-Fa-f:.]{2,60}\]|[\w\-.${}]{1,255})(?::(?:\d{1,6}|\$\{?\w{1,60}\}?))?"
                   r"(?=[/?#,;)\]}<>\\|]|$)")
# user:password@host without a scheme, as in the name of a container image. Before a host with a path, or after
# "image:", the password needs no digit
_NO_SCHEME = re.compile(r"(?<![\w/:.\-])(?!(?i:mailto|sips?|xmpp|acct):)[\w.\-]{1,60}:(?P<value>[^\s@/:\"']{4,200})"
                        r"@(?=(?P<host>[\w\-]{1,63}(?:\.[\w\-]{1,63}){1,10})(?P<path>(?::\d{1,6})?/)?)")
_PLAIN_USERS = frozenset(("git", "hg", "svn", "user", "username", "anonymous"))
_QUOTED_PAIR = re.compile(r"""(?P<q>["'])(?P<name>[A-Za-z_][\w.\-]{0,100})=(?P<value>(?:(?!(?P=q))[^&;\n]){1,500})(?P=q)""")
_PAIR = re.compile(r"""(?:[?&]|["'])(?P<name>[A-Za-z_][\w.\-]{0,100})=(?P<value>[^\s"'`&;|#]+)""")
_FLAG = re.compile(r"(?<![\w\-])(?P<flag>-{1,2}[A-Za-z][\w\-]{0,40})(?P<sep>=|[ \t]{1,10})")
_SECRET_FLAG = re.compile(r"(?i)(?:password|passwd|pwd|secret|token|api-?key|access-key|secret-key|passphrase"
                          r"|storepass|keypass)$")
_LISTED_FLAG = re.compile(r"(?<![\w\-])(?P<flag>-{1,2}[A-Za-z][\w\-]{0,40})[\"']?[ \t]{0,3},\s{0,40}(?![\s\-])")
_PASS_SOURCE = re.compile(r"(?<![\w\-])-{1,2}(?:src|dest)?pass(?:in|out)?[ \t]{1,10}[\"']?pass:")
_USER_PASSWORD = re.compile(r"""(?<![\w\-])(?:-u|--user|--proxy-user)(?:[ \t]{1,10}|=)?["']?[^\s"':]{1,200}:""")
_SHORT_FLAG = re.compile(r"(?:\b(?:mysql|mysqldump|mysqladmin|mariadb)\b[^\n|;&]{0,200}?[ \t]-p(?=[^\s])"
                         r"|\b(?:docker|podman|az|oras|helm registry)[ \t]{1,5}login\b[^\n|;&]{0,200}?[ \t]-p[ \t]{1,10}"
                         r"|\bsshpass\b[^\n|;&]{0,100}?[ \t]-p[ \t]{0,10})")
_ARGUMENT = re.compile(r"[^\s\"'`|;&]+")


def _argument(spans: list, text: str, at: int, prose: bool) -> None:
    literal = _read_literal(text, at)
    if literal and not text.startswith("<", at):
        start, end = literal[0], literal[1]
    else:
        word = _ARGUMENT.match(text, at)
        if not word or word.group().startswith(("-", "$")):
            return
        start, end = at, word.end()
        if prose and re.fullmatch(r"[A-Za-z]?[a-z]*[.,:)]?", word.group()):
            return
    value = text[start:end]
    if not _nothing(value) and not value.startswith("$"):
        spans.append((start, end))


def _login(rest: str) -> list:
    """[(start, end)] in ``rest``, the text after "//", of the passwords and tokens that stand before the host. With
    "user:password@" the password is one whatever follows the "@"."""
    last = rest.rfind("@")
    if last <= 0:
        return []
    cut = len(rest)
    while True:
        cut = rest.rfind("@", 0, cut)
        if cut <= 0 or _HOST.match(rest, cut + 1):
            break
    if cut <= 0:
        cut = last
        if ":" not in rest[:cut]:
            return []
    user = rest[:cut]
    colon = user.find(":")
    first = re.compile(r"[/?#](?!\{)").search(user)
    if first and (colon < 0 or colon > first.start() or user[colon + 1:first.start()].isdigit()):
        return []                                      # the "@" stands in a path or a query
    if colon < 0:
        return [] if user.lower() in _PLAIN_USERS or _nothing(user) else [(0, cut)]
    name, value = user[:colon], user[colon + 1:]
    empty = _nothing(value) or value == "x-oauth-basic"
    found = [] if empty else [(colon + 1, cut)]
    if name.lower() not in _PLAIN_USERS and not _nothing(name) and not re.fullmatch(r"[$#%]?\{.*\}", name) \
            and (empty or len(name) >= 16 or any(map(_random_part, _PART.findall(name)))):
        found.append((0, colon))                       # a token in the place of the user
    return found


def _flattened(text: str) -> str:
    """The text with the items of an argument list read as words of one command line. Places do not move."""
    return re.sub(r"""["'][ \t]{0,3},[ \t]{0,3}["']""", lambda m: " " * len(m.group()), text) if "," in text else text


def _shapes(info: _Text, kind: str, spans: list) -> None:
    """What can be told by its shape: tokens, connection strings, URLs, command lines."""
    text = info.text
    for pattern in (_TOKENS, _JWT):
        spans.extend(m.span() for m in pattern.finditer(text))
    if "=" in text:
        for m in _CONNECTION.finditer(text):
            before = text[max(0, m.start() - 4):m.start()].rstrip()
            tight = m.group("eq") == "=" and text.startswith(";", m.end()) and not before.endswith(".") \
                and "(" not in m.group("value")
            if before.endswith((";", ",", '"', "'")) or tight:
                start, end = m.span("value")
                if before.endswith(",") and "," in m.group("value"):
                    end = start + m.group("value").index(",")
                if not _nothing(text[start:end]):
                    spans.append((start, end))
        for pattern in (_PAIR, _QUOTED_PAIR):
            for m in pattern.finditer(text):
                name = m.group("name")
                if (name.lower() == "sig" or _secret_name(name)) and not _nothing(m.group("value")):
                    spans.append(m.span("value"))
    if "@" in text:
        for m in _NO_SCHEME.finditer(text):
            value = m.group("value")
            if not _nothing(value) and (len(value) >= 6 and re.search(r"\d", value) or m.group("path") and m.group("host").rsplit(".", 1)[-1].isalpha()
                    or re.search(r"\bimage[\"']?[ \t]{0,3}[:=][ \t]{0,3}[\"']?$", text[max(0, m.start() - 20):m.start()])):
                spans.append(m.span("value"))
        if "//" in text:
            for m in _AUTHORITY.finditer(text):
                spans.extend((m.start(1) + a, m.start(1) + b) for a, b in _login(m.group(1)))
    if "-" in text:
        prose = kind == "text"
        for m in _FLAG.finditer(text):
            if _SECRET_FLAG.search(m.group("flag")):
                _argument(spans, text, m.end(), prose)
        for m in _LISTED_FLAG.finditer(text):
            if _SECRET_FLAG.search(m.group("flag")) and not re.compile(r"[\"']?[\w\-]*[\"']?\s{0,3}[=:]").match(text, m.end()) \
                    and not re.search(r"(?:add_argument|option|Option)\(\s*[\"']?$", text[max(0, m.start() - 30):m.start()]):
                _argument(spans, text, m.end(), prose)
        flat = _flattened(text)
        for line in (text,) if flat == text else (text, flat):
            for pattern in (_PASS_SOURCE, _SHORT_FLAG):
                for m in pattern.finditer(line):
                    _argument(spans, line, m.end(), prose)
            for m in _USER_PASSWORD.finditer(line):
                word = _ARGUMENT.match(line, m.end())
                if word and not word.group().isdigit() and not _nothing(word.group()):
                    spans.append(word.span())


# ── command lines, calls and other listed forms ─────────────────────────────

_WORD_VALUE = r"""(?P<value>"[^"\n]{1,500}"|'[^'\n]{1,500}'|(?:\\.|[^\s"'|;&`]){1,500})"""


def _command(command: str, flag: str):
    return re.compile(r"(?<![\w\-])(?:" + command + r")(?![\w\-])[^\n|;&]{0,200}?[ \t]" + flag + _WORD_VALUE)


_COMMANDS = (
    ("-P", _command(r"sqlcmd|bcp|osql|isql|zip|unzip", r"-P[ \t]{0,5}")),
    ("-w", _command(r"ldap[a-z]{2,10}", r"-w[ \t]{0,5}")),
    ("-a", _command(r"redis-cli", r"-a[ \t]{1,5}")),
    ("-p", _command(r"mongo(?:sh|dump|restore|export|import)?|useradd|usermod", r"-p[ \t]{1,5}")),
    ("-p", _command(r"7z[ar]?", r"-p")),
    ("openssl", _command(r"openssl", r"-[kK][ \t]{1,5}")),
    ("htpasswd", _command(r"htpasswd", r"-[A-Za-z]{0,6}b[A-Za-z]{0,6}[ \t]{1,5}\S{1,200}[ \t]{1,5}\S{1,200}[ \t]{1,5}")),
    ("smbclient", _command(r"smbclient", r"""-U[ \t]{0,5}["']?[^\s"'%]{1,100}%""")),
    ("net", _command(r"net[ \t]{1,5}use", r"\\{2,4}[^\s\"']{1,200}[ \t]{1,5}(?!/)")),
    ("vault", _command(r"vault[ \t]{1,5}login", r"(?!-)(?![\w\-]{1,40}=)")),
    ("aws", _command(r"aws[ \t]{1,5}configure[ \t]{1,5}set",
                     r"[\w.]{0,100}(?:secret|token|password|access_key)[\w.]{0,40}[ \t]{1,5}")),
    ("echo", re.compile(r"\becho[ \t]{1,10}(?:-n[ \t]{1,10})?" + _WORD_VALUE + r"[ \t]{0,10}\|"
                        r"(?=[^\n]{0,200}?(?:--password-stdin|--with-token|--passphrase-fd|passwd\b|sudo[ \t]{1,5}-S))")),
)
# user/password, as Oracle's tools and addresses take it
_SLASH_LOGIN = (
    ("sqlplus", re.compile(r"\b(?:sqlplus|sqlldr|rman|expdp|impdp)\b[^\n|;&]{0,120}?[ \t][\"']?[\w$#.]{1,60}/" + _WORD_VALUE)),
    ("jdbc:oracle", re.compile(r"jdbc:oracle:\w{1,20}:[\w$#.]{1,60}/(?P<value>[^\s\"']{1,200})(?=@)")),
    ("", re.compile(r"(?m)^[ \t]*(?:CONNECT|CONN|Connect|Conn|connect|conn)[ \t]{1,10}[\w$#.]{1,60}/" + _WORD_VALUE)),
)
# (a word the text must hold, the kinds of file, a pattern whose group "value" is the secret)
_FORMS = (
    ("@", None, re.compile(r"(?<![\w.\-])[\w.\-]{1,60}:(?P<value>[^\s\"'`]{1,200})@(?:tcp6?|unix|udp)\(")),
    ("OPENROWSET", None, re.compile(r"OPENROWSET\s{0,5}\([^\n]{0,200}?'[^'\n]{0,200}'\s{0,5};\s{0,5}'[^'\n]{0,100}'"
                                    r"\s{0,5};\s{0,5}'(?P<value>(?:''|[^'\n]){1,200})'")),
    ("hooks.slack.com", None, re.compile(r"hooks\.slack\.com/services/\w{1,40}/\w{1,40}/(?P<value>\w{8,200})")),
    ("USERPWD", None, re.compile(r"""CURLOPT_(?:PROXY)?USERPWD[ \t]{0,3}(?:,|=>)[ \t]{0,3}["'][^:"'\n]{0,100}:"""
                                 r"""(?P<value>[^"'\n]{1,300})""")),
    ("IDENTIFIED", None, re.compile(r"(?i)\bIDENTIFIED\s{1,5}BY\s{1,5}[^\s;]{1,200}\s{1,5}REPLACE\s{1,5}" + _WORD_VALUE)),
    ("DEFINE", ("sql",), re.compile(r"(?im)^[ \t]*DEF(?:INE)?[ \t]{1,5}\w{0,30}(?:pass|pwd|pw|secret|token|key)\w{0,30}"
                                    r"[ \t]{0,3}=[ \t]{0,3}" + _WORD_VALUE)),
    ("return", ("code",), re.compile(r"""\breturn[ \t]{1,3}\[\]byte\((?P<value>"[^"\n]{1,300}"|`[^`\n]{1,300}`)""")),
    # text made into bytes and given to a key
    ("(", ("code",), re.compile(
        r"""(?i)(?<![a-z])[\w.]{0,40}(?:key|iv|secret|salt)(?![a-z])[^\n=]{0,40}?(?::=|=)[ \t]{0,3}(?:new[ \t]{1,3})?"""
        r"""(?:\[\]byte|(?:base64\.)?(?:standard_|urlsafe_)?b64decode|bytes\.fromhex|Buffer\.from"""
        r"""|(?:[\w.]{0,40}\.)?GetBytes|Convert\.FromBase64String|hexToBytes)\([ \t]{0,3}"""
        r"""(?P<value>[bru]{0,2}"[^"\n]{1,300}"|'[^'\n]{1,300}')""")),
    (".getBytes", ("code",), re.compile(r"""(?i)(?<![a-z])[\w.]{0,40}(?:key|iv|secret|salt)(?![a-z])[^\n=]{0,40}?="""
                                        r"""[ \t]{0,3}(?P<value>"[^"\n]{1,300}")\.getBytes""")),
    (".", ("code",), re.compile(r"""\b\w{1,40}\.(?:key|iv)[ \t]{0,3}=[ \t]{0,3}(?P<value>"[^"\n]{1,300}"|'[^'\n]{1,300}')""")),
    ("fetch", ("code",), re.compile(
        r"""\bfetch\(\s{0,3}["'][\w.\-]{0,60}(?i:pass|secret|token|key)[\w.\-]{0,40}["']\s{0,3}\)\s{0,3}\{\s{0,3}"""
        r"""(?P<value>"[^"\n]{1,300}"|'[^'\n]{1,300}')""")),
    ("http_basic", ("code",), re.compile(
        r"""http_basic[^\n]{0,100}?\|\s{0,3}\w{1,30}\s{0,3},\s{0,3}(?P<p>\w{1,30})\s{0,3}\|[^}]{0,300}?"""
        r"""(?<![\w.])(?P=p)\s{0,3}==\s{0,3}(?P<value>"[^"\n]{1,300}"|'[^'\n]{1,300}')""")),
)
_TERNARY = re.compile(r"(?<![\w$])(?P<name>[A-Za-z_$][\w$]{0,60})[ \t]{0,3}\?(?![.?:])[ \t]{0,3}")
# a setting whose value stands under "value:"
_NESTED_VALUE = re.compile(r"(?m)^[ \t]*(?:- )?(?P<name>[\w.\-]{1,100}):(?=[ \t]{0,5}(?:\{[ \t]{0,5}|\r?\n"
                           r"(?:[ \t]{1,40}(?!value:)\w{1,40}:[^\n]{0,200}\n){0,3}[ \t]{1,40})value:[ \t]{0,5}"
                           r"""(?P<value>"[^"\n]{1,500}"|'[^'\n]{1,500}'|[^\s,}"'|>][^\s,}]{0,500}))""")
_SHELL_VALUE = re.compile(r"(?<![\w.\-])(?P<name>[A-Za-z_]\w{0,60})=(?P<value>\([^)\n]{1,500}\)"
                          r"|(?:\\.|[^\s;&|\"'()`]){1,500})")
_HERE_STRING = re.compile(r"\bread\b[^\n]{0,80}?[ \t](?P<name>\w{1,60})[ \t]{0,3}<<<[ \t]{0,3}" + _WORD_VALUE)
# the name of a setting given first, and its value second
_NAME_ARGUMENT = re.compile(r"""(?:\(|\bsetattr\(\s{0,3}[\w.]{1,60}\s{0,3},)\s{0,20}(?P<q>["'])(?P<name>[\w.\-]{1,100})(?P=q)"""
                            r"""[ \t]{0,3},[ \t]{0,3}(?=[bru]{0,2}["'])""")
_INSERT = re.compile(r"(?i)\bINSERT\s{1,10}INTO\s{1,10}[\w.\[\]\"`]{1,120}\s{0,10}\((?P<columns>[^()]{1,600})\)\s{0,10}"
                     r"VALUES\s{0,10}\(")


def _quoted_span(text: str, start: int, end: int):
    """The span without the quotes around it."""
    while start < end and text[start] in "bru" and text[start + 1:start + 2] in ("\"", "'"):
        start += 1
    if end - start >= 2 and text[start] in "\"'`" and text[end - 1] == text[start]:
        return start + 1, end - 1
    return start, end


def _listed(info: _Text, kind: str, spans: list) -> None:
    """The listed commands and forms, where a value needs no secret-sounding name."""
    text = info.text

    def add(start, end):
        start, end = _quoted_span(text, start, end)
        value = text[start:end]
        if not _nothing(value) and value not in ("$", "-"):
            spans.append((start, end))

    if kind != "text":
        flat = _flattened(text)
        for line in (text,) if flat == text else (text, flat):
            for word, pattern in _COMMANDS + _SLASH_LOGIN:
                if word not in line:
                    continue
                for m in pattern.finditer(line):
                    add(*m.span("value"))
        for word, kinds, pattern in _FORMS:
            if word in text and (kinds is None or kind in kinds):
                for m in pattern.finditer(text):
                    add(*m.span("value"))
    if not _FRAGMENT.search(text):
        return
    for m in _NAME_ARGUMENT.finditer(text):
        if _secret_name(m.group("name")):
            literal = _read_literal(text, m.end())
            if literal and not _nothing(text[literal[0]:literal[1]]):
                spans.append(literal[:2])
    for m in _TERNARY.finditer(text):
        if not _secret_name(m.group("name")):
            continue
        first = _read_literal(text, m.end())
        if first:
            add(first[0], first[1])
            colon = re.compile(r"[ \t]{0,3}:[ \t]{0,3}").match(text, first[2])
        else:
            colon = re.compile(r"[^:?\n]{1,80}:[ \t]{0,3}").match(text, m.end())
        second = colon and _read_literal(text, colon.end())
        if second:
            add(second[0], second[1])
    if "value:" in text:
        for m in _NESTED_VALUE.finditer(text):
            if _secret_name(m.group("name")):
                add(*m.span("value"))
    if kind in ("shell", "config"):
        for m in _SHELL_VALUE.finditer(text):
            if _secret_name(m.group("name")):
                start, end = m.span("value")
                if m.group("value").startswith("("):
                    start, end = start + 1, end - 1
                add(start, end)
        for m in _HERE_STRING.finditer(text):
            if _secret_name(m.group("name")):
                add(*m.span("value"))
    if "INSERT" in text.upper():
        for m in _INSERT.finditer(text):
            columns = [c.strip(" \t\r\n[]\"`") for c in m.group("columns").split(",")]
            if not any(map(_secret_name, columns)):
                continue
            arguments, _ = _arguments(text, m.end())
            for column, literals in zip(columns, arguments):
                if _secret_name(column):
                    for lit in literals:
                        add(lit.start, lit.end)


# ── comments and strings, and the safety net ────────────────────────────────

_SAID = re.compile(r"(?<![\w$])(?P<name>(?i:licen[cs]e[ \-]key)|[A-Za-z_][\w.\-]{0,60})"
                   r"(?P<sep>[ \t]{0,3}[:=][ \t]{0,3}|[ \t]{1,3}is[ \t]{1,3}:?[ \t]{0,3})"
                   r"(?P<value>[^\s\"'`,;)(\[\]=:?\\][^\s\"'`,;)\\]{0,200})")
# ordinary words, and the placeholders of a query
_PLAIN_SAID = re.compile(r"[A-Za-z]{1,7}[.!?]?|[A-Z][a-z]+[.!?]?|[@:$%]?[a-z_]+|[@:$]\w+|[A-Z][A-Z_]+")


def _quiet_parts(info: _Text) -> list:
    """(start, end) of what stands inside string literals and comments."""
    text, at, found = info.text, 0, []
    while at < len(text):
        m = _TOKEN.match(text, at)
        kind = m.lastgroup
        if kind in ("lit", "here", "hq"):
            start, end, after = _read_literal(text, at)
            found.append((start, end))
            at = max(after, at + 1)
            continue
        if kind == "comment" or kind == "other" and m.group() == "*" and at - info.line_start(at) < 80 \
                and not text[info.line_start(at):at].strip():
            line = text.find("\n", at)
            end = len(text) if line < 0 else line
            found.append((at + 1, end))
            at = end
            continue
        at = m.end()
    return found


# what may follow the last word of a line: the ends of a comment or of a string in a string
_LINE_END = re.compile(r"""[ \t\r.;,!)\]}"'`]{0,8}(?:(?:\*/|-->|\\n)[ \t"';)]{0,8})?(?=\n|$)""")
# what stands for a value in a text about it: type names, and words that say whether one is needed
_ABOUT = frozenset("""str string int integer bool boolean bytes byte char number object any varchar nvarchar text float
    double list dict array optional secretstr secretstring securestring required none null nil hidden true false yes
    no empty unset missing invalid here value redacted undefined""".split())
_QUOTED_SETTING = re.compile(r"""(?<![\w$])(?P<name>[A-Za-z_][\w.\-]{0,60})[ \t]{0,3}[:=][ \t]{0,3}(?P<q>["'])"""
                             r"""(?P<value>[^\s"'\n]{1,200})(?P=q)""")


_GOES_ON = re.compile(r"[ \t]{0,8}[(,;.\-]")


def _setting(text: str, m, value: str, high: int) -> bool:
    """Whether "NAME=value" or "NAME: value" gives a value: not a word about one, and not the start of a sentence."""
    name, end = m.group("name"), m.start("value") + len(value)
    if "is" in m.group("sep").split():
        return False
    # with more words after it, a value only if it is given with "=", or does not read as the start of a sentence
    if not _LINE_END.match(text, end, high) and not (
            "=" in m.group("sep") or _GOES_ON.match(text, end, high) or re.search(r"\d|(?<=[a-z])[A-Z]", value)):
        return False
    if re.search(r"(?:[:@]param|[@\\]arg)[ \t]{1,3}$", text[max(0, m.start() - 12):m.start()]):
        return False
    low = value.lower()
    return low not in _ABOUT and low not in [w.lower() for w in _NAME_WORD.findall(name)] and low != name.lower() \
        and not ("_" in value and _secret_name(value)) and re.fullmatch(r"[A-Za-z][\w\-]{1,}", value) is not None


def _said(info: _Text, kind: str, parts: list, spans: list) -> None:
    """"password: x" or "the password is x", in a comment, a string or a text."""
    text = info.text
    for low, high in parts:
        pos = low
        while True:
            m = _SAID.search(text, pos, high)
            if not m:
                break
            name, value = m.group("name"), m.group("value").rstrip(".")
            if not (name.lower().startswith("licen") or _secret_name(name)):
                pos = m.start("sep")                    # "remove: token=x": the value of one name holds the next
                continue
            pos = m.end()
            if _nothing(value) or value in ("'", '"'):
                continue
            if kind != "text" and _secret_name(name) and _setting(text, m, value, high):
                spans.append((m.start("value"), m.start("value") + len(value)))
                continue
            strange = re.search(r"[^A-Za-z.!?]", value) is not None
            if (kind == "text" or "is" in m.group("sep").split()) and not (strange and len(value) >= 4):
                continue
            if kind == "text" and not re.search(r"\d", value) and m.group("sep").strip() != "=":
                continue
            if _PLAIN_SAID.fullmatch(value) or _DOTTED.match(value) or not re.search(r"[A-Za-z0-9]{2}", value) \
                    or value.lower() in _ABOUT \
                    or re.match(r"\$\{[A-Za-z_]\w{0,100}(?::?\?|\}$)", value):             # "${NAME:?message}"
                continue
            spans.append((m.start("value"), m.start("value") + len(value)))
        if kind != "text":
            for m in _QUOTED_SETTING.finditer(text, low, high):
                if _secret_name(m.group("name")) and not _nothing(m.group("value")) \
                        and m.group("value").lower() not in _ABOUT:
                    spans.append(m.span("value"))


_RUN = re.compile(r"""[^\s"'`:=&?,;@/]{8,}""")
_PART = re.compile(r"[^._\-]{8,}")
_LETTER_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")
_KIND_CHANGE = re.compile(r"(?<=[A-Za-z])[^A-Za-z0-9]{0,3}(?=\d)|(?<=\d)[^A-Za-z0-9]{0,3}(?=[A-Za-z])")
# digests and pins, ids and times: random to look at, and no secret
_PUBLIC = re.compile(r"(?i)(?<![A-Za-z0-9])(?:sha(?:1|224|256|384|512)[\-:=][A-Za-z0-9+/=_\-]+|md5:[0-9a-f]{32}"
                     r"|h1:[A-Za-z0-9+/]{43}=|[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}|\d{8}T\d{6}(?:\.\d+)?Z?"
                     r"|\d{4}-\d\d-\d\dT[\d:.+\-]{5,20}Z?|(?:ami|sg|subnet|vpc|vol|snap|rtb|igw|eni|nat|i)-[0-9a-f]{8,17}"
                     r"|(?:ssh-rsa|ssh-ed25519|ssh-dss|ecdsa-sha2-\w+)[ \t]+[A-Za-z0-9+/=]+"
                     r"|-----BEGIN [A-Z0-9 ]{0,40}(?:CERTIFICATE|PUBLIC KEY)(?: BLOCK)?-----[^-]{0,20000}"
                     r"|(?:(?:down_)?revision|revises)(?: id)?[ \t]{0,3}[:=][ \t]{0,3}[\"']?[0-9a-f]{8,40}"
                     r"|tar\.gz/[0-9a-f]{40}"
                     r"|0x[0-9a-f]{1,16}[ul]{0,3}|\d{2,5}[a-z]{1,2}\d{2,5}[a-z]{0,2})(?![A-Za-z0-9])"
                     r"|(?<=@)[0-9a-f]{40}(?![0-9A-Za-z])|#[0-9a-f]{6,8}(?![0-9A-Za-z])")


# escapes of a string or an address: their digits say nothing
_ESCAPES = re.compile(r"\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}|%[0-9A-F]{2}")


def _wordy(words: list, length: int) -> bool:
    """Made of words: long enough on average and, in a long value, most of the letters in words that can be said."""
    letters = sum(map(len, words))
    return letters >= 2.6 * len(words) and (
        length < 16 or sum(len(w) for w in words if re.search(r"[aeiouyAEIOUY]", w)) >= 0.65 * letters)


def _random_part(part: str) -> bool:
    digit = re.search(r"\d", part) is not None
    upper, lower = re.search(r"[A-Z]", part) is not None, re.search(r"[a-z]", part) is not None
    if digit and len(part) >= 32 and re.fullmatch(r"[0-9a-fA-F]+", part):
        return upper or lower
    words = _LETTER_WORD.findall(part)
    # long, and letters and digits keep taking turns: the body of a key, though its capitals look like words
    if len(part) >= 32 and upper and lower and len(_KIND_CHANGE.findall(part)) >= 5:
        return True
    if not words or _wordy(words, len(part)):
        return False
    if digit and (upper or lower) and len(_KIND_CHANGE.findall(part)) >= 2:
        return True
    if len(part) >= 16 and digit and upper and lower:
        return True
    return len(part) >= 24 and upper and lower and re.fullmatch(r"[A-Za-z0-9+]+", part) is not None


_WITHIN = re.compile(r"[^._\-{}()\[\]#$|<>]{8,}")     # the same, also cut where code joins text
# about 40 characters of base64 with "/" in them, as some cloud secrets are
_SLASHED = re.compile(r"(?<![\w+/=])(?=[A-Za-z0-9+]{0,47}/)[A-Za-z0-9+/]{38,48}(?![\w+/=])")


def _net(info: _Text, parts, spans: list) -> None:
    """Hides what looks random, whatever it is named. ``parts``: where to look, or None for all of the text."""
    text = info.text
    public = [m.span() for m in _PUBLIC.finditer(text)]
    starts = [a for a, _ in public]
    for low, high in ((0, len(text)),) if parts is None else parts:
        for m in _SLASHED.finditer(text, low, high):
            value = m.group()
            words = _LETTER_WORD.findall(value)
            if re.search(r"\d", value) and re.search(r"[A-Z]", value) and re.search(r"[a-z]", value) \
                    and not _wordy(words, len(value)) and not any(a <= m.start() < b for a, b in public):
                spans.append(m.span())
        for run in _RUN.finditer(text, low, high):
            start, end = run.span()
            value = run.group()
            if "<" in value or ">" in value:                                     # the tags around it
                head = re.match(r"[<\w.\-]{0,100}>", value)
                start += head.end() if head else 0
                tail = re.search(r"<[\w.\-!\[]{0,100}>?$", text[start:end])
                end = start + tail.start() if tail else end
            while start < end and text[start] in "([{<>\\":
                start += 1
            while end > start and text[end - 1] in ")]}<>.\\":
                end -= 1
            if end - start < 8:
                continue
            at = bisect.bisect_right(starts, start)
            if at and public[at - 1][1] > start or at < len(public) and public[at][0] < end:
                continue
            plain = _ESCAPES.sub(" ", text[start:end]).replace("](", ".")      # a Markdown link
            if any(_random_part(p) for pattern in (_PART, _WITHIN) for p in pattern.findall(plain)):
                spans.append((start, end))


_HEADER = re.compile(r"(?i)(?<![\w\-])(?:authorization|[\w\-]{0,40}(?:api-?key|auth-?token|secret|token))[\"']?"
                     r"[ \t]{0,3}[:,=][ \t]{0,3}[\"']?(?:(?:Bearer|Basic|Token|ApiKey)[ \t]{1,3})?"
                     r"(?P<value>[A-Za-z0-9._~+/=\-]{8,})")
_SCHEME = re.compile(r"\b(?:Bearer|Basic)[ \t]{1,3}(?P<value>[A-Za-z0-9._~+/=\-]{12,})")
# headers whose value is a secret, also when it is made of words
_NAMED_HEADER = re.compile(r"(?i)(?<![\w\-])(?:(?:private-token|x-auth-token)[\"']?[ \t]{0,3}[:,=][ \t]{0,3}[\"']?"
                           r"|authorization[\"']?[ \t]{0,3}[:,=][ \t]{0,3}[\"']?bearer[ \t]{1,3})"
                           r"(?P<value>[A-Za-z0-9._~+/=\-]{8,})")
_DEFAULT = re.compile(r"\$\{(?P<name>[\w.\-]{1,100}):[-=]?(?P<value>[^{}$\n\"']{1,500})\}")
_TF_VARIABLE = re.compile(r"\bvariable[ \t]{1,10}\"(?P<name>[\w\-]{1,100})\"[ \t]{0,10}\{[^{}]{0,600}?\bdefault[ \t]{0,20}=[ \t]{0,20}")
_SPACE_PROPERTY = re.compile(r"(?m)^[ \t]*(?P<name>[\w.\-]{1,100})[ \t]{1,20}(?P<value>[^\s=:][^\n]*)")
_SECURE_STRING = re.compile(r"(?i)\bConvertTo-SecureString[ \t]{1,10}(?:-String[ \t]{1,10})?(?=[\"'])")
# calls whose arguments are a password or a key: which arguments, None for all of them
_CALLS = {
    "getConnection": (2,), "PDO": (2,), "mysqli": (2,), "mysqli_connect": (2,), "mysql_connect": (2,),
    "NetworkCredential": (1,), "BasicAWSCredentials": (0, 1), "AwsBasicCredentials.create": None,
    "Credentials.new": None, "UsernamePasswordAuthenticationToken": (1,), "jwt.sign": (1,), "jwt.verify": (1,),
    "jwt.encode": (1,), "jwt.decode": (1,), "JWT.encode": (1,), "JWT.decode": (1,), "JWT::encode": (1,), "JWT::decode": (1,),
    "new Key": (0,), "SetBasicAuth": (1,),
    "setBasicAuth": (1,), "basicAuth": (0,), "HTTPBasicAuth": (1,), "basic_auth": (1,), "hmac.new": (0,),
    "hmac.New": (1,), "AES.new": (0, 2), "DES.new": (0,), "DES3.new": (0,), "Fernet": (0,), "SecretKeySpec": (0,),
    "createHmac": (1,), "createSecretKey": (0,), "createCipheriv": (1, 2), "createDecipheriv": (1, 2),
    "hash_hmac": (2,), "HMAC.hexdigest": (1,), "HMAC.digest": (1,), "openssl_encrypt": (2,), "openssl_decrypt": (2,),
    "NewCipher": (0,), "NewCookieStore": None, "HMACSHA1": (0,), "HMACSHA256": (0,), "HMACSHA384": (0,),
    "HMACSHA512": (0,), "HMAC256": None, "HMAC384": None, "HMAC512": None, "PBEKeySpec": (0,),
    "PasswordProtection": (0,), "signWith": None, "hmacShaKeyFor": None, "setUserPass": None, "setKey": (0,),
    "hexToBytes": None, "HEXTORAW": None, "SymmetricSecurityKey": None, "Rfc2898DeriveBytes": (0,),
    "PasswordDeriveBytes": (0,), "Authenticate": (1,), "ValidateUser": (1,), "StorageSharedKeyCredential": (1,),
    "wpdb": (1,), "ftp_login": (2,), "ldap_bind": (2,), "cookieParser": (0,), "login": (1,), "pymysql.connect": (2,),
    "MySQLdb.connect": (2,), "ssh.connect": (3,), "URLSafeSerializer": (0,), "URLSafeTimedSerializer": (0,),
    "SET_AUTHENTICATION": (2,), "SET_WALLET": (1,), "create_credential": (2,), "ENCRYPTBYPASSPHRASE": (0,),
    "DECRYPTBYPASSPHRASE": (0,), "ConstantTimeCompare": None, "password": (0,),
}
_CREDENTIAL_CALLS = re.compile(r"(?<![\w])(?P<call>" + "|".join(sorted(map(re.escape, _CALLS), key=len, reverse=True))
                               + r")[ \t]{0,3}[( ](?=[^\n]{0,300}[\"'])")
_AUTH_PAIR = re.compile(r"\bauth[ \t]{0,3}=[ \t]{0,3}(?=\()")
# a connection string with spaces between its parts
_SPACED_DSN = re.compile(r"(?<=[ \t])(?:password|pwd)=(?P<value>[^\s\"';&]+)")
_DSN_MARK = re.compile(r"(?i)\b(?:host|hostaddr|user|dbname|server|port)=")
# a constant that names a key, given something that looks like one
_KEY_CONSTANT = re.compile(r"(?<![\w$])(?:(?:[A-Z0-9]{1,30}_){0,6}(?:KEY|IV)|(?i:(?:aes|hmac|encryption|crypto|cipher|signing"
                           r"|master|jwt)_?(?:key|iv)))[ \t]{0,3}(?::=|=|:)[ \t]{0,3}(?=[bru]{0,2}[\"'`])")
_LOOKS_RANDOM = re.compile(r"(?=[^\d]{0,200}\d)(?=[^A-Za-z]{0,200}[A-Za-z])[A-Za-z0-9+/=_\-!@#$%^&*]{12,}")


def _named_forms(text: str, kind: str, spans: list) -> None:
    def add(start, end, prose=False):
        value = text[start:end]
        if not _nothing(value) \
                and not (prose and not (re.search(r"\d", value) and re.search(r"[A-Za-z]", value))):
            spans.append((start, end))

    for pattern in (_HEADER, _SCHEME):
        for m in pattern.finditer(text):
            add(*m.span("value"), prose=True)
    for m in _NAMED_HEADER.finditer(text):
        if m.group("value").lower().rstrip(".") not in _ABOUT | {"authentication", "authorization", "token", "tokens"}:
            add(*m.span("value"))
    if "${" in text:
        for m in _DEFAULT.finditer(text):
            if not m.group("value").startswith("?") and (
                    _secret_name(m.group("name")) or _FRAGMENT.search(text, max(0, m.start() - 60), m.start())):
                add(*m.span("value"))
    for m in _SECURE_STRING.finditer(text):
        literal = _read_literal(text, m.end())
        add(literal[0], literal[1])
    if "=" in text:
        for m in _SPACED_DSN.finditer(text):
            line_start = text.rfind("\n", max(0, m.start() - 400), m.start()) + 1
            if _DSN_MARK.search(text, max(line_start, m.start() - 400), m.start() + 400) \
                    and not re.match(r"[A-Za-z_][\w.]{0,100}\(|(?:password|pwd),?$", m.group("value")):    # password=get(
                add(*m.span("value"))
    if kind != "text":
        for m in _KEY_CONSTANT.finditer(text):
            literal = _read_literal(text, m.end())
            if literal and _LOOKS_RANDOM.fullmatch(text, literal[0], literal[1]):
                add(literal[0], literal[1])
        done = 0
        for m in _AUTH_PAIR.finditer(text):
            if m.end() < done:
                continue
            literals, done = _expression(text, m.end())
            if len(literals) > 1:
                add(literals[1].start, literals[1].end)
    _declared(text, kind, spans, add)
    if kind == "text":
        return
    done = 0
    for m in _CREDENTIAL_CALLS.finditer(text):
        if m.end() - 1 < done:
            continue
        call = m.group("call")
        if call == "password":                 # Ruby: ``password "x"``, alone on its line
            line_start = text.rfind("\n", max(0, m.start() - 80), m.start()) + 1
            if text[m.end() - 1] != " " or text[m.end():m.end() + 1] not in ("\"", "'") \
                    or text[line_start:m.start()].strip():
                continue
        arguments, done = _arguments(text, m.end())
        wanted = _CALLS[call]
        for i, literals in enumerate(arguments):
            if wanted is None or i in wanted:
                for lit in literals:
                    rest = text[lit.after:lit.after + 40].lstrip()
                    if not (lit.prev in ("{", ",") and rest.startswith(":")):       # a key of a dict of options
                        add(lit.start, lit.end)


def _declared(text: str, kind: str, spans: list, add) -> None:
    """A Terraform variable's default, and a property given with a space."""
    if kind == "tf":
        for m in _TF_VARIABLE.finditer(text):
            if _secret_name(m.group("name")):
                for lit in _expression(text, m.end())[0]:
                    add(lit.start, lit.end)
    if kind == "properties":
        for m in _SPACE_PROPERTY.finditer(text):
            if _secret_name(m.group("name")):
                add(m.start("value"), m.start("value") + len(m.group("value").rstrip()))


def _arguments(text: str, at: int):
    """(the literals of each argument, end) of the arguments that start at ``at``, after "(" or a space."""
    found = []
    while len(found) < 12:
        literals, at = _expression(text, at)
        found.append(literals)
        if not text.startswith(",", at):
            break
        at += 1
    return found, at


def recognise(text: str, kind: str) -> list:
    """The (start, end) spans of the secrets that can be told from ``text`` itself. ``kind``: "text" for a title or a
    description, else what ``kind_of`` says of the file."""
    info = _Text(text)
    spans: list = []
    _shapes(info, kind, spans)
    _named_forms(text, kind, spans)
    _listed(info, kind, spans)
    named = _FRAGMENT.search(text) is not None
    digests = [m.span() for m in _INTEGRITY.finditer(text)] if "sha" in text else []
    quiet = _quiet_parts(info) if kind == "code" or named and kind != "text" else None
    _net(info, quiet if kind == "code" else None, spans)
    if "IDENTIFIED" in text.upper() or named or _SQL_PROCEDURE.search(text):
        _sql(info, kind, spans)
    if not named:
        return _outside(_unnamed(text, spans), digests)
    paired = []
    if kind != "text":
        _fallbacks(text, spans)
        paired = _together(text, spans)
        _entries(text, spans)
    _said(info, kind, ((0, len(text)),) if kind == "text" else quiet, spans)
    _assignments(info, kind, spans, paired)
    if "<" in text:
        _markup(info, spans)
    for m in _COMPARED.finditer(text):
        literal = _read_literal(text, m.end()) if _secret_name(m.group("name")) else None
        if literal and not _nothing(text[literal[0]:literal[1]]):
            spans.append(literal[:2])
    for m in _COMPARED_WITH.finditer(text):
        opening = text.rfind(text[m.start()], max(0, m.start() - 300), m.start()) if _secret_name(m.group("name")) else -1
        if opening >= 0 and not _nothing(text[opening + 1:m.start()]):
            spans.append((opening + 1, m.start()))
    for m in _REVERSED.finditer(text):
        if not _secret_name(m.group("name")):
            continue
        head = text[max(0, m.start() - 300):m.start()].rstrip()
        if head[-1:] in ("\"", "'", "`"):
            opening = head.rfind(head[-1], 0, len(head) - 1)
            if opening >= 0:
                base = max(0, m.start() - 300)
                if not _nothing(head[opening + 1:-1]):
                    spans.append((base + opening + 1, base + len(head) - 1))
    done = 0
    for m in _NAME_FIRST.finditer(text):
        if m.end() >= done and _secret_name(m.group("name")) and not _MESSAGE_CALL.search(m.group("call")):
            literals, done = _expression(text, m.end())
            spans.extend(_values(text, literals))
    if kind != "text":
        for m in _NAME_VALUE.finditer(text):
            if _secret_name(m.group("name")):
                literal = _read_literal(text, m.end())
                if literal:
                    if not _nothing(text[literal[0]:literal[1]]):
                        spans.append(literal[:2])
                else:
                    _bare(spans, text, m.end(), _BARE_WORD.match(text, m.end()).end())
        if kind == "shell":
            for m in _DOCKER_ENV.finditer(text):
                if _secret_name(m.group("name")):
                    _bare(spans, text, m.start("value"), m.end("value"))
    return _outside(_unnamed(text, spans), digests)


def _outside(spans: list, digests: list) -> list:
    """The spans that are not part of a published digest, whose letters can look like a name and its value."""
    if not digests:
        return spans
    starts = [a for a, _ in digests]
    out = []
    for a, b in spans:
        at = bisect.bisect_right(starts, a) - 1
        if at < 0 or b > digests[at][1] + 2:
            out.append((a, b))
    return out


# ── private keys ────────────────────────────────────────────────────────────

_BEGIN = re.compile(r"-----BEGIN[ A-Z0-9]{0,40}PRIVATE KEY(?: BLOCK)?-{0,5}")
_END = re.compile(r"-----END[ A-Z0-9]{0,40}PRIVATE KEY(?: BLOCK)?-{0,5}")
_NO_BODY = re.compile(r"""(?:\\[rn]|["'`+,;)(\[\]{}\s.\-:])*""")
_KEY_RUN = re.compile(r"[A-Za-z0-9+/]{40}")
_AROUND_KEY_TEXT = re.compile(r"""^(?:[\s"'`+.&(\[{,|_\\]|\\[rn]|[bfru](?=["']))*|(?:\\[rn]|[\s"'`+.&)\]},;|_\\])*$""")
_KEY_TEXT = re.compile(r"[A-Za-z0-9+/=]*(?:\\[rn][A-Za-z0-9+/=]*)*")
_KEY_HEADER = re.compile(r"(?:Proc-Type|DEK-Info|Version|Comment|Charset|MessageID|Hash):")


def _key_text(rest: str) -> bool:
    """Whether a line can be part of a private key."""
    body = _AROUND_KEY_TEXT.sub("", rest)
    if _KEY_HEADER.match(body) or not body:
        return True
    if not _KEY_TEXT.fullmatch(body):
        return False
    return len(body) >= 16 or re.search(r"[\d+/=]|[a-z][A-Z]", body) is not None


def private_keys(lines: list) -> dict:
    """{line index: [(start, end)]} of the bodies of the private keys. The BEGIN and END marks stay. A BEGIN mark is a
    key only when key text follows it; the key ends at END or at the first line that cannot be part of one."""
    found: dict = {}
    inside = False
    for n, line in enumerate(lines):
        if not inside and "PRIVATE KEY" not in line:
            continue
        pos = 0
        while True:
            opened = False
            if not inside:
                begin = _BEGIN.search(line, pos)
                if not begin:
                    break
                pos = begin.end()
                near = [line[pos:pos + 2000], *(row[:400] for row in lines[n + 1:n + 6])]
                if not any(_KEY_RUN.search(row) for row in near):
                    continue                                       # only the mark is named
                inside = opened = True
            end = _END.search(line, pos) if "-----END" in line else None
            stop = end.start() if end else len(line)
            if not end and not opened and not _key_text(line[pos:]):
                inside = False
                break
            if not _NO_BODY.fullmatch(line, pos, stop):
                found.setdefault(n, []).append((pos, stop))
            if not end:
                break
            inside, pos = False, end.end()
    return found


# ── layer B: the statement of a finding ─────────────────────────────────────

STRICT_IDS = frozenset("""SECRET-001 SECRET-002 SECRET-003 SECRET-004 SECRET-005 SECRET-006
    JC-005 JC-006 JC-013 PHP-005
    DNL-SEC-001 DNL-SEC-002 DNL-SEC-003 DNL-INT-002 DNL-CRY-004
    GO-SEC-001 GO-SESS-002 GO-CRY-004 PY-CRY-004 LMB-014 GL-008 SH-009 SH-011
    PLSQL-CRED-001 PLSQL-CRED-002 PLSQL-CRED-003 PLSQL-CRYPTO-004
    TSQL-CRED-001 TSQL-CRED-002 TSQL-CFG-003 TSQL-CRYPTO-003
    TF-PROV-001 TF-VAR-002 TF-SEC-001 TF-SEC-002 TF-SEC-003 TF-LMB-002 TF-ECS-002 TF-CB-002""".split())
_SECRET_TITLE = re.compile(r"(?i)\b(?:hard-?coded|static|committed|default)\b.{0,80}?"
                           r"(?:key|secret|password|credential|token|passphrase)|\bremember-me key\b")
_NUMBER = (r"\s{0,200}(?:\(byte\)\s{0,20})?-?(?:0[xX][0-9a-fA-F]{1,8}|&H[0-9a-fA-F]{1,8}|\d{1,10})"
           r"[bBuUlL]{0,2}\s{0,200}")
# a list of numbers: two or more in "[]" or "{}", four or more in "()", which a call has too
_NUMBERS = re.compile(r"(?:[\[{](?=(?:" + _NUMBER + r",)" + r")|\((?=(?:" + _NUMBER + r",){3}))"
                      r"(?P<body>(?:" + _NUMBER + r",){1,}(?:" + _NUMBER + r"|\s{0,200}))[\]})]")
_STATEMENT_LINES = 40
_QUOTED_TEXT = re.compile(r""""[^"\n]{0,2000}"|'[^'\n]{0,2000}'""")
_NAME_HEAD = re.compile(r"""\s*(?:export\s+|-\s+|set\s+)?[\w.\-$@"'\[\]]{1,200}\s{0,20}(?::=|=>|=|:)\s*""")
_CONTINUED = re.compile(r"\s{0,200}(?::=|=(?!=)|\+|\|\|)")
_STATEMENT_STOP = re.compile(r"(?im);|\}|^[ \t]*GO[ \t]*$")
_ONE_REFERENCE = re.compile(r"\$\{[A-Za-z_][\w.]*\}|\$\([A-Za-z_][\w.]*\)|\{\{\s?[\w.\- |]+\s?\}\}|var\.[\w.]+"
                            r"|%[sdr]|\{[0-9]?\}|%\([A-Za-z_]\w*\)s")
_SHELL_REFERENCE = re.compile(r"\$(?:env:)?[A-Z_][A-Z0-9_]*")
_NOT_A_NAME = frozenset("""if else for while return new var let const static final public private protected string
    byte bytes char int true false null none nil self this def func function class import from with in is not and or
    as by to of on the""".split())
# a name that is used: not one that is called, and not one that is given a value here
_IDENTIFIER = re.compile(r"(?<![\w\\])[A-Za-z_]\w{0,60}(?![\w(])(?![ \t]{1,3}\()(?![ \t]{0,3}(?::=|=(?!=)|:(?!:)))")
# a name, or the key of a dict or a subscript, that is given a value here
_DEFINED = re.compile(r"""(?<![\w"'])(?P<q>["']?)(?P<name>[A-Za-z_]\w{0,60})(?P=q)(?:[ \t]{0,3}\])?"""
                      r"""(?:[ \t]{0,3}\{[^{}\n]{0,60}\})?"""
                      r"""(?:(?:[ \t]{1,3}|[ \t]{0,3}:[ \t]{0,3})(?P<type>[\w\[\]*.]{1,30}))?[ \t]{0,3}"""
                      r"""(?P<op>:=|=>|(?:\+|\.|\|\||\?\?)?=(?![=>])|:(?![:=]))""")
# a key that is reached by a subscript or as an attribute
_REACHED = re.compile(r"""(?<=[\w)\]])(?:\[[ \t]{0,3}["'](?P<sub>[A-Za-z_]\w{0,60})["'][ \t]{0,3}\]"""
                      r"""|(?:\.|->)(?P<attr>[A-Za-z_]\w{0,60})(?![\w(]))""")
_REFERENCE = re.compile(r"""(?:var|local|data|module)\..*|[\w.$]{1,200}\[\s{0,5}["'][\w.\-:]{1,100}["']\s{0,5}\]|[\w.:$>\-]{1,200}\s{0,5}\(.*\)|[A-Za-z_]\w*(?:(?:\.|->|::)\w+)+"""
                        r"""|(?i:true|false|null|none|nil)|["'`].*""")


_ALSO_MATCHED = re.compile(r"\[also matched: ([^\]]{0,2000})\]")


def _strict(finding) -> bool:
    """Whether the finding's rule, or one merged into it and named in its title, fires on a literal secret."""
    merged = _ALSO_MATCHED.search(finding.title)
    return finding.check_id in STRICT_IDS \
        or merged is not None and not STRICT_IDS.isdisjoint(i.strip() for i in merged.group(1).split(","))


def is_secret_finding(finding) -> bool:
    return _strict(finding) or _SECRET_TITLE.search(finding.title) is not None


# also an item of a list: a bracket or a string that "," follows
_ENTRY = re.compile(r"""[ \t]*(?:(?:["'][^"'\n]{0,200}["']|[\w.\-]{1,100})[ \t]{0,3}(?::(?![:=])|=>)|[(\[{]"""
                    r"""|["'][^"'\n]{0,200}["'][ \t]{0,3},)""")
_BLOCK_HEAD = re.compile(r"[ \t]*(?:if|elif|else|while|for|def|class|with|try|except|finally|case|default|async)\b")


def _statement_end(text: str, kind: str) -> int:
    """Where the statement at the start of ``text`` ends: brackets, strings and tags closed, nothing left open."""
    depth, at, prev, tag = 0, 0, "", False
    entry = kind in ("code", "tf") and _ENTRY.match(text) is not None     # one of the entries of a dict
    block = kind == "code" and _BLOCK_HEAD.match(text) is not None        # its ":" opens a block
    while at < len(text):
        m = _TOKEN.match(text, at)
        group = m.lastgroup
        value = m.group()
        if group in ("lit", "here", "hq"):
            at = max(_read_literal(text, at)[2], at + 1)
            prev = _AFTER_LITERAL
            continue
        if group == "nl":
            if depth <= 0 and not tag and (prev not in _CONTINUES or prev == ":" and block) \
                    and not _CONTINUED.match(text, at + 1):
                return at
        elif group == "open":
            depth += 1
        elif group == "close":
            depth -= 1
        elif entry and value == "," and depth <= 0:
            return at
        elif kind == "markup" and value == "<":
            tag = True
        elif value == ">":
            tag = False
        if group not in ("ws", "nl", "comment"):
            prev = value[-1]
        at = m.end()
    return at


_REMEMBER_TITLE = re.compile(r"(?i)\bremember-me key\b")
_REMEMBER_KEY = re.compile(r"\brememberMe\b[\s\S]{0,4000}?\bkey\s{0,20}(?=\()")
_KEY_CALL = re.compile(r"\bkey\s{0,20}(?=\()")


def _remember_key(text: str, rows: list) -> tuple:
    """(the statement up to the end of the key("...") call, where that call's arguments start), for the remember-me
    rule: it reports the line its chain starts on, and the rest of the chain holds no secret."""
    whole = "\n".join(rows)
    call = _REMEMBER_KEY.search(text) or _KEY_CALL.search(text)
    if not call and not re.search(r"RememberMe(?:Services|Authentication)", text):
        call = _REMEMBER_KEY.search(whole)
    if not call:
        return text, 0
    return whole[:max(_expression(whole, call.end())[1], call.end())], call.end()


def _has_value(text: str) -> bool:
    at = 0
    while at < len(text):
        m = _TOKEN.match(text, at)
        if m.lastgroup in ("lit", "here", "hq"):
            return True
        at = m.end()
    return _NUMBERS.search(text) is not None


def _statement(lines: list, line: int, kind: str) -> str:
    """The flagged statement from ``line``. A statement of SQL that holds no value and has no ";" is not finished:
    it goes on to the first literal."""
    text = "\n".join(lines[line - 1:line - 1 + _STATEMENT_LINES])
    end = _statement_end(text, kind)
    if kind == "sql" and ";" not in text[:end] and not _has_value(text[:end]):
        at = end
        while at < len(text):
            m = _TOKEN.match(text, at)
            if m.lastgroup in ("lit", "here", "hq"):
                if not _STATEMENT_STOP.search(text, 0, at):
                    after = _read_literal(text, at)[2]
                    end = after + _statement_end(text[after:], kind)
                break
            at = m.end()
    return text[:end]


def _is_a_key(text: str, kind: str, lit) -> bool:
    """Whether the literal is a key or a name, not a value."""
    value = text[lit.start:lit.end]
    rest = text[lit.after:lit.after + 40].lstrip()
    if (rest.startswith("=>") or rest.startswith(":") and not rest.startswith("::")) \
            and lit.prev in ("", "{", ",", "("):
        return True
    named = re.fullmatch(r"[\w.\-:/]{1,100}", value) is not None and not re.search(r"\d{3}", value)
    if lit.prev == "[" and rest.startswith("]") and named:
        opener = text.rfind("[", max(0, lit.start - 80), lit.start)
        return opener > 0 and (text[opener - 1].isalnum() or text[opener - 1] in "_)]")
    if lit.prev == "(" and named and rest.startswith((",", ")")) and _GETTERS.match(lit.word) \
            and (_secret_name(value) or re.fullmatch(r"[A-Z][A-Z0-9_]*", value) is not None):
        return True
    if lit.prev in ("(", ",") and named and rest.startswith(",") and _secret_name(value):
        return True
    if lit.prev == "=" and lit.word.lower() in ("key", "name", "id", "type"):
        return kind == "markup" or kind == "tf" and lit.word.lower() in ("name", "type")
    return False


def _hidden_literal(value: str, kind: str) -> bool:
    """For a rule that fires on a secret: every literal that is not empty and not one reference."""
    value = value.strip()
    if not value or value.endswith(STARS) and len(value) <= 8:
        return False
    return not (_ONE_REFERENCE.fullmatch(value) or kind in ("shell", "config") and _SHELL_REFERENCE.fullmatch(value))


def _statement_values(text: str, kind: str) -> list:
    """Every literal of the statement that is not itself a key or a name, and the contents of its number arrays."""
    literals, pos = [], 0
    while pos < len(text):
        found, pos_after = _expression(text, pos, statement=True)
        literals.extend(found)
        pos = max(pos_after, pos + 1)
    if kind == "tf":
        labels = {m.start() for m in re.finditer(r"(?m)^[ \t]*(?:resource|variable|provider|data|module|output)\b"
                                                 r"[^\n=]*\{", text)}
        literals = [lit for lit in literals
                    if not any(text.rfind("\n", 0, lit.start) + 1 <= at
                               <= _SPACES.match(text, text.rfind("\n", 0, lit.start) + 1).end() for at in labels)]
    spans = []
    for lit in literals:
        value = text[lit.start:lit.end]
        if _hidden_literal(value, kind) and not _is_a_key(text, kind, lit):
            head = _NAME_PREFIX.match(value)                    # "DB_PASSWORD=x": the name stays readable
            start = head.end() if head and head.end() < len(value) and _secret_name(head.group("name")) else 0
            spans.append((lit.start + start, lit.end))
    spans.extend(m.span("body") for m in _NUMBERS.finditer(text))
    return _unnamed(text, spans)


def _used_names(statement: str, kind: str) -> set:
    """The identifiers the statement uses, outside its strings and comments."""
    if kind in ("markup", "config", "properties", "text"):
        return set()
    info = _Text(statement)
    out, at = [], 0
    for start, end in _quiet_parts(info):
        out.append(statement[at:start])
        at = end
    out.append(statement[at:])
    return {w for w in _IDENTIFIER.findall(" ".join(out)) if w.lower() not in _NOT_A_NAME}


def _reached_keys(statement: str) -> set:
    return {("key", m.group("sub") or m.group("attr")) for m in _REACHED.finditer(statement)}


def _definitions(lines: list) -> dict:
    """{name: [(line index, column of the value, whether the name is in quotes, whether it starts its line)]}, and
    under ("key", name) what a subscript or an attribute of that name can reach."""
    found: dict = {}
    for n, line in enumerate(lines):
        if "=" not in line and ":" not in line:
            continue
        indent = len(line) - len(line.lstrip())
        column = -1                             # of the values of several names that are given theirs together
        together = _TUPLE.search(line) if "," in line and len(line) < _LONGEST else None
        if together:
            column = len(line[:together.end()].rstrip())
            for target in together.group("names").split(","):
                name = re.findall(r"[A-Za-z_]\w*", target)[-1]
                for key in (name, ("key", name)):
                    found.setdefault(key, []).append((n, column, False, True))
        for m in _DEFINED.finditer(line):
            if m.end() == column:
                continue
            before = line[max(0, m.start() - 80):m.start()].rstrip()
            if m.group("op") == ":" and before[-1:] not in ("", "{", ",", "("):
                continue                                               # "a ? b : c", "if x:"
            place = (n, m.end(), m.group("op") == ":", m.start() <= indent)
            quoted = bool(m.group("q"))
            for name in (m.group("name"), m.group("type")):          # "const k string": either may be the name
                if name and name.lower() not in _NOT_A_NAME:
                    if not quoted:
                        found.setdefault(name, []).append(place)
                    found.setdefault(("key", name), []).append(place)
    return found


def _definition(lines: list, place: tuple, kind: str):
    """(text, spans) of the value of one definition: every literal of its whole statement, and its number arrays."""
    n, column, pair, heads = place
    head = lines[n][column:column + _LONGEST]
    text = head if len(head) == _LONGEST else "\n".join((head, *lines[n + 1:n + _STATEMENT_LINES]))
    if pair and not head.strip() and text.lstrip()[:1] not in ('"', "'", "`", "{", "[", "("):
        return text, []                                              # the head of a block
    _, end = _expression(text, 0)
    # "a = x, y" at the start of a line: a tuple
    while heads and not pair and text.startswith(",", end) and text[end + 1:end + 200].split("\n")[0].strip():
        _, end = _expression(text, end + 1)
    text = text[:end]
    return text, _statement_values(text, kind)


_STEPS = 4            # how far a name is followed through further names
_TOO_COMMON = frozenset("""self this super cls app application request req res response ctx context config cfg settings
    env environ os sys args kwargs argv options opts params data value result err error""".split())
_ATTRIBUTE = re.compile(r"(?<!\bself)(?<!\bthis)(?:\.|->)[ \t]{0,3}([A-Za-z_]\w{0,60})")
# the lists of parameters of functions, in the languages that are scanned
_PARAMETERS = re.compile(
    r"(?:\b(?:def|function|func|fn|fun)\b[^(\n]{0,80}|\b(?:public|private|protected|internal|static)\b[^(\n=]{0,120})"
    r"\((?P<list>[^()\n]{0,400})\)|\((?P<arrow>[^()\n]{0,400})\)[ \t]{0,3}=>")


def _parameters(lines: list) -> set:
    found: set = set()
    for line in lines:
        if "(" in line:
            for m in _PARAMETERS.finditer(line):
                for part in (m.group("list") or m.group("arrow") or "").split(","):
                    found.update(re.findall(r"[A-Za-z_]\w{0,60}", part.split("=")[0]))
    return found


# ── what stays readable elsewhere ───────────────────────────────────────────

_PATH_WORD = r"(?:v\d{1,2}|[A-Za-z]+(?:[_.\-][A-Za-z]+)*(?:\d(?![\w]))?)"
_PLAIN_PATH = re.compile(r"(?:[a-z]{2,10}://[\w.\-]{1,100}(?::\d{1,6})?)?(?:/(?:" + _PATH_WORD + r"|\{\w{0,40}\}|<[\w:]{0,40}>"
                         r"|:\w{1,40})?){1,30}")
_PUBLIC_NAME = re.compile(
    r"(?i:x-[a-z\-]{2,60}|content-(?:type|length|encoding|disposition)|accept(?:-[a-z]+)?|authorization|user-agent"
    r"|cache-control|set-cookie|cookie|(?:aes|rsa|des|desede)(?:/\w{1,20}){1,2}|hmac-?sha-?\d{1,3}|sha-?\d{1,3}"
    r"|pbkdf2with\w{1,30}|sha\d{3}with(?:rsa|ecdsa)|(?:aes-?)?(?:128|192|256)?-?(?:gcm|cbc|ecb|ctr|ccm)"
    r"|get|post|put|patch|delete|head|options)")
_COMMON_WORDS = frozenset("""password passwd secret token key admin user username root test login logout signin default
    localhost production development staging bearer basic true false none null value data name error success text json
    utf8 ascii email auth session""".split())


def _public(value: str) -> bool:
    """A literal that says nothing by itself: a path of words, the name of a header, an algorithm or a mode, or a
    common word. It is hidden where a finding's statement holds it, and is not searched for elsewhere."""
    value = value.strip()
    return bool(_PLAIN_VALUE.match(value) or _PUBLIC_NAME.fullmatch(value) or value.lower() in _COMMON_WORDS
                or _PLAIN_PATH.fullmatch(value) and not any(map(_random_part, _PART.findall(value))))


def _fallback(line: str, kind: str):
    """For a rule that fires on a secret, when nothing of it was told: the line after its name, or all of it."""
    head = _NAME_HEAD.match(line)
    at = head.end() if head else len(line) - len(line.lstrip())
    rest = line[at:].strip().rstrip(";,{( ")
    if not rest or STARS in rest or _nothing(rest) or _REFERENCE.fullmatch(rest):
        return None
    if kind == "code" and _LOOKUP.search(rest):
        return None                                      # a setting is looked up: its name is no secret
    if head:
        if kind in ("code", "sql", "tf") and re.fullmatch(r"[A-Za-z_]\w*", rest):
            return None
    elif not any(len(w) >= 6 and re.search(r"\d", w) and re.search(r"[A-Za-z]", w)
                 and not _REFERENCE.fullmatch(w) for w in rest.split()):
        return None
    return at, len(line.rstrip())


# ── known secrets ───────────────────────────────────────────────────────────

_START = 8
_PIECE = 256
_PLAIN_WORD = re.compile(r"[a-z]+|[A-Z]+|[A-Z][a-z]+")
_URL_HEAD = re.compile(r"(?i)[a-z][a-z0-9+.\-]{0,30}:(?://)?[^@:]*")
_QUOTED = re.compile(r"""(?<=["'`])[^"'`\n\\]{3,64}(?=\\?["'`])""")
_ESCAPE = re.compile(r"""\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})|\\([\s\S])|''|\"\"""")
_ESCAPED = {"n": "\n", "t": "\t", "r": "\r"}


def _unescape(value: str) -> str:
    def one(m):
        if m.group(1) or m.group(2):
            return chr(int(m.group(1) or m.group(2), 16))
        if m.group(3):
            return _ESCAPED.get(m.group(3), m.group(3))
        return m.group()[0]
    return _ESCAPE.sub(one, value)


def _lower(text: str) -> str:
    low = text.lower()
    return low if len(low) == len(text) else "".join(c.lower() if len(c.lower()) == 1 else c for c in text)


def _telling(piece: str) -> bool:
    """Whether a cut-short piece is enough of a secret, not a word or the head of a URL that ordinary text holds too."""
    if _URL_HEAD.fullmatch(piece):
        return False
    if re.search(r"[^A-Za-z_.\-/: ]", piece):
        return True
    return re.fullmatch(r"(?:[A-Za-z]?[a-z]*(?:[_.\-/: ]|(?=[A-Z])|$))+", piece) is None


def apply(text: str, spans: list) -> str:
    """``text`` with the spans (start, end, reveal) hidden. Line breaks stay, so the line numbers do not move."""
    if not spans:
        return text
    merged: list = []
    for start, end, reveal in sorted(spans, key=lambda s: (s[0], -s[1], s[2])):
        if merged and start < merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        elif end > start:
            merged.append([start, end, reveal])
    out, at = [], 0
    for start, end, reveal in merged:
        out.append(text[at:start])
        parts = text[start:end].split("\n")
        for i, part in enumerate(parts):
            core = part.strip()
            if core and not re.fullmatch(r".{0,4}\*{4}", core):
                head = len(part) - len(part.lstrip())
                part = part[:head] + (mask(core) if reveal and i == 0 else STARS) + part[head + len(core):]
            parts[i] = part
        out.append("\n".join(parts))
        at = end
    out.append(text[at:])
    return "".join(out)


_SCHEME_HEAD = re.compile(r"(?:[A-Za-z][A-Za-z0-9+.\-]{0,30}:)?//")
_DIGEST = re.compile(r"@sha\d{3}:[0-9a-fA-F]*$")


def hide_login(address: str) -> str:
    """One URL or image name with what stands before its host's "@" hidden, and the values of its query that have a
    secret's name. A digest ("x@sha256:...") is not a host."""
    scheme = _SCHEME_HEAD.match(address)
    at = scheme.end() if scheme else 0
    digest = _DIGEST.search(address)
    stop = digest.start() if digest else len(address)
    cut = stop
    while True:
        cut = address.rfind("@", at, cut)
        if cut < 0 or _HOST.match(address[:stop], cut + 1):
            break
    first = re.compile(r"[/?#]").search(address, at, stop)
    authority = first.start() if first else stop
    if cut > authority:                                   # "/" before the "@": a password, or only a path
        colon = address.find(":", at, authority)
        if colon < 0 or address[colon + 1:authority].isdigit():
            cut = -1
    if cut >= 0:
        address = address[:at] + STARS + address[cut:]
    else:
        head = address[at:authority]
        port = head.rsplit(":", 1)[1] if ":" in head else ""
        if scheme and port and not port.isdigit() and not head.startswith("[") and "$" not in head:
            address = address[:at] + STARS + address[authority:]          # a password that is cut short

    def query(m):
        name = m.group("name")
        if (name.lower() == "sig" or _secret_name(name)) and not _nothing(m.group("value")):
            return m.group("head") + STARS
        return m.group()

    return re.sub(r"(?P<head>[?&;](?P<name>[\w.\-]{1,100})=)(?P<value>[^&;#\s]+)", query, address)


def hide_in_source(text: str, filename: str) -> str:
    """A piece of source text with the secrets that can be told from it hidden."""
    spans = [(a, b, True) for a, b in recognise(text, kind_of(filename))]
    if "PRIVATE KEY" in text:
        at = 0
        keys = private_keys(text.split("\n"))
        for n, row in enumerate(text.split("\n")):
            spans.extend((at + a, at + b, False) for a, b in keys.get(n, ()))
            at += len(row) + 1
    return apply(text, spans)


_NAME_PREFIX = re.compile(r"""["']?(?P<name>[A-Za-z_][\w.\-]{0,60})["']?[ \t]{0,3}[=:][ \t]{0,3}""")
_CHUNK = 200      # lines recognised at a time, with _AROUND more on each side
_AROUND = 60


class Masker:
    """The secrets known to one report."""

    def __init__(self):
        self._starts: dict = {}       # first eight characters -> the values that start so
        self._sorted: dict = {}
        self._short: set = set()
        self._words: dict = {}        # (file, line) -> short values of the finding there
        self._chunks: dict = {}       # (path, chunk) -> {line index: [(start, end, reveal)]} of layer A
        self._files: dict = {}        # path -> {line index: [(start, end, reveal)]} from the statements
        self._defined: dict = {}      # path -> what _definitions says of the file
        self.public: set = set()      # routes, methods and handlers of the report, lower-cased
        self._uses: dict = {}         # (path, ending of the name) -> the names the flagged statements use
        self._seen: dict = {}         # path -> (ending of the name, lines) of every file of the report
        self._keys: dict = {}
        self._texts: dict = {}

    def add(self, value: str) -> None:
        for form in {value, _unescape(value)}:
            form = form.strip()
            head = _NAME_PREFIX.match(form)
            if head and _secret_name(head.group("name")):
                form = form[head.end():]                              # the name stays readable
            parts = [m.group("value").strip() for m in _CONNECTION.finditer(form)] if ";" in form else []
            if "://" in form:
                for m in _AUTHORITY.finditer(form):
                    parts.extend(m.group(1)[a:b] for a, b in _login(m.group(1)))
            if parts:                                                 # a connection string: only its secret
                for part in parts:
                    if len(part) < len(form):
                        self.add(part)
                continue
            if len(form) < 3 or _nothing(form) or form.endswith(STARS):
                continue
            low = _lower(form)
            if len(form) < _START or _PLAIN_WORD.fullmatch(form) or low in _DEFAULT_CREDS:
                self._short.add(low)
                continue
            for i in range(0, len(low), _PIECE):
                piece = low[i:i + _PIECE]
                if len(piece) >= _START:
                    self._starts.setdefault(piece[:_START], set()).add(piece)
                    self._sorted.pop(piece[:_START], None)
            self._texts.clear()

    def add_flagged(self, value: str) -> None:
        """A literal that is hidden because of the statement it stands in: known elsewhere only if it can be a secret."""
        for part in value.split("\n"):
            if not _public(part) and part.strip().lower() not in self.public:
                self.add(part)

    def _known(self, text: str) -> list:
        spans = []
        if self._starts:
            low = _lower(text)
            starts = self._starts
            for i in range(len(low) - _START + 1):
                key = low[i:i + _START]
                if key not in starts:
                    continue
                values = self._sorted.get(key)
                if values is None:
                    values = self._sorted[key] = sorted(starts[key])
                ahead = low[i:i + _PIECE]
                at = bisect.bisect_left(values, ahead)
                best, whole = 0, False
                for value in values[max(0, at - 1):at + 1]:
                    if ahead.startswith(value):
                        best, whole = max(best, len(value)), True
                        continue
                    low_end, high_end = 0, min(len(value), len(ahead))
                    while low_end < high_end:                  # the length of what the two share
                        middle = (low_end + high_end + 1) // 2
                        if ahead.startswith(value[:middle]):
                            low_end = middle
                        else:
                            high_end = middle - 1
                    if low_end > best:
                        best, whole = low_end, False
                if best < _START:
                    continue
                if whole or _telling(text[i:i + best]):
                    spans.append((i, i + best, True))
                    continue
                for size in range(best, _START - 1, -1):       # a whole secret shorter than the neighbours
                    j = bisect.bisect_left(values, ahead[:size])
                    if j < len(values) and values[j] == ahead[:size]:
                        spans.append((i, i + size, True))
                        break
        if self._short:
            for m in _QUOTED.finditer(text):
                if m.group().lower() in self._short:
                    spans.append((m.start(), m.end(), True))
        return spans

    def text(self, text: str, words=()) -> str:
        """A title, a description or any other text of the report."""
        if not words:
            got = self._texts.get(text)
            if got is not None:
                return got
        spans = [(a, b, True) for a, b in recognise(text, "text")]
        for start_line in (private_keys(text.split("\n")),) if "PRIVATE KEY" in text else ():
            offsets = [0]
            for row in text.split("\n"):
                offsets.append(offsets[-1] + len(row) + 1)
            spans.extend((offsets[n] + a, offsets[n] + b, False) for n, found in start_line.items() for a, b in found)
        spans.extend(self._known(text))
        for word in words:
            spans.extend((m.start(), m.end(), True)
                         for m in re.finditer(r"(?<![\w])" + re.escape(word) + r"(?![\w])", text))
        out = apply(text, spans)
        if not words and len(text) < 2000:
            self._texts[text] = out
        return out

    def words(self, file: str, line: int):
        return self._words.get((file, line), ())

    def _private(self, path, lines: list) -> dict:
        got = self._keys.get(path)
        if got is None:
            got = self._keys[path] = private_keys(lines)
        return got

    def _chunk(self, path, filename: str, lines: list, number: int) -> dict:
        """Layer A of the lines of one chunk of a file, worked out once however many places show them."""
        got = self._chunks.get((path, number))
        if got is not None:
            return got
        first, last = number * _CHUNK, min(len(lines), (number + 1) * _CHUNK)
        low, high = first, last
        size = 0
        while low > 0 and first - low < _AROUND and size < 100_000:
            low -= 1
            size += len(lines[low])
        size = 0
        while high < len(lines) and high - last < _AROUND and size < 100_000:
            size += len(lines[high])
            high += 1
        rows = lines[low:high]
        text = "\n".join(rows)
        offsets = [0]
        for row in rows:
            offsets.append(offsets[-1] + len(row) + 1)
        got = self._chunks[(path, number)] = {}
        previous = None                       # of the pieces of a value that is joined, only the first shows a head
        for a, b in sorted(recognise(text, kind_of(filename))):
            joined = previous is not None and a >= previous and re.fullmatch(
                r"""[\s"'`+.&|\\)(rbfuN]{0,200}""", text[previous:a]) is not None
            previous = b
            _by_line(got, offsets, low, a, b, not joined, first, last)
        keys = self._private(path, lines)
        if keys:
            for n in range(first, last):
                if n in keys:
                    got.setdefault(n, []).extend((a, b, False) for a, b in keys[n])
        return got

    def _shown(self, path, filename: str, lines: list, n: int) -> list:
        return self._chunk(path, filename, lines, n // _CHUNK).get(n, [])

    def learn(self, path, filename: str, lines: list, start: int, end: int) -> None:
        """Makes known every secret on the lines ``start``..``end`` of a file."""
        start, end = max(1, start), min(len(lines), end)
        if start > end:
            return
        self._seen.setdefault(path, (_ending(filename), lines))
        keys = self._private(path, lines)
        for n in range(start - 1, end):
            for a, b, _ in self._shown(path, filename, lines, n):
                self.add(lines[n][a:b])
            for a, b in keys.get(n, ()):
                for run in re.findall(r"[A-Za-z0-9+/=]{16,}", lines[n][a:b]):
                    self.add(run)

    def learn_statement(self, path, finding, lines: list) -> None:
        """Layer B: the statement of a finding."""
        line = finding.line
        if not 1 <= line <= len(lines):
            return
        kind = kind_of(finding.file)
        secret = is_secret_finding(finding)
        text = _statement(lines, line, kind) if secret else \
            "\n".join(lines[line - 1:line - 1 + _STATEMENT_LINES])
        if not secret:
            text = text[:_statement_end(text, kind)]
        begin = 0
        if _REMEMBER_TITLE.search(finding.title):
            text, begin = _remember_key(text, lines[line - 1:line - 1 + _STATEMENT_LINES])
        count = text.count("\n") + 1
        self.learn(path, finding.file, lines, line, line + count - 1)
        offsets = [0]
        for row in text.split("\n"):
            offsets.append(offsets[-1] + len(row) + 1)
        here: dict = {}
        for n in range(line - 1, min(len(lines), line - 1 + count)):
            spans = self._shown(path, finding.file, lines, n)
            if spans:
                here[n] = list(spans)
        if secret:
            values: dict = {}
            previous = None
            for a, b in sorted(_statement_values(text[begin:], kind)):
                a, b = a + begin, b + begin
                self.add_flagged(text[a:b])
                reveal = previous is None or "+" not in text[previous:a]
                _by_line(values, offsets, line - 1, a, b, reveal, line - 1, line - 1 + count)
                previous = b
            for n, spans in values.items():
                here.setdefault(n, []).extend(spans)
            if not here and _strict(finding):
                found = _fallback(lines[line - 1], kind)
                if found:
                    self.add(lines[line - 1][found[0]:found[1]])
                    here[line - 1] = [(found[0], found[1], True)]
            names = _used_names(text[begin:], kind)
            if kind not in ("markup", "config", "properties", "text"):
                names |= _reached_keys(text)
            if names:
                self._uses.setdefault((path, _ending(finding.file)), set()).update(names)
        if not here:
            return
        forced = self._files.setdefault(path, {})
        words = set()
        for n, spans in here.items():
            forced.setdefault(n, set()).update(spans)
            for a, b, _ in spans:
                value = lines[n][a:b].strip()
                if 3 <= len(value) < _START and not _nothing(value) and not _public(value) \
                        and value.lower() not in self.public \
                        and not (_PLAIN_WORD.fullmatch(value) or value.lower() in _DEFAULT_CREDS):
                    words.add(value)
        if words:
            self._words.setdefault((finding.file, line), set()).update(words)

    def resolve(self) -> None:
        """Hides the literals given to the names that flagged statements use: in their own file, or for a name that
        file gives nothing, in another file of the same language. Call it once, after all of the statements."""
        elsewhere: dict = {}                 # ending -> names
        wanted: dict = {}                    # path -> names
        for (path, ending), names in self._uses.items():
            own = self._index(path, self._seen[path][1])
            wanted.setdefault(path, set()).update(names & own.keys())
            elsewhere.setdefault(ending, set()).update(names - own.keys())
        for path, (ending, lines) in self._seen.items():
            if elsewhere.get(ending):
                wanted.setdefault(path, set()).update(elsewhere[ending] & self._index(path, lines).keys())
        for path, names in wanted.items():
            self._follow(path, names)

    def _follow(self, path, names: set) -> None:
        """Hides what the names are given, and what the names in those values are given, ``_STEPS`` further. Each name
        is taken once, and each definition read once."""
        lines = self._seen[path][1]
        index = self._index(path, lines)
        kind = kind_of(str(path))
        seen, done, parameters = set(names), set(), None
        for step in range(_STEPS + 1):
            places = {place for name in names for place in index.get(name, ())} - done
            done |= places
            used: set = set()
            covered = (0, 0)                        # a value that starts inside one that was read is part of it
            for place in sorted(places):
                if place[:2] >= covered:
                    covered, value = self._define(path, lines, place, kind)
                    if step < _STEPS:
                        used |= _used_names(value, kind) - set(_ATTRIBUTE.findall(value))
            names = used - seen - _TOO_COMMON
            if names and parameters is None:
                parameters = _parameters(lines)
            names -= parameters or set()
            if not names:
                break
            seen |= names

    def _define(self, path, lines: list, place: tuple, kind: str) -> tuple:
        """Hides what one definition gives, and returns ((line index, column) of where it ends, its text)."""
        text, spans = _definition(lines, place, kind)
        n, column = place[0], place[1]
        rows = text.split("\n")
        end = (n + len(rows) - 1, len(rows[-1]) + (column if len(rows) == 1 else 0))
        offsets = [0]
        for row in rows:
            offsets.append(offsets[-1] + len(row) + 1)
        found: dict = {}
        previous = None
        for a, b in sorted(spans):
            self.add_flagged(text[a:b])
            reveal = previous is None or "+" not in text[previous:a]
            _by_line(found, offsets, n, a, b, reveal, n, n + len(rows))
            previous = b
        for row, here in found.items():
            shift = column if row == n else 0
            self._files.setdefault(path, {}).setdefault(row, set()).update((a + shift, b + shift, r) for a, b, r in here)
        return end, text

    def _index(self, path, lines: list) -> dict:
        got = self._defined.get(path)
        if got is None:
            got = self._defined[path] = _definitions(lines)
        return got

    def lines(self, path, filename: str, lines: list, start: int, end: int) -> list:
        """The lines ``start``..``end`` of a file as the report may show them."""
        rows = lines[start - 1:end]
        text = "\n".join(rows)
        offsets = [0]
        for row in rows:
            offsets.append(offsets[-1] + len(row) + 1)
        forced = self._files.get(path, {})
        spans = []
        for i in range(len(rows)):
            n = start - 1 + i
            for a, b, reveal in (*self._shown(path, filename, lines, n), *forced.get(n, ())):
                spans.append((offsets[i] + a, offsets[i] + b, reveal))
        spans.extend(self._known(text))
        return apply(text, spans).split("\n")


def _ending(filename: str) -> str:
    return filename.rsplit(".", 1)[-1].lower() if "." in filename else ""


def _by_line(into: dict, offsets: list, base: int, a: int, b: int, reveal: bool, first: int, last: int) -> None:
    """Puts the span (a, b) of a text of lines into ``into``, line by line. ``base``: the line the text starts at."""
    i = bisect.bisect_right(offsets, a) - 1
    at = i
    while i < len(offsets) - 1 and offsets[i] < b:
        start = max(a, offsets[i])
        end = min(b, offsets[i + 1] - 1)
        if end > start and first <= base + i < last:
            into.setdefault(base + i, []).append((start - offsets[i], end - offsets[i], reveal and i == at))
        i += 1
