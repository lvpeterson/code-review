"""Following values through one function, to the dangerous calls in it. With an engine (`checks.php.summaries`), the
walk also asks what the functions of the project that are called do with what they are given.

`analyse(func, project)` gives a `Hit` for every call that gets a value which `values.safe_for` does not call harmless;
`rules_taint` says which of them are findings. Parameters are unknown, or what a caller gives, and carry their names
(`Value.params`). Nothing here recurses on the depth of the code: the walk is a stack of generators. A function that
does not end within its budget is left, with what was found so far.

Whatever is not understood is unknown, never plain.
"""
from __future__ import annotations

import re
from bisect import bisect_left
import time
from collections import deque
from dataclasses import dataclass, field, replace

from tree_sitter import Node

from checks.php import html_place, tables
from checks.php.files import php_at_least_81
from checks.php.parse import _preorder, node_text
from checks.php.project import Target, _Type
from checks.php.sinks import GENERATED, GUESSED, Sinks, lead, reply_label
from checks.php.tables import ALL_USES, NUMBER_SAFE, Use
from checks.php.values import (LOST, MAX_PARTS, PLAIN, PLAIN_VALUE, TAINTED, UNKNOWN, UNKNOWN_STATE, Value, collapse,
                               concat, const_text, easiest, escaped_uses, fold, is_built, is_number, join, judge, lit, reach,
                               safe_for, safe_uses, soft_uses, worst)

__all__ = ["Hit", "Use", "Value", "analyse", "follow", "judge", "safe_for", "values_of"]

CANDIDATES = 3          # of a call that may run one of these: more are not followed from it
FUNCTION_STEPS = 200_000        # nodes, counted again for every pass of a loop
FUNCTION_SECONDS = 60.0         # only a safety stop: what the clock ends differs between runs
LOOP_PASSES = 6
LOOP_DEPTH = 2                  # deeper loops are walked once, with what they assign unknown
MAX_BUFFERS = 16                # output buffers inside each other

_NAMES = frozenset({"name", "qualified_name", "relative_name"})
_CLOSURES = frozenset({"anonymous_function", "arrow_function"})
_SCOPES = _CLOSURES | {"function_definition", "method_declaration", "class_declaration", "trait_declaration",
                       "interface_declaration", "enum_declaration", "property_hook", "anonymous_class"}
_SKIP = frozenset({"comment", "php_tag", "php_end_tag", "function_definition",
                   "class_declaration", "interface_declaration", "trait_declaration", "enum_declaration",
                   "namespace_use_declaration", "const_declaration", "named_label_statement", "goto_statement",
                   "attribute_list", "variadic_placeholder"})
_EXITS = frozenset({"exit", "die"})
_BRANCHING = frozenset({"if_statement", "else_if_clause", "switch_statement", "conditional_expression",
                        "match_expression"})
_ROW_READERS = frozenset({"fetcharray", "querysingle", "fetchcolumn"})
_FORMATS = frozenset({"format", "formatcurrency"})      # of the classes in `tables.FORMATTERS`
_SETS_TEXT = re.compile(rb"->\s*set(?:Pattern|Symbol|TextAttribute)\s*\([^;$]{0,200}\$", re.I)
_NUMBER_NAMES = frozenset({"integer", "double", "boolean", "NULL"})     # what `gettype` says of no text
_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "v": "\v", "e": "\x1b", "f": "\f"}
_EQUALITY = frozenset({"===", "==", "!==", "!=", "<>"})
_MIRRORED = {"<": ">", ">": "<", "<=": ">=", ">=": "<="}
_NUMERIC = {"==": lambda a, b: a == b, "===": lambda a, b: a == b, "!=": lambda a, b: a != b,
            "!==": lambda a, b: a != b, "<>": lambda a, b: a != b, "<": lambda a, b: a < b,
            ">": lambda a, b: a > b, "<=": lambda a, b: a <= b, ">=": lambda a, b: a >= b}
# written-out values that a comparison or a `case` label may name
_CONSTANTS = frozenset({"string", "integer", "float", "class_constant_access_expression", "name"})
_JUMPS = frozenset({"break_statement", "continue_statement", "goto_statement"})
# functions that only test or measure what they are given
_CHECKS = frozenset({"in_array", "preg_match", "filter_var", "array_key_exists", "isset", "empty", "strlen",
                     "mb_strlen", "count", "array_search", "strpos", "stripos", "str_starts_with", "str_ends_with",
                     "str_contains", "trim", "strtolower", "strtoupper", "intval", "array_keys", "file_exists",
                     "checkdate", "strtotime", "preg_match_all", "strspn"})
CALLEE_DEPTH = 4        # functions that never return because of the functions they call
_COMPARE = frozenset({"==", "===", "!=", "!==", "<>", "<", ">", "<=", ">=", "<=>", "&&", "||", "and", "or", "xor",
                      "instanceof"})
_FORMAT = re.compile(r"%(?:(\d+)\$)?(?:[-+ 0]|'.)*\d*(?:\.\d+)?([bcdeEfFgGhHosuxX%])")


@dataclass
class Hit:
    use: Use
    call: str               # what is called, as a finding says it
    value: Value
    node: Node
    func: object            # the project.Func the call is in
    kind: str = ""          # "unknown-class", "expression", "callback", "method-name", "assert"
    receiver: str = ""
    chain: tuple = ()       # the functions a value passed, from the function of this walk to the one with the call


@dataclass
class Result:
    hits: list[Hit] = field(default_factory=list)
    cut: bool = False       # the budget ended first
    closures: set = field(default_factory=set)      # start bytes of the closures that were walked with it


class _Spent(Exception):
    pass


def _run(generator):
    """Drives the walk: a generator yields another to have it run, and gets what that one returned."""
    stack, value, spent = [generator], None, None
    while stack:
        try:
            if spent is None:
                stack.append(stack[-1].send(value))
            else:       # to the walk that asked for the one that ran out: it may be another function's
                error, spent = spent, None
                stack.append(stack[-1].throw(error))
            value = None
        except StopIteration as done:
            stack.pop()
            value = done.value
        except Exception as error:      # also one of the scanner's own: `Engine.compute` keeps it to one function
            stack.pop()
            if not stack:
                raise
            spent = error
    return value


class _Env:
    """The variables, with a log so that a branch can be undone and only what changed is joined."""

    def __init__(self):
        self.data: dict = {}
        self.log: list = []

    def set(self, key, entry) -> None:
        self.log.append((key, self.data.get(key)))
        self.data[key] = entry

    def mark(self) -> int:
        return len(self.log)

    def changes(self, mark: int) -> dict:
        return {key: self.data.get(key) for key, _ in self.log[mark:]}

    def revert(self, mark: int) -> None:
        for key, old in reversed(self.log[mark:]):
            if old is None:
                self.data.pop(key, None)
            else:
                self.data[key] = old
        del self.log[mark:]


_VARS, _PROPS = "\0vars", "\0props"     # counters: what was written before the last change of everything is stale
# of the page: the place reached (`html_place.State`), whether a header says that it is no HTML (True, False, or
# nothing said), and the output buffers that are read back or discarded, each as (text, place at its start, loop depth,
# node of the last value written into it, whether a function of `ob_start` changes what it sends)
_HTML, _TYPE, _OB = "\0html", "\0type", "\0ob"
_OUTPUT = frozenset({_HTML, _TYPE, _OB})
_UNSURE = "unsure"      # the type of the page: no HTML was said, but a header that is not known may have replaced it
_HEADER = "header"      # in a function: nothing was said, but one that is not known may have been sent


def _type_of_both(a, b):
    """What two ways to one place say about the type of the page."""
    if a == b:
        return a
    said = {a, b}
    return _UNSURE if said <= {True, _UNSURE, _HEADER} else _HEADER if said == {None, _HEADER} else False
_STATE = _OUTPUT | {_VARS, _PROPS}      # entries that hold no (value, epoch)
_READS_BACK = re.compile(rb"\b(?:ob_get_clean|ob_get_contents|ob_get_flush|ob_end_clean|ob_clean)\b", re.I)
_SAME_TEXT = frozenset({"", "ob_gzhandler", "mb_output_handler"})     # functions of `ob_start` that change no character
_SHORT_ECHO = re.compile(rb"<\?=(?:\s|/\*(?:(?!\*/).){0,200}\*/)*\Z", re.S)
_CLI = re.compile(r"(?:PHP_SAPI|php_sapi_name\(\))(===?|!==?)['\"]cli['\"]|['\"]cli['\"](===?|!==?)"
                  r"(?:PHP_SAPI|php_sapi_name\(\))", re.I)
_ELEMENT = "\0[]\0"       # starts the key of a check on one element of a local array: `\0[]\0name\0key`


def _named(node: Node | None) -> list[Node]:
    return [c for c in node.named_children if c.type != "comment"] if node is not None else []


def _first(node: Node | None) -> Node | None:
    return next(iter(_named(node)), None)


def _bare(node: Node | None) -> Node | None:
    while node is not None and node.type in ("parenthesized_expression", "error_suppression_expression"):
        node = _first(node)
    return node


def _operator(node: Node) -> str:
    operator = node.child_by_field_name("operator")
    if operator is not None:
        return operator.type.lower()
    return next((c.type.lower() for c in node.children if not c.is_named), "")


def _decode(text: str, single: bool) -> str:
    if single:
        return text[1] if text in ("\\'", "\\\\") else text
    body = text[1:]
    if body in ('"', "\\", "$", "`"):
        return body
    if body in _ESCAPES:
        return _ESCAPES[body]
    try:
        if body[:1] == "x":
            return chr(int(body[1:], 16))
        if body[:2] == "u{":
            return chr(int(body[2:-1], 16))
        if body.isdigit():
            return chr(int(body, 8) & 255)
    except (ValueError, OverflowError):
        pass
    return text


def _short(name: str) -> str:
    return name.rpartition("\\")[2].lower()


def number(value: Value) -> Value:
    """What a cast to a number or a boolean gives."""
    if value.state == PLAIN:
        return PLAIN_VALUE
    return Value(value.state, value.source, safe=NUMBER_SAFE, params=value.params, marks=frozenset({"num"}))


def made(values: list, lost: bool = False) -> Value:
    """The result of something that is not understood, made of these values. A request value that was made a number
    is not certain to arrive."""
    state = TAINTED if any(v.state == TAINTED and not is_number(v) for v in values) else UNKNOWN_STATE
    params, marks = frozenset(), {"lost"} if lost else set()
    source, mixed = easiest(values)
    if mixed:
        marks.add("mixed")
    for value in values:
        params |= value.params
        marks |= value.marks & {"mixed", "lost", "guessed"}
    tainted = [v for v in values if v.state == TAINTED and not is_number(v)]
    if tainted and all("called" in v.marks for v in tainted):
        marks.add("called")
    soft = frozenset()
    if any(v.maybe or v.parts for v in values):
        tainted = [soft_uses(v) for v in values if v.state == TAINTED and not is_number(v)]
        soft = frozenset.intersection(*tainted) if tainted else soft
    return Value(state, source, params=params, marks=frozenset(marks), maybe=soft)


def changed(value: Value) -> Value:
    """A value after something joined, cut or rewrote it: no longer safe for anything. A part of a database record
    stays one."""
    if value.state == PLAIN:
        return replace(PLAIN_VALUE, marks=value.marks & {"quotes"}) if value.const != "" else value
    kept = value.marks & {"mixed", "lost", "quotes", "record", "guessed", "called", "stored"}
    return Value(value.state, value.source, params=value.params, marks=kept,
                 maybe=soft_uses(value) if value.maybe or value.parts else frozenset())


def escaped(value: Value, safe: set, maybe: set = frozenset()) -> Value:
    if value.state == PLAIN or "num" in value.marks:
        return value
    soft = soft_uses(value) - frozenset(safe) if value.maybe or value.parts else frozenset()
    return Value(value.state, value.source, safe=frozenset(safe), maybe=frozenset(maybe) | soft, params=value.params,
                 marks=value.marks & {"mixed", "lost", "json"})


_HTML_FAMILY = frozenset({Use.HTML, Use.HTML_ATTR, Use.URL_AFTER, Use.URL_AFTER_SINGLE, Use.URL_START})
_OWN_ADDRESS = re.compile(r"'(?:PHP_SELF|REQUEST_URI|SCRIPT_NAME)'")


def _fixed_start(value: Value) -> bool:
    """Whether the value, as a whole address, cannot choose its scheme: it begins with a constant host or path, or is
    the address of this very request."""
    if value.either and value.parts:
        return all(_fixed_start(choice) for choice in value.parts)
    if value.parts:
        first, then = value.parts[0], value.parts[1] if len(value.parts) > 1 else None
        if first.const is not None:
            return html_place.url_kind(first.const) == "fixed"
        if first.state != TAINTED and then is not None and then.const is not None:      # `$base . '/view?id='`
            return html_place.url_kind(then.const, True) == "fixed"
        return _fixed_start(first)
    if value.const is not None:
        return html_place.url_kind(value.const) == "fixed"
    return value.state == TAINTED and bool(_OWN_ADDRESS.search(value.source or ""))


def html_escaped(value: Value, single: bool | None) -> Value:
    """After `htmlspecialchars` and its likes. `single`: whether single quotes are encoded too, None when that is not
    known. In a script that is never enough on its own."""
    if value.state == PLAIN or "num" in value.marks:
        return value
    safe, maybe = {Use.HTML, Use.URL_AFTER}, {Use.JS_DQ, Use.JS_DATA, Use.DATA_ATTR, Use.UNPLACED}
    if single:
        safe |= {Use.HTML_ATTR, Use.URL_AFTER_SINGLE}
        maybe |= {Use.JS_SQ, Use.DATA_ATTR_SINGLE}
    elif single is None:
        maybe |= {Use.HTML_ATTR, Use.URL_AFTER_SINGLE, Use.JS_SQ, Use.DATA_ATTR_SINGLE}
    if _fixed_start(value):
        safe.add(Use.URL_START)
    if "json" in value.marks:
        maybe.add(Use.EVENT)
    out = escaped(value, safe, maybe)
    return replace(out, marks=out.marks | {"escaped"})


_JSON_FLAGS = {"JSON_" + name: bit for name, bit in (
    ("HEX_TAG", 1), ("HEX_AMP", 2), ("HEX_APOS", 4), ("HEX_QUOT", 8), ("FORCE_OBJECT", 16), ("NUMERIC_CHECK", 32),
    ("UNESCAPED_SLASHES", 64), ("PRETTY_PRINT", 128), ("UNESCAPED_UNICODE", 256), ("PARTIAL_OUTPUT_ON_ERROR", 512),
    ("PRESERVE_ZERO_FRACTION", 1024), ("UNESCAPED_LINE_TERMINATORS", 2048), ("INVALID_UTF8_IGNORE", 1 << 20),
    ("INVALID_UTF8_SUBSTITUTE", 1 << 21), ("THROW_ON_ERROR", 1 << 22))}


def _json_flags(written: str) -> tuple[int, bool]:
    """(the bits that are surely set, whether these are all of them), of flags joined with "|"."""
    if not re.fullmatch(r"[\w\\\s|()]*", written):
        return 0, False
    bits, known = 0, True
    for token in written.split("|"):
        token = token.strip("() \t\r\n").lstrip("\\")
        if token in _JSON_FLAGS:
            bits |= _JSON_FLAGS[token]
        elif re.fullmatch(r"\d[\d_]*|0[xXbBoO][\da-fA-F_]+", token):
            bits |= _integer(token)
        elif token:
            known = False
    return bits, known


def json_encoded(value: Value, flags: str) -> Value:
    """After `json_encode`, which escapes "/" unless told not to: in a script the result is a literal that cannot end
    the block. It is no escape for HTML."""
    bits, known = _json_flags(flags)
    hex_tag, slashes = bits & 1, bits & 64
    safe, maybe = {Use.LOG}, set()
    if hex_tag or known and not slashes:
        safe |= {Use.JS, Use.JS_DATA}
    elif not slashes:
        maybe |= {Use.JS, Use.JS_DATA}
    if hex_tag:
        maybe.add(Use.HTML)
        if bits & 4:
            maybe |= {Use.HTML_ATTR, Use.JS_SQ, Use.DATA_ATTR_SINGLE}
    return replace(value, safe=frozenset(safe), maybe=value.maybe | maybe, marks=value.marks | {"json"})


MAX_FIELDS = 32         # constant keys whose values are kept apart, in one array


def array_of(value: Value) -> Value:
    """An array with elements like this value."""
    return replace(value, marks=value.marks | {"array"}, items=None, const=None, fields=None, each=value.fields,
                   closed=False)


def forget(value: Value) -> Value:
    """The value, when single elements may have been changed or moved."""
    if value.fields is None and value.each is None and value.items is None and not value.closed:
        return value
    return replace(value, fields=None, each=None, items=None, closed=False)


def field_of(value: Value, key: str | None) -> Value:
    """The element with this key. Of `$_FILES`, what the server makes up is not the client's."""
    if key is not None and value.fields is not None:
        for name, found in value.fields:
            if name == key:
                return found
    if key is not None and value.items is not None and key.isdigit() and int(key) < len(value.items):
        return value.items[int(key)]
    if "files" in value.marks and key in tables.UPLOAD_SERVER_KEYS:
        return UNKNOWN
    if value.either and value.parts and key in tables.UPLOAD_SERVER_KEYS:       # `$_FILES['f'] ?? null`
        out = field_of(value.parts[0], key)
        for choice in value.parts[1:]:
            out = join(out, field_of(choice, key))
        return replace(out, maybe=out.maybe | value.maybe) if value.maybe else out
    return element(value)


def with_field(value: Value, key: str, new: Value | None) -> tuple | None:
    """The fields of an array after `key` was given `new`; None: nothing is known of that element any more."""
    out = [(k, v) for k, v in value.fields or () if k != key]
    if new is not None and len(out) < MAX_FIELDS:
        out.append((key, fold(new)))
    return tuple(sorted(out, key=lambda x: x[0])) or None


def merged_fields(arrays: list, renumbered: bool) -> tuple[tuple | None, bool]:
    """(`fields`, `closed`) of arrays put together, the one that wins a key first. An element is named only when it is
    certain which array gives it. `renumbered`: integer keys get new numbers, as in array_merge."""
    known = [(dict(a.fields or ()), a.closed or a.const == "") for a in arrays]
    keys = sorted({k for fields, _ in known for k in fields})
    out, closed = [], all(c for _, c in known) and len(keys) <= MAX_FIELDS
    for key in keys:
        if renumbered and key.lstrip("-").isdigit():
            closed = False
            continue
        for fields, complete in known:
            if not complete:
                break
            if key in fields:
                out.append((key, fields[key]))
                break
    return tuple(out[:MAX_FIELDS]) or None, closed


def element(value: Value) -> Value:
    """One element of an array, or one character of a text, which ends its safety."""
    if "upload" in value.marks and not value.parts and "array" not in value.marks:
        return value        # one of the files of `$request->file('p')`
    if "array" in value.marks:
        return replace(value, marks=value.marks - {"array"}, keys=None, items=None, fields=value.each, each=None,
                       closed=False)
    if value.either and value.parts:
        out = None
        for choice in value.parts:
            part = element(choice)
            out = part if out is None else join(out, part)
        return replace(out, maybe=out.maybe | value.maybe) if value.maybe else out
    out = changed(value)
    if "fetched" in value.marks:
        out = replace(out, marks=out.marks | {"record"})
    return replace(out, maybe=value.maybe) if value.maybe else out


def keys_of(value: Value) -> Value:
    return value.keys if value.keys is not None else element(value)


def _in_property(value: Value) -> Value:
    """What a property keeps. A key that is added to it later is not seen, so its keys are not surely numbers."""
    if value.keys is not None and "num" in value.keys.marks:
        return replace(value, keys=changed(value.keys))
    return value


def _is_upload_entry(value: Value) -> bool:
    """`$_FILES['f']` or `$_FILES`, perhaps `?? null`: never a text."""
    choices = value.parts if value.either else (value,)
    return (any("files" in c.marks for c in choices)
            and all("files" in c.marks and "array" in c.marks or c.state == PLAIN for c in choices))


def _soft_called(value: Value) -> Value:
    """The value, with a doubt on what came out of a function that is not known."""
    if value.parts:
        return replace(value, parts=tuple(map(_soft_called, value.parts)))
    return _soft(value) if "called" in value.marks else value


def _both(a: list, b: list) -> list:
    """The variables that two lists of facts both speak of."""
    strengths = {key: strength for key, _, strength in b}
    return [(key, node, "plain" if strength == strengths[key] == "plain"
             else "part" if "part" in (strength, strengths[key]) else "maybe")
            for key, node, strength in a if key in strengths]


def _integer(text: str) -> int:
    for base in (0, 8):     # a leading zero means octal
        try:
            return int(text.replace("_", ""), base)
        except ValueError:
            pass
    return 2        # not a number that 0 or 1 equals


def _join_buffers(a: tuple, b: tuple) -> tuple:
    """The output buffers after two ways: what both wrote first stays in order, the rest is one of two."""
    if a == b:
        return a
    if len(a) != len(b):
        return max(a, b, key=len)
    out = []
    for (left, state, depth, written, filtered), (right, _, _, other, _) in zip(a, b):
        x = left.parts if left.parts and not left.either else (left,)
        y = right.parts if right.parts and not right.either else (right,)
        same = 0
        while same < min(len(x), len(y)) and x[same] == y[same]:
            same += 1
        if left != right:
            left = concat([*x[:same], join(concat(x[same:]), concat(y[same:]))])
        out.append((left, state, depth, written or other, filtered))
    return tuple(out)


def _counted(value: Value) -> bool:
    """Whether everything in the value is a constant, a number or something counted or computed."""
    todo = [value]
    while todo:
        current = todo.pop()
        todo.extend(current.parts)
        if not current.parts and current.state != PLAIN and not current.marks & {"num", "measure"}:
            return False
    return True


def _numbers(value: Value) -> bool:
    """Whether everything in the value is a constant, a number, counted or made up by the program."""
    todo = [value]
    while todo:
        current = todo.pop()
        todo.extend(current.parts)
        if (not current.parts and current.state != PLAIN and "num" not in current.marks
                and not NUMBER_SAFE <= current.safe - current.maybe
                and not (current.state != TAINTED and current.marks & {"measure", "generated"})):
            return False
    return True


def _rendered(value: Value) -> Value:
    """An array as it is written out: its keys are in the text too."""
    if value.keys is None or safe_for(value.keys, Use.HTML):
        return value
    return concat([value, value.keys])


def _shown(value: Value) -> Value:
    """What `print_r`, `var_dump` and `var_export` write: escaped text stays escaped, anything else is raw."""
    value = _rendered(value)
    if value.state == PLAIN:
        return value
    if _numbers(value):
        return number(value)
    out = changed(value)
    if safe_for(value, Use.HTML):
        out = replace(out, safe=frozenset({Use.HTML}), marks=out.marks | {"escaped"})
    return out


def _is_output(value: Value) -> bool:
    """Whether a path is the page itself."""
    return any((v.const or "").strip().lower() == "php://output" for v in (value.parts if value.either else (value,)))


def _soft(value: Value) -> Value:
    """After a check that may or may not be enough: never certain, and no safer."""
    return value if value.state == PLAIN else replace(value, maybe=ALL_USES, fields=None, each=None, closed=False)


def _part(value: Value) -> Value:
    """After a check of a part of the value: nothing is certain for paths and addresses, and nothing else changes."""
    if value.state == PLAIN:
        return value
    return replace(value, maybe=value.maybe | tables.PART_USES, fields=None, each=None, closed=False)


def _temp_path(value: Value) -> bool:
    """An uploaded file itself, which as a path is the temporary file that the server made."""
    if value.either:
        return "upload" in value.marks and all(c.state == PLAIN or _temp_path(c) for c in value.parts)
    return "upload" in value.marks and not value.parts


def _fetched(value: Value) -> Value:
    """What may be a record of a database: its fields (`element`, `->name`) are marked "record"."""
    return replace(value, marks=value.marks | {"fetched"})


class _Walker(Sinks):
    def __init__(self, project, file):
        self.project, self.file, self.tree = project, file, file.tree
        cache = project.__dict__.setdefault("_flow", {"constants": {}, "funcs": {}})   # shared by all functions
        if file.rel not in cache["funcs"]:
            cache["funcs"][file.rel] = {f.node.start_byte: f for f in file.funcs[1:]}
        self.funcs = cache["funcs"][file.rel]
        self.hits: dict = {}
        self.queue: deque = deque()         # closures still to walk
        self.captured: dict = {}            # start byte of a closure -> what it takes from outside
        self.steps = 0
        self.threw = False                  # something leaves this function by an exception
        self.end = time.monotonic() + FUNCTION_SECONDS
        self._constants: dict = cache["constants"]
        self._leaves: dict = {}
        self._assigned: dict = {}
        # for following calls, see checks.php.summaries; without an engine the walk stays in one function
        self.engine = None
        self.remaining = 0                  # how many calls deeper may still be followed
        self.seeded: dict = {}              # parameters and globals -> what the caller gives
        self.all_args: Value | None = None
        self.main = True                    # walking the function itself, not a closure written in it
        self.returns: Value | None = None
        self.out_names: frozenset = frozenset()     # variables the caller can see
        self.outputs: dict = {}
        self.deep: dict = {}                # hits in the functions that are called
        self.deep_count: dict = {}          # call with a hit -> how many values are kept for it
        self.writes: dict = {}              # ("prop", class, name) -> value
        self.reads: set = set()             # (class, name) of the properties that were asked for
        self.declared_global: set = set()
        self.height, self.cut = 0, False
        self.short = False                  # a limit ended the walk of something that is called from here
        self.xml_flags: set = set()         # variables that were given a dangerous LIBXML flag
        self.script = self.tree.text.startswith(b"#!")      # run from a shell: what it prints is no page
        self.reads_back = False             # the function reads an output buffer
        self.out_type = None                # what every way out has said about the type of the page
        self.exits = 0
        self.markup = False                 # a tag was printed
        self.derived: dict = {}             # variable -> (key, node) of the value it was taken from

    def text(self, node: Node) -> str:
        return node_text(self.tree, node)

    # ------------------------------------------------------------ the page

    def html(self) -> html_place.State:
        return self.env.data.get(_HTML) or html_place.START

    def emit(self, value: Value, node: Node, label: str) -> None:
        """`value` is printed: into the buffer that is read back, else into the page."""
        buffers = self.env.data.get(_OB)
        if buffers and buffers[-1][2] == self.loop_depth:
            held, state, depth, written, filtered = buffers[-1]
            if value.state != PLAIN:
                written = node
            self.env.set(_HTML, self._output(self.html(), value, None, label))
            if held.size + value.size >= MAX_PARTS:     # too long to keep in its pieces: judged where it is built
                self.printed(state, held, node, label)
                held, state = lit(""), self.html()
            self.env.set(_OB, (*buffers[:-1], (concat([held, value]), state, depth, written, filtered)))
        else:
            self.env.set(_HTML, self._output(self.html(), value, node, label))

    def printed(self, state: html_place.State, value: Value, node: Node, label: str) -> None:
        """Judges a value as a page of its own, or a piece of one."""
        self._output(state, value, node, label)

    def _output(self, state: html_place.State, value: Value, node: Node | None, label: str) -> html_place.State:
        """The place after `value`; with a node, each piece of it is judged where it lands."""
        if value.const is not None:
            self.markup |= "<" in value.const
            return html_place.feed(state, value.const)
        if value.parts:
            if not value.either:
                for piece in value.parts:
                    state = self._output(state, self._doubted(piece, value), node, label)
                return state
            out = None
            for choice in value.parts:
                after = self._output(state, self._doubted(choice, value), node, label)
                out = after if out is None else html_place.merge(out, after)
            return out
        kind = self.env.data.get(_TYPE)
        if node is not None and value.state != PLAIN and kind is not True:
            use = html_place.use_of(state)
            if use is Use.HTML and state.mode == "dq" and "quoted_json" in value.marks:
                use = Use.DATA_ATTR
            if kind == _UNSURE or use is Use.HTML and self._only_json(state, value, node):
                value = _soft(value)
            if not safe_for(value, use):
                self.hit(use, node, label, value, tag=(value.state, value.source, value.safe, value.maybe))
        return html_place.after_value(state)

    def _only_json(self, state: html_place.State, value: Value, node: Node) -> bool:
        """JSON as the whole reply, without a value that a link or an ordinary form of another site can send. A browser
        reads it as HTML when no type is sent, but it is not certain that anyone can make it do that."""
        if (not self.top or "json" not in value.marks or "mixed" in value.marks or state != html_place.START
                or self.markup):
            return False
        return all(soft or leaf.state != TAINTED or reach(leaf.source)
                   for leaf, soft in judge(value, Use.HTML))

    def _doubted(self, piece: Value, whole: Value) -> Value:
        return replace(piece, maybe=piece.maybe | whole.maybe) if whole.maybe - piece.maybe else piece

    def printed_alone(self, value: Value, node: Node, label: str) -> None:
        """A response: a page of its own, from its start."""
        if self.env.data.get(_TYPE) is not True:
            self.printed(html_place.START, value, node, label)

    def header_sent(self, value: Value) -> None:
        """What `header()` says about the type of the page."""
        kinds = []
        for choice in value.parts if value.either else (value,):
            start = lead(choice)
            if start is None:
                if not self._status(choice):
                    self.another_type()
                return
            found = re.match(r"\s*content-type\s*:\s*([^;\s]*)\s*(;?)", start, re.I)
            if found is None:
                return
            kinds.append(found[1].lower() in tables.PLAIN_TYPES and (choice.const is not None or found[2] == ";"))
        if kinds:
            self.env.set(_TYPE, all(kinds))

    def another_type(self) -> None:
        """A header is sent or taken back, and it is not known which."""
        kind = self.env.data.get(_TYPE)
        if kind is True:
            self.env.set(_TYPE, _UNSURE)
        elif kind is None and not self.top:
            self.env.set(_TYPE, _HEADER)

    def _status(self, value: Value) -> bool:
        """`$_SERVER['SERVER_PROTOCOL'] . ' 404 Not Found'`"""
        return (len(value.parts) > 1 and not value.either
                and bool(re.match(r"\s*[1-5]\d\d\b", value.parts[1].const or "")))

    def header_removed(self, values: list) -> None:
        name = values[0].const if values else "content-type"
        if name is None:
            self.another_type()
        elif name.strip().lower() == "content-type":
            self.env.set(_TYPE, False)

    def buffering(self, node: Node, name: str, values: list) -> Value | None:
        """The functions of the output buffer, when the function reads a buffer back or discards one."""
        if not self.reads_back:
            return None
        buffers = self.env.data.get(_OB) or ()
        if name == "ob_start":
            if len(buffers) >= MAX_BUFFERS:
                return None
            filtered = bool(values) and (values[0].const or ("?" if values[0].const is None else "")) not in _SAME_TEXT
            self.env.set(_OB, (*buffers, (lit(""), self.html(), self.loop_depth, None, filtered)))
            return PLAIN_VALUE
        if not buffers:
            return None
        held, state, depth, _, filtered = buffers[-1]
        if name == "ob_get_contents":
            return held
        if name in ("ob_flush", "ob_end_flush", "ob_get_flush"):
            self._send(node, f"{name}()")
        elif name in ("ob_clean", "ob_end_clean", "ob_get_clean"):
            self.env.set(_OB, buffers[:-1])
            self.env.set(_HTML, state)
        else:
            return None
        if name in ("ob_flush", "ob_clean"):        # the buffer stays open, and empty
            self.env.set(_OB, (*self.env.data[_OB], (lit(""), self.html(), depth, None, filtered)))
            return PLAIN_VALUE
        return held

    def _send(self, node: Node, label: str) -> None:
        """Ends the innermost buffer and prints what it holds."""
        buffers = self.env.data[_OB]
        held, state, _, written, filtered = buffers[-1]
        self.env.set(_OB, buffers[:-1])
        self.env.set(_HTML, state)
        self.emit(_soft(held) if filtered else held, written or node, label)

    def left_open(self, node: Node, value: Value | None = None, label: str = "") -> None:
        """A way out: what `exit` prints, then everything a buffer still holds, is sent. The state does not change:
        `... or die()` goes on."""
        if value is None and not self.env.data.get(_OB):
            return
        mark = self.env.mark()
        if value is not None:
            self.emit(value, node, label)
        while self.env.data.get(_OB):
            self._send(node, "the output buffer")
        self.env.revert(mark)

    def _all_levels(self, node: Node) -> None:
        """After `while (ob_get_level()) ob_end_clean();` and its likes no buffer is open."""
        condition, body = node.child_by_field_name("condition"), node.child_by_field_name("body")
        if (not self.env.data.get(_OB) or condition is None or body is None
                or "ob_get_level" not in self.text(condition)):
            return
        written = self.text(body)
        if "ob_end_flush" in written or "ob_get_flush" in written:
            while self.env.data.get(_OB):
                self._send(node, "ob_end_flush()")
        elif "ob_end_clean" in written or "ob_get_clean" in written:
            self.env.set(_HTML, self.env.data[_OB][0][1])
            self.env.set(_OB, ())

    def _cli(self, condition: Node | None) -> bool | None:
        """True when the condition says "this is the command line", False when it says it is not."""
        condition = _bare(condition)
        if condition is None or condition.type != "binary_expression" or condition.end_byte - condition.start_byte > 80:
            return None
        found = _CLI.fullmatch("".join(self.text(condition).split()))
        return None if found is None else (found[1] or found[2]).startswith("=")

    def on_text_interpolation(self, node):
        for child in node.named_children:
            if child.type == "text":
                yield self.visit(child)

    def on_text(self, node):
        text = self.text(node)
        self.markup |= "<" in text
        buffers = self.env.data.get(_OB)
        if buffers and buffers[-1][2] == self.loop_depth:
            self.emit(lit(text), node, "")
        else:
            self.env.set(_HTML, html_place.feed(self.html(), text))
        return UNKNOWN
        yield

    def _short_echo(self, node: Node) -> bool:
        return bool(_SHORT_ECHO.search(self.tree.text, max(0, node.start_byte - 300), node.start_byte))

    def _extras(self, node: Node | None) -> list:
        """The HTML that the grammar put beside the statements of a block, not into it."""
        return [c for c in node.named_children if c.type == "text_interpolation"] if node is not None else []

    # ------------------------------------------------------------ one function

    def function(self, func, captured: dict | None):
        self.func = func
        self.env = _Env()
        self.top = func.node.type == "program"
        self.loop_depth = self.try_depth = 0
        self.jumped, self.kept = False, {}      # after a break or continue, what a write would not have reached
        self.assigns: set = set()               # (superglobal, key or "*") that this function assigns
        self.refilled: dict = {}                # start byte of `$a[$k] = ...` that fills `$a` again -> what it gets
        self.objects: set = set()               # variables whose properties were written here
        self.handles: dict = {}                 # curl handle -> how its reply starts, see `sinks.reply_label`
        self.unpicked: set = set()              # handles that got an address the request does not surely pick
        self.chosen: dict = {}                  # see `_was_checked`
        self.elements: set = set()              # keys of superglobal elements that were written here
        self.aliased: set = set()
        self.unstructured = False       # goto: nothing is known about the order
        self._scan_names(func)
        self.reads_back = bool(_READS_BACK.search(self.tree.text, func.node.start_byte, func.node.end_byte))
        if captured:
            for name, value in captured.items():
                self.write(name, value)
        for param in func.params:
            params = frozenset({param.name})
            value = Value(params=params)
            if param.type in tables.NUMBER_TYPES:
                value = Value(safe=NUMBER_SAFE, params=params, marks=frozenset({"num"}))
            elif (param.type or "").lower() == "closure":
                value = Value(safe=frozenset({Use.CODE}), params=params)
            if param.variadic:
                value = array_of(value)
            if (param.type or "").lower() == "string":
                value = self.texted(value)
            if param.type and param.type not in tables.NUMBER_TYPES and self._model(param.type):
                value = _fetched(value)
            seed = self.seeded.get(param.name) if self.main else None
            if seed is not None:
                value = replace(seed, params=params)
            # marks the parameter as it was given: whatever changes it drops the mark
            value = replace(value, marks=value.marks | {("param", param.name)})
            self.write(param.name, value)
            if param.promoted and self.engine and func.cls is not None and func.name.lower() == "__construct":
                self.engine.write(self, func.cls, param.name, value)
        body = func.node if self.top else func.node.child_by_field_name("body")
        if body is not None:
            found = yield self.visit(body)
            if self.leaves(body) != 2:
                self.left_open(body)
            if self.engine and self.main:
                if func.node.type == "arrow_function":
                    self.returned(found)
                elif self.top or self.leaves(body) != 2:
                    self.returned(lit(""))

    def _model(self, written: str) -> bool:
        """Whether a declared type is a model of the database."""
        name = self.project.resolve_name(written.lstrip("?"), self.func, "class").lower()
        if name.lstrip("\\").startswith("app\\models\\"):
            return True
        cls, seen = self.project.cls(name), set()
        while cls is not None and cls not in seen and cls.parent:
            if cls.parent.lstrip("\\").lower() == tables.MODEL_BASE:
                return True
            seen.add(cls)
            cls = self.project.cls(cls.parent)
        return False

    def returned(self, value: Value) -> None:
        """Where the function ends: what it gives, and what the variables the caller sees hold."""
        kind = self.env.data.get(_TYPE)
        self.out_type = kind if not self.exits else _type_of_both(kind, self.out_type)
        self.exits += 1
        self.returns = value if self.returns is None else join(self.returns, value)
        earlier = self.returns is not value      # there was a way out before this one
        for name in [n for n in self.env.data if n in self.out_names]:
            found = self.read(name)
            entry = self.env.data.get(name)
            if entry is not None and entry[0].state == TAINTED and entry[1] >= self._epoch(name):
                found = entry[0]        # not joined with unknown: it is by reference, so that others see it
            if name in self.outputs:
                found = join(self.outputs[name], found)
            elif earlier:
                found = join(found, UNKNOWN)        # on an earlier way out it was not set
            self.outputs[name] = found
        for name in [n for n in self.outputs if n not in self.env.data]:
            self.outputs[name] = join(self.outputs[name], UNKNOWN)

    def _scan_names(self, func) -> None:
        """Names that may be changed through another name, and whether the function jumps."""
        body = func.node
        todo = [body]       # not `_preorder`: a function inside is not walked, or deep nesting takes quadratic time
        while todo:
            node = todo.pop()
            kind = node.type
            if kind in _SCOPES and node != body:
                uses = next((c for c in node.named_children if c.type == "anonymous_function_use_clause"), None)
                if uses is not None:
                    self._alias([c for c in uses.named_children if c.type == "by_ref"])
                continue
            todo.extend(reversed(node.children))
            if kind in ("assignment_expression", "augmented_assignment_expression"):
                base, keys = self._chain(node.child_by_field_name("left"))
                found = self._super(base, keys)
                if found:
                    first = self._key(found[1][0]) if found[1] else None
                    self.assigns.add((found[0], "*" if first is None else first))
            elif kind == "reference_assignment_expression":
                self._alias([node.child_by_field_name("left"), node.child_by_field_name("right")])
            elif kind in ("by_ref", "global_declaration"):
                self._alias([node])
            elif kind == "function_static_declaration":
                self._alias([c.child_by_field_name("name") for c in node.named_children])
            elif kind == "goto_statement":
                self.unstructured = True
        self.aliased.update(p.name for p in func.params if p.by_ref)
        if self.top:
            self.aliased.update(self.project._global_writes)
            if self.project._globals_dynamic and not self.project._partial:
                self.unstructured = True

    def _alias(self, nodes: list) -> None:
        for node in nodes:
            while node is not None and node.type in ("by_ref", "subscript_expression"):
                node = _first(node)
            if node is None:
                continue
            for part, _ in _preorder(node):
                if part.type == "variable_name":
                    self.aliased.add(self.text(part)[1:])

    # ------------------------------------------------------------ variables

    def _epoch(self, key: str) -> int:
        entry = self.env.data.get(_PROPS if key.startswith(("->", "\0")) else _VARS)
        return entry or 0

    def read(self, key: str, fallback: Value | None = None) -> Value:
        entry = self.env.data.get(key)
        if entry is None:
            if fallback is not None:
                value = fallback
            elif (self.top or key.startswith(("->", "\0")) or key in self.aliased or self._epoch(key)
                  or key == "this"):
                value = UNKNOWN
            else:
                value = lit("")     # a local variable that was never given a value is null
        else:
            value = entry[0]
            if entry[1] < self._epoch(key):
                value = join(value, LOST)
        if self.unstructured or key in self.aliased:
            value = join(value, UNKNOWN)
        return value

    def write(self, key: str, value: Value) -> None:
        if self.jumped and key not in self.kept:
            self.kept[key] = self.env.data.get(key)
        if key.startswith("\0") and key.count("\0") == 2:
            self.elements.add(key)
        if key in self.aliased:     # a key that is added under its other name is not seen
            value = _in_property(value)
        self.env.set(key, (value, self._epoch(key)))

    def touched(self, nodes: list) -> bool:
        """Whether a call gets an object whose properties were written here."""
        return any(n.type == "variable_name" and self.text(n)[1:] in self.objects for n in nodes)

    def bump(self, counter: str) -> None:
        self.env.set(counter, (self.env.data.get(counter) or 0) + 1)

    def clobber(self) -> None:
        """Anything may have been changed."""
        self.bump(_VARS)
        self.bump(_PROPS)

    # ------------------------------------------------------------ the walk

    def visit(self, node: Node | None):
        """The value of an expression; for a statement, its effect."""
        if node is None:
            return UNKNOWN
        self.steps += 1
        if self.steps > FUNCTION_STEPS:
            raise _Spent
        if not self.steps % 256 and time.monotonic() > self.end:
            self.project.function_clock = True
            raise _Spent
        if self.tree.unread and self.tree.is_unread(node):
            if node.type == "program" or node.type == "compound_statement":
                return (yield self.other(node))
            self.env.set(_HTML, html_place.UNKNOWN)
            self.clobber()
            return UNKNOWN
        kind = node.type
        if kind in _SKIP:
            return UNKNOWN
        handler = getattr(self, "on_" + kind, None) if node.is_named else None
        if handler is None:
            return (yield self.other(node))
        return (yield handler(node))

    def other(self, node: Node):
        values = []
        for child in _named(node):
            values.append((yield self.visit(child)))
        return made(values)

    # ------------------------------------------------------------ constants and text

    def on_integer(self, node):
        return lit(self.text(node))
        yield

    on_float = on_integer

    def on_boolean(self, node):
        return lit("1" if self.text(node).lower() == "true" else "")
        yield

    def on_null(self, node):
        return lit("")
        yield

    def on_string(self, node):
        return lit("".join(self.text(c) if c.type == "string_content" else _decode(self.text(c), True)
                           for c in node.named_children if c.type in ("string_content", "escape_sequence")))
        yield

    def on_nowdoc(self, node):
        body = next((c for c in node.named_children if c.type == "nowdoc_body"), None)
        return lit("\n".join(self.text(c) for c in _named(body)))
        yield

    def on_encapsed_string(self, node):
        return (yield self.text_of(node, False))

    def on_heredoc(self, node):
        body = next((c for c in node.named_children if c.type == "heredoc_body"), None)
        return (yield self.text_of(body, True)) if body is not None else lit("")

    def text_of(self, node: Node, gaps: bool):
        """The pieces of a string with variables in it. In a heredoc the line ends are between the children."""
        pieces, at, single = [], node.start_byte, False
        for child in node.children:
            if gaps and child.start_byte > at:
                pieces.append(lit(self.tree.text[at:child.start_byte].decode("utf-8", errors="replace")))
            at = child.end_byte
            if child.type == "string_content":
                pieces.append(lit(self.text(child)))
            elif child.type == "escape_sequence":
                pieces.append(lit(_decode(self.text(child), single)))
            elif child.is_named and child.type != "comment":
                pieces.append((yield self.visit(child)))
        out = concat(pieces)
        return replace(out, marks=out.marks | {"built"}) if len(pieces) > 1 and out.state != PLAIN else out

    def on_shell_command_expression(self, node):
        value = yield self.text_of(node, False)
        self.hit(Use.COMMAND, node, "the backtick operator", value)
        return LOST

    def on_name(self, node):
        written = "".join(self.text(node).split()).lstrip("\\")
        if written.lower() in _EXITS:
            self.left_open(node)
            return PLAIN_VALUE
        if written == "DIRECTORY_SEPARATOR":
            return lit("/")
        if written == "PHP_EOL":
            return lit("\n")
        if written.startswith("CURLOPT_"):
            return lit(written)     # so that an array of options keeps the address apart
        if written in tables.SETTING_CONSTANTS:
            return PLAIN_VALUE
        return self.constant(written)
        yield

    on_qualified_name = on_name

    def constant(self, name: str) -> Value:
        """A constant of the project: plain when every definition of it is made of constants."""
        if name not in self._constants:
            definitions = self.project._constants.get(name) or self.project._constants.get(name.rpartition("\\")[2])
            out = UNKNOWN
            if definitions and not self.project._dynamic_define:
                found = []
                for node, rel in definitions[:20]:
                    node = node if node is not None else self._declared(rel, name.rpartition("\\")[2])
                    found.append(None if node is None else self._literal_value(self.project.files[rel].tree, node))
                if len(definitions) <= 20 and None not in found:
                    out = found[0]
                    for value in found[1:]:
                        out = join(out, value)
            self._constants[name] = out
        return self._constants[name]

    def _declared(self, rel: str, name: str) -> Node | None:
        """The value of `const NAME = ...` outside classes."""
        tree = self.project.files[rel].tree
        todo = [tree.root]
        while todo:
            for child in todo.pop().named_children:
                if child.type == "const_declaration":
                    for element_ in child.named_children:
                        parts = _named(element_)
                        if len(parts) == 2 and node_text(tree, parts[0]) == name:
                            return parts[1]
                elif child.type in ("namespace_definition", "compound_statement"):
                    todo.append(child)
        return None

    def _literal_value(self, tree, node: Node) -> Value | None:
        """An expression made of constants only, as a value; None when it is anything else."""
        if tree.is_unread(node):
            return None
        kind = node.type
        if kind == "integer" or kind == "float":
            return lit(node_text(tree, node))
        if kind in ("string", "encapsed_string") and all(c.type in ("string_content", "escape_sequence")
                                                         for c in node.named_children):
            return lit("".join(node_text(tree, c) if c.type == "string_content"
                               else _decode(node_text(tree, c), kind == "string") for c in node.named_children))
        allowed = {"string", "encapsed_string", "string_content", "escape_sequence", "integer", "float", "boolean",
                   "null", "binary_expression", "parenthesized_expression", "arguments", "argument",
                   "function_call_expression", "name", "array_creation_expression", "array_element_initializer",
                   "class_constant_access_expression", "comment", "unary_op_expression"}
        quotes = False
        for part, _ in _preorder(node):
            if not part.is_named:
                continue
            if part.type not in allowed:
                return None
            if part.type == "function_call_expression":
                function = part.child_by_field_name("function")
                if function is None or node_text(tree, function).lstrip("\\").lower() != "dirname":
                    return None
            elif part.type == "name":
                parent = part.parent.type
                if (parent not in ("function_call_expression", "class_constant_access_expression")
                        and node_text(tree, part) not in tables.SETTING_CONSTANTS):
                    return None
            elif part.type == "string_content":
                quotes |= any(c in node_text(tree, part) for c in "'\"`#")
        return replace(PLAIN_VALUE, marks=frozenset({"quotes"})) if quotes else PLAIN_VALUE

    def on_class_constant_access_expression(self, node):
        parts = _named(node)
        if len(parts) != 2 or parts[1].type != "name":
            yield self.other(node)
            return UNKNOWN
        holder, name = "".join(self.text(parts[0]).split()), self.text(parts[1])
        if name.lower() == "class":
            return lit(holder.lstrip("\\"))
        if parts[0].type not in _NAMES and parts[0].type != "relative_scope":
            yield self.visit(parts[0])
            return UNKNOWN
        return self.class_constant(holder, name)

    def class_constant(self, holder: str, name: str) -> Value:
        """A class constant is a constant whatever it holds; its text is kept when the class is known."""
        cls = self.project.cls(self.project.resolve_name(holder, self.func, "class"))
        seen = set()
        while cls is not None and cls not in seen and holder.lower() != "static":
            seen.add(cls)
            tree = self.project.files[cls.file].tree
            body = cls.node.child_by_field_name("body")
            for child in _named(body):
                if child.type != "const_declaration":
                    continue
                for element_ in child.named_children:
                    parts = _named(element_)
                    if element_.type == "const_element" and len(parts) == 2 and node_text(tree, parts[0]) == name:
                        return self._literal_value(tree, parts[1]) or replace(PLAIN_VALUE, marks=frozenset({"quotes"}))
            cls = self.project.cls(cls.parent) if cls.parent else None
        return PLAIN_VALUE

    # ------------------------------------------------------------ variables and what is in them

    def on_variable_name(self, node):
        name = self.text(node)[1:]
        if name in tables.SUPERGLOBALS or name in tables.SERVER_ARRAYS:
            value = array_of(self.source(node))
            if name in ("_FILES", "HTTP_POST_FILES"):
                value = replace(value, marks=value.marks | {"files"})
            value = _soft(value) if f"\0{name}" in self.env.data or self.replaced_elsewhere(name, None) else value
            prefix = f"\0{name}\0"
            for key in sorted(k for k in self.elements if k.startswith(prefix) and k in self.env.data):
                value = replace(value, fields=with_field(value, key[len(prefix):], self.read(key)))
            return value
        if name in tables.ENV_ARRAYS:
            return array_of(UNKNOWN)
        if name in ("_SESSION", "GLOBALS", "this"):
            return UNKNOWN
        return self.read(name)
        yield

    def rewrite(self, name: str, value: Value, partial: bool = False, only: str | None = None) -> None:
        """A superglobal was given other values: as a whole, or (`partial`) some of its elements. When those are safer
        than raw input, what is read from it later is no longer certain either way. What this function had assigned or
        checked of its elements may be replaced."""
        if value.state != TAINTED or escaped_uses(value):
            self.write(f"\0{name}", PLAIN_VALUE)
        prefix = f"\0{name}\0"
        for key in sorted(k for k in self.elements if k.startswith(prefix) and k in self.env.data):
            element_ = key[len(prefix):]
            if only is not None and element_ != only:
                continue
            new = field_of(value, element_) if "array" in value.marks else element(value)
            self.write(key, join(self.read(key), value if partial else new))

    def unwritten(self, key: str) -> Value:
        """An element of a superglobal on a path that did not assign or check it: what the request holds."""
        _, name, first = key.split("\0")
        if name in tables.SERVER_ARRAYS or name in tables.ENV_ARRAYS:
            if not tables.REQUEST_KEY.fullmatch(first):
                return PLAIN_VALUE if name in tables.ENV_ARRAYS else UNKNOWN
        value = Value(TAINTED, f"${name}['{first[:40]}']")
        return _soft(value) if f"\0{name}" in self.env.data else value

    def source(self, node: Node, label: str | None = None) -> Value:
        label = label or " ".join(self.text(node).split())
        if len(label) > 60:
            label = label[:57] + "..."
        return Value(TAINTED, f"{label} (line {node.start_point[0] + 1})")

    def on_dynamic_variable_name(self, node):
        name = yield self.other(node)
        inner = _first(node)
        if inner is not None:
            self.hit(Use.VARS, node, "a variable variable", (yield self.visit(inner)) if name is None else name)
        return UNKNOWN

    def _chain(self, node: Node) -> tuple[Node, list]:
        """The variable or expression under `$a['b'][]`, and the keys from it outwards (None for `[]`)."""
        keys = []
        while node is not None and node.type == "subscript_expression":
            parts = _named(node)
            keys.append(parts[1] if len(parts) > 1 else None)
            node = parts[0] if parts else None
        keys.reverse()
        return node, keys

    def _key(self, node: Node | None) -> str | None:
        """A key that is written out."""
        if node is None:
            return None
        if node.type == "integer" or node.type == "name" and node.parent.parent.type != "expression_statement" \
                and node.parent.parent.type in ("encapsed_string", "heredoc_body"):
            return self.text(node)
        if node.type in ("string", "encapsed_string") and all(c.type == "string_content" for c in node.named_children):
            return "".join(self.text(c) for c in node.named_children)
        return None

    def _super(self, base: Node | None, keys: list) -> tuple[str, list] | None:
        """(the superglobal, its keys) of a chain that starts in one, also through $GLOBALS."""
        if base is None or base.type != "variable_name":
            return None
        name = self.text(base)[1:]
        if name == "GLOBALS" and keys:
            name, keys = self._key(keys[0]), keys[1:]
        if name in tables.SUPERGLOBALS or name in tables.SERVER_ARRAYS or name in tables.ENV_ARRAYS:
            return name, keys
        return None

    def on_subscript_expression(self, node):
        base, keys = self._chain(node)
        for key in keys:
            if key is not None:
                yield self.visit(key)
        found = self._super(base, keys)
        if found:
            return self.superglobal(node, *found)
        value = yield self.visit(base)
        for key in keys[:50]:
            value = field_of(value, self._key(key))
        return value

    def superglobal(self, node: Node, name: str, keys: list) -> Value:
        first = self._key(keys[0]) if keys else None
        if keys and first is not None and len(keys) == 1:
            entry = self.env.data.get(f"\0{name}\0{first}")
            if entry is not None:       # assigned or checked in this function
                return self.read(f"\0{name}\0{first}")
        if name in tables.SERVER_ARRAYS:
            if first is None:
                return UNKNOWN if keys else array_of(self.source(node))
            return self.source(node) if tables.REQUEST_KEY.fullmatch(first) else UNKNOWN
        if name in tables.ENV_ARRAYS:
            if first is None:
                return UNKNOWN
            return self.source(node) if tables.REQUEST_KEY.fullmatch(first) else PLAIN_VALUE
        if name == "_FILES" and len(keys) > 1 and self._key(keys[1]) in tables.UPLOAD_SERVER_KEYS:
            return UNKNOWN
        value = self.source(node)
        if f"\0{name}" in self.env.data:       # its values were replaced in this function
            value = _soft(value)
        elif self.replaced_elsewhere(name, first):
            value = _soft(value)
        if len(keys) > 1 or keys and name != "_FILES":
            return value
        if name in ("_FILES", "HTTP_POST_FILES"):
            value = replace(value, marks=value.marks | {"files"})
        return array_of(value)

    def replaced_elsewhere(self, name: str, key: str | None) -> bool:
        """Whether code other than this function gives this key of a superglobal a value of its own."""
        if not self.engine:
            return False
        return any((name, k) not in self.assigns and self.engine.is_replaced(self, name, k)
                   for k in ({key, "*"} if key is not None else {"*"}))

    def on_member_access_expression(self, node):
        holder = _bare(node.child_by_field_name("object"))
        name = node.child_by_field_name("name")
        if name is None or name.type != "name":
            value = yield self.visit(holder)
            yield self.visit(name)
            return element(value) if value.state == TAINTED else UNKNOWN
        name = self.text(name)
        short = holder is not None and holder.end_byte - holder.start_byte < 80
        written = "".join(self.text(holder).split()) if short else ""
        key = f"->{written}->{name}" if written else None
        own = self.engine is not None and written == "$this"
        if key and key in self.env.data:
            value = self.read(key)
            if own and self.env.data[key][1] < self._epoch(key):
                known = self.engine.prop(self, name)
                if known is not None:       # what may have been written since is all in there
                    held = self.env.data[key][0]
                    value = join(join(held, known), UNKNOWN) if self.unstructured else join(held, known)
            return value
        if own:
            known = self.engine.prop(self, name)
            if known is not None:
                return known
        if written == "request()" or written == "$request" and ("request" not in self.env.data or any(
                p.name == "request" for p in self.func.params)):
            yield self.visit(holder)
            return self.source(node)
        value = yield self.visit(holder)
        if "mongo" in value.marks:
            return value
        if name == "id" and written in ("$request->user()", "auth()->user()"):
            return PLAIN_VALUE
        if "num" in value.marks:        # an enum made of a request value
            return value
        if value.state == TAINTED:
            return element(value)
        out = made([value], "lost" in value.marks)
        return replace(out, marks=out.marks | {"record"}) if value.marks & {"record", "fetched"} else out

    on_nullsafe_member_access_expression = on_member_access_expression

    def on_scoped_property_access_expression(self, node):
        yield self.visit(node.child_by_field_name("scope"))
        key = "->::" + "".join(self.text(node).split())
        return self.read(key)

    def on_array_creation_expression(self, node):
        values, keys, items, written = [], [], [], True
        fields: dict | None = {}
        for entry in _named(node):
            parts = _named(entry)
            if not parts:
                continue
            key = None
            if len(parts) > 1:
                key = yield self.visit(parts[0])
                written = False
            value = yield self.visit(parts[-1])
            if key is not None and fields is not None:
                if key.const is None:
                    fields = None       # it may replace any element
                elif len(fields) < MAX_FIELDS or key.const in fields:
                    fields[key.const] = fold(value)
            if parts[-1].type == "variadic_unpacking":
                written, fields = False, None
            else:
                keys.append(key if key is not None else lit("0"))
            values.append(value)
            if len(items) < 33:
                items.append(fold(value))
        out = lit("")
        for i, value in enumerate(values):
            out = value if i == 0 else join(out, value)
        keyed = lit("")
        for i, key in enumerate(keys):
            keyed = key if i == 0 else join(keyed, key)
        out = array_of(fold(out))
        closed = fields is not None and len(fields) == len(values) and all(
            len(_named(entry)) != 1 for entry in _named(node))     # every element has a written-out key
        return replace(out, keys=fold(keyed), items=tuple(items) if written and len(items) < 33 else None,
                       fields=tuple(sorted(fields.items())) if fields else None, closed=closed)

    def on_variadic_unpacking(self, node):
        value = yield self.visit(_first(node))
        return element(value)

    def on_by_ref(self, node):
        return (yield self.visit(_first(node)))

    # ------------------------------------------------------------ assignment

    def on_assignment_expression(self, node):
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        value = yield self.visit(right)
        yield self.assign(left, value)
        self.noted(left, right)
        if node.start_byte in self.refilled:
            found = self.refilled[node.start_byte]
            self.refilled[node.start_byte] = value if found is None else join(found, value)
        return value

    def noted(self, left: Node | None, right: Node | None) -> None:
        """What a later check or call needs to know about how a variable was set."""
        if left is None or right is None or left.type != "variable_name":
            return
        name = self.text(left)[1:]
        if right.type in ("name", "binary_expression") and tables.XML_FLAGS.search(self.text(right)):
            self.xml_flags.add(name)
        self.derived.pop(name, None)
        if right.type == "function_call_expression" and _short(self.text(right.child_by_field_name("function"))) \
                in tables.DERIVERS:
            found = self.origin(right)
            if found is not None and found[0] != name:
                # a signature speaks of the whole value; a check of a part only of paths and addresses
                signed = _short(self.text(right.child_by_field_name("function"))) == "hash_hmac"
                self.derived[name] = (*found, "maybe" if signed else "part")

    def origin(self, node: Node) -> tuple | None:
        """(the key, the node) of the first value inside an expression that a check can speak of."""
        for part, _ in _preorder(node):
            if part.type in ("subscript_expression", "variable_name"):
                key = self._guard_key(part)
                if key:
                    return key, part
        return None

    def assign(self, left: Node | None, value: Value, added: bool = False):
        if left is None:
            return
        kind = left.type
        if kind == "variable_name":
            name = self.text(left)[1:]
            if name == "GLOBALS":
                self.clobber()
            elif name in tables.SUPERGLOBALS:
                self.rewrite(name, value)
                if self.engine:
                    self.engine.replaced(self, name, "*", value)
            else:
                self.write(name, value)
        elif kind == "subscript_expression":
            yield self.assign_element(left, value)
        elif kind in ("member_access_expression", "nullsafe_member_access_expression"):
            holder = _bare(left.child_by_field_name("object"))
            yield self.visit(holder)
            name = left.child_by_field_name("name")
            if name is None or name.type != "name":
                self.bump(_PROPS)
                return
            value = _in_property(value)
            if holder.type == "variable_name":
                self.objects.add(self.text(holder)[1:])
            self.write(f"->{''.join(self.text(holder).split())[:80]}->{self.text(name)}", value)
            if self.engine and holder.type == "variable_name":
                cls = self.func.cls
                if self.text(holder) != "$this":
                    kind = self.project._type_of(self.tree, holder, self.func)
                    cls = self.project.cls(kind.cls) if kind is not None and kind.cls else None
                if cls is not None:
                    self.engine.write(self, cls, self.text(name), value, added)
            if holder.type == "variable_name" and value.state == TAINTED:
                var = self.text(holder)[1:]
                if var != "this":
                    self.write(var, join(self.read(var), value))
        elif kind == "scoped_property_access_expression":
            self.write("->::" + "".join(self.text(left).split()), _in_property(value))
        elif kind in ("list_literal", "array_creation_expression"):
            for child, key in self._targets(left):
                yield self.assign(child, field_of(value, key))
        elif kind == "by_ref":
            yield self.assign(_first(left), value)
        elif kind == "dynamic_variable_name":
            yield self.visit(left)
            self.clobber()
        else:
            yield self.visit(left)
            self.clobber()

    def _targets(self, left: Node) -> list:
        """[(what gets an element, the key of that element when it is written out)] of `[$a, 'k' => $b] = ...`."""
        groups: list = [[]]
        for child in left.children:
            if child.type == ",":
                groups.append([])
            elif child.type == "array_element_initializer":
                groups[-1] += child.children
            elif child.type not in ("comment", "list", "[", "]", "(", ")"):
                groups[-1].append(child)
        out = []
        for position, group in enumerate(groups):
            named = [c for c in group if c.is_named and c.type != "comment"]
            if not named:
                continue
            keyed = any(c.type == "=>" for c in group)
            out.append((named[-1], self._key(named[0]) if keyed else str(position)))
        return out

    def assign_element(self, left: Node, value: Value):
        base, keys = self._chain(left)
        key_values = []
        for key in keys:
            key_values.append((yield self.visit(key)) if key is not None else lit("0"))
        found = self._super(base, keys)
        if found:
            name, rest = found
            first = self._key(rest[0]) if rest else None
            if first is not None and len(rest) == 1:
                self.write(f"\0{name}\0{first}", value)
                if self.engine:
                    self.engine.replaced(self, name, first, value)
            else:       # a key that is not written out, or a part of an element
                self.rewrite(name, value, partial=True, only=first)
                if self.engine:
                    self.engine.replaced(self, name, "*" if first is None else first, value)
            return
        if base is None:
            return
        if base.type != "variable_name":
            old = yield self.visit(base)
            added = keys[-1] is None and self.own_property(base) is not None
            if added:
                old = self.held_before(base, old)
            yield self.assign(base, array_of(join(old, value)), added)
            return
        name = self.text(base)[1:]
        if name == "GLOBALS":
            self.clobber()
            return
        old = self.read(name)
        first = None if keys[0] is None else key_values[0].const
        if first is not None:
            fields = with_field(old, first, value if len(keys) == 1 else None)
        else:       # `[]` never replaces an element; a computed key may replace any
            fields = old.fields if keys[0] is None else None
        if not (old.const == "" or old is UNKNOWN or "array" in old.marks):
            fields = None       # it may be an object, whose methods change its elements unseen
        append = keys[-1] is None and len(keys) == 1
        empty = old.const == "" or "array" in old.marks and old.items == ()
        out = value if empty else join(element(old) if "array" in old.marks else old, value)
        key = key_values[0]
        if "array" in value.marks and len(keys) > 1:
            key = join(key, keys_of(value))
        keyed = key if empty else join(old.keys if old.keys is not None else keys_of(old), key)
        items = None
        if append and empty:
            items = (fold(value),)
        elif append and old.items is not None and len(old.items) < 32:
            items = (*old.items, fold(value))
        closed = old.closed and len(keys) == 1 and first is not None and any(k == first for k, _ in fields or ())
        self.write(name, replace(array_of(out), keys=fold(keyed), items=items, fields=fields, closed=closed))

    def on_augmented_assignment_expression(self, node):
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        old = yield self.visit(left)
        operator = _operator(node)
        added = operator == ".=" and self.own_property(left) is not None
        if added:
            old = self.held_before(left, old)
        value = yield self.visit(right)
        if operator == ".=":
            out = concat([old, value])
        elif operator == "??=":
            out = join(old, value)
        else:
            out = self.plus(old, value) if operator == "+=" else self.arithmetic(old, value)
        yield self.assign(left, out, added)
        if left.type == "variable_name" and tables.XML_FLAGS.search(self.text(right)):
            self.xml_flags.add(self.text(left)[1:])
        return out

    def own_property(self, target: Node | None) -> str | None:
        """The name of `$this->name`, when calls are followed."""
        if not self.engine or target is None or target.type != "member_access_expression" or self.func.cls is None:
            return None
        holder, name = target.child_by_field_name("object"), target.child_by_field_name("name")
        if holder is None or name is None or name.type != "name" or self.text(holder) != "$this":
            return None
        return self.text(name)

    def held_before(self, target: Node, read: Value) -> Value:
        """What `$this->name` held when something is added to it. When this function has not set it, that is what the
        class and the plain assignments put there; what others add is a part of the property by itself."""
        name = self.own_property(target)
        if f"->$this->{name}" in self.env.data:
            return read
        found = self.engine.base(self, name)
        return read if found is None else found

    def on_reference_assignment_expression(self, node):
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        value = yield self.visit(right)
        yield self.assign(left, value)
        return value

    def on_update_expression(self, node):
        target = _first(node)
        value = yield self.visit(target)
        out = self.arithmetic(value, PLAIN_VALUE)
        yield self.assign(target, out)
        return out

    def arithmetic(self, a: Value, b: Value) -> Value:
        if a.state == PLAIN and b.state == PLAIN:
            return PLAIN_VALUE
        if is_number(a) and is_number(b):       # what is computed from numbers is a number
            return number(join(a, b))
        out = made([a, b])      # a number too, or an array: nothing that was typed as markup
        return replace(out, state=UNKNOWN_STATE, source=None, marks=out.marks | {"measure"})

    def on_unset_statement(self, node):
        for child in _named(node):
            if child.type == "variable_name":
                self.write(self.text(child)[1:], lit(""))
                continue
            yield self.visit(child)
            if child.type == "subscript_expression":
                self.unset_element(child)

    def unset_element(self, node: Node) -> None:
        """What is left of an element that is unset is null."""
        base, keys = self._chain(node)
        found = self._super(base, keys)
        if found:
            first = self._key(found[1][0]) if len(found[1]) == 1 else None
            if first is not None:
                self.write(f"\0{found[0]}\0{first}", lit(""))
            return
        if base is None or base.type != "variable_name" or self.text(base)[1:] in ("this", "GLOBALS", "_SESSION"):
            return
        name = self.text(base)[1:]
        old = self.read(name)
        if not (old.const == "" or old is UNKNOWN or "array" in old.marks):
            return              # an object may give anything for it
        first = self._key(keys[0])
        fields = old.fields if first is None else with_field(old, first, lit("") if len(keys) == 1 else None)
        self.write(name, replace(old, fields=fields, items=None, closed=False))

    def on_global_declaration(self, node):
        for child in _named(node):
            if child.type == "variable_name":
                name = self.text(child)[1:]
                self.declared_global.add(name)
                seed = self.seeded.get(name) if self.main else None
                self.write(name, UNKNOWN if seed is None else seed)
            else:
                yield self.other(child)
                self.clobber()

    def on_function_static_declaration(self, node):
        for child in _named(node):
            name = child.child_by_field_name("name")
            default = child.child_by_field_name("value")
            if default is not None:
                yield self.visit(default)
            if name is not None:
                self.write(self.text(name)[1:], UNKNOWN)

    # ------------------------------------------------------------ operators

    def on_binary_expression(self, node):
        operator = _operator(node)
        left = yield self.visit(node.child_by_field_name("left"))
        right_node = node.child_by_field_name("right")
        if operator in ("&&", "||", "and", "or", "??"):
            right = yield self.perhaps(self.visit(right_node))
        else:
            right = yield self.visit(right_node)
        if operator == ".":
            return concat([left, right])
        if operator == "??":
            out = join(left, right) if left.const != "" else right
            return _soft(out) if self.chosen and self._outermost(node) and self._was_checked(node) else out
        if operator in _COMPARE:
            return PLAIN_VALUE
        if operator == "|>":
            return self.piped(node, left, right_node, right)
        return self.plus(left, right) if operator == "+" else self.arithmetic(left, right)

    def plus(self, left: Value, right: Value) -> Value:
        """`+` and `+=`: of two arrays the first wins, anything else is a sum."""
        if "array" not in left.marks and "array" not in right.marks:
            return self.arithmetic(left, right)
        fields, closed = merged_fields([left, right], False)
        address = dict(right.fields or ()).get("CURLOPT_URL")
        if address is not None and "CURLOPT_URL" not in dict(fields or ()):     # the left may name another
            fields = (*(fields or ()), ("CURLOPT_URL", _soft(address)))
        return replace(array_of(join(left, right)), fields=fields, closed=closed)

    def perhaps(self, walk):
        """Runs what is run only on some ways: a header that it alone sends is not sure to be sent."""
        before = self.env.data.get(_TYPE)
        out = yield walk
        after = self.env.data.get(_TYPE)
        if after != before:
            self.env.set(_TYPE, None if after and before is None else _type_of_both(before, after))
        return out

    def piped(self, node: Node, value: Value, callee: Node | None, result: Value) -> Value:
        callee = _bare(callee)
        if callee is not None and callee.type == "function_call_expression":
            function = callee.child_by_field_name("function")
            if function is not None and function.type in _NAMES:
                self.by_name(_short(self.text(function)), node, [value], "function")
        return made([value, result], True)

    def on_unary_op_expression(self, node):
        value = yield self.visit(node.child_by_field_name("argument") or _first(node))
        operator = _operator(node)
        return PLAIN_VALUE if operator == "!" else self.arithmetic(value, PLAIN_VALUE)

    def on_cast_expression(self, node):
        value = yield self.visit(node.child_by_field_name("value"))
        cast = node.child_by_field_name("type")
        cast = self.text(cast).lower().strip() if cast is not None else ""
        if cast in tables.NUMBER_CASTS:
            return number(value)
        if cast in ("array", "object"):
            return value if "array" in value.marks else array_of(value)
        return self.texted(value) if cast in ("string", "binary") else value

    def on_parenthesized_expression(self, node):
        return (yield self.visit(_first(node)))

    on_error_suppression_expression = on_parenthesized_expression
    on_clone_expression = on_parenthesized_expression

    def on_sequence_expression(self, node):
        value = UNKNOWN
        for child in _named(node):
            value = yield self.visit(child)
        return value

    def on_conditional_expression(self, node):
        condition = node.child_by_field_name("condition")
        tested = yield self.visit(condition)
        body = node.child_by_field_name("body")
        yes, no = yield self.facts(condition)
        if body is None:        # a ?: b
            other = yield self.perhaps(self.visit(node.child_by_field_name("alternative")))
            return join(tested, other)
        mark = self.env.mark()
        self.apply(yes, False)
        first = yield self.visit(body)
        no = [f for f in no if f[2] != "part"]      # applied outside the mark: it would stay after the expression
        if self.picked(condition, body):
            first = PLAIN_VALUE
        changes = self.env.changes(mark)
        self.env.revert(mark)
        self.apply(no, False)
        second = yield self.visit(node.child_by_field_name("alternative"))
        self.merge([changes], True)
        return join(first, second)

    def picked(self, condition: Node | None, body: Node) -> bool:
        """Whether `in_array(x, [constants], true) ? x : ...` gives x as written, also when x is read from the request
        again."""
        call = _bare(condition)
        if call is None or call.type != "function_call_expression" or not self._calls(call, "in_array"):
            return False
        args = [_named(a)[-1] for a in _named(call.child_by_field_name("arguments")) if _named(a)]
        return (len(args) == 3 and self.text(args[2]).lower() == "true" and args[1].type == "array_creation_expression"
                and "$" not in self.text(args[1]) and "".join(self.text(args[0]).split())
                == "".join(self.text(body).split()))

    def on_match_expression(self, node):
        yield self.visit(node.child_by_field_name("condition"))
        branches, out = [], None
        block = node.child_by_field_name("body")
        for arm in _named(block):
            result = arm.child_by_field_name("return_expression")
            mark = self.env.mark()
            for child in _named(arm):
                if child != result:
                    yield self.visit(child)
            value = yield self.visit(result)
            branches.append(self.env.changes(mark))
            self.env.revert(mark)
            if _bare(result) is not None and _bare(result).type != "throw_expression":
                out = value if out is None else join(out, value)
        self.merge(branches, False)
        return out if out is not None else UNKNOWN

    def on_match_condition_list(self, node):
        return (yield self.other(node))

    def on_throw_expression(self, node):
        yield self.other(node)
        return PLAIN_VALUE

    def on_print_intrinsic(self, node):
        for child in _named(node):
            self.emit((yield self.visit(child)), node, "print")
        return lit("1")

    def on_yield_expression(self, node):
        value = yield self.other(node)
        if self.engine and self.main:
            self.returned(array_of(value))
        return LOST

    def on_include_expression(self, node):
        value = yield self.visit(_first(node))
        target = self.project.include_target(node, self.file)
        if target is None:
            self.hit(Use.INCLUDE, node, self.text(node).split()[0].split("(")[0] + "()", value)
        shared = {}
        if target is not None and self.engine:
            names = self.engine.shared_names(target)    # what was never set here is not set there either
            shared = {name: self.read(name) for name in [n for n in self.env.data if n in names]}
        self.clobber()      # the file that is read shares the variables
        if target is None or not self.engine:
            return UNKNOWN
        got = yield self.engine.include(self, node, target, shared)
        if got is None:
            return UNKNOWN
        returns, outputs = got
        for name, found, _ in outputs:
            self.write(name, found)
        return join(returns, UNKNOWN) if returns.state == TAINTED else UNKNOWN

    on_include_once_expression = on_include_expression
    on_require_expression = on_include_expression
    on_require_once_expression = on_include_expression

    def on_anonymous_function(self, node):
        func = self.funcs.get(node.start_byte)
        if func is None:
            return UNKNOWN
        if node.type == "arrow_function":
            names = {self.text(n)[1:] for n, _ in _preorder(node) if n.type == "variable_name"}
            names -= {p.name for p in func.params}
        else:
            names = set(func.uses)
        captured = {n: self.read(n) for n in names if n != "this" and n not in tables.SUPERGLOBALS
                    and n not in tables.SERVER_ARRAYS and n not in tables.ENV_ARRAYS and n is not None}
        known = self.captured.get(node.start_byte)
        if known is None:
            self.captured[node.start_byte] = captured
            self.queue.append(func)
        else:
            for name, value in captured.items():
                known[name] = join(known[name], value) if name in known else value
        return Value(PLAIN, marks=frozenset({"callable"}))
        yield

    on_arrow_function = on_anonymous_function

    # ------------------------------------------------------------ statements

    def on_program(self, node):
        for child in node.named_children:
            yield self.visit(child)

    on_compound_statement = on_program
    on_colon_block = on_program
    on_declare_statement = on_program
    on_namespace_definition = on_program
    on_declare_directive = on_program

    def on_expression_statement(self, node):
        child = next((c for c in node.named_children if c.type not in ("comment", "text_interpolation")), None)
        for extra in self._extras(node):
            yield self.visit(extra)
        value = yield self.visit(child)
        if self._short_echo(node):
            self.emit(value, node, "<?=")
        call = _bare(child)
        state = self.html()
        called = call is not None and call.type.endswith("call_expression")
        if called and state.mode in ("dq", "sq") and not state.value:
            self.env.set(_HTML, html_place.after_value(state))      # it may print the start of the attribute
        if call is not None and call.type == "function_call_expression":
            yield self.helper_guard(call)
        # `check($x) or die()` and `... || exit`
        if child is not None and child.type == "binary_expression" and _operator(child) in ("||", "or", "&&", "and"):
            if self.leaves(child.child_by_field_name("right")) == 2:
                cli = self._cli(child.child_by_field_name("left"))
                if cli is not None and cli == (_operator(child) in ("||", "or")):
                    self.env.set(_TYPE, True)
                yes, no = yield self.facts(child.child_by_field_name("left"))
                self.apply(yes if _operator(child) in ("||", "or") else no, True)

    def response(self, node: Node, label: str, values: list) -> None:
        """`response($html)` and `new Response($html)`, unless a type that is no HTML is given with them."""
        headers = values[2].fields if len(values) > 2 else None
        if any(k.lower() == "content-type" and (v.const or "").partition(";")[0].strip().lower() in tables.PLAIN_TYPES
               for k, v in headers or ()):
            return
        parent = node.parent
        for _ in range(4):          # `response($x)->header('Content-Type', 'text/plain')`
            if parent is None or parent.type != "member_call_expression" or parent.end_byte - parent.start_byte > 600:
                break
            found = re.search(r"header\s*\(\s*['\"]content-type['\"]\s*,\s*['\"]([^'\";]+)", self.text(parent), re.I)
            if found and found[1].strip().lower() in tables.PLAIN_TYPES:
                return
            parent = parent.parent
        self.printed_alone(values[0], node, label)

    def helper_guard(self, node: Node):
        """`abort_if($c, 403)` and `abort_unless($c, 403)`."""
        function = node.child_by_field_name("function")
        name = _short(self.text(function)) if function is not None and function.type in _NAMES else ""
        if name not in ("abort_if", "abort_unless") or not self._helper(name):
            return
        found = node.child_by_field_name("arguments")
        first = next((a for a in _named(found) if a.type == "argument" and _named(a)), None)
        if first is not None:
            yes, no = yield self.facts(_named(first)[-1])
            self.apply(no if name == "abort_if" else yes, not self.try_depth)

    def on_echo_statement(self, node):
        todo = list(reversed(_named(node)))
        while todo:
            item = todo.pop()
            if item.type == "sequence_expression":      # `a, b, c` is read as `a, (b, c)`
                todo += reversed(_named(item))
                continue
            value = yield self.visit(item)
            if item.type != "text_interpolation":
                self.emit(value, node, "echo")

    def on_return_statement(self, node):
        child = _first(node)
        value = (yield self.visit(child)) if child is not None else lit("")
        self.left_open(node)
        if self.engine and self.main:
            self.returned(value)

    def on_exit_statement(self, node):
        printed = None
        for child in _named(node):
            value = yield self.visit(child)
            if child.type != "text_interpolation":
                printed = value
        self.left_open(node, printed, "exit()")

    def leaves(self, node: Node | None) -> int:
        """2 when this surely leaves the function; 1 when it ends in a call that may, or in break or continue."""
        if node is None:
            return 0
        done = self._leaves.setdefault(self.try_depth > 0, {})     # a throw inside try does not leave
        todo = [node]
        while todo:
            current = todo[-1]
            key = (current.start_byte, current.end_byte, current.type)
            if key in done:
                todo.pop()
                continue
            kind = current.type
            if kind in ("compound_statement", "colon_block"):
                below = _named(current)
            elif kind == "if_statement":
                below = [current.child_by_field_name("body"), *current.children_by_field_name("alternative")]
            elif kind in ("else_clause", "else_if_clause"):
                below = [current.child_by_field_name("body")]
            else:
                below = []
            below = [c for c in below if c is not None]
            waiting = [c for c in below if (c.start_byte, c.end_byte, c.type) not in done]
            if waiting:
                todo += waiting
                continue
            todo.pop()
            found = [done[(c.start_byte, c.end_byte, c.type)] for c in below]
            if kind == "if_statement":
                full = any(c.type == "else_clause" for c in below)
                done[key] = min(found) if full and found else 0
            elif below:
                done[key] = max(found)
            else:
                done[key] = self._ends(current)
        return done[(node.start_byte, node.end_byte, node.type)]

    def _ends(self, node: Node) -> int:
        if node.type == "expression_statement":
            node = _bare(_first(node))
            if node is None:
                return 0
        kind = node.type
        if kind in ("return_statement", "exit_statement"):
            return 2
        if kind == "throw_expression":
            return self._throws()
        if kind in ("break_statement", "continue_statement"):
            return 1        # the rest is skipped, but the function goes on
        if kind == "name":
            return 2 if self.text(node).lower() in _EXITS else 0
        if kind == "function_call_expression":
            function = node.child_by_field_name("function")
            if function is not None and function.type in _NAMES:
                name = _short(self.text(function))
                if name in _EXITS or name == "wp_die" and self._helper(name):
                    return 2
                if name == "abort" and self._helper(name):
                    return self._throws()
        if kind in ("function_call_expression", "member_call_expression", "scoped_call_expression"):
            target = self.project.resolve_call(node, self.func)
            if target.kind != "project":
                return 0
            never = self._never_returns(target.func) if target.func is not None else 0
            if never:
                return 2 if never == 2 else self._throws() or 1
            return 1
        return 0

    def _throws(self) -> int:
        """What an exception does here: it leaves the function, unless it is inside `try`."""
        self.threw = True
        return 0 if self.try_depth else 2

    def _helper(self, name: str) -> bool:
        """Whether a function of a framework is not defined by the project."""
        names = self.project._flow.get("names")
        if names is None:
            names = self.project._flow["names"] = {n.rpartition("\\")[2] for n in self.project.functions}
        return name not in names

    def _never_returns(self, func) -> int:
        """2 when a function certainly ends the request, 1 when it certainly does not return but may throw."""
        cache = self.project._flow.setdefault("never", {})
        if func in cache:
            return cache[func]
        depth = self.project._flow.get("depth", 0)
        if depth >= CALLEE_DEPTH:
            return 0
        cache[func] = 0             # while it is worked out: it may call itself
        file = self.project.files[func.file]
        body = func.node.child_by_field_name("body")
        if (func.unread or func.node.type not in ("function_definition", "method_declaration") or body is None
                or file.tree.is_unread(body)):
            return 0
        throws, skip_to = False, 0
        for node, _ in _preorder(body):
            if node.start_byte < skip_to:
                continue
            if node.type in _SCOPES:
                skip_to = node.end_byte
            elif node.type in ("return_statement", "yield_expression", "goto_statement"):
                return 0
            elif node.type == "throw_expression":
                throws = True
        walker = _Walker(self.project, file)
        walker.func, walker.try_depth = func, 0
        self.project._flow["depth"] = depth + 1
        leaves = walker.leaves(body)
        self.project._flow["depth"] = depth
        if leaves == 2:
            cache[func] = 1 if throws or walker.threw else 2
        return cache[func]

    def on_if_statement(self, node):
        clauses = [node]
        other = None
        for alternative in node.children_by_field_name("alternative"):
            if alternative.type == "else_if_clause":
                clauses.append(alternative)
            else:
                other = alternative
        else_leaves = self.leaves(other)
        branches, live_else = [], other is None
        html: dict = {}         # start of a clause -> the HTML beside its block
        at = node.start_byte
        for part in node.named_children:
            if part.type == "text_interpolation":
                html.setdefault(at, []).append(part)
            elif part.type in ("else_if_clause", "else_clause"):
                at = part.start_byte
                html.setdefault(at, []).extend(self._extras(part))
        cli = self._cli(node.child_by_field_name("condition")) if len(clauses) == 1 else None
        for clause in clauses:
            condition = clause.child_by_field_name("condition")
            body = clause.child_by_field_name("body")
            yield self.visit(condition)
            yes, no = yield self.facts(condition)
            leaves = self.leaves(body)
            mark = self.env.mark()
            self.apply(yes, len(clauses) == 1 and else_leaves == 2)
            body_mark = self.env.mark()
            if cli:
                self.env.set(_TYPE, True)
            yield self.visit(body)
            for extra in html.get(clause.start_byte, ()):
                yield self.visit(extra)
            if leaves != 2:
                branches.append(self.env.changes(mark))
                body_wrote = self.env.changes(body_mark)     # not what the check itself said
            self.env.revert(mark)
            if leaves:
                self.apply(no, leaves == 2)     # what holds on every path that goes on
        if other is None and len(clauses) == 1 and leaves != 2 and branches:
            # `if (!check($x)) { $x = 'a'; }`: where it did not run, the check had passed
            self.apply([f for f in no if (f[0].split("\0")[2] if f[0].startswith(_ELEMENT) else f[0])
                        in (body_wrote if f[2] == "part" else branches[0])], False)
        if other is not None:
            mark = self.env.mark()
            if cli is False:
                self.env.set(_TYPE, True)
            yield self.visit(other.child_by_field_name("body"))
            for extra in html.get(other.start_byte, ()):
                yield self.visit(extra)
            if else_leaves != 2:
                branches.append(self.env.changes(mark))
            self.env.revert(mark)
        self.merge(branches, live_else)
        self._all_levels(node)
        if cli is False and leaves == 2 and other is None:
            self.env.set(_TYPE, True)

    def merge(self, branches: list, or_none: bool) -> None:
        """The state after one of these branches, or after none of them."""
        if not branches:
            return
        total: dict = {}
        count: dict = {}
        for changes in branches:
            for key, entry in changes.items():
                count[key] = count.get(key, 0) + 1
                total[key] = entry if key not in total else self._join_entries(key, total[key], entry)
        for key, entry in total.items():
            if or_none or count[key] < len(branches):
                entry = self._join_entries(key, entry, self.env.data.get(key))
            if entry is None:
                continue
            self.env.set(key, entry)

    def _join_entries(self, key: str, a, b):
        if key in (_VARS, _PROPS):
            return max(a or 0, b or 0)
        if key == _HTML:
            return html_place.merge(a or html_place.START, b or html_place.START)
        if key == _TYPE:
            return _type_of_both(a, b)
        if key == _OB:
            return _join_buffers(a or (), b or ())
        if a is None and b is None:
            return None
        if a is None or b is None:
            there, epoch = a or b
            if key.startswith("\0") and key.count("\0") == 2 and not key.startswith(_ELEMENT):
                missing = self.unwritten(key)
            else:
                missing = UNKNOWN if self.top or key.startswith(("->", "\0")) or self._epoch(key) else lit("")
            return join(there, missing), epoch
        return join(a[0], b[0]), min(a[1], b[1])

    def _fall_in(self, mark, falls: dict) -> None:
        """Joins the way from the case above, which the label says nothing about, to the way through the label."""
        labelled = self.env.changes(mark)
        self.env.revert(mark)
        for name in [*falls, *(n for n in labelled if n not in falls)]:
            before = self.env.data.get(name)
            joined = self._join_entries(name, falls.get(name, before), labelled.get(name, before))
            if joined is not None:
                self.env.set(name, joined)

    def _type_asked(self, condition: Node | None) -> str | None:
        """`$v` of `switch (gettype($v))` and `switch ($t = gettype($v))`."""
        node = _bare(condition)
        if node is not None and node.type == "assignment_expression":
            node = _bare(node.child_by_field_name("right"))
        if node is None or node.type != "function_call_expression" or not self._calls(node, "gettype") \
                or self.project.resolve_call(node, self.func).kind != "builtin":
            return None
        first = next((a for a in _named(node.child_by_field_name("arguments")) if _named(a)), None)
        asked = None if first is None else _named(first)[-1]
        return self.text(asked)[1:] if asked is not None and asked.type == "variable_name" else None

    def on_switch_statement(self, node):
        condition = node.child_by_field_name("condition")
        yield self.visit(condition)
        branches, falls, default = [], None, False
        # `case` compares loosely, so what a written-out label lets through is not certain either way
        key = self._guard_key(condition)
        typed, numeric, open_ = self._type_asked(condition), False, False    # open_: the case above goes on

        def run(statements):
            for statement in statements:
                yield self.visit(statement)

        cases: list = []        # [case, the HTML beside it]
        for part in _named(node.child_by_field_name("body")):
            if part.type != "text_interpolation":
                cases.append((part, []))
            elif cases:
                cases[-1][1].append(part)
        plain = True        # what falls in surely does: no jump above, and no label that is not written out
        for case, extras in cases:
            mark = self.env.mark()
            default |= case.type == "default_statement"
            label = case.child_by_field_name("value")
            limits = key and self._is_constant(label)
            if limits:
                self.apply([(key, condition, "maybe")], False)
            if falls is not None:
                self._fall_in(mark, falls)
                if limits and not plain:
                    self.apply([(key, condition, "maybe")], False)
            if typed:       # every way into this case is one of the types that only a number or a boolean has
                numeric = (label is not None and label.type in ("string", "encapsed_string")
                           and self.text(label)[1:-1] in _NUMBER_NAMES and (numeric or not open_))
                if numeric:
                    self.write(typed, number(self.read(typed)))
            statements = [c for c in _named(case) if c != label]
            if label is not None:
                yield self.visit(label)
            yield self.jumps(run(statements + extras))
            changes = self.env.changes(mark)
            self.env.revert(mark)
            last = statements[-1] if statements else None
            leaves = self.leaves(last)
            stops = leaves == 2 or last is not None and last.type in ("break_statement", "continue_statement")
            if leaves != 2:
                branches.append(changes)
            falls = None if stops else changes
            plain = (plain or stops) and (label is None or self._is_constant(label)) and not any(
                part.type in _JUMPS for statement in statements for part, _ in _preorder(statement))
            open_, numeric = not stops, numeric and not statements     # statements may have given it another value
        self.merge(branches, not default)

    def on_try_statement(self, node):
        body = node.child_by_field_name("body")
        mark = self.env.mark()
        self.try_depth += 1
        yield self.visit(body)
        self.try_depth -= 1
        ended = self.env.changes(mark)
        leaves = self.leaves(body)
        passed = {}             # every value a variable had on the way: the body may have stopped anywhere
        for key, old in self.env.log[mark:]:
            if key not in _STATE and old is not None:
                passed[key] = old if key not in passed else (join(passed[key][0], old[0]), min(passed[key][1], old[1]))
        self.env.revert(mark)
        branches = [] if leaves == 2 else [ended]
        final = None
        for clause in _named(node):
            if clause.type == "finally_clause":
                final = clause
            if clause.type != "catch_clause":
                continue
            inner = self.env.mark()
            for key, entry in ended.items():
                joined = self._join_entries(key, entry, self.env.data.get(key))
                if joined is not None and key in passed:
                    joined = (join(joined[0], passed[key][0]), min(joined[1], passed[key][1]))
                if joined is not None:
                    self.env.set(key, joined if key in _STATE else (join(joined[0], LOST), joined[1]))
            name = clause.child_by_field_name("name")
            if name is not None:
                self.write(self.text(name)[1:], UNKNOWN)
            handler = clause.child_by_field_name("body")
            yield self.visit(handler)
            if self.leaves(handler) != 2:
                branches.append(self.env.changes(inner))
            self.env.revert(inner)
        if branches:
            self.merge(branches, False)
        else:
            self.merge([ended], False)
        if final is not None:
            yield self.visit(final.child_by_field_name("body"))

    # ------------------------------------------------------------ loops

    def on_break_statement(self, node):
        self.jumped = True
        return UNKNOWN
        yield

    on_continue_statement = on_break_statement

    def jumps(self, body):
        """Runs a generator that `break` or `continue` may cut short: what they skipped also holds afterwards."""
        outer = self.jumped, self.kept
        self.jumped, self.kept = False, {}
        yield body
        for key, entry in self.kept.items():
            joined = None if entry is None else self._join_entries(key, self.env.data.get(key), entry)
            if joined is not None:
                self.env.set(key, joined)
        self.jumped, self.kept = outer

    def on_while_statement(self, node):
        condition, body = node.child_by_field_name("condition"), node.child_by_field_name("body")
        yield self.loop(node, [condition, body, *self._extras(node)], None)
        yield self.visit(condition)
        self._all_levels(node)

    def on_do_statement(self, node):
        condition, body = node.child_by_field_name("condition"), node.child_by_field_name("body")
        yield self.loop(node, [body, condition], None)

    def on_for_statement(self, node):
        yield self.visit(node.child_by_field_name("initialize"))
        body = node.children_by_field_name("body")
        if body:        # `for (...): ... endfor;`: a statement is the body, the HTML around it stands beside it
            body = sorted(body + self._extras(node), key=lambda n: n.start_byte)
        else:
            header = {node.child_by_field_name(n) for n in ("initialize", "condition", "update")}
            body = [c for c in _named(node) if c not in header]
        parts = [node.child_by_field_name("condition"), *body, node.child_by_field_name("update")]
        yield self.loop(node, [p for p in parts if p is not None], None)

    def on_foreach_statement(self, node):
        body = node.child_by_field_name("body")
        parts = [c for c in _named(node)
                 if c.type != "text_interpolation" and (body is None or c.start_byte != body.start_byte)]
        source = yield self.visit(parts[0]) if parts else self.visit(None)
        target = parts[1] if len(parts) > 1 else None
        key = None
        if target is not None and target.type == "pair":
            key, target = _named(target)[0], _named(target)[-1]
        item = element(source)
        refills = self._refills(node)
        if refills:
            self.refilled[refills[1].start_byte] = None
        inside = ([body] if body is not None else []) + self._extras(node)
        yield self.loop(node, inside, (key, keys_of(source), target, item))
        if refills:
            filled = self.refilled.pop(refills[1].start_byte)
            if filled is not None:      # nothing else is left in it
                self.write(refills[0], replace(array_of(filled), keys=fold(keys_of(source))))
        if target is not None and target.type == "by_ref" and parts[0].type == "variable_name":
            name = _first(target)
            after = self.read(self.text(name)[1:]) if name is not None and name.type == "variable_name" else UNKNOWN
            safer = after.state != TAINTED or escaped_uses(after)   # the elements were replaced by safer ones
            if safer and source.state == PLAIN and after.state != PLAIN:
                safer = False
                after = join(source, array_of(after))
            else:
                after = join(source, array_of(UNKNOWN))
            yield self.assign(parts[0], forget(_soft(source)) if safer else after)

    def _refills(self, node: Node) -> tuple | None:
        """(the array, the assignment) of `foreach ($a as $k => $v) { ...; $a[$k] = ...; }`: every element of `$a` is
        given a new value, whatever happens before."""
        parts = [c for c in _named(node)]
        body = node.child_by_field_name("body")
        parts = [c for c in parts
                 if c.type != "text_interpolation" and (body is None or c.start_byte != body.start_byte)]
        if len(parts) != 2 or parts[0].type != "variable_name" or parts[1].type != "pair" or body is None:
            return None
        array, key = self.text(parts[0]), self.text(_named(parts[1])[0])
        statements = _named(body) if body.type in ("compound_statement", "colon_block") else [body]
        found = None
        for statement in statements:
            child = _bare(_first(statement)) if statement.type == "expression_statement" else None
            if child is None or child.type != "assignment_expression":
                return None
            left = child.child_by_field_name("left")
            if left.type == "subscript_expression" and self.text(left).replace(" ", "") == f"{array}[{key}]":
                found = child
            elif left.type != "variable_name" or self.text(left) in (array, key):
                return None
        return (array[1:], found) if found is not None else None

    def loop(self, node: Node, parts: list, each: tuple | None):
        """Runs the parts until nothing changes any more."""
        def once():
            if each is not None:
                key, keys, target, item = each
                if key is not None:
                    yield self.assign(key, keys)
                yield self.assign(target, item)
            for part in parts:
                yield self.visit(part)

        self.loop_depth += 1
        if self.loop_depth > LOOP_DEPTH:
            for name in self._assigned_in(node):
                self.write(name, join(self.read(name), LOST))
            yield self.jumps(once())
        else:
            changes: dict = {}
            for turn in range(LOOP_PASSES):
                before = self.env.mark()
                yield self.jumps(once())
                old = {}
                for key, value in self.env.log[before:]:
                    old.setdefault(key, value)
                changes = {}
                for key, was in old.items():
                    now = self.env.data.get(key)
                    if key in _STATE:
                        joined = self._join_entries(key, now, was)
                    else:
                        joined = self._join_entries(key, now, was)
                        if joined is not None and turn and joined[0].parts:
                            joined = (collapse(joined[0]), joined[1])
                        if joined is not None and was is not None and joined[0] == was[0]:
                            joined = (was[0], joined[1])
                    if joined is not None:
                        self.env.set(key, joined)
                        if was is None or joined != was:
                            changes[key] = joined
                if not changes:
                    break
            for key, entry in changes.items():      # still changing at the last pass
                if key == _HTML:
                    self.env.set(key, html_place.UNKNOWN)
                elif key not in _STATE:
                    self.write(key, join(entry[0], LOST))
        self.loop_depth -= 1

    def _assigned_in(self, node: Node) -> set:
        key = node.start_byte
        if key not in self._assigned:
            found: set = set()
            for part, _ in _preorder(node):
                if part.type in ("assignment_expression", "augmented_assignment_expression",
                                 "reference_assignment_expression"):
                    target = part.child_by_field_name("left")
                elif part.type == "update_expression":
                    target = _first(part)
                else:
                    continue
                while target is not None and target.type == "subscript_expression":
                    target = _first(target)
                if target is None:
                    continue
                if target.type == "variable_name":
                    found.add(self.text(target)[1:])
                elif target.type in ("list_literal", "array_creation_expression"):
                    found.update(self.text(n)[1:] for n, _ in _preorder(target) if n.type == "variable_name")
            self._assigned[key] = found
        return self._assigned[key]

    # ------------------------------------------------------------ checks that guard

    def _guard_key(self, node: Node | None) -> str | None:
        node = _bare(node)
        if node is None:
            return None
        if node.type == "assignment_expression":
            node = node.child_by_field_name("left")
        if node.type == "variable_name":
            name = self.text(node)[1:]
            return None if name in tables.SUPERGLOBALS or name == "this" else name
        if node.type == "subscript_expression":
            base, keys = self._chain(node)
            found = self._super(base, keys)
            if found and len(found[1]) == 1 and self._key(found[1][0]) is not None:
                return f"\0{found[0]}\0{self._key(found[1][0])}"
            if (not found and base is not None and base.type == "variable_name" and len(keys) == 1
                    and self._key(keys[0]) is not None and self.text(base)[1:] not in ("this", "GLOBALS", "_SESSION")):
                return f"{_ELEMENT}{self.text(base)[1:]}\0{self._key(keys[0])}"
        if node.type == "member_access_expression":
            holder, name = node.child_by_field_name("object"), node.child_by_field_name("name")
            if holder is not None and name is not None and self.text(holder) == "$this":
                return f"->$this->{self.text(name)}"
        return None

    def _is_constant(self, node: Node | None) -> bool:
        node = _bare(node)
        if node is None:
            return False
        if node.type == "encapsed_string":
            return all(c.type in ("string_content", "escape_sequence") for c in node.named_children)
        return node.type in _CONSTANTS

    def facts(self, condition: Node | None):
        """(what holds when the condition is true, what holds when it is false), each a list of
        (variable, node of it, "plain" or "maybe")."""
        results: list = []
        todo = [(_bare(condition), None)]
        while todo:
            node, join_as = todo.pop()
            if join_as == "!":
                yes, no = results.pop()
                results.append((no, yes))
                continue
            if join_as is not None:
                (yes_b, no_b), (yes_a, no_a) = results.pop(), results.pop()
                # `a || b` that is true says what both a and b say when they are true, and so for a false `a && b`
                results.append((_both(yes_a, yes_b), no_a + no_b) if join_as == "or"
                               else (yes_a + yes_b, _both(no_a, no_b)))
                continue
            yes, no = [], []
            if node is not None and node.type == "unary_op_expression" and _operator(node) == "!":
                todo += [(None, "!"), (_bare(node.child_by_field_name("argument") or _first(node)), None)]
                continue
            if node is not None and node.type == "binary_expression":
                operator = _operator(node)
                left, right = (_bare(node.child_by_field_name(s)) for s in ("left", "right"))
                if operator in ("||", "or", "&&", "and"):
                    todo += [(None, "or" if operator in ("||", "or") else "and"), (right, None), (left, None)]
                    continue
                if operator in _NUMERIC:
                    if left is not None and (left.type == "boolean" or self._is_constant(left)) \
                            and not (right is not None and self._is_constant(right)):
                        left, right, operator = right, left, _MIRRORED.get(operator, operator)
                    call = left is not None and left.type == "function_call_expression"
                    if call and operator in _EQUALITY and any(self._calls(left, n) for n in tables.TEXT_CHECKS):
                        yes, no = yield self.call_facts(left)
                    elif call and right is not None and right.type == "boolean" and operator in _EQUALITY:
                        yes, no = yield self.call_facts(left)
                        if (self.text(right).lower() == "false") != (operator in ("!=", "!==", "<>")):
                            yes, no = no, yes
                    elif call and right is not None and right.type == "integer" and self._calls(left, "preg_match"):
                        # what the comparison says for a match (1) and for none (0)
                        matched, missed = (_NUMERIC[operator](n, _integer(self.text(right))) for n in (1, 0))
                        if matched != missed:
                            yes, no = yield self.call_facts(left)
                            if missed:
                                yes, no = no, yes
                    elif operator in _EQUALITY and self._is_constant(right) and self._guard_key(left):
                        known = [(self._guard_key(left), left, "maybe")]
                        yes, no = (known, []) if operator.startswith("=") else ([], known)
            elif node is not None and node.type in ("function_call_expression", "member_call_expression",
                                                    "scoped_call_expression"):
                yes, no = yield self.call_facts(node)
            results.append((yes, no))
        return results[0]

    def _calls(self, node: Node, name: str) -> bool:
        function = node.child_by_field_name("function")
        return function is not None and function.type in _NAMES and _short(self.text(function)) == name

    def call_facts(self, node: Node):
        function = node.child_by_field_name("function")
        if node.type == "function_call_expression" and (function is None or function.type not in _NAMES):
            return [], []
        name = _short(self.text(function)) if function is not None else ""
        args = [_named(a)[-1] for a in _named(node.child_by_field_name("arguments")) if a.type == "argument" and
                _named(a)]
        if not args:
            return [], []
        target = self.project.resolve_call(node, self.func)
        if target.kind == "project" and target.func is not None:
            # a check of the project's own: not on the list, so whichever way it goes nothing is certain
            tested = self.guards_of(target.func)[1]
            known = [(self._guard_key(a), a, "maybe") for i, a in enumerate(args) if i in tested and self._guard_key(a)]
            return known, known
        # functions of one name, all listed: a check when every one of them is. A method that only has the same name
        # as one of another class says nothing: which one runs is not known
        if target.candidates and all(f.node.type == "function_definition" for f in target.candidates):
            tested = frozenset.intersection(*(self.guards_of(f)[1] for f in target.candidates))
            known = [(self._guard_key(a), a, "maybe") for i, a in enumerate(args) if i in tested and self._guard_key(a)]
            return known, known
        if node.type != "function_call_expression" or target.kind != "builtin" and name not in ("isset", "empty"):
            return [], []
        checked, strength = None, "maybe"
        if name == "is_string":      # no array, and nothing else is learned
            key = self._guard_key(args[0])
            return ([(key, args[0], "text")] if key else []), []
        if name in tables.TEXT_CHECKS or name in tables.SIGNATURE_CHECKS:
            # whichever way it goes: nothing is certain about what was looked at
            looked = args[:1] if name in tables.TEXT_CHECKS else args
            found = [self.origin(a) for a in looked]
            strength = "part" if name in tables.TEXT_CHECKS else "maybe"
            known = [(key, part, strength) for key, part in filter(None, found)]
            return known, known
        if name == "in_array" and len(args) > 1:
            allowed = yield self.visit(args[1])
            if allowed.state != TAINTED:        # a list that is not known may still be a list of what is allowed
                checked = args[0]
                if allowed.state == PLAIN and len(args) > 2 and self.text(args[2]).lower() == "true":
                    strength = "plain"
        elif name in ("is_numeric", "is_int", "is_integer", "ctype_digit", "ctype_alnum", "ctype_alpha",
                      "ctype_xdigit", "filter_var"):
            checked = args[0]
        elif name == "preg_match" and len(args) > 1:
            checked = args[1]
        elif name == "array_key_exists" and len(args) > 1:
            allowed = yield self.visit(args[1])
            checked = args[0] if allowed.state != TAINTED else None
        elif name == "isset" and args[0].type == "subscript_expression":
            parts = _named(args[0])
            if len(parts) == 2 and parts[0].type == "variable_name":
                allowed = yield self.visit(parts[0])
                checked = parts[1] if allowed.state != TAINTED else None
        key = self._guard_key(checked)
        if key:
            return [(key, checked, strength)], []
        found = None if checked is None else self.origin(checked)        # `in_array(parse_url($u, ...), ...)`
        if not found:
            return [], []
        of_part = any(n.type == "function_call_expression" and n.child_by_field_name("function") is not None
                      and _short(self.text(n.child_by_field_name("function"))) in tables.PART_FUNCTIONS
                      for n, _ in _preorder(checked))
        return [(*found, "part" if of_part else "maybe")], []

    def apply(self, facts: list, counts: bool) -> None:
        """What a check says about a variable. It makes it harmless only when `counts`: the other way leaves."""
        for key, _, _ in list(facts):       # a check of a part of a value casts doubt on the value
            name = key[len(_ELEMENT):].split("\0")[0] if key.startswith(_ELEMENT) else key
            if name in self.derived:
                facts = [*facts, self.derived[name]]
        for key, node, strength in facts:
            if strength == "text":
                if key in self.env.data:
                    value = self.read(key)
                    # an upload is an array of PHP's own: what is done when it is a text never happens with it
                    self.write(key, _soft(value) if _is_upload_entry(value) else self.texted(value))
                elif key.startswith("\0"):
                    self.write(key, self.texted(self.source(node)))
                continue
            doubted = _part if strength == "part" else _soft
            if self.engine and key.startswith("->$this->") and strength != "part":
                self.engine.check(self, key[len("->$this->"):])
            if key.startswith(_ELEMENT):
                name, element_ = key[len(_ELEMENT):].split("\0", 1)
                old = self.read(name)
                new = PLAIN_VALUE if counts and strength == "plain" else doubted(field_of(old, element_))
                self.write(name, replace(old, fields=with_field(old, element_, new), closed=False))
                continue
            if counts and strength == "plain":
                self.write(key, PLAIN_VALUE)
                continue
            if key in self.env.data:
                value = self.read(key)
            elif key.startswith("\0"):
                _, name, first = key.split("\0")
                value = self.superglobal(node, name, [None]) if first is None else (
                    self.source(node) if name not in tables.SERVER_ARRAYS or tables.REQUEST_KEY.fullmatch(first)
                    else UNKNOWN)
            else:
                known = None
                if self.engine and key.startswith("->$this->"):
                    known = self.engine.prop(self, key[len("->$this->"):])
                value = self.read(key) if known is None else known
            self.write(key, doubted(value))

    # ------------------------------------------------------------ the project's own checks

    def _operands(self, node: Node) -> list:
        """`$a` and `$b` of `$a ?? $b ?? null`; anything else by itself."""
        out, todo = [], [node]
        while todo:
            current = _bare(todo.pop())
            if current.type == "binary_expression" and _operator(current) == "??":
                todo += [current.child_by_field_name("right"), current.child_by_field_name("left")]
            else:
                out.append(current)
        while len(out) > 1 and out[-1].type == "null":
            out.pop()
        return out

    def _outermost(self, node: Node) -> bool:
        """Whether this `??` is not a part of a longer one: a chain is looked up once, not once per part."""
        parent = node.parent
        while parent is not None and parent.type == "parenthesized_expression":
            parent = parent.parent
        return parent is None or parent.type != "binary_expression" or _operator(parent) != "??"

    def _was_checked(self, node: Node) -> bool:
        """Whether a check that may end the request was given this very `$a ?? $b`, and nothing of it changed since."""
        found = self.chosen.get(tuple(self.text(n) for n in self._operands(node)))
        if found is None:
            return False
        # what the check wrote is taken back where its branch ends, and replaced where a value is set anew
        return all(self.env.data.get(name) is entry for name, entry in found)

    def guarded(self, node: Node, func, nodes: list) -> None:
        """What was passed to a function that tests it and can end the request is not certain after the call."""
        stops, _, answers, parts = self.guards_of(func)
        # what was tested only through `parse_url` says something about paths and addresses, and nothing else
        self.apply([(self._guard_key(a), a, "part") for i, a in enumerate(nodes)
                    if i in parts and self._guard_key(a)], False)
        if not stops:
            return
        parent = node.parent
        while parent is not None and parent.type in ("parenthesized_expression", "error_suppression_expression"):
            parent = parent.parent
        if answers and parent is not None and parent.type == "expression_statement":
            return          # it says no by answering, and the answer is thrown away
        chains = [self._operands(a) for i, a in enumerate(nodes) if i in stops]
        # of `$a ?? $b` only `$a` is surely what was looked at; `$b` only together with it, as the same choice
        self.apply([(self._guard_key(c[0]), c[0], "maybe") for c in chains if self._guard_key(c[0])], False)
        for chain in chains:
            keys = [self._guard_key(n) for n in chain]
            if len(chain) < 2 or not all(keys):
                continue
            names = [k[len(_ELEMENT):].split("\0")[0] if k.startswith(_ELEMENT) else k for k in keys]
            self.chosen[tuple(self.text(n) for n in chain)] = [(name, self.env.data.get(name)) for name in names]

    def guards_of(self, func) -> tuple:
        """(the parameters that `func` tests before it may end the request, those it tests at all and answers about,
        whether it can answer no, those whose address it takes apart, tests and may end the request), the parameters
        by position."""
        cache = self.project._flow.setdefault("guards", {})
        found = cache.get(func)
        if found is not None:
            return found
        depth = self.project._flow.get("guard_depth", 0)
        file = self.project.files[func.file]
        body = func.node.child_by_field_name("body")
        if (depth >= CALLEE_DEPTH or func.unread or body is None or file.tree.is_unread(body)
                or func.node.type not in ("function_definition", "method_declaration")):
            return frozenset(), frozenset(), False, frozenset()
        cache[func] = frozenset(), frozenset(), False, frozenset()      # while it is worked out: it may call itself
        self.project._flow["guard_depth"] = depth + 1
        walker = _Walker(self.project, file)
        walker.func = func
        cache[func] = walker._guards(func, body)
        self.project._flow["guard_depth"] = depth
        return cache[func]

    def _guards(self, func, body: Node) -> tuple:
        places = {p.name: i for i, p in enumerate(func.params)}
        taken: dict = {}        # a variable that holds what `parse_url` gave of a parameter -> the parameter
        returned, stops, handed, answers = [], False, set(), False
        ending, refusing, parts = set(), set(), set()      # parameters whose check ends the request, or says no
        up: list = []           # the nodes around the one looked at
        around: list = []       # per node: (the parameters that every condition above it looks at, `try` blocks)
        later: dict = {}        # a block -> where one of its statements starts -> how the ones after it leave
        abouts: dict = {}
        conditions: dict = {}   # a node that branches -> its condition
        chains: dict = {}       # an `if` -> where each `else if` starts -> how it and the ones after it leave
        skip_to = 0
        returns, others = [], []        # where each `return` starts, and each that is no `return false`
        for node, _ in _preorder(body):
            if node.type == "return_statement":
                returns.append(node.start_byte)
                if _first(node) is None or self.text(_first(node)).lower() != "false":
                    others.append(node.start_byte)

        def way(branch) -> str:
            return self._way(branch, returns, others)

        def looks_at(condition: Node | None) -> set:
            if condition is None:
                return set()
            found = abouts.get(condition.id)
            if found is None:
                found = abouts[condition.id] = self._tested(condition, places) | self._tested(condition, taken)
            return found

        for node, depth in _preorder(body):
            del up[depth:], around[depth:]
            limit, tries = around[-1] if around else (None, 0)
            parent = up[-1] if up else None
            if parent is not None and parent.type in _BRANCHING:
                if parent.id not in conditions:     # once: an `if` may have thousands of children
                    conditions[parent.id] = parent.child_by_field_name("condition")
                if node != conditions[parent.id]:
                    seen = looks_at(conditions[parent.id])
                    limit = seen if limit is None else limit & seen
            elif parent is not None and parent.type == "try_statement" and node == parent.child_by_field_name("body") \
                    and any(c.type == "catch_clause" for c in parent.named_children):
                tries += 1
            up.append(node)
            around.append((limit, tries))
            if node.start_byte < skip_to:
                continue
            kind = node.type
            self.try_depth = tries
            ways, condition, anchor, branches = set(), None, None, []
            if kind in _SCOPES:
                skip_to = node.end_byte
            elif kind == "if_statement":
                condition, anchor = node.child_by_field_name("condition"), depth
                clauses = node.children_by_field_name("alternative")
                after: set = set()
                found = chains[node.id] = {}
                for clause in reversed(clauses):
                    after = after | {way(clause.child_by_field_name("body"))}
                    found[clause.start_byte] = after
                ways = after | {way(node.child_by_field_name("body"))}
            elif kind == "else_if_clause":
                condition, anchor = node.child_by_field_name("condition"), depth - 1
                ways = chains[parent.id][node.start_byte]
            elif kind == "switch_statement":
                condition, anchor = node.child_by_field_name("condition"), depth
                branches = [[s for s in _named(case) if s != case.child_by_field_name("value")]
                            for case in _named(node.child_by_field_name("body"))]
            elif kind == "conditional_expression":
                condition = node.child_by_field_name("condition")
                branches = [node.child_by_field_name("body"), node.child_by_field_name("alternative")]
            elif kind == "match_expression":
                condition = node.child_by_field_name("condition")
                branches = [a.child_by_field_name("return_expression")
                            for a in _named(node.child_by_field_name("body"))]
            elif kind == "assignment_expression":
                left, right = node.child_by_field_name("left"), _bare(node.child_by_field_name("right"))
                if left is not None and left.type == "variable_name" and right is not None \
                        and right.type == "function_call_expression" and self._calls(right, "parse_url"):
                    first = next((a for a in _named(right.child_by_field_name("arguments")) if _named(a)), None)
                    name = "" if first is None else self.text(_named(first)[-1])[1:]
                    if name in places:
                        taken[self.text(left)[1:]] = places[name]
            elif kind == "binary_expression" and _operator(node) in ("||", "or", "&&", "and"):
                condition = node.child_by_field_name("left")
                branches = [node.child_by_field_name("right")]
            elif kind == "return_statement" and _first(node) is not None:
                value = _bare(_first(node))
                if value.type == "boolean":
                    answers |= self.text(value).lower() == "false"
                elif value.type in ("binary_expression", "unary_op_expression", "function_call_expression"):
                    returned.append(value)
            if condition is not None:
                ways = ways | {way(branch) for branch in branches}
                rest = ""
                if anchor and ways & {"returns", "no"}:      # one way goes on to what follows
                    block = up[anchor - 1]
                    if block.id not in later:
                        found, after = {}, ""
                        for statement in reversed(_named(block)):
                            found[statement.start_byte] = after
                            after = way(statement) or after
                        later[block.id] = found
                    rest = later[block.id].get(up[anchor].start_byte, "")
                ends = "ends" in ways or rest == "ends"          # `rest` is looked at only where a branch returns
                no = ends or "no" in ways or rest == "no" and "returns" in ways
                for names, out in ((places, ending), (taken, parts)):
                    found = self._tested(condition, names) if ends else set()
                    out |= found if limit is None else found & limit
                if no:
                    found = self._tested(condition, places)
                    refusing |= found if limit is None else found & limit
            if self._stops(node, here=True):
                stops = True
            if kind in ("function_call_expression", "member_call_expression", "scoped_call_expression"):
                target = self.project.resolve_call(node, func)
                if kind == "function_call_expression" and self._calls(node, "abort_unless"):
                    first = next((a for a in _named(node.child_by_field_name("arguments")) if _named(a)), None)
                    stops = True
                    if first is not None and not tries:
                        for names, out in ((places, ending), (taken, parts)):
                            found = self._tested(_named(first)[-1], names)
                            out |= found if limit is None else found & limit
                elif target.kind == "project" and target.func is not None:
                    stops |= self._never_returns(target.func) != 0      # it answers and ends the request
                    inner = self.guards_of(target.func)[0]
                    args = [_named(a)[-1] for a in _named(node.child_by_field_name("arguments"))
                            if a.type == "argument" and _named(a)]
                    for i, arg in enumerate(args):
                        if i in inner and arg.type == "variable_name" and self.text(arg)[1:] in places:
                            at = places[self.text(arg)[1:]]
                            if limit is None or at in limit:
                                handed.add(at)
                            stops = True
        self.try_depth = 0
        answered: set = set()
        for value in returned:
            found = self._tested(value, places)
            if found and (value.type != "function_call_expression" or self._is_check(value)):
                answered |= found
                answers = True
        if answers:
            answered |= refusing | ending
        return (frozenset(ending | handed if stops else ()), frozenset(answered), answers,
                frozenset(parts if stops else ()))

    def _way(self, branch, returns: list, others: list) -> str:
        """How a branch (a node, or the statements of a case) surely leaves: "ends" the request, says "no" with
        `return false`, "returns" something else, or "" when it goes on."""
        if branch is None:
            return ""
        if not isinstance(branch, list):
            if not branch.type.endswith(("_statement", "_block")):     # an arm of a choice, or what follows `||`
                return "ends" if self._ends(_bare(branch)) == 2 else ""
            branch = [branch]
        leaving = next((s for s in branch if s.type != "comment" and self.leaves(s) == 2), None)
        if leaving is None:
            return ""
        def holds(starts: list) -> bool:
            at = bisect_left(starts, leaving.start_byte)
            return at < len(starts) and starts[at] < leaving.end_byte

        return "returns" if holds(others) else "no" if holds(returns) else "ends"

    def _is_check(self, call: Node) -> bool:
        function = call.child_by_field_name("function")
        if function is None or function.type not in _NAMES:
            return False
        name = _short(self.text(function))
        return name.startswith(("is_", "ctype_")) or name in _CHECKS

    def _tested(self, condition: Node | None, places: dict) -> set:
        """The parameters that a condition looks at itself, or through something that only tests or measures."""
        out: set = set()
        todo = [condition] if condition is not None else []
        while todo:
            node = todo.pop()
            if node.type == "variable_name":
                if self.text(node)[1:] in places:
                    out.add(places[self.text(node)[1:]])
                continue
            if node.type == "function_call_expression" and not self._is_check(node):
                function = node.child_by_field_name("function")
                if function is None or self.project.resolve_call(node, self.func).kind != "project":
                    continue
            elif node.type in ("member_call_expression", "scoped_call_expression"):
                if self.project.resolve_call(node, self.func).kind != "project":
                    continue
            elif node.type == "assignment_expression":
                continue
            todo += _named(node)
        return out

    def _stops(self, node: Node | None, here: bool = False) -> bool:
        """Whether the node, or with `here` the node itself, ends the request or throws."""
        if node is None:
            return False
        for part, depth in _preorder(node):
            kind = part.type
            if kind in ("exit_statement", "throw_expression") or kind == "name" and self.text(part).lower() in _EXITS \
                    and part.parent.type == "expression_statement":
                return True
            if kind == "function_call_expression":
                function = part.child_by_field_name("function")
                if function is not None and function.type in _NAMES \
                        and _short(self.text(function)) in _EXITS | {"abort", "abort_if", "wp_die"}:
                    return True
            if here:
                break
        return False

    # ------------------------------------------------------------ calls

    def arguments(self, node: Node):
        """([value], [node of the value], whether this only makes a function of it)."""
        found = node.child_by_field_name("arguments") or next(
            (c for c in node.named_children if c.type == "arguments"), None)
        values, nodes, partial = [], [], False
        for argument in _named(found):
            if argument.type != "argument":
                partial = True
                continue
            parts = [c for c in _named(argument) if c.type != "reference_modifier"]
            if not parts or parts[-1].type == "argument_placeholder":
                partial = True
                continue
            nodes.append(parts[-1])
            values.append((yield self.visit(parts[-1])))
        return values, nodes, partial

    def on_function_call_expression(self, node):
        function = node.child_by_field_name("function")
        by_name = function is not None and function.type in _NAMES
        callee = None if by_name else (yield self.visit(function))
        written = _short(self.text(function)) if by_name else ""
        if written in ("isset", "empty"):
            yield self.arguments(node)
            return PLAIN_VALUE
        values, nodes, partial = yield self.arguments(node)
        target = self.project.resolve_call(node, self.func)
        if partial:
            name = written or ""
            marks = {"callable"} | ({("call", name)} if name and target.func is None else set())
            return Value(PLAIN, marks=frozenset(marks))
        if not by_name:
            if self.engine and (self.func.cls is not None or self.objects):
                self.bump(_PROPS)       # what runs is not known
            self.call_value(node, callee, values)
            self.changes_arguments(node, "", target, values, nodes)
            out = made(values + [callee], True)     # "called": what runs is not known, so nor are the keys it gives
            return (yield self.into(node, target, values, nodes, replace(out, marks=out.marks | {"called"})))
        name = _short(target.name) or written
        project_code = target.kind == "project"
        if written in _EXITS:
            self.left_open(node, values[0] if values else None, f"{written}()")
            return PLAIN_VALUE
        if not project_code:
            buffered = self.buffering(node, name, values)
            if buffered is not None:
                return buffered
            if name in ("printf", "vprintf") and values:
                self.emit(self.formatted("vsprintf" if name == "vprintf" else "sprintf", values), node, f"{name}()")
            elif name in ("fwrite", "fputs") and len(values) > 1 and "outstream" in values[0].marks:
                self.emit(values[1], node, f"{name}()")
            elif name == "file_put_contents" and len(values) > 1 and _is_output(values[0]):
                self.emit(values[1], node, f"{name}()")
            elif name == "var_dump":
                for value in values:
                    self.emit(_shown(value), node, f"{name}()")
            elif name in ("print_r", "var_export") and values:
                returns = self.text(nodes[1]).lower() if len(nodes) > 1 else "false"
                if returns != "true":
                    shown = _shown(values[0])
                    self.emit(shown if returns == "false" else _soft(shown), node, f"{name}()")
            elif name == "header" and values:
                self.header_sent(values[0])
            elif name == "header_remove":
                self.header_removed(values)
            elif name == "response" and values:
                self.response(node, "response()", values)
            self.by_name(name, node, values, "function", nodes)
            if name in tables.CALLERS and values:
                rest = values[1:]
                if name.endswith("_array") and rest:
                    rest = list(rest[0].items or (element(rest[0]),))
                for callee_name in self.called_names(values[0]):
                    self.by_name(callee_name, node, rest, "function")
                self.dispatch(node, nodes[0], values[0], rest)
        result = yield self.gives(node, name, target, values, nodes)
        if project_code or self.touched(nodes):
            self.bump(_PROPS)
        else:
            self.may_run(name, values, nodes)
        self.changes_arguments(node, name, target, values, nodes)
        if self.engine and not project_code and name in tables.CALLBACKS:
            result = yield self.callback(node, name, values, nodes, result)
        return (yield self.into(node, target, values, nodes, result))

    def into(self, node: Node, target, values: list, nodes: list, result: Value, holder: Value | None = None):
        """What a call gives when it runs code of the project: what the summary of that code says."""
        if target.kind in ("project", "closure") or target.candidates:
            self.bump(_PROPS)       # it may write properties, however much of it is followed
        if target.kind == "closure" and self.engine and target.func is not None:
            captured = self.captured.get(target.func.node.start_byte)
            if captured is None:
                return result
        elif target.kind == "project" and self.engine and target.func is not None:
            captured = None
        else:
            if target.kind != "unresolved" or not target.candidates:
                return result
            if self.engine and (target.cut or len(target.candidates) > CANDIDATES):
                self.engine.not_followed(self, node)
            elif self.engine:
                for func in target.candidates:
                    yield self.engine.follow(self, node, func, values, nodes, soft=True, holder=holder)
            return _soft(result)        # a way through "one of these" is never certain
        got = yield self.engine.follow(self, node, target.func, values, nodes, holder=holder, captured=captured)
        if target.kind == "project":
            self.guarded(node, target.func, nodes)
        if got is None:
            return _soft(result)
        returns, outputs = got
        for name, value, place in outputs:
            if place is not None:
                yield self.assign(place, value)
            elif self.top or name in self.declared_global:
                self.write(name, value)
        return returns

    def may_run(self, name: str, values: list, nodes: list) -> None:
        """A call that is given something it may run: a method run that way changes the object unseen."""
        if not self.engine or self.func.cls is None and not self.objects:
            return
        at = tables.CALLBACKS.get(name)
        if at is not None and len(values) > at and values[at].const is None:
            self.bump(_PROPS)
            return
        for i, value in enumerate(values):
            if "callable" in value.marks:
                self.bump(_PROPS)
                return
            if value.items is not None and len(value.items) == 2 or "::" in (value.const or ""):
                found = self.callable_target(value, nodes[i] if i < len(nodes) else None)
                if found is not None and found.kind != "builtin":
                    self.bump(_PROPS)
                    return

    def callback(self, node: Node, name: str, values: list, nodes: list, result: Value):
        """A function of the project that is named to a function which calls it."""
        at = tables.CALLBACKS[name]
        if len(values) <= at:
            return result
        target = self.callable_target(values[at], nodes[at] if at < len(nodes) else None)
        if target is None:
            return result
        rest = [element(v) for i, v in enumerate(values) if i != at]
        if name in tables.CALLERS:
            given = values[1:]
            if name.endswith("_array") and given:
                given = list(given[0].items or (element(given[0]),) * 4)
        elif name in ("usort", "uasort", "uksort"):
            given = rest[:1] * 2
        elif name == "array_reduce":
            given = [values[2] if len(values) > 2 else lit(""), element(values[0])]
        elif name == "preg_replace_callback":
            given = [array_of(element(values[2]))] if len(values) > 2 else []
        elif name in ("array_walk", "array_walk_recursive"):
            given = [element(values[0]), keys_of(values[0]), *values[2:]]
        elif name == "array_map":
            given = rest
        else:
            given = rest[:1]
        found = yield self.into(node, target, given, [], result)
        if name in tables.CALLERS:
            return found
        if name == "array_map" and found is not result:
            return array_of(found)
        return result

    def callable_target(self, value: Value, node: Node | None) -> Target | None:
        """What a written-out callable runs: `'f'`, `'C::m'`, `[$this, 'm']`, `[C::class, 'm']`."""
        kind = None
        if value.items is not None and len(value.items) == 2:
            holder, named = value.items
            method = (named.const or "").lower()
            written = holder.const
            node = _bare(node)
            if not written and node is not None and node.type == "array_creation_expression":
                first = _named(node)
                if first:
                    kind = self.project._type_of(self.tree, _first(first[0]), self.func)
        else:
            written, separator, method = (value.const or "").partition("::")
            if not separator:
                group = self.project.functions.get(written.lstrip("\\").lower()) if written else None
                if not group:
                    return None
                func = group[0]
                if len(group) == 1 and not (func.conditional or func.unread or func.guarded):
                    return Target("project", func.name.lower(), func=func)
                return Target("unresolved", func.name.lower(), candidates=tuple(group))
            method = method.lower()
        if not method or "::" in method:
            return None
        if written:
            kind = _Type(self.project.resolve_name(written.lstrip("\\"), self.func, "class"), exact=True)
        if kind is None or kind.cls is None:
            return None
        return self.project._dispatch(kind, method, self.func, instance=not written)

    def called_names(self, value: Value) -> list:
        """The functions that a value names, when it is constant."""
        out = [m[1] for m in value.marks if isinstance(m, tuple) and m[0] == "call"]
        for choice in value.parts if value.either else (value,):
            if choice.const:
                out.append(_short(choice.const.lstrip("\\")))
        return [n for n in out if self.project.function(n) is None]

    def dispatch(self, node: Node, callee_node: Node | None, callee: Value, values: list) -> None:
        """The dangerous uses of a method that a constant callable names: `[$db, 'query']`, `'DB::select'`."""
        holder_node, holder, receiver = None, UNKNOWN, ""
        if callee.items is not None and len(callee.items) == 2:
            holder, named = callee.items
            method = (named.const or "").lower()
            written = holder.const
            callee_node = _bare(callee_node)
            if callee_node is not None and callee_node.type == "array_creation_expression":
                first = _named(callee_node)
                holder_node = _first(first[0]) if first else None
        else:
            written, separator, method = (callee.const or "").partition("::")
            method = method.lower() if separator else ""
        if not method or "::" in method:
            return
        static, cls = bool(written), None
        if written:
            written = written.lstrip("\\")
            cls, receiver = self.project.resolve_name(written, self.func, "class"), written
        elif holder_node is not None:
            kind = self.project._type_of(self.tree, holder_node, self.func)
            cls = kind.cls if kind is not None else None
            if holder_node.end_byte - holder_node.start_byte < 80:
                receiver = "".join(self.text(holder_node).split())
        found = self.project.cls(cls) if cls else None
        if found is not None:
            if self.project._find(found, method)[0] != "none":
                return          # a method of the project: what it does is not followed
            cls = None
        target = Target("builtin" if cls else "unresolved", method, cls)
        self.method(node, method, target, receiver, holder, values, [], static=static)

    def call_value(self, node: Node, callee: Value, values: list) -> None:
        """`$f(...)`."""
        self.run_hit(node, "a call of a computed function", callee, "")
        for name in self.called_names(callee):
            self.by_name(name, node, values, "function")

    def run_hit(self, node: Node, label: str, callee: Value, kind: str) -> None:
        """The hit for something that is run; an array names an object and a method."""
        if "callable" in callee.marks:
            return
        if callee.items is not None and len(callee.items) == 2:
            holder, method = callee.items
            callee = method if holder.state != TAINTED else join(holder, method)
        self.hit(Use.CODE, node, label, callee, kind)

    def by_name(self, name: str, node: Node, values: list, how: str, nodes: list = ()) -> None:
        """The dangerous uses of a function, by its name."""
        label = f"{name}()"

        def arg(position: int) -> Value | None:
            for i, value_node in enumerate(nodes[:position + 1]):
                if value_node.type == "variadic_unpacking":
                    return values[i]
            return values[position] if 0 <= position < len(values) else None

        def give(use: Use, position: int, kind: str = "") -> None:
            value = arg(position)
            if value is not None:
                self.hit(use, node, label, value, kind)

        self.other_function(name, node, values, list(nodes), arg)
        if name in tables.SQL_FUNCTIONS:
            for position in tables.SQL_FUNCTIONS[name]:
                give(Use.SQL, position)
        elif name in tables.SQL_LAST:
            rule = tables.SQL_LAST[name]
            if rule == 2:
                give(Use.SQL, 0 if len(values) < 2 else 1)
            elif rule == -1:
                give(Use.SQL, 1 if len(values) > 2 else 0)
            else:
                give(Use.SQL, len(values) - 1)
        if name in tables.COMMAND_FUNCTIONS:
            for position in tables.COMMAND_FUNCTIONS[name]:
                value = arg(position)
                if value is None:
                    continue
                if name in tables.MAIL_FUNCTIONS:
                    value = concat([lit("sendmail "), value])
                elif "array" in value.marks and name not in tables.ARRAY_COMMANDS:
                    value = element(value)
                self.hit(Use.COMMAND, node, label, value)
        if name in tables.CODE_FUNCTIONS:
            for position in tables.CODE_FUNCTIONS[name]:
                give(Use.CODE, position, "assert" if name == "assert" else "")
        if name == "preg_replace" and len(values) > 2:
            pattern = values[0].const
            flags = re.search(r"[^A-Za-z]([A-Za-z]*)$", pattern or "")
            if flags and "e" in flags[1]:
                code = values[1]
                if re.search(r"[\\$]\d", code.const or ""):
                    code = concat([code, element(values[2])])
                self.hit(Use.CODE, node, "preg_replace() with /e", code)
        if name in tables.CALLBACKS:
            at = tables.CALLBACKS[name]
            value = arg(at)
            if value is not None and name in tables.CALLERS:
                self.run_hit(node, label, value, "")
            elif value is not None:
                given = [element(v) for i, v in enumerate(values) if i != at]
                unknown = value.state == UNKNOWN_STATE and any(v.state == TAINTED and not is_number(v) for v in given)
                self.run_hit(node, label, value, "callback-input" if unknown else "callback")
                for callee_name in self.called_names(value):
                    if callee_name not in tables.CALLBACKS:
                        self.by_name(callee_name, node, given, how)
                self.dispatch(node, nodes[at] if at < len(nodes) else None, value, given)

    def changes_arguments(self, node: Node, name: str, target, values: list, nodes: list) -> None:
        """Variables that the call may give another value."""
        if name in tables.CLOBBERS or name in ("parse_str", "mb_parse_str") and len(values) < 2:
            self.clobber()
            return
        for value_node in nodes:
            if value_node.type == "variable_name":
                var = self.text(value_node)[1:]
                if (var not in self.env.data and not self.top and var not in tables.SUPERGLOBALS
                        and var not in ("this", "_SERVER", "_ENV", "_SESSION", "GLOBALS")):
                    self.write(var, UNKNOWN)        # it may be an output
        given: dict = {}
        positions = tables.BY_REF.get(name) if target.kind != "project" else None
        if positions:
            first = positions[0]
            rest = range(first, len(values)) if name in tables.BY_REF_REST else positions
            for position in rest:
                if position >= len(values):
                    continue
                new = LOST
                if name in ("parse_str", "mb_parse_str", "sscanf", "similar_text") and values[0].state == TAINTED:
                    new = array_of(element(values[0]))
                elif name in tables.MATCHERS and len(values) > 1 and values[1].state == TAINTED:
                    new = array_of(_soft(element(values[1])))
                elif name in ("array_push", "array_unshift"):
                    for value in values[1:]:
                        new = value if new is LOST else join(new, value)
                    new = array_of(join(element(values[0]), new))
                given[nodes[position].start_byte] = new
        if name in ("settype", "array_walk", "array_walk_recursive") and nodes and target.kind == "builtin" \
                and nodes[0].type == "variable_name":       # it rewrites the value, maybe into a harmless one
            var = self.text(nodes[0])[1:]
            if var in tables.SUPERGLOBALS:
                self.rewrite(var, _soft(array_of(self.source(nodes[0]))))
                self.write(f"\0{var}", PLAIN_VALUE)
            else:
                self.write(var, _soft(self.read(var)))
            return
        if name in tables.REORDERS and target.kind != "project":
            self.moved(nodes if name == "array_multisort" else nodes[:1])
        for value_node in self.project._taken_by_ref(self.tree, node, self.func):
            given.setdefault(value_node.start_byte, LOST)
        for value_node in nodes:
            new = given.get(value_node.start_byte)
            if new is None:
                continue
            base, keys = self._chain(value_node)
            if base is not None and base.type == "variable_name":
                var = self.text(base)[1:]
                if var in tables.SUPERGLOBALS:
                    only = self._key(keys[0]) if keys else None
                    self.rewrite(var, new, partial=bool(keys), only=only)
                    continue
                old = self.read(var)
                if old.const == "" or "array" in old.marks and old.items == ():
                    old = None
                self.write(var, new if old is None and new is not LOST else join(old or lit(""), new))

    def moved(self, nodes: list) -> None:
        """Arrays whose elements a call may have moved or removed: nothing is known of single ones any more."""
        for value_node in nodes:
            base = self._chain(value_node)[0]
            if base is None:
                continue
            if base.type == "variable_name":
                var = self.text(base)[1:]
                if var in tables.SUPERGLOBALS:
                    self.rewrite(var, array_of(self.source(base)))
                elif var in self.env.data:
                    self.write(var, forget(self.read(var)))
            elif base.type == "member_access_expression":
                key = "->" + "".join(self.text(base).split())[:200].replace("?->", "->")
                if key in self.env.data:
                    self.write(key, forget(self.read(key)))

    def gives(self, node: Node, name: str, target, values: list, nodes: list):
        """What a function call gives back."""
        trusted = target.kind == "builtin"
        first = values[0] if values else UNKNOWN
        if target.kind == "project":
            return made(values, True)
        if name in ("func_get_args", "func_get_arg") and trusted and self.all_args is not None:
            return self.all_args if name == "func_get_args" else element(self.all_args)
        if name == "fopen" and trusted and _is_output(first):
            return Value(marks=frozenset({"outstream"}))
        if name in ("print_r", "var_export") and trusted and len(values) > 1:
            return _shown(first)
        if name in tables.SOURCE_FUNCTIONS:
            value = self.source(node, f"{name}()")
            if name == "filter_input":
                return self.filtered(value, values, nodes, trusted)
            return array_of(value)
        if name in tables.STREAM_READERS and (first.const or "").lower() == "php://input":
            return self.source(node, "php://input")
        if trusted and (name in tables.REPLY_FUNCTIONS
                        or name in tables.FETCHERS and tables.URL_START.match(lead(first) or "")):
            if name in tables.FETCHERS:
                asked = reply_label(first)
            else:
                asked = self.asked_of(nodes[0]) if nodes else None
            return self.reply(node, f"{name}()", asked)
        if name == "realpath" and trusted and all(
                "base" in leaf.marks for leaf, _ in judge(first, Use.PATH_READ) if leaf.state == TAINTED):
            out = changed(first)        # not on the list, but the path stayed in its folder
            return replace(out, maybe=out.maybe | {Use.PATH_READ, Use.PHAR})
        if name == "ldap_escape" and trusted:
            return escaped(first, set(), {Use.LDAP})
        if trusted and name in tables.FOLDER_FUNCTIONS:
            return PLAIN_VALUE
        if trusted and name in tables.FOLDER_HELPERS:
            return concat([PLAIN_VALUE, lit(tables.FOLDER_HELPERS[name]), first]) if values else PLAIN_VALUE
        if name in ("app", "resolve") and (first.const or "").lower() == "db":
            return Value(marks=frozenset({"dbconn"}))
        if name == "request" and trusted:
            return self.source(node, "request()")
        if name in tables.SQL_FUNCTIONS or name in tables.SQL_LAST or name in tables.COMMAND_FUNCTIONS:
            return LOST
        if tables.RECORD_FUNCTIONS.fullmatch(name):
            return _fetched(made(values, True))
        if not trusted:
            return made(values, True)
        if name in tables.NUMBER_FUNCTIONS:
            return number(first)
        if name in tables.PREDICATES:
            return PLAIN_VALUE
        if name == "filter_var":
            return self.filtered(first, values, nodes, trusted)
        if name in tables.SQL_ESCAPERS and values:
            return escaped(values[-1], {Use.SQL_QUOTED})
        if name in tables.OTHER_SQL_ESCAPERS and values:
            return escaped(values[-1], set(), {Use.SQL_QUOTED})
        if name in tables.OTHER_SQL_QUOTERS and values:
            return escaped(values[-1], set(), {Use.SQL})
        if name in tables.HTML_ESCAPERS or name == "e":
            flags = self.text(nodes[1]) if len(nodes) > 1 and name != "e" else ""
            if "ENT_NOQUOTES" in flags:
                out = escaped(first, set(), {Use.HTML, Use.HTML_ATTR, Use.URL_AFTER, Use.URL_AFTER_SINGLE})
                return out if out.state == PLAIN else replace(out, marks=out.marks | {"escaped"})
            if name == "e":
                single = True
            elif not flags:
                single = True if php_at_least_81(self.project.found) else \
                    None if php_at_least_81(self.project.found) is None else False
            elif re.fullmatch(r"[\sA-Z_0-9|]*", flags):
                single = "ENT_QUOTES" in flags
            else:
                single = None
            return html_escaped(first, single)
        if name in tables.URL_ENCODERS and values and first.state != PLAIN:
            out = changed(made(values))
            return replace(out, safe=frozenset({Use.URL_AFTER, Use.URL_AFTER_SINGLE}),
                           maybe=out.maybe | tables.FILTER_DOUBT)
        numbers = "num" in first.marks or name in tables.SELECTORS
        if name in tables.KEEP_ESCAPED and values and not numbers and all(v.state == PLAIN for v in values[1:]):
            kept = safe_uses(first) & _HTML_FAMILY if first.state != PLAIN else frozenset()
            if Use.HTML in kept:
                return Value(first.state, first.source, safe=kept, maybe=first.maybe, params=first.params,
                             marks=first.marks & {"lost", "array", "escaped"})
        if name == "highlight_string":
            return PLAIN_VALUE
        if name in tables.SHELL_ESCAPERS:
            return escaped(first, {Use.COMMAND})
        if name == "addslashes" and first.state != PLAIN and "num" not in first.marks:
            return escaped(first, set(), {Use.SQL_QUOTED})
        if name == "preg_quote":
            delimiter = values[1].const if len(values) > 1 else None
            if first.state == PLAIN or "num" in first.marks:
                return first
            if delimiter and len(delimiter) == 1:
                return Value(first.state, first.source, safe=frozenset({Use.REGEX}), params=first.params,
                             marks=frozenset({("delim", delimiter)}))
            return changed(first)
        if name == "basename":
            if first.state == PLAIN or "num" in first.marks:
                return first
            return replace(changed(first), marks=frozenset({"base"}))
        if name in tables.URL_HELPERS:
            if all(v.state == PLAIN for v in values):
                return Value(PLAIN, safe=frozenset({Use.URL, Use.HEADER}))
            # An address of the application, but not with constants only. As a redirect, `route()` of a constant name,
            # absolute, and `url()` of a path keep the host (the design, added after the Task 5 review).
            start, out = lead(first) or "", made(values)
            named = name == "route" and first.state == PLAIN
            path = name == "url" and re.match(r"/[^/\\\s\x00-\x1f]", start)
            if named and len(values) <= 2 or path:
                return replace(out, safe=frozenset({Use.HEADER}), maybe=out.maybe | {Use.URL})
            if named:
                return replace(out, maybe=out.maybe | {Use.URL, Use.HEADER})
        if name in ("env", "getenv"):
            return self.environment(node, name, values)
        if name == "config":
            out = PLAIN_VALUE
            for value in values[1:]:
                out = join(out, value)
            return out
        if name in ("sprintf", "vsprintf"):
            return self.formatted(name, values)
        if name in ("implode", "join"):
            return self.imploded(values)
        if name == "array_map" and len(values) > 1:
            out = yield self.mapped(values, nodes)
            # with one array the result has its keys, which no callback cleans
            return replace(out, keys=keys_of(values[1])) if len(values) == 2 and values[1].state != PLAIN else out
        if name == "array_keys":
            return array_of(_soft_called(keys_of(first)))
        if name == "compact":
            out = lit("")
            for value in values:
                if value.const:
                    out = join(out, self.read(value.const))
            return array_of(fold(out))
        if name in tables.SELECTORS and values:
            if name == "strval":
                return first
            merged = first if "array" in first.marks else array_of(first) if first.state != PLAIN else first
            if name in ("array_merge", "array_merge_recursive", "array_replace"):
                for value in values[1:]:
                    merged = join(merged, value)
            if name in ("array_pop", "array_shift", "current", "reset", "end", "next", "prev"):
                return element(first)
            fields, closed = None, False
            if name in ("array_merge", "array_replace") and not any(n.type == "variadic_unpacking" for n in nodes):
                fields, closed = merged_fields(values[::-1], name == "array_merge")
            if name == "array_values" and merged.state != PLAIN:
                merged = replace(merged, keys=number(element(merged)))
            return replace(merged, items=None, fields=fields, closed=closed,
                           each=None if name == "array_column" else merged.each)
        if name == "str_repeat" and first.state == PLAIN:     # however often, it is the same text
            return replace(PLAIN_VALUE, marks=first.marks & {"quotes"})
        if name == "array_fill" and len(values) > 2 and values[2].state == PLAIN:
            return array_of(replace(PLAIN_VALUE, marks=values[2].marks & {"quotes"}))
        if name in tables.GENERATORS:
            out = replace(made(values), state=UNKNOWN_STATE, source=None)
            return replace(out, marks=out.marks | {"generated"})
        if name in tables.MEASURES:
            out = made(values)
            return replace(out, state=UNKNOWN_STATE, source=None, marks=out.marks | {"measure"})
        if name in ("max", "min", "intdiv") and values and all(_counted(v) for v in values):
            return Value(marks=frozenset({"measure"}))
        if name in ("date", "gmdate") and all(v.state != TAINTED for v in values[:1]):
            return Value(marks=frozenset({"measure", "dated"}))
        if name in tables.PURE:
            if name == "json_encode" and values:
                values = [_rendered(first), *values[1:]]        # its keys are in the text too
                first = values[0]
            if values and all(v.state == PLAIN for v in values):
                marks = frozenset().union(*(v.marks & {"quotes"} for v in values))
                if name in ("urldecode", "rawurldecode", "stripslashes", "html_entity_decode"):
                    marks |= {"quotes"}
                return Value(PLAIN, marks=marks | (first.marks & {"array"}))
            if all(v.state == PLAIN or "generated" in v.marks for v in values):
                return GUESSED if any("guessed" in v.marks for v in values) else GENERATED
            if name == "json_encode" and trusted:
                if _numbers(first):
                    return number(first)
                out = json_encoded(changed(made([first])), self.text(nodes[1]) if len(nodes) > 1 else "")
                safe = {use for use in (Use.HTML, Use.HTML_ATTR) if safe_for(first, use)}
                if safe:        # in double quotes its own quotes end the attribute: see `_output`
                    out = replace(out, safe=out.safe | safe, maybe=out.maybe | {Use.DATA_ATTR},
                                  marks=out.marks | {"escaped", "quoted_json"})
                return out
            out = changed(made(values))
            if name in tables.FILTERS:
                out = replace(out, maybe=out.maybe | tables.FILTER_DOUBT)
            if name == "parse_url":
                out = replace(out, maybe=out.maybe | {Use.URL, Use.HEADER})
            if name == "pathinfo":
                out = self._path_parts(out, self.text(nodes[1]) if len(nodes) > 1 else "")
            if name == "strip_tags" and len(values) == 1:
                out = replace(out, maybe=out.maybe | {Use.HTML})
            if name in tables.TEXT_FUNCTIONS:
                out = replace(out, safe=out.safe | {Use.MONGO})
            # the keys of a list are numbers, whatever is in it
            return replace(array_of(out), keys=number(out)) if name in ("explode", "str_split") else out
        return made(values)

    def _path_parts(self, out: Value, flag: str) -> Value:
        """What `pathinfo` gives: the folder keeps every "..", a name or an extension holds no "/"."""
        if flag.lstrip("\\") == "PATHINFO_DIRNAME":
            return out
        named = replace(out, maybe=out.maybe | {Use.PATH_READ, Use.PATH_WRITE, Use.PHAR})
        return named if flag else replace(named, fields=(("dirname", out),))

    def environment(self, node: Node, name: str, values: list) -> Value:
        key = values[0].const if values else None
        if key is None:
            out = UNKNOWN
        elif tables.REQUEST_KEY.fullmatch(key):
            out = self.source(node, f"{name}('{key}')")
        else:
            out = PLAIN_VALUE
        if name == "env" and len(values) > 1:
            out = join(out, values[1])
        return out

    def filtered(self, value: Value, values: list, nodes: list, trusted: bool) -> Value:
        """filter_var and filter_input, by their filter."""
        source_first = self.text(nodes[0]).startswith("INPUT_") if nodes else False
        at = 2 if source_first else 1
        if len(nodes) <= at:
            return value
        named = self.text(nodes[at]).lstrip("\\")
        if not trusted or named in self.project._constants:
            return changed(value)
        if named in tables.OTHER_NUMBER_FILTERS:
            return _soft(changed(value))
        if named not in tables.INT_FILTERS:
            out = changed(value)
            if tables.TEXT_FILTERS.fullmatch(named) and out.state != PLAIN:
                out = replace(out, maybe=out.maybe | tables.XSS_USES)
            return out
        if len(nodes) > at + 1 and not self._default_is_constant(nodes[at + 1]):
            return changed(value)
        return number(value)

    def _default_is_constant(self, options: Node) -> bool:
        """Whether the options of filter_var are written out, with no `default` that is not a constant."""
        for part, _ in _preorder(options):
            if not part.is_named:
                continue
            if part.type in ("variable_name", "variadic_unpacking", "function_call_expression",
                             "member_call_expression", "scoped_call_expression", "member_access_expression"):
                parent = part.parent
                entry = _named(parent) if parent.type == "array_element_initializer" else []
                key = self._key(entry[0]) if len(entry) == 2 else None
                if key is None or key in ("default", "options"):
                    return False
        return True

    def formatted(self, name: str, values: list) -> Value:
        if not values:
            return UNKNOWN
        fmt, args = values[0], values[1:]
        if name == "vsprintf":
            args = list(args[0].items or ()) if args else []
        if fmt.const is None:
            out = changed(made(values))
            return replace(out, marks=out.marks | {"built"}) if fmt.state != PLAIN or out.state != PLAIN else out
        pieces, at, following = [], 0, 0
        for match in _FORMAT.finditer(fmt.const):
            pieces.append(lit(fmt.const[at:match.start()]))
            at = match.end()
            if match[2] == "%":
                pieces.append(lit("%"))
                continue
            position = int(match[1]) - 1 if match[1] else following
            following += 0 if match[1] else 1
            value = args[position] if 0 <= position < len(args) else UNKNOWN
            if match[2] == "s":
                pieces.append(value)
            elif value.state == PLAIN or "num" in value.marks:
                pieces.append(value if match[2] != "c" else PLAIN_VALUE)
            else:       # a number, but sprintf is not on the list
                out = made([value])
                pieces.append(replace(out, state=UNKNOWN_STATE, source=None, marks=out.marks | {"measure"}))
        pieces.append(lit(fmt.const[at:]))
        out = concat(pieces)
        return replace(out, marks=out.marks | {"built"}) if out.state != PLAIN else out

    def imploded(self, values: list) -> Value:
        if not values:
            return UNKNOWN
        glue, array = (values[0], values[1]) if len(values) > 1 else (lit(""), values[0])
        if len(values) > 1 and "array" in glue.marks and "array" not in array.marks:
            glue, array = array, glue
        item = element(array)
        out = concat([item, glue, item])
        return replace(out, marks=out.marks | {"built"}) if out.state != PLAIN else out

    def mapped(self, values: list, nodes: list):
        callback, arrays = values[0], values[1:]
        items = [element(a) for a in arrays]
        closure = _bare(nodes[0])
        func = self.funcs.get(closure.start_byte) if closure.type in _CLOSURES else None
        if func is not None:
            body = closure.child_by_field_name("body")
            if closure.type == "anonymous_function":
                statements = _named(body)
                body = _first(statements[0]) if len(statements) == 1 and statements[0].type == "return_statement" \
                    else None
            if body is None:
                return array_of(made(items, True))
            mark = self.env.mark()
            for param, item in zip(func.params, items):
                self.write(param.name, number(item) if param.type in tables.NUMBER_TYPES else item)
            out = yield self.visit(body)
            self.env.revert(mark)
            return array_of(out)
        name = callback.const.lstrip("\\").lower() if callback.const else ""
        if name and self.project.function(name) is None and len(items) == 1:
            if name in tables.NUMBER_FUNCTIONS:
                return array_of(number(items[0]))
            if name in tables.SHELL_ESCAPERS:
                return array_of(escaped(items[0], {Use.COMMAND}))
            if name == "addslashes" and items[0].state != PLAIN:
                return array_of(escaped(items[0], set(), {Use.SQL_QUOTED}))
            if name in tables.HTML_ESCAPERS:
                return array_of(html_escaped(items[0], True if php_at_least_81(self.project.found) else None))
            if name == "strval":
                return array_of(items[0])
        return array_of(made(items, True))

    # ------------------------------------------------------------ methods and objects

    def on_member_call_expression(self, node):
        holder = node.child_by_field_name("object")
        receiver = yield self.visit(holder)
        written = node.child_by_field_name("name")
        computed = None
        if written is None or written.type != "name":
            computed = yield self.visit(written)
        values, nodes, partial = yield self.arguments(node)
        target = self.project.resolve_call(node, self.func)
        if partial:
            return Value(PLAIN, marks=frozenset({"callable"}))
        holder = _bare(holder)
        text = "".join(self.text(holder).split()) if holder.end_byte - holder.start_byte < 80 else ""
        method = self.text(written).lower() if computed is None else ""
        if computed is not None:
            self.run_hit(node, "a call of a computed method", computed, "method-name")
        result = self.method(node, method, target, text, receiver, values, nodes)
        self.changes_arguments(node, method, target, values, nodes)
        if (text == "$this" or target.kind == "project" or any(self.text(n) == "$this" for n in nodes)
                or self.touched([holder, *nodes])):
            self.bump(_PROPS)
        else:
            self.may_run(method, values, nodes)
        return (yield self.into(node, target, values, nodes, result, None if text == "$this" else receiver))

    on_nullsafe_member_call_expression = on_member_call_expression

    def on_scoped_call_expression(self, node):
        holder = node.child_by_field_name("scope")
        computed_class = holder is not None and holder.type not in _NAMES and holder.type != "relative_scope"
        receiver = (yield self.visit(holder)) if computed_class else UNKNOWN
        written = node.child_by_field_name("name")
        computed = None
        if written is None or written.type != "name":
            computed = yield self.visit(written)
        values, nodes, partial = yield self.arguments(node)
        target = self.project.resolve_call(node, self.func)
        if partial:
            return Value(PLAIN, marks=frozenset({"callable"}))
        method = self.text(written).lower() if computed is None else ""
        if computed is not None:
            self.run_hit(node, "a call of a computed method", computed, "method-name")
        if computed_class and receiver.state == TAINTED:
            self.hit(Use.CODE, node, "a call on a computed class", receiver, "method-name")
        text = "".join(self.text(holder).split()) if holder is not None else ""
        cls = _short(target.cls or text)
        if target.kind != "project" and cls == "str" and method in tables.GENERATOR_METHODS:
            return GENERATED
        if target.kind == "builtin" and cls == "httpclient" and method in ("create", "createforbaseuri"):
            return Value(marks=frozenset({"http"}))
        if target.kind != "project":
            facade = cls in tables.REQUEST_FACADES and self.project.cls(text.lstrip("\\")) is None
            if facade and method in tables.REQUEST_READERS:
                out = self.source(node, f"{text}::{method}()")
                if method == "file":
                    return replace(out, marks=frozenset({"upload"}))
                return replace(out, marks=frozenset({"bag"})) if method in tables.WHOLE_READERS else out
            if method == "id" and cls == "auth" and target.kind == "builtin":
                return PLAIN_VALUE
            if method == "from" and len(values) == 1 and self._backed_enum(text):
                return number(values[0])
            if method == "tryfrom" and len(values) == 1 and self._backed_enum(text):
                return _soft(made(values))      # not on the list of safe forms
        result = self.method(node, method, target, text, receiver, values, nodes, static=True)
        self.changes_arguments(node, method, target, values, nodes)
        if target.kind != "builtin" or self.touched(nodes):
            self.bump(_PROPS)
        else:
            self.may_run(method, values, nodes)
        return (yield self.into(node, target, values, nodes, result))

    def _backed_enum(self, written: str) -> bool:
        cls = self.project.cls(self.project.resolve_name(written, self.func, "class"))
        return (cls is not None and cls.kind == "enum" and "from" not in cls.methods
                and any(c.type == "primitive_type" for c in cls.node.named_children))

    def method(self, node: Node, method: str, target, receiver: str, holder: Value, values: list, nodes: list,
               static: bool = False) -> Value:
        """Sources, dangerous uses and safe forms of a method call, and what it gives back."""
        cls = (target.cls or "").lstrip("\\").lower()
        if static and not cls:
            cls = receiver.lstrip("\\").lower()
        project_code = target.kind in ("project", "closure")
        everything = values + ([holder] if receiver != "$this" and not static else [])
        if project_code:
            return made(everything, True)
        first = values[0] if values else None
        label = f"{receiver}{'::' if static else '->'}{method}()" if receiver and len(receiver) < 40 else f"{method}()"
        facade = cls in tables.SQL_FACADE_CLASSES
        connection = "dbconn" in holder.marks
        if method == "connection" and (static and facade or connection):
            return Value(marks=frozenset({"dbconn"}))
        if "process" in holder.marks or static and _short(cls) == "process" and method != "fromshellcommandline":
            if first is not None and method in ("run", "start", "command"):
                self.hit(Use.COMMAND, node, label, first)
            return LOST if method in ("run", "start") else Value(marks=frozenset({"process"}))
        if first is not None and method:
            short = _short(cls)
            if short in tables.PROCESS_CLASSES or cls in tables.PROCESS_CLASSES:
                if method == "fromshellcommandline" or static and method in tables.PROCESS_METHODS:
                    self.hit(Use.COMMAND, node, label, first)
                    return LOST
            if method in tables.SQL_METHODS:
                known = short in tables.SQL_CLASSES or cls.startswith(("doctrine\\", "illuminate\\"))
                if not known and method == "query" and (tables.XPATH_NAMES.search(receiver)
                                                        or (lead(first) or "").startswith("//")) \
                        and not tables.SQL_WORDS.search(const_text(first)):
                    self.hit(Use.XPATH, node, label, first)
                elif short != "domxpath":
                    self.hit(Use.SQL, node, label, first, "" if known else "unknown-class", receiver)
                    if known:
                        return LOST
            elif method in tables.SQL_RAW_METHODS:
                self.hit(Use.SQL, node, label, first)
                return made(everything, True)
            elif (facade or connection) and method in tables.SQL_FACADE:
                self.hit(Use.SQL, node, label, first)
                return LOST
            elif method in tables.SQL_EXPRESSION_METHODS and is_built(first) \
                    and tables.SQL_TEXT.search(const_text(first)):
                self.hit(Use.SQL, node, label, first, "expression", receiver)
        if method in tables.SQL_ESCAPE_METHODS["pdo"] | tables.SQL_ESCAPE_METHODS["mysqli"] and first is not None \
                and not target.candidates:
            kind = next((k for k, names in tables.SQL_ESCAPE_METHODS.items() if method in names), "")
            safe = {Use.SQL} if kind == "pdo" else {Use.SQL_QUOTED}
            if target.kind == "builtin" and _short(cls) == kind:
                return escaped(first, safe)
            return escaped(first, set(), safe)
        found = self.other_method(node, method, cls, receiver, holder, values, nodes, static)
        if found is not None:
            return found
        if method in tables.REQUEST_READERS and tables.REQUEST_RECEIVERS.fullmatch(receiver):
            out = self.source(node, f"{receiver}->{method}()")
            if method == "file" or method == "get" and receiver.endswith("->files"):
                return replace(out, marks=frozenset({"upload"}))
            if method in tables.WHOLE_READERS:
                return replace(out, marks=frozenset({"bag"}))
            return replace(out, safe=frozenset({Use.MONGO})) if method in ("string", "str") else out
        if (method in tables.TYPED_READERS and tables.REQUEST_RECEIVERS.fullmatch(receiver)
                and not target.candidates):
            return number(self.source(node, f"{receiver}->{method}()"))
        if not target.candidates:
            if method == "id" and receiver == "auth()":
                return PLAIN_VALUE
            if method == "getid" and receiver == "$this->getUser()":
                return PLAIN_VALUE
            if method == "getparameter" and receiver == "$this" and first is not None and first.state == PLAIN:
                return PLAIN_VALUE
        out = made(everything, target.kind != "builtin" or not cls)
        # a date or a number format that is made from request data gives back no such text
        # only what formats a number or a date: a text of the client's among the arguments may be printed as it is
        if ("foreign" in holder.marks and method in _FORMATS
                and not any(v.state == TAINTED and not is_number(v) for v in values) and not self._texts_set()):
            out = _soft(out)
        if method in tables.RECORD_METHODS and holder.state != TAINTED:
            out = _fetched(out)     # its state stays: only paths ask about its fields
        elif method in _ROW_READERS and holder.state != TAINTED:
            out = replace(out, marks=out.marks | {"stored"})     # the app's own database, for the text of a reply
        return replace(out, marks=out.marks | {"doctrine"}) if "doctrine" in holder.marks else out

    def _texts_set(self) -> bool:
        """Whether anything but written text is given to a formatter as its pattern, symbol or text."""
        cache = self.project._flow
        if "texts_set" not in cache:
            cache["texts_set"] = any(_SETS_TEXT.search(f.tree.text) for f in self.project.files.values())
        return cache["texts_set"]

    def on_object_creation_expression(self, node):
        what = next((c for c in _named(node) if c.type not in ("arguments", "attribute_list")), None)
        computed = None
        if what is not None and what.type not in _NAMES and what.type != "anonymous_class":
            computed = yield self.visit(what)
        values, nodes, partial = yield self.arguments(node)
        if computed is not None:
            self.hit(Use.CODE, node, "new with a computed class", computed)
        target = self.project.resolve_call(node, self.func)
        if target.kind != "project" and values and _short(target.cls or "") == "process":
            self.hit(Use.COMMAND, node, "new Process()", values[0])
        if target.kind != "project" and values and _short(target.cls or "") in ("response", "htmlstring") \
                and self.project.cls((target.cls or "").lstrip("\\").lower()) is None:
            self.response(node, f"new {target.cls.rpartition(chr(92))[2]}()", values)
        self.changes_arguments(node, "__construct", target, values, nodes)
        if target.kind == "project":
            self.bump(_PROPS)
        else:
            self.may_run("", values, nodes)
        result = made(values, target.kind != "builtin")
        if target.kind != "project" and computed is None:
            result = self.other_object(node, (target.cls or "").lstrip("\\").lower(), values, nodes, result)
            if (result.state == TAINTED and _short(target.cls or "") in tables.FORMATTERS
                    and not any(v.state == TAINTED for v in values[1:])):
                result = replace(result, marks=result.marks | {"foreign"})
        yield self.into(node, target, values, nodes, result)
        return result

    # ------------------------------------------------------------ hits

    def hit(self, use: Use, node: Node, label: str, value: Value, kind: str = "", receiver: str = "",
            tag: tuple = ()) -> None:
        """`tag` keeps apart the values of one call that are judged each on its own."""
        if use in tables.XSS_USES and self.script:
            return
        if use in tables.UPLOAD_PATH_USES and _temp_path(value):
            return
        key = (node.start_byte, node.end_byte, use, tag)
        old = self.hits.get(key)
        if old is None:
            self.hits[key] = Hit(use, label, value, node, self.func, kind, receiver)
        elif old.value is not value:
            old.value = join(old.value, value)


def _walk_function(func, project) -> tuple[_Walker, Result]:
    """Walks a function and the closures written in it."""
    result = Result()
    walker = _Walker(project, project.files[func.file])
    try:
        _run(walker.function(func, None))
        while walker.queue:
            closure = walker.queue.popleft()
            result.closures.add(closure.node.start_byte)
            if not closure.unread:
                _run(walker.function(closure, walker.captured[closure.node.start_byte]))
    except _Spent:
        result.cut = True
    result.hits = [h for h in walker.hits.values() if not safe_for(h.value, h.use)]
    result.hits.sort(key=lambda h: h.node.start_byte)
    return walker, result


def follow(func, project) -> Result:
    return _walk_function(func, project)[1]


def analyse(func, project) -> list[Hit]:
    """The calls in a function, and in its closures, that get a value which is not known to be harmless."""
    return follow(func, project).hits


def values_of(func, project) -> dict[str, Value]:
    """What each variable of a function holds at its end."""
    walker, _ = _walk_function(func, project)
    return {key: entry[0] for key, entry in walker.env.data.items() if key not in _STATE}
