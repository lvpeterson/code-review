"""Per-method taint walk (intra-procedural).

`analyze_method` walks one method's statements in order, keeping the taint of every local and
field, and reports the sinks a tainted value reaches. `on_call` is the plug for method summaries:
a call it resolves takes its outcome, every other call follows the library tables or passes its
receiver and arguments through. A value the walk cannot follow is never dropped: it keeps its
taint and is marked `via_unknown`."""
from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from typing import Callable

from checks.javaengine import taint_tables, taint_web
from checks.javaengine.ir import FileIR, Method, TypeDecl, iter_types
from checks.javaengine.jtypes import TypeEnv
from checks.javaengine.own_filter import DECODES, OwnFilters, hands_on
from checks.javaengine.taint_tables import ALL, OLD_CLASSES, RECV, Sink

METHOD_STEPS = 200_000     # IR nodes per method walk
LOOP_PASSES_MAX = 64       # a loop still changing after this many passes cuts the method
SCC_ROUNDS = 24            # used by the solver
SOLVE_SECONDS = 120.0      # used by the solver
MAX_HOPS = 20
MAX_ORIGINS = 32
# Library calls that hand a value on as the sender wrote it, or store it: everything else may check
# or limit it. A call to a method of the project never counts, whatever its name.
_KEEPS = frozenset((
    "trim strip intern toString valueOf concat append format formatted join getBytes toCharArray decode"
    " defaultString defaultIfBlank defaultIfEmpty trimToEmpty trimToNull stripToEmpty"
    " create resolve toURI toURL toUri toUriString toASCIIString toExternalForm normalize build buildAndExpand"
    " expand encode queryParam path pathSegment fromUriString fromPath fromHttpUrl fromUri parse"
    " openStream openConnection encodeURL encodeRedirectURL"
    " of ofNullable orElse orElseGet orElseThrow map flatMap just requireNonNull asList stream collect toList"
    " findFirst findAny toArray iterator next nextElement read readLine lines readAllBytes readString"
    " readAllLines toByteArray copy newReader newBufferedReader newInputStream"
    " add addAll put print println printf write info debug warn error trace log").split())
_READS_ONLY = re.compile(r"(?:get|is)(?:[A-Z_]\w*)?\Z")
# In `Taint.cleansed`: the host passed an allowlist. Unlike a parsed number, this is lost as soon as
# something is done to the value that may change the host.
_HOST = "host"

_UNRESOLVED = " (unresolved)"
_REFLECTION = " (reflection)"
_UNKNOWN_RECEIVER = " (unknown receiver)"
_IDENT = re.compile(r"[A-Za-z_$][\w$]*")
_ASSIGNED = re.compile(r"(?:\bthis\s*\.\s*)?([A-Za-z_$][\w$]*)\s*(?:\[[^\]]*\]\s*)*"
                       r"(?:\+|-|\*|/|%|\||&|\^|<<|>>>?)?=(?!=)")
# Calls that store an argument in their receiver (`list.add(q)`, `dto.setName(q)`).
_MUTATOR = re.compile(r"(?:add|put|push|offer|append|insert|merge|replace|compute|write|load|set)"
                      r"(?:[A-Z]\w*)?\Z")
_READS = frozenset({"read", "readFully", "readNBytes", "transferTo", "getChars"})
_NOT_MUTATED = frozenset({"java.lang.String", "java.sql.PreparedStatement", "java.sql.CallableStatement"})
# Whose `getResource` gives a URL to something the application ships: the name in it cannot choose a
# host. Spring's loaders, which also read remote URLs, are typed or give no URL.
_SHIPPED = frozenset({None, "java.lang.Class", "java.lang.ClassLoader", "jakarta.servlet.ServletContext",
                      "javax.servlet.ServletContext"})
_CONTAINER_TYPES = frozenset({"java.io.InputStream", "java.io.OutputStream"})
_NO_TAINT_OPS = frozenset({"==", "!=", "<", ">", "<=", ">=", "&&", "||"})
_PRIMITIVES = frozenset({"boolean", "byte", "char", "short", "int", "long", "float", "double", "void"})
_NUMBERS = frozenset({"boolean", "byte", "short", "int", "long", "float", "double"} | {
    "java.lang." + n for n in ("Boolean", "Byte", "Short", "Integer", "Long", "Float", "Double")})
_LIBRARY_ENUMS = frozenset({"java.util.concurrent.TimeUnit", "java.math.RoundingMode",
                            "java.nio.file.StandardOpenOption", "java.time.DayOfWeek", "java.time.Month"})
# Types a callee can fill: an unresolved call may write into an argument of one of these.
_COLLECTIONS = frozenset(
    "Collection List Set Map Queue Deque SortedSet SortedMap NavigableSet NavigableMap ArrayList LinkedList"
    " HashSet LinkedHashSet TreeSet HashMap LinkedHashMap TreeMap Hashtable Properties Vector Stack ArrayDeque"
    " PriorityQueue EnumSet EnumMap IdentityHashMap WeakHashMap".split())
_CONCURRENT = frozenset(
    "ConcurrentMap ConcurrentHashMap ConcurrentSkipListMap ConcurrentSkipListSet CopyOnWriteArrayList"
    " CopyOnWriteArraySet ConcurrentLinkedQueue ConcurrentLinkedDeque BlockingQueue BlockingDeque"
    " LinkedBlockingQueue LinkedBlockingDeque ArrayBlockingQueue".split())
_MUTABLE = frozenset({"java.lang.StringBuilder", "java.lang.StringBuffer"}
                     | {"java.util." + n for n in _COLLECTIONS}
                     | {"java.util.concurrent." + n for n in _CONCURRENT})
# `new PrintWriter(sw)`: what is printed to the writer ends up in `sw`.
_WRAPPERS = frozenset({"PrintWriter", "PrintStream", "BufferedWriter", "OutputStreamWriter", "BufferedOutputStream",
                       "DataOutputStream", "ObjectOutputStream"})
_WRITES = re.compile(r"(?:print|printf|println|format|write|append)(?:[A-Z]\w*)?\Z")
_SEVERITY = {"low": 0, "medium": 1, "high": 2}
_SHELLS = frozenset({"sh", "bash", "zsh", "cmd", "cmd.exe", "powershell", "pwsh", "powershell.exe"})
_SHELL_FLAG = re.compile(r"-[a-z]{0,2}c|/c|-command")     # `-c`, `-lc`
_BUILDER_SETTINGS = frozenset({"directory", "inheritIO", "redirectErrorStream", "redirectError", "redirectInput",
                               "redirectOutput"})
_LIST_WRITES = frozenset({"add", "addAll", "set", "addFirst", "addLast"})
_FILE_UTILS = "org.apache.commons.io.FileUtils"
_PATH = "java.nio.file.Path"
_ARCHIVE_PACKAGES = ("java.util.zip.", "java.util.jar.", "org.apache.commons.compress.")
_ENTRY_LAMBDAS = frozenset({"forEach", "forEachOrdered", "forEachRemaining", "map", "flatMap", "filter", "peek",
                            "anyMatch", "allMatch", "noneMatch", "mapToObj"})
# A base that is only a root (or nothing) vouches for no path.
_ROOT = re.compile(r"(?:[A-Za-z]:)?[/\\.]*")
_SAME_PATH = frozenset({"normalize", "toAbsolutePath", "toRealPath", "toPath", "toFile", "toString",
                        "getAbsolutePath", "getAbsoluteFile", "getCanonicalPath", "getCanonicalFile"})
# Calls a path definition may end with for a `startsWith` guard to count: method -> receiver type.
_NORMALIZERS = {"normalize": "java.nio.file.Path", "toRealPath": "java.nio.file.Path",
                "getCanonicalFile": "java.io.File", "getCanonicalPath": "java.io.File"}

# -- URLs ------------------------------------------------------------------

# In the text a URL starts with: a base that comes from configuration, and "what follows is unknown".
_CONFIG = "\x00"
_MORE = "\x01"
# A leading text that already names the whole host: what follows is only path or query.
# After a base of unknown text `//` proves nothing: the base may be only `https:`.
_FIXED_HOST = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*://[^/?#{}%\\\s\x01]+[/?]|\x00+(?:\?|/(?!/))")
_PATH_START = re.compile(r"\?|/(?!/)")
_HOST_ONLY = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*://[^/?#{}%\\\s\x01]+")
# A relative `uri(...)` of a client is resolved against the client's configured base.
_RELATIVE = re.compile(r"\x00*/[^/\\\x00\x01]")
_BUFFERS = frozenset({"java.lang.StringBuilder", "java.lang.StringBuffer"})
_BUFFER_EDITS = frozenset({"insert", "replace", "delete", "deleteCharAt", "reverse", "setLength", "setCharAt",
                           "appendCodePoint"})
# Sink types that take a relative URL: the host is the one the client was built with.
_ROOTED_CLIENTS = frozenset({"org.springframework.web.client.RestTemplate",
                             "org.springframework.web.client.RestOperations"})
_ENVIRONMENT = frozenset({"org.springframework.core.env.Environment",
                          "org.springframework.core.env.ConfigurableEnvironment"})
# A URI template with a variable where the scheme or the host goes.
_HOST_VARIABLE = re.compile(r"(?:[A-Za-z][A-Za-z0-9+.\-]*://)?[^/?#]*\{")
_PREFIX_MAX = 2000
# The only calls after which a value still names the host it named: it stays cleaned by a host
# allowlist and keeps its fixed host.
_SAME_URL = frozenset({"toString", "trim", "strip", "intern", "toURL", "toURI", "toUri", "toUriString",
                       "toASCIIString", "normalize", "build", "encode", "openConnection", "openStream"})
_URI_TYPES = frozenset({"java.net.URI", "java.net.URL"})
_HTTP_URL = "okhttp3.HttpUrl"
_HTTP_URL_ADDS = frozenset({"addQueryParameter", "addEncodedQueryParameter", "addPathSegment", "addPathSegments",
                            "addEncodedPathSegment", "addEncodedPathSegments"})
_HTTP_URL_KEEPS = _HTTP_URL_ADDS | {"newBuilder", "build"}
_BUILDER = "UriComponentsBuilder"
_BUILDER_KEEPS = frozenset({"path", "pathSegment", "queryParam", "queryParams", "queryParamIfPresent", "query",
                            "replaceQuery", "replaceQueryParam", "fragment", "uriVariables", "build", "encode",
                            "toUri", "toUriString", "buildAndExpand", "expand", "toString"})
_BUILDER_MOVES_HOST = frozenset({"host", "scheme", "userInfo", "port", "uri", "uriComponents",
                                 "schemeSpecificPart"})
_CONSTANT_SETS = {"of": ("java.util.Set", "java.util.List", "java.util.Map"), "asList": ("java.util.Arrays",)}


def _fixed(prefix: str | None) -> bool:
    return prefix is not None and _FIXED_HOST.match(prefix) is not None


def _whole_base(head: str | None) -> bool:
    """A head that is read to its end and names a base: more can be appended to it."""
    return bool(head) and _MORE not in head and (head.endswith(_CONFIG) or _HOST_ONLY.fullmatch(head) is not None)


def _either(a: str | None, b: str | None) -> str | None:
    """The head of a value that may start as `a` or as `b`."""
    if a == b:
        return a
    if _fixed(a) and _fixed(b):
        return a if _CONFIG in a else b
    if (_fixed(a) or _whole_base(a)) and (_fixed(b) or _whole_base(b)):
        return _CONFIG        # a base either way: only a `/` or `?` after it fixes the host
    return None


def _with_head(value: Taint, head: str | None, fixed: bool) -> Taint:
    """`value` with what the start of its text says about the host."""
    return replace(value, fixed_host=fixed,
                   host_from=value.host_from if fixed and not value.host_from else None,
                   host_ends=value.host_ends and fixed and not value.host_from,
                   configured=value.configured or (fixed and head is not None and _CONFIG in head),
                   bare_base=value.bare_base or (head is not None and head.endswith(_CONFIG + _MORE)))


def _over_arms(e: dict | None, leaf: Callable, join: Callable):
    """`leaf` of every arm of a ternary chain, joined pairwise with `join`, without recursion."""
    done: list = []
    stack: list = [(e, False)]
    while stack:
        node, ready = stack.pop()
        inner = _uncast(node)
        if ready:
            b, a = done.pop(), done.pop()
            done.append(join(a, b))
        elif isinstance(inner, dict) and inner.get("k") == "cond":
            stack += [(inner, True), (inner.get("b"), False), (inner.get("a"), False)]
        else:
            done.append(leaf(node))
    return done[0]


def _sink_rows(rows, key) -> dict[str, list[Sink]]:
    out: dict[str, list[Sink]] = {}
    for row in rows:
        out.setdefault(key(row), []).append(row)
    return out


# Sinks by name alone, for calls whose receiver type cannot be told.
_SINKS_BY_NAME = _sink_rows((r for r in taint_tables.SINKS if not r.ctor and r.named
                             and r.type not in taint_tables.STATIC_ONLY), lambda r: r.method)
_CTOR_SINKS = _sink_rows((r for r in taint_tables.SINKS if r.ctor), lambda r: r.type.rsplit(".", 1)[-1])
_SINK_CALL = re.compile(r"\.\s*(" + "|".join(sorted(_SINKS_BY_NAME)) + r")\s*\(")
# A request getter spelled inside opaque text: the value read there is not followed, so it counts.
_REQUEST_CALL = re.compile(r"\b(" + "|".join(sorted(
    s.method for s in taint_tables.SOURCES if s.type == "jakarta.servlet.http.HttpServletRequest"))
    + r")\s*\(")
_SINK_NEW = re.compile(r"\bnew\s+(?:[\w$]+\s*\.\s*)*(" + "|".join(sorted(_CTOR_SINKS)) + r")\s*(?:<[^()]*>\s*)?\(")


@dataclass(frozen=True)
class Origin:
    kind: str      # "request" (or another source kind), "param" or "field" (symbolic)
    label: str
    file: str
    line: int


@dataclass(frozen=True)
class Hop:
    file: str
    line: int
    text: str


def _either_host(a: "Taint", b: "Taint") -> frozenset[str] | None:
    """`host_from` of a value that may be `a` or `b`: both promises must hold."""
    if a.fixed_host and b.fixed_host:
        return b.host_from if a.host_from is None else a.host_from
    if (a.host_from is None and not a.fixed_host) or (b.host_from is None and not b.fixed_host):
        return None
    return (a.host_from or frozenset()) | (b.host_from or frozenset())


def _both_filtered(a: "Taint", b: "Taint", origins: frozenset[Origin]) -> frozenset:
    """An origin in both values stays filtered only if it is in both; one in a single value keeps its mark."""
    if not a.filtered and not b.filtered:
        return frozenset()
    in_a, in_b = {o for o, _ in a.filtered}, {o for o, _ in b.filtered}
    return frozenset((o, h) for o, h in a.filtered | b.filtered
                     if o in origins and (o in in_a or o not in a.origins) and (o in in_b or o not in b.origins))


def _origin_key(o: Origin) -> tuple:
    return (o.file, o.line, o.kind, o.label)


def _hops_key(hops: tuple[Hop, ...]) -> tuple:
    return (len(hops), tuple((h.file, h.line, h.text) for h in hops))


@dataclass(frozen=True)
class Taint:
    origins: frozenset[Origin]
    cleansed: frozenset[str] = frozenset()
    via_unknown: bool = False
    truncated: bool = False
    hops: tuple[Hop, ...] = ()
    normal: bool = False     # held by a variable whose definition normalizes the path
    rewritten: bool = False  # went through a call that can put separators back into a name
    fixed_host: bool = False  # a URL whose scheme and host are constant
    reshaped: bool = False    # something was done to it that may have changed the host it names
    configured: bool = False  # the fixed host comes from configuration
    bare_base: bool = False   # input follows a configured base with no `/` or `?` between
    # The parameters (by position) and fields ("Type#name") the host depends on: where none of them
    # holds request input, the request does not choose the host. Empty: nothing left to ask.
    host_from: frozenset[str] | None = None
    host_ends: bool = False   # with `host_from`: a `/` or `?` already ended the host, text added later cannot move it
    # (origin, helper) for each origin one of the app's own filters looked at on every way here
    filtered: frozenset[tuple[Origin, str]] = frozenset()
    # Origins that were tested by a condition, handed to another method or changed by a call before a
    # sink of the newer rules: the value does not surely arrive there unchecked.
    doubted: frozenset[Origin] = frozenset()
    # The text went through a URL builder: a redirect to it is never certain.
    built_url: bool = False

    @property
    def unchecked(self) -> bool:
        """Some input arrives that nothing on the way looked at or changed."""
        return not self.origins <= self.doubted

    @property
    def all_filtered(self) -> bool:
        return bool(self.filtered) and self.origins <= {o for o, _ in self.filtered}

    def through_filter(self, helpers) -> "Taint":
        """This value after the app's own `helpers` looked at it."""
        return replace(self, filtered=self.filtered | {(o, h) for o in self.origins for h in helpers})

    @property
    def host_done(self) -> bool:
        """The host is not the request's, whatever is added behind this value."""
        return self.fixed_host and (self.host_from is None or self.host_ends)

    @staticmethod
    def merge(a: "Taint | None", b: "Taint | None") -> "Taint | None":
        if a is None:
            return b
        if b is None or a is b:
            return a
        origins = a.origins | b.origins
        truncated = a.truncated or b.truncated
        if len(origins) > MAX_ORIGINS:
            origins = frozenset(sorted(origins, key=_origin_key)[:MAX_ORIGINS])
            truncated = True
        return Taint(origins, a.cleansed & b.cleansed, a.via_unknown or b.via_unknown, truncated,
                     min(a.hops, b.hops, key=_hops_key), a.normal and b.normal, a.rewritten or b.rewritten,
                     a.fixed_host and b.fixed_host, a.reshaped or b.reshaped, a.configured or b.configured,
                     a.bare_base or b.bare_base, _either_host(a, b),
                     (a.host_ends or a.host_done) and (b.host_ends or b.host_done), _both_filtered(a, b, origins),
                     a.doubted | b.doubted, a.built_url or b.built_url)

    def clean_for(self, cls: str) -> bool:
        return cls in self.cleansed or (cls == "ssrf" and _HOST in self.cleansed)

    def hop(self, file: str, line: int, text: str) -> "Taint":
        new = Hop(file, line, text)
        if new in self.hops:
            return self
        if len(self.hops) < MAX_HOPS:
            return replace(self, hops=(*self.hops, new))
        if text.endswith((_UNRESOLVED, _REFLECTION, _UNKNOWN_RECEIVER)):   # the review reason must survive the cap
            return replace(self, hops=(*self.hops[:-1], new))
        return self


@dataclass(frozen=True)
class SinkHit:
    sink: Sink
    taint: Taint
    file: str
    line: int
    method_key: str
    # Parameters that name the program a command runs: a caller that passes input there makes it high.
    program: frozenset[str] = frozenset()


@dataclass
class CallOutcome:
    ret: Taint | None
    recv: Taint | None
    sink_hits: list[SinkHit]
    resolved: bool
    # The taint each argument object carries after the call; a None entry means unchanged.
    args_after: tuple[Taint | None, ...] | None = None


@dataclass
class MethodFacts:
    ret: Taint | None
    sink_hits: list[SinkHit]
    field_writes: dict[str, Taint]
    cut: str = ""
    # What each parameter holds when the method ends (parameters with a clean value are left out).
    params_after: dict[str, Taint] = field(default_factory=dict)
    cleaned: bool = False      # a sanitizer or a path guard applied somewhere in the walk


class _Cut(Exception):
    pass


def _join(*values: Taint | None) -> Taint | None:
    out = None
    for v in values:
        out = Taint.merge(out, v)
    return out


# Sink method names too common on ordinary objects (maps, lists, HTTP verbs, factories) to match by
# name alone when the receiver type is unknown: `params.get(q)` is not an HTTP request.
_NAME_MATCH_SKIP = frozenset({"get", "put", "post", "delete", "patch", "head", "options", "of", "create",
                              "uri", "url", "target", "copy", "move", "list", "lines", "walk", "write", "getContent"})


def _unknown_taint(t: Taint | None) -> Taint | None:
    return None if t is None else replace(t, via_unknown=True)


def _merge_state(*states: dict) -> dict:
    out: dict[str, Taint] = {}
    for state in states:
        for k, v in state.items():
            out[k] = Taint.merge(out.get(k), v)
    return out


def _marked_as(state: dict, going_on: dict) -> dict:
    """`state` of a way that ended, with the filter marks of the way that goes on."""
    out = dict(state)
    for k, v in state.items():
        marks = {x for x in going_on[k].filtered if x[0] in v.origins} if going_on.get(k) is not None else set()
        if marks:
            out[k] = replace(v, filtered=v.filtered | marks)
    return out


def _shape(state: dict) -> dict:
    """What a loop must stop changing (hop trails do not count)."""
    return {k: (v.origins, v.cleansed, v.via_unknown, v.truncated, v.normal, v.rewritten, v.fixed_host,
                v.reshaped, v.configured, v.bare_base, v.host_from, v.host_ends, v.filtered, v.built_url)
            for k, v in state.items()}


def _rewritten(value: Taint | None) -> Taint | None:
    """`value` after something that can bring `/` or `..` back: no longer clean for a path."""
    return None if value is None else replace(value, cleansed=value.cleansed - {"path"}, rewritten=True)


def _imports(f: FileIR, type_q: str) -> bool:
    """The file imports the (outer) type, by name or with its package."""
    found = getattr(f, "_canonical_imports", None)
    if found is None:
        found = set()
        for i in f.imports:
            for old, new in taint_tables.PACKAGE_ALIASES:
                i = new + i[len(old):] if i.startswith(old) else i
            found.add(i)
        f._canonical_imports = found
    package = []
    for part in type_q.split("."):
        if part[:1].isupper():
            outer = ".".join((*package, part))
            return outer in found or ".".join((*package, "*")) in found or type_q in found
        package.append(part)
    return False


def _archive_file(f: FileIR) -> bool:
    return any(i.startswith(_ARCHIVE_PACKAGES) for i in (*f.imports, *f.static_imports))


def _reshaped(value: Taint | None, head: str | None = None, fixed: bool | None = None) -> Taint | None:
    """`value` after something that may have changed its host: no allowlist check covers it now."""
    if value is None:
        return None
    value = replace(value, cleansed=value.cleansed - {_HOST}, reshaped=True)
    return _with_head(value, head, _fixed(head) if fixed is None else fixed)


def _marked(value: Taint | None, normal: bool) -> Taint | None:
    return value if value is None or value.normal == normal else replace(value, normal=normal)


def _uncast(e: dict | None) -> dict | None:
    while isinstance(e, dict) and e.get("k") == "cast":
        e = e.get("e")
    return e


def _leaves(stmts: list | None) -> bool:
    """Whether a block always ends in `throw`, `return` or `continue`, with no `break` out of it."""
    last = stmts[-1] if stmts else None
    while isinstance(last, dict) and last.get("k") == "block":
        body = last.get("body") or []
        last = body[-1] if body else None
    if not isinstance(last, dict) or last.get("k") not in ("throw", "return", "continue"):
        return False
    stack: list = [stmts]
    while stack:
        node = stack.pop()
        if isinstance(node, list):
            stack.extend(node)
        elif isinstance(node, dict):
            if node.get("k") in ("break", "yield"):
                return False
            stack.extend(v for v in node.values() if isinstance(v, (dict, list)))
    return True


def _dotted(e: dict | None) -> str:
    """The type written as a name or field chain (`java.io.File::new`)."""
    parts = []
    while isinstance(e, dict):
        parts.append(e.get("name") or e.get("id") or "")
        e = e.get("obj")
    return ".".join(reversed(parts))


def _wrapped(e: dict | None) -> dict | None:
    """What `new PrintWriter(new BufferedWriter(x))` writes into (`x`), else None."""
    inner = None
    while isinstance(e, dict) and e.get("k") == "new" and e.get("args"):
        if (e.get("type") or "").partition("<")[0].rsplit(".", 1)[-1] not in _WRAPPERS:
            break
        e = inner = e["args"][0]
    return inner


def _asks_for_request(f: FileIR) -> bool:
    """Whether the file makes a distinctive request source call other than `getInputStream`."""
    wanted = taint_tables.UNKNOWN_RECEIVER_SOURCES - {"getInputStream"}
    stack: list = [m.body for t in iter_types(f) for m in t.methods]
    while stack:
        node = stack.pop()
        if isinstance(node, list):
            stack.extend(node)
        elif isinstance(node, dict):
            if node.get("k") in ("call", "mref") and node.get("name") in wanted:
                return True
            stack.extend(v for v in node.values() if isinstance(v, (dict, list)))
    return False


def _method_names(index) -> frozenset:
    """(name, arity) of every in-repo method, cached on the index."""
    found = getattr(index, "_taint_method_names", None)
    if found is None:
        found = frozenset((m.name, len(m.params)) for f in index._qualified.values() for m in f.methods
                          if m.synthetic != "lambda")
        index._taint_method_names = found
    return found


class _Walk:
    def __init__(self, env: TypeEnv, f: FileIR, t: TypeDecl, m: Method, seeds, fields, on_call,
                 tainted_field=None) -> None:
        self.tainted_field = tainted_field or (lambda key: True)
        self.skippable = 0         # inside the right side of `&&` or `||`, or an arm of a ternary
        self.elements: dict[str, list] = {}      # variable -> the elements of its array or list
        self.constants: dict[str, str] = {}      # local -> the string literal it holds
        self.roots: set[str] = set()             # locals holding only a filesystem root
        self.command_lists: dict[str, dict] = {}  # variable -> the ProcessBuilder whose `command()` it is
        self.taint_of: dict[int, Taint | None] = {}   # element expression -> what it held
        self.program_params: set[str] = set()    # filled by `shell_severity`
        self.cleaned = False
        self.collections: dict[str, dict | None] = {}   # local -> its definition
        # local or parameter -> the text its URL starts with (None: unsure)
        self.heads: dict[str, str | None] = {
            p.name: _CONFIG if any(a.name.rsplit(".", 1)[-1] == "Value" for a in p.annotations) else None
            for p in m.params}
        self.env, self.f, self.t, self.m = env, f, t, m
        self.wide = TypeEnv(env.index, f, t, m)    # for the newer rules only
        self.index = env.index
        self.fields, self.on_call = fields, on_call
        self.steps = 0
        self.later: list[tuple[list, int]] = []    # per open block: its statements and the next one
        self.state: dict[str, Taint] = {k: v for k, v in seeds.items() if v is not None}
        self.scopes: list[dict] = [{p.name: None for p in m.params}]
        for name in seeds:
            self.scopes[0].setdefault(name, None)
        self.ret: list[Taint | None] = [None]      # one slot per lambda/method being walked
        self.yields: list[Taint | None] = []
        self.exits: list[list[dict]] = []          # states at `break`/`continue`, per loop or switch
        self.tries: list[dict] = []                # every value assigned inside a `try`
        self.hits: dict[tuple, SinkHit] = {}
        self.field_writes: dict[str, Taint] = {}
        self.lambdas: dict[str, list[dict]] = {}   # variable -> lambdas/method refs it may hold
        self.walking: set[int] = set()
        self.lib_calls: set[int] = set()
        self.lib_vars: set[str] = set()
        self.throws: list[list] = []               # thrown values, one list per enclosing `try` body
        self.new_args: list | None = None          # arguments of every `new` inside a `throw`
        self.buffer_heads: dict[int, str | None] = {}   # a chain that appends -> the text it left behind
        self.wraps: dict[str, str] = {}            # writer variable -> the variable it writes into
        self.doubted: set[Origin] = set()          # inputs tested, handed on or changed so far
        self.judging = 0                           # inside a condition
        self.cut = ""

    # -- basics --------------------------------------------------------

    def step(self) -> None:
        self.steps += 1
        if self.steps > METHOD_STEPS:
            raise _Cut("steps")

    def declared(self, name: str) -> bool:
        return any(name in scope for scope in self.scopes)

    def push(self) -> None:
        self.scopes.append({})
        self.env.push()
        self.wide.push()

    def pop(self) -> None:
        for name, shadowed in self.scopes.pop().items():
            self.heads.pop(name, None)
            if shadowed is None:
                self.state.pop(name, None)
            else:
                self.state[name] = shadowed
        self.env.pop()
        self.wide.pop()

    def declare(self, name: str, type_text: str, value: Taint | None, init: dict | None = None) -> None:
        value = _marked(value, self.normalizes(init))
        self.keep(name, init)
        self.env.declare(name, type_text or "", init=init)
        self.wide.declare(name, type_text or "", init=init)
        self.heads.pop(name, None)
        head = self.head(init)
        if head is not None or value is not None or init is not None:
            self.heads[name] = head
        scope = self.scopes[-1]
        if name not in scope:
            scope[name] = self.state.get(name)
        self.set(name, value)

    def set(self, key: str, value: Taint | None) -> None:
        if value is None:
            self.state.pop(key, None)
            return
        self.state[key] = value
        for frame in self.tries:
            frame[key] = Taint.merge(frame.get(key), value)

    def field_key(self, name: str, owner: TypeDecl | None = None) -> str | None:
        found = self.index._find_field(owner or self.t, name)
        return f"{found[1].qualified}#{name}" if found is not None else None

    def read_field(self, key: str) -> Taint | None:
        return self.seen(_join(self.state.get("#" + key), self.fields(key)))

    # -- what was looked at or changed ------------------------------------

    def doubt(self, *values: Taint | None) -> None:
        for value in values:
            if value is not None:
                self.doubted.update(value.origins)

    def stamp(self, value: Taint | None) -> Taint | None:
        """`value` as it leaves this method, to a caller, a callee or a field: the doubt goes with it."""
        if value is None or value.origins.isdisjoint(self.doubted):
            return value
        return replace(value, doubted=value.doubted | (value.origins & self.doubted))

    def seen(self, value: Taint | None) -> Taint | None:
        """A value as it is read: inside a condition that is a test of it."""
        if self.judging:
            self.doubt(value)
        return value

    def judge(self, e: dict | None) -> Taint | None:
        """Evaluate a condition."""
        self.judging += 1
        try:
            return self.eval(e)
        finally:
            self.judging -= 1

    def weigh(self, e: dict, recv: Taint | None, args: list[Taint | None]) -> None:
        """A value handed to a method of the project or an unknown one, or changed by a call, does not
        surely arrive unchecked at a later sink."""
        if recv is None and all(a is None for a in args):
            return
        name = e.get("name") or ""
        if e.get("k") == "new":
            type_q = self.wide.type_of(e)
            decl = self.repo_type(type_q)
            # A library constructor holds or wraps its argument; a written one of the project may test it.
            if decl is not None and any(m.is_constructor for m in decl.methods):
                self.doubt(*args)
            return
        type_q = self.receiver_type(e, self.wide)
        supers = self.wide.supers(type_q) if type_q else []
        reads = all(a is None for a in args) and _READS_ONLY.match(name) is not None
        targets = self.index.resolve_call(self.f, self.t, self.m, e)
        if targets:
            if not all(x.synthetic == "accessor" for _, x in targets):
                self.doubt(*args, None if reads else recv)
            return
        if self.repo_type(type_q) is not None:    # no written method: Lombok or inherited from a library
            if not reads and not _MUTATOR.match(name):
                self.doubt(recv, *args)
            return
        if (reads or name in _KEEPS or taint_tables.lookup_source(type_q, name, supers)
                or taint_tables.lookup_sinks(type_q, name, supers)
                or type_q is None and name in _SINKS_BY_NAME
                or name in taint_web.WRITES_ON or name.startswith("set") and recv is None):
            return
        self.doubt(recv, *args)

    def write_field(self, key: str, value: Taint | None) -> None:
        """Weak update: a field is shared, so a later write never cleans it."""
        if value is None:
            return
        value = self.stamp(value)
        self.field_writes[key] = Taint.merge(self.field_writes.get(key), value)
        self.set("#" + key, Taint.merge(self.state.get("#" + key), value))

    def read_name(self, name: str) -> Taint | None:
        if self.declared(name):
            return self.seen(self.state.get(name))
        key = self.field_key(name)
        return self.read_field(key) if key else self.seen(self.state.get(name))

    def repo_type(self, type_q: str | None) -> TypeDecl | None:
        return self.index._qualified.get(type_q) if type_q else None

    def lib_type(self, type_q: str | None) -> bool:
        """A type proven to be a library type."""
        if not type_q:
            return False
        if type_q.endswith("]") or type_q in _PRIMITIVES:
            return True
        return "." in type_q and type_q not in self.index._qualified

    def libish(self, e: dict | None) -> bool:
        """A value of unknown type that came out of library code."""
        while isinstance(e, dict):
            k = e.get("k")
            if k in ("lit", "bin"):
                return True
            if k == "call":
                return id(e) in self.lib_calls
            if k == "name":
                return e.get("id") in self.lib_vars
            if k not in ("index", "cast"):
                return False
            e = e.get("obj") or e.get("e")
        return False

    def hold(self, name: str, value: dict | None) -> None:
        """Remember what a variable holds: a lambda or method reference, or a wrapping writer."""
        if not isinstance(value, dict):
            return
        k = value.get("k")
        if k in ("lambda", "mref"):
            held = self.lambdas.setdefault(name, [])
            if all(x is not value for x in held):
                held.append(value)
        else:
            inner = _wrapped(value)
            if inner is not None and inner.get("k") == "name":
                self.wraps[name] = inner.get("id") or ""

    def note_lib(self, name: str, source: dict | None) -> None:
        if self.libish(source):
            self.lib_vars.add(name)
        else:
            self.lib_vars.discard(name)

    # -- statements ----------------------------------------------------

    def drive(self, steps) -> None:
        """Run a walk that yields the nested walk it needs next, so that long `else if` and ternary
        chains and deeply nested `if`s do not use one stack frame per level."""
        stack = [steps]
        try:
            while stack:
                nested = next(stack[-1], None)
                if nested is None:
                    stack.pop()
                else:
                    stack.append(nested)
        finally:
            while stack:          # cut short: close the open scopes, innermost first
                stack.pop().close()

    def block(self, stmts: list | None) -> None:
        if any(s.get("k") == "if" for s in stmts or []):
            self.drive(self.block_steps(stmts))
            return
        self.push()      # no `if` here: a direct loop costs one frame less per level of `try`, loop or block
        self.later.append((stmts or [], 0))
        try:
            for i, s in enumerate(stmts or []):
                self.later[-1] = (stmts, i + 1)
                self.stmt(s)
        finally:
            self.later.pop()
            self.pop()

    def block_steps(self, stmts: list | None):
        self.push()
        self.later.append((stmts or [], 0))
        try:
            for i, s in enumerate(stmts or []):
                self.later[-1] = (stmts, i + 1)
                if s.get("k") == "if":
                    self.step()
                    yield self.if_steps(s)
                else:
                    self.stmt(s)
        finally:
            self.later.pop()
            self.pop()

    def branch(self, start: dict, run: Callable[[], object]) -> dict:
        self.state = dict(start)
        run()
        return self.state

    def stmt(self, s: dict) -> None:
        self.step()
        k = s.get("k")
        line = s.get("line", 0)
        if k == "local":
            init, name = s.get("init"), s["name"]
            value = self.eval(init)
            if value is not None:
                value = value.hop(self.f.path, line, f"assigned to {name}")
            self.note_lib(name, init)
            self.declare(name, s.get("type"), value, init)
            self.hold(name, init)
        elif k == "expr":
            e = s.get("e")
            if isinstance(e, dict) and e.get("k") == "unknown":
                self.opaque_stmt(e, line)
            else:
                self.eval(e)
        elif k == "return":
            value = self.eval(s.get("e"))
            self.ret[-1] = Taint.merge(self.ret[-1], self.stamp(value))
            if value is not None and len(self.ret) == 1:      # not inside a lambda
                taint_web.returned(self, s.get("e"), value, line)
        elif k == "yield":
            value = self.eval(s.get("e"))
            if self.yields:
                self.yields[-1] = Taint.merge(self.yields[-1], value)
        elif k == "throw":
            outer, self.new_args = self.new_args, []
            value = _join(self.eval(s.get("e")), *self.new_args)
            self.new_args = outer
            for frame in self.throws:
                frame.append(value)
        elif k == "assert":
            self.judge(s.get("c"))
            self.eval(s.get("msg"))
        elif k == "if":
            self.drive(self.if_steps(s))
        elif k in ("while", "do", "for", "foreach"):
            self.loop(s)
        elif k == "switch":
            self.switch(s)
        elif k == "try":
            self.try_(s)
        elif k == "block":
            self.block(s.get("body"))
        elif k == "labeled":
            self.exits.append([])          # `break label` ends up behind it too
            try:
                self.block(s.get("body"))
            finally:
                left = self.exits.pop()
            self.state = _merge_state(self.state, *left)
        elif k == "sync":
            self.eval(s.get("lock"))
            self.block(s.get("body"))
        elif k in ("break", "continue"):
            # A labelled jump may leave any enclosing loop, so every one gets the state.
            for frame in self.exits:
                frame.append(dict(self.state))
        elif k == "local_class":
            self.inner_class(s.get("type"))
        elif k == "unknown":
            self.opaque_stmt(s, line)

    def if_steps(self, s: dict):
        cond = s.get("c")
        self.judge(cond)
        negated = isinstance(cond, dict) and cond.get("k") == "unary" and cond.get("op") == "!"
        guarded = cond.get("e") if negated else cond
        guard = self.guard(guarded) or self.host_guard(guarded)
        start = dict(self.state)
        passed = start if guard is None else {**start, guard[0]: guard[1]}    # where `startsWith` held
        before = dict(self.elements)
        leaves = _leaves(s.get("then"))
        checked = self.own_filters(cond, True, start, s.get("else"))
        if leaves and checked and not s.get("else"):       # what follows is the other side
            after = [x for stmts, i in self.later for x in stmts[i:]]
            checked = {k: v for k, v in checked.items() if not hands_on(after, k)}
        unchecked = self.own_filters(cond, False, start, s.get("then"))
        self.state = self.looked_at(start if negated else passed, checked)
        yield self.block_steps(s.get("then"))
        then = self.state
        of_then, self.elements = self.elements, dict(before)
        self.state = self.looked_at(passed if negated else start, unchecked)
        yield self.block_steps(s.get("else"))
        other = self.state
        if leaves and unchecked:           # what left cannot undo the check for what goes on
            then = _marked_as(then, other)
        elif not leaves and checked and _leaves(s.get("else")):
            other = _marked_as(other, then)
        elif not leaves and (checked or unchecked):
            # Both ways go on with the value: the check refused nothing.
            for name in {*checked, *unchecked}:
                if then.get(name) is not None and other.get(name) is not None:
                    helpers = checked.get(name, frozenset()) | unchecked.get(name, frozenset())
                    kept = start[name].filtered
                    for state in (then, other):
                        for k, v in state.items():
                            gone = {(o, h) for o, h in v.filtered if h in helpers and (o, h) not in kept
                                    and o in start[name].origins}
                            if gone:
                                state[k] = replace(v, filtered=v.filtered - gone)
        if _leaves(s.get("else")):
            self.elements = of_then
        elif not _leaves(s.get("then")):
            self.elements = self.pick_elements(of_then, self.elements)
        if guard is not None and negated and _leaves(s.get("then")):
            self.state = other
        else:
            self.state = _merge_state(then, other)

    # -- the app's own filters -------------------------------------------

    def own_filters(self, cond: dict | None, value: bool, state: dict, otherwise: list | None) -> dict:
        """The tainted variables one of the app's own helpers checked where `cond` is `value`, unless
        the other side (`otherwise`) uses them too."""
        found = OwnFilters.of(self.index).decided(self.f, self.t, self.m, cond, value)
        return {k: v for k, v in found.items() if v and state.get(k) is not None and not hands_on(otherwise, k)}

    @staticmethod
    def looked_at(state: dict, checked: dict) -> dict:
        return {**state, **{k: state[k].through_filter(v) for k, v in checked.items()}}

    # -- the path guard --------------------------------------------------

    def normalizes(self, e: dict | None) -> bool:
        """`e` ends with a call that resolves `..`: `normalize()`, `toRealPath()`, `getCanonical*()`."""
        e = _uncast(e)
        if not isinstance(e, dict) or e.get("k") != "call" or e.get("obj") is None:
            return False
        want = _NORMALIZERS.get(e.get("name") or "")
        if want is None or (e["name"] != "toRealPath" and e.get("args")):
            return False
        return self.env.type_of(e["obj"]) == want

    def guard(self, c: dict | None) -> tuple[str, Taint] | None:
        """For `p.startsWith(base)` on a normalized local `p`, or `f.getCanonicalPath().startsWith(base)`
        on a local File `f`: the variable and what it holds where the check passed."""
        if not isinstance(c, dict) or c.get("k") != "call" or c.get("name") != "startsWith":
            return None
        args, obj = c.get("args") or [], c.get("obj")
        if len(args) != 1 or not isinstance(obj, dict):
            return None
        canonical = (obj.get("k") == "call" and obj.get("name") == "getCanonicalPath" and not obj.get("args")
                     and isinstance(obj.get("obj"), dict))
        if canonical:
            obj = obj["obj"]
        if obj.get("k") != "name" or not self.declared(obj.get("id") or ""):
            return None
        name = obj["id"]
        value = self.state.get(name)
        if value is None:
            return None
        if canonical:
            if self.env.type_of(obj) != "java.io.File":
                return None
        elif not value.normal or self.env.type_of(obj) not in ("java.nio.file.Path", "java.lang.String"):
            return None
        if self.is_root(args[0]):
            return None
        base = self.eval(args[0])
        if base is not None and not base.clean_for("path"):
            # A base that may be request input proves nothing. A parameter counts as one.
            if base.via_unknown or base.truncated or any(
                    o.kind != "field" or self.tainted_field(o.label) for o in base.origins):
                return None
        self.cleaned = True
        return name, replace(value, cleansed=value.cleansed | {"path"})

    # -- the host allowlist guard -----------------------------------------

    def host_guard(self, c: dict | None) -> tuple[str, Taint] | None:
        """For `ALLOWED.contains(u.getHost())` on a constant set, list or map, or
        `u.getHost().equals("literal")` either way round, on a local URI or URL `u`: the variable and
        what it holds where the check passed."""
        if not isinstance(c, dict) or c.get("k") != "call":
            return None
        args, obj, method = c.get("args") or [], c.get("obj"), c.get("name")
        if len(args) != 1 or not isinstance(obj, dict):
            return None
        if method in ("equals", "equalsIgnoreCase"):
            host, other = (obj, args[0]) if obj.get("k") == "call" else (args[0], obj)
            if self.constant(other) is None:
                return None
        elif method in ("contains", "containsKey") and self.constant_names(obj, method):
            host = args[0]
        else:
            return None
        # `ALLOWED.contains(name)` on the value itself settles where it goes, not what SQL or a path does.
        if method not in ("equals", "equalsIgnoreCase") and isinstance(host, dict) and host.get("k") == "name" \
                and self.declared(host.get("id") or "") and self.state.get(host["id"]) is not None:
            self.cleaned = True
            value = self.state[host["id"]]
            return host["id"], replace(value, cleansed=value.cleansed | taint_web.LISTED)
        if not (isinstance(host, dict) and host.get("k") == "call" and host.get("name") == "getHost"
                and not host.get("args")):
            return None
        target = host.get("obj")
        if not (isinstance(target, dict) and target.get("k") == "name" and self.declared(target.get("id") or "")
                and self.env.type_of(target) in _URI_TYPES):
            return None
        value = self.state.get(target["id"])
        if value is None:
            return None
        self.cleaned = True
        return target["id"], replace(value, cleansed=value.cleansed | {_HOST})

    def listed(self, c: dict | None) -> tuple[str, Taint] | None:
        """`ALLOWED.contains(name)` in a ternary: the variable as the matching arm holds it."""
        if not isinstance(c, dict) or c.get("k") != "call" or c.get("name") not in ("contains", "containsKey"):
            return None
        guard = self.host_guard(c)
        if guard is None or not guard[1].cleansed - self.state[guard[0]].cleansed <= taint_web.LISTED:
            return None
        return guard

    def constant_names(self, e: dict, method: str) -> bool:
        """`e` is a final field or a local holding a collection of constants nothing adds request
        data to: a map for `containsKey`, a set or list for `contains`."""
        if e.get("k") == "field" and isinstance(e.get("obj"), dict) and e["obj"].get("k") == "this":
            name, local = e.get("name") or "", False
        elif e.get("k") == "name":
            name = e.get("id") or ""
            local = self.declared(name)
        else:
            return False
        if local:
            if self.state.get(name) is not None or name not in self.collections:
                return False
            init = self.collections[name]
        else:
            found = self.index._find_field(self.t, name)
            if found is None or "final" not in found[0].modifiers:
                return False
            if self.tainted_field(f"{found[1].qualified}#{name}"):
                return False
            init = found[0].init
        return self.constant_collection(init, method == "containsKey")

    def constant_collection(self, e: dict | None, keys: bool) -> bool:
        e = _uncast(e)
        if not isinstance(e, dict):
            return False
        args = e.get("args") or []
        if e.get("k") == "new":
            kind = (self.env.type_of(e) or "").rsplit(".", 1)[-1]
            return (not keys and kind in ("HashSet", "LinkedHashSet", "TreeSet", "ArrayList") and len(args) == 1
                    and self.constant_collection(args[0], False))
        if e.get("k") != "call" or e.get("obj") is None:
            return False
        owner = self.env.type_of(e["obj"])
        if owner not in _CONSTANT_SETS.get(e.get("name") or "", ()) or (owner == "java.util.Map") != keys:
            return False
        words = args[::2] if keys else args
        return bool(words) and all(self.constant(x) is not None for x in words)

    # -- the text a URL starts with ------------------------------------

    def head(self, e: dict | None) -> str | None:
        """The constant or configured text the value of `e` starts with, as far as it can be read;
        it ends with `_MORE` when something unknown follows."""
        adds = False      # a builder step that puts a `/` or `?` of its own after a bare host

        def slashed(head: str | None) -> str | None:
            # the builder puts the `/` between a bare base and a path
            return head + "/" if adds and _whole_base(head) else head
        while True:
            e = _uncast(e)
            if not isinstance(e, dict):
                return None
            k = e.get("k")
            if k == "bin":
                parts = []
                while isinstance(e, dict) and e.get("k") == "bin" and e.get("op") == "+":
                    parts.append(e.get("r"))
                    e = e.get("l")
                if not parts:
                    return None
                return self.joined([e, *reversed(parts)])
            if k == "name" and e.get("id") in self.heads:
                return slashed(self.heads[e["id"]])
            if k == "cond":
                return _over_arms(e, self.head, _either)
            if k in ("lit", "name", "field"):
                text = self.constant(e) if k != "field" else None
                return slashed(text if text is not None else self.config_head(e))
            args, obj = e.get("args") or [], e.get("obj")
            if k == "new" and self.env.type_of(e) in _BUFFERS:
                size = not args or self.env.type_of(args[0]) in _PRIMITIVES
                return "" if size else self.joined([args[0]])
            if k == "new":
                if len(args) == 1 and self.env.type_of(e) in _URI_TYPES:
                    e = args[0]
                    continue
                return None
            if k != "call" or obj is None:
                return None
            if id(e) in self.buffer_heads:
                return slashed(self.buffer_heads[id(e)])
            name = e.get("name") or ""
            owner = self.env.type_of(obj) or ""
            if owner in _BUFFERS and name == "append":
                parts = []
                while (isinstance(e, dict) and e.get("k") == "call" and e.get("name") == "append"
                       and len(e.get("args") or []) == 1 and id(e) not in self.buffer_heads):
                    parts.append(e["args"][0])
                    e = e.get("obj")
                return self.joined([e, *reversed(parts)]) if parts else None
            if self.configured_call(e, owner) or name == "getContextPath" and not args:
                return slashed(_CONFIG)
            builder = _BUILDER in owner or _dotted(obj).endswith(_BUILDER)
            if builder and name in ("fromHttpUrl", "fromUriString", "fromUri") and len(args) == 1:
                return slashed(self.head(args[0]))
            okhttp = owner.startswith(_HTTP_URL) or _dotted(obj).endswith("HttpUrl")
            if okhttp and name in ("parse", "get") and len(args) == 1:
                return slashed(self.head(args[0]))
            if (name == "create" and owner == "java.net.URI" or name == "valueOf" and owner == "java.lang.String") \
                    and len(args) == 1:
                e = args[0]
                continue
            if name == "format" and args:
                return self.formatted(args[0], args[1:])
            if name == "formatted":
                return self.formatted(obj, args)
            if name == "concat" and len(args) == 1:
                return self.joined([obj, args[0]])
            if name in (_BUILDER_KEEPS if builder else _SAME_URL) or okhttp and name in _HTTP_URL_KEEPS:
                adds = adds or (builder and name in ("path", "pathSegment", "queryParam")
                                or okhttp and name in _HTTP_URL_ADDS)
                e = obj
                continue
            return None

    def extend(self, text: str, part: dict | None) -> str:
        """`text` with `part` appended."""
        if _MORE in text:
            return text
        part = _uncast(part)
        word = None
        if isinstance(part, dict):
            if part.get("k") == "lit" and part.get("t") == "char":
                word = part.get("v")
            else:
                word = self.constant(part)
        if word is None:
            word = self.head(part)
            if word is None or not (word or text == ""):
                word = _MORE
        return (text + word)[:_PREFIX_MAX]

    def joined(self, parts: list) -> str | None:
        text = ""
        for part in parts:
            text = self.extend(text, part)
        return text or None

    def formatted(self, template: dict, args: list) -> str | None:
        """The head of `String.format(template, args)`: constant text and leading `%s` values."""
        text = self.constant(template)
        constant = text is not None
        if not constant:
            text = self.head(template)
            if text is None:
                return None
        out, values = "", iter(args)
        while True:
            found = re.search(r"[%{]", text)
            if found is None:
                out += text
                return out if constant or _MORE in out else out + _MORE
            out += text[:found.start()]
            rest = text[found.start():]
            value = next(values, None) if rest.startswith("%s") else None
            if value is None:
                return out + _MORE
            out = self.extend(out, value)
            if _MORE in out:
                return out
            text = rest[2:]

    # -- bases from configuration ---------------------------------------

    def config_head(self, e: dict) -> str | None:
        """For a field no request value writes, or a `static final` constant of another class:
        its text if it is a literal, else the configured mark."""
        k, own, found = e.get("k"), True, None
        if k == "name":
            name = e.get("id") or ""
            if self.declared(name):
                return None
            for i, scope in enumerate(self.index._enclosing(self.t)):
                found, own = self.index._find_field(scope, name), i == 0
                if found is not None:
                    break
            if found is None:
                for imp in self.f.static_imports:
                    owner, _, member = imp.rpartition(".")
                    decl = self.index._qualified.get(owner) if member in (name, "*") else None
                    if decl is not None:
                        found, own = self.index._find_field(decl, name), False
                    if found is not None:
                        break
        elif k == "field":
            obj, name = e.get("obj"), e.get("name") or ""
            if not isinstance(obj, dict):
                return None
            if obj.get("k") == "this":
                found = self.index._find_field(self.t, name)
            else:
                written = _dotted(obj)
                if obj.get("k") == "name" and (self.declared(written) or self.field_key(written)):
                    return None
                decl = self.index.resolve_type(written, self.f)
                found, own = None if decl is None else self.index._find_field(decl, name), False
        if found is None:
            return None
        fld, holder = found
        key = f"{holder.qualified}#{fld.name}"
        if self.tainted_field(key) or "#" + key in self.state:
            return None
        if not own and not {"static", "final"} <= fld.modifiers:
            return None
        init = fld.init
        if "final" in fld.modifiers and isinstance(init, dict) and init.get("k") == "lit":
            return init.get("v") if init.get("t") == "str" else None
        return _CONFIG

    def configured_call(self, e: dict, owner: str) -> bool:
        """`env.getProperty("x")`, or a getter of a `@ConfigurationProperties` class."""
        name, args = e.get("name") or "", e.get("args") or []
        if owner in _ENVIRONMENT or owner == "java.lang.System":   # a default that is not constant may be anything
            return name in ("getProperty", "getRequiredProperty", "getenv") and bool(args) and all(
                self.constant(x) is not None or x.get("k") == "field" and x.get("name") == "class" for x in args)
        decl = self.repo_type(owner)
        if decl is None or args or not any(
                a.name.rsplit(".", 1)[-1] == "ConfigurationProperties"
                for scope in self.index._enclosing(decl) for a in scope.annotations):
            return False
        fields = [name]
        if name.startswith("get") and len(name) > 3:
            fields = [name[3].lower() + name[4:], name[3:]]
        for field_name in fields:
            found = self.index._find_field(decl, field_name)
            if found is not None:
                return not self.tainted_field(f"{found[1].qualified}#{field_name}")
        return False

    def same_url(self, e: dict, type_q: str | None, name: str) -> bool:
        args = e.get("args") or []
        if e.get("k") == "new":
            return len(args) == 1 and type_q in _URI_TYPES
        if name == "create":
            return type_q == "java.net.URI"
        if name == "valueOf":
            return type_q == "java.lang.String"
        if name == "resolve" and type_q == "java.net.URI" and len(args) == 1:
            word = self.constant(args[0])      # a constant relative path stays on the host
            return word is not None and re.match(r"/(?![/\\])|[\w.-]+(?:/|$)", word) is not None
        if (type_q or "").startswith(_HTTP_URL) and (name in _HTTP_URL_KEEPS or name in ("parse", "get")):
            return True
        return name in _SAME_URL or (_BUILDER in (type_q or "") and name in _BUILDER_KEEPS)

    def shaped(self, e: dict, type_q: str | None, name: str, value: Taint | None) -> Taint | None:
        """What a library or unresolved call does to what is known about a URL."""
        if value is None:
            return None
        head = self.head(e)
        if not self.same_url(e, type_q, name):
            return _reshaped(value, head)
        return _with_head(value, head, True) if _fixed(head) else value

    def path_text(self, e: dict | None) -> str | None:
        """The path an expression spells with constants only."""
        e = _uncast(e)
        while (isinstance(e, dict) and e.get("k") == "call" and e.get("name") in _SAME_PATH and not e.get("args")
               and e.get("obj") is not None):
            e = _uncast(e["obj"])
        if not isinstance(e, dict):
            return None
        k = e.get("k")
        if k == "field" and e.get("name") in ("separator", "separatorChar"):
            return "/"
        if k == "name" and not self.declared(e.get("id") or ""):
            found = self.index._find_field(self.t, e.get("id") or "")
            if found is None or "final" not in found[0].modifiers:
                return None
            init = found[0].init
            return None if not isinstance(init, dict) or init.get("k") == "name" else self.path_text(init)
        parts = None
        if k == "new" and (self.env.type_of(e) or "").rsplit(".", 1)[-1] == "File":
            parts = e.get("args")
        elif (k == "call" and e.get("name") in ("of", "get") and e.get("obj") is not None
              and self.env.type_of(e["obj"]) in (_PATH, "java.nio.file.Paths")):
            parts = e.get("args")
        if parts:
            words = [self.path_text(x) for x in parts]
            return None if None in words else "/".join(words)
        return self.constant(e)

    def is_root(self, e: dict) -> bool:
        if e.get("k") == "name" and e.get("id") in self.roots:
            return True
        text = self.path_text(e)
        return text is not None and _ROOT.fullmatch(text) is not None

    # -- names that rewrite --------------------------------------------

    def rewrites(self, e: dict) -> bool:
        """A call whose result may hold separators its input did not: a decoder, a `replace` with
        an unreadable or separator replacement, or one that takes a path apart."""
        name, args, obj = e.get("name") or "", e.get("args") or [], e.get("obj")
        if name.startswith(("decode", "unescape")):
            found = True
        elif name in ("replace", "replaceAll", "replaceFirst") and args:
            last = args[-1]
            text = last.get("v") if last.get("k") == "lit" and last.get("t") == "char" else self.constant(last)
            found = text is None or any(c in text for c in "/\\.")
        else:
            type_q = self.env.type_of(obj) if obj is not None else None
            return (type_q == _PATH and (name in ("iterator", "spliterator", "subpath")
                                         or name == "getName" and bool(args))
                    or type_q == "java.net.URI"
                    and name in ("getPath", "getQuery", "getFragment", "getSchemeSpecificPart"))
        return found and not self.index.resolve_call(self.f, self.t, self.m, e)

    # -- command severity ----------------------------------------------

    def keep(self, name: str, init: dict | None) -> None:
        """Remember what a definition tells about a variable: its constant, elements or alias."""
        text = None if init is None else self.constant(init)
        root = init is not None and self.is_root(init)
        items = self.items_of(init)
        builder = self.builder_of(init)
        self.collections[name] = init
        if text is None:
            self.constants.pop(name, None)
        else:
            self.constants[name] = text
        self.roots.discard(name)
        if root:
            self.roots.add(name)
        self.command_lists.pop(name, None)
        if builder is not None:
            self.command_lists[name] = builder
        if items is None:
            self.elements.pop(name, None)
        else:     # a constant element keeps the value it had here
            self.elements[name] = [x if x is None or (word := self.constant(x)) is None
                                   else {"k": "lit", "t": "str", "v": word} for x in items]

    def is_builder(self, e: dict | None) -> bool:
        return e is not None and (self.env.type_of(e) or "").rsplit(".", 1)[-1] == "ProcessBuilder"

    def builder_of(self, e: dict | None) -> dict | None:
        """The builder whose argument list `e` is: `pb.command()`, or a variable holding it."""
        e = _uncast(e)
        if not isinstance(e, dict):
            return None
        if e.get("k") == "name":
            return self.command_lists.get(e.get("id") or "")
        if e.get("k") == "call" and e.get("name") == "command" and not e.get("args") and self.is_builder(e.get("obj")):
            return e["obj"]
        return None

    def program_items(self, exprs: list) -> list | None:
        """The argument list `new ProcessBuilder(...)` or `.command(...)` is given."""
        if len(exprs) != 1:
            return list(exprs)
        items = self.items_of(exprs[0])
        if items is None and self.env.type_of(exprs[0]) == "java.lang.String":
            return list(exprs)
        return items

    def rank(self, items: list) -> int:
        return _SEVERITY[self.shell_severity(items)]

    def pick_elements(self, *states: dict) -> dict:
        """Where paths meet, each variable keeps its most dangerous argument list."""
        out: dict[str, list] = {}
        for state in states:
            for name, items in state.items():
                if name not in out or self.rank(items) > self.rank(out[name]):
                    out[name] = items
        return out

    def items_of(self, e: dict | None) -> list | None:
        """The elements of an array or list expression, when they can be read."""
        e = _uncast(e)
        if not isinstance(e, dict):
            return None
        k = e.get("k")
        if k in ("array", "newarray"):
            dims = e.get("dims") or []
            if e.get("items") is None and len(dims) == 1 and dims[0].get("k") == "lit" and dims[0].get("t") == "int":
                size = dims[0].get("v")
                return [None] * size if isinstance(size, int) and 0 <= size <= 64 else None
            return e.get("items")
        if k == "name":
            builder = self.command_lists.get(e.get("id") or "")
            return self.items_of(builder) if builder is not None else self.elements.get(e.get("id") or "")
        if k == "cond":
            def riskier(a: list | None, b: list | None) -> list | None:
                found = [x for x in (a, b) if x is not None]
                return max(found, key=self.rank) if found else None
            return _over_arms(e, self.items_of, riskier)
        if k == "new":
            kind = (self.env.type_of(e) or "").rsplit(".", 1)[-1]
            args = e.get("args") or []
            if kind in ("ArrayList", "LinkedList"):
                if not args or self.env.type_of(args[0]) == "int":
                    return []
                return self.items_of(args[0])
            if kind == "ProcessBuilder":
                return self.program_items(args)
        if k == "call" and e.get("name") == "toArray":
            return self.items_of(e.get("obj"))
        if k == "call" and self.is_builder(e.get("obj")):
            if e.get("name") == "command":
                return self.program_items(e["args"]) if e.get("args") else self.items_of(e["obj"])
            if e.get("name") in _BUILDER_SETTINGS:
                return self.items_of(e["obj"])
        if (k == "call" and e.get("name") in ("of", "asList") and e.get("obj") is not None
                and self.env.type_of(e["obj"]) in ("java.util.List", "java.util.Arrays")):
            return e.get("args")
        if k == "new" and (self.env.type_of(e) or "").endswith(".CommandLine"):
            return list(e.get("args") or [])[:1]
        if k == "call" and e.get("name") in ("addArgument", "addArguments"):
            before = self.items_of(e.get("obj"))
            return None if before is None else before + list(e.get("args") or [])[:1]
        return None

    def constant(self, e: dict) -> str | None:
        """A string literal, or a local or final field holding one."""
        if e.get("k") == "name":
            name = e.get("id") or ""
            if self.declared(name):
                return self.constants.get(name)
            found = self.index._find_field(self.t, name)
            if found is not None and "final" in found[0].modifiers:
                e = found[0].init or {}
        return e.get("v") if e.get("k") == "lit" and e.get("t") == "str" else None

    def shell_severity(self, items: list | None) -> str:
        """High when the program is tainted, or is a shell told to run a string; else medium.
        An element that cannot be read is None."""
        if not items:
            return "medium"
        program = None if items[0] is None else self.taint_of.get(id(items[0]))
        if program is not None and not program.clean_for("cmd"):
            # A parameter or an untainted field is not input by itself.
            if any(o.kind != "param" and (o.kind != "field" or self.tainted_field(o.label)) for o in program.origins):
                return "high"
            self.program_params.update(o.label for o in program.origins if o.kind == "param")
        words = [("" if x is None else self.constant(x) or "").lower() for x in items]
        shell = re.split(r"[/\\]", words[0])[-1]
        return "high" if shell in _SHELLS and any(_SHELL_FLAG.fullmatch(w) for w in words[1:]) else "medium"

    def command_severity(self, sink: Sink, e: dict) -> str:
        exprs = e.get("args") or []
        if sink.method == "parse" or not exprs:
            return sink.severity
        first = self.env.type_of(exprs[0])
        if sink.method in ("addArgument", "addArguments"):
            return self.shell_severity(self.items_of(e))
        if sink.method == "exec":
            items = self.items_of(exprs[0])
            inner = _uncast(exprs[0])
            if (items is not None or (first or "").endswith("]")
                    or inner.get("k") in ("array", "newarray") or inner.get("name") == "toArray"):
                return self.shell_severity(items)
            return sink.severity
        if sink.type.endswith(".ProcessBuilder"):
            if sink.ctor and len(exprs) == 1 and first == "java.lang.String":
                return "high"
            return self.shell_severity(self.program_items(exprs))
        return sink.severity

    def change_list(self, e: dict, name: str, args: list) -> None:
        """A write into a list or argument array that is being followed."""
        obj, exprs = e.get("obj"), e.get("args") or []
        if name == "addAll" and obj is not None and _dotted(obj).rsplit(".", 1)[-1] == "Collections" and exprs:
            target = exprs[0].get("id") if exprs[0].get("k") == "name" else None
            if target in self.elements:
                self.elements[target] = self.elements[target] + list(exprs[1:])
            return
        if obj is None:
            return
        builder = self.builder_of(obj)
        if builder is not None:
            holder = builder.get("id") if builder.get("k") == "name" else None
            before = self.items_of(builder)
        else:
            holder = obj.get("id") if obj.get("k") == "name" else None
            before = self.elements.get(holder or "")
        added = None
        if name in ("add", "addLast", "addArgument", "addArguments") and len(exprs) == 1:
            added = [exprs[0]]
        elif name in ("addArgument", "addArguments") and exprs:
            added = [exprs[0]]
        elif name == "addAll" and len(exprs) == 1:
            added = self.items_of(exprs[0])
        changes = _MUTATOR.match(name) or name in _LIST_WRITES or name in ("remove", "removeIf", "clear")
        if not changes:
            return
        value = _join(*args)
        if builder is not None and name in _LIST_WRITES and value is not None and not value.clean_for("cmd"):
            self.command_hit(e, before, added, value)
        if holder is None:
            return
        if name == "clear":
            self.elements[holder] = []
        elif before is not None and added is not None:
            self.elements[holder] = before + added
        else:
            self.elements.pop(holder, None)

    def command_hit(self, e: dict, before: list | None, added: list | None, value: Taint) -> None:
        """A tainted value written into the list `ProcessBuilder.command()` returned."""
        sink = next(r for r in taint_tables.SINKS if r.type == "java.lang.ProcessBuilder" and r.method == "command")
        exprs = e.get("args") or []
        self.program_params = set()
        if before is None:
            severity = "medium"
        elif len(exprs) == 2:     # add(index, x), set(index, x)
            program = exprs[0].get("k") == "lit" and exprs[0].get("v") == 0
            severity = "high" if program else self.shell_severity(before)
        else:
            severity = self.shell_severity(before + (added if added is not None else [None]))
        self.add_hit(replace(sink, severity=severity), value, self.f.path, e.get("line", 0), self.method_key(),
                     frozenset(self.program_params))

    def loop(self, s: dict) -> None:
        k = s["k"]
        self.push()
        self.exits.append([])
        try:
            for init in s.get("init") or []:
                self.stmt(init)
            element = None
            if k == "foreach":
                iterable = s.get("iter")
                element = self.eval(iterable)
                type_text = s.get("type") or ""
                if type_text == "var":
                    type_text = (self.env.element_type(self.env.type_of(iterable))
                                 or self.env.entries_of(iterable) or "")
                self.note_lib(s["name"], iterable)
                if self.env.type_of(iterable) == _PATH:
                    element = _rewritten(element)      # the components of a path are not under its base
                if not type_text:
                    type_text = self.env.entries_of(iterable) or ""
                if element is not None:
                    element = element.hop(self.f.path, s.get("line", 0), f"assigned to {s['name']}")
            first = dict(self.elements)
            if k == "do":
                self.block(s.get("body"))
            for _ in range(LOOP_PASSES_MAX):
                before = dict(self.state)
                self.judge(s.get("c"))
                if k == "foreach":
                    self.push()
                    try:
                        self.declare(s["name"], type_text, element)
                        self.block(s.get("body"))
                    finally:
                        self.pop()
                else:
                    self.block(s.get("body"))
                for update in s.get("update") or []:
                    self.eval(update)
                self.state = _merge_state(before, self.state, *self.exits[-1])
                if _shape(self.state) == _shape(before):
                    break
            else:
                self.cut = "loop"      # still changing: the last state is kept
            self.elements = self.pick_elements(self.elements, first)
        finally:
            self.exits.pop()
            self.pop()

    def switch(self, s: dict) -> Taint | None:
        """Statement or expression form; returns the value of the expression form."""
        subject = self.judge(s.get("e"))
        start = dict(self.state)
        self.yields.append(None)
        self.exits.append([])
        value, ends, previous, default = None, [], None, False
        before, lists = dict(self.elements), []
        self.push()
        try:
            for case in s.get("cases") or []:
                self.state = dict(start) if previous is None else _merge_state(start, previous)
                self.elements = dict(before)
                for label in case.get("labels") or []:
                    if label.get("k") == "name" and label.get("id") == "default":
                        default = True
                    for type_text, name in label.get("binds") or []:
                        self.declare(name, type_text, subject)
                self.judge(case.get("guard"))
                body = case.get("body")
                if isinstance(body, dict):
                    value = Taint.merge(value, self.eval(body))
                else:
                    for stmt in body or []:
                        self.stmt(stmt)
                previous = self.state
                ends.append(self.state)
                lists.append(self.elements)
        finally:
            self.pop()
            exits = self.exits.pop()
            yielded = self.yields.pop()
        self.state = _merge_state(*ends, *exits, {} if default else start)
        self.elements = self.pick_elements(*lists, {} if default else before)
        return Taint.merge(value, yielded)

    def try_(self, s: dict) -> None:
        self.push()
        frame: dict = {}
        self.tries.append(frame)
        try:
            entry = dict(self.state)
            self.throws.append([])
            for res in s.get("resources") or []:
                self.stmt(res)
            self.block(s.get("body"))
            after = dict(self.state)
            caught = _join(*self.throws.pop())
            # An exception may leave the body at any point: merge every value assigned in it.
            thrown = _merge_state(entry, after, frame)
            ends = [after]
            for catch in s.get("catches") or []:
                self.state = dict(thrown)
                self.push()
                try:
                    if catch.get("name"):
                        name = catch["name"]
                        value = None if caught is None else caught.hop(self.f.path, s.get("line", 0),
                                                                        f"assigned to {name}")
                        self.declare(name, (catch.get("types") or [""])[0], value)
                    self.block(catch.get("body"))
                finally:
                    self.pop()
                ends.append(self.state)
            if s.get("fin") is not None:
                self.state = _merge_state(*ends, thrown, frame)
                self.block(s.get("fin"))
            else:
                self.state = _merge_state(*ends)
        finally:
            self.tries.pop()
            self.pop()

    def opaque_taint(self, text: str, line: int) -> Taint | None:
        """Every variable, parameter and field named in `text` flows into the result, and so does
        every request getter called in it."""
        out = None
        for name in dict.fromkeys(_IDENT.findall(text or "")):
            key = self.field_key(name)
            out = _join(out, self.state.get(name), self.read_field(key) if key else None)
        for name in dict.fromkeys(_REQUEST_CALL.findall(text or "")):
            origin = Origin("request", f"request.{name}", self.f.path, line)
            out = _join(out, Taint(frozenset({origin}), hops=(Hop(self.f.path, line, f"source: {name}(...)"),)))
        out = _marked(_unknown_taint(out), False)
        if out is not None:
            self.opaque_sinks(text, out, line)
        return out

    def opaque_sinks(self, text: str, value: Taint, line: int) -> None:
        """A sink call spelled inside opaque text, next to a tainted name, is a review hit."""
        found = [(_SINKS_BY_NAME, n) for n in _SINK_CALL.findall(text)]
        found += [(_CTOR_SINKS, n) for n in _SINK_NEW.findall(text)]
        for table, name in found:
            for sink in table[name]:
                if not value.clean_for(sink.cls):
                    self.add_hit(sink, value, self.f.path, line, self.method_key())

    def opaque_stmt(self, s: dict, line: int) -> None:
        text = s.get("text") or ""
        value = self.opaque_taint(text, line)
        if value is None:
            return
        for name in dict.fromkeys(_ASSIGNED.findall(text)):
            key = self.field_key(name)
            if key and not self.declared(name):
                self.write_field(key, value)
            else:
                self.set(name, Taint.merge(self.state.get(name), value))
        for name in _ASSIGNED.findall(text):
            self.constants.pop(name, None)

    # -- expressions ---------------------------------------------------

    def eval(self, e: dict | None) -> Taint | None:
        if not isinstance(e, dict):
            return None
        self.step()
        k = e.get("k")
        if k == "name":
            return self.read_name(e.get("id") or "")
        if k == "lit":
            return None
        if k == "bin":
            return self.binary(e)
        if k == "call":
            return self.call_chain(e)
        if k == "new":
            return self.new(e)
        if k == "field":
            return self.field(e)
        if k == "assign":
            return self.assign(e)
        if k == "cond":
            found: list = []
            self.drive(self.cond_steps(e, found))
            return found[0]
        if k == "unary":
            value = self.eval(e.get("e"))
            return None if e.get("op") == "!" else value
        if k == "cast":
            return self.eval(e.get("e"))
        if k == "index":
            value = self.eval(e.get("obj"))
            self.eval(e.get("idx"))
            return value
        if k in ("array", "newarray"):
            for dim in e.get("dims") or []:
                self.eval(dim)
            return _join(*[self.element(x) for x in e.get("items") or []])
        if k == "instanceof":
            value = self.eval(e.get("e"))
            for type_text, name in e.get("binds") or []:
                self.note_lib(name, e.get("e"))
                self.declare(name, type_text, value)
            return None
        if k == "switch":
            return self.switch(e)
        if k == "lambda":
            return self.run_lambda(e, None)
        if k == "mref":
            return self.run_mref(e, None)
        if k == "unknown":
            return self.opaque_taint(e.get("text") or "", e.get("line", 0))
        return None

    def cond_steps(self, e: dict, into: list):
        """Append the value of a ternary to `into`; arms that are ternaries are yielded."""
        cond = e.get("c")
        self.judge(cond)
        start, states, values = dict(self.state), [], []
        self.skippable += 1
        negated = isinstance(cond, dict) and cond.get("k") == "unary" and cond.get("op") == "!"
        listed = self.listed(cond.get("e") if negated else cond)
        for x in ("a", "b"):
            arm = e.get(x)
            self.state = dict(start)
            if listed is not None and x == ("b" if negated else "a"):
                self.state[listed[0]] = listed[1]
            if isinstance(arm, dict) and arm.get("k") == "cond":
                self.step()
                yield self.cond_steps(arm, values)
            else:
                values.append(self.eval(arm))
            states.append(self.state)
        self.skippable -= 1
        self.state = _merge_state(*states)
        into.append(_join(*values))

    def element(self, e: dict) -> Taint | None:
        """Evaluate, and remember the value in case the expression is read as a list element."""
        value = self.eval(e)
        self.taint_of[id(e)] = value
        return value

    def binary(self, e: dict) -> Taint | None:
        """The left spine is walked with a loop: concatenations can be thousands of terms."""
        spine = []
        while isinstance(e, dict) and e.get("k") == "bin":
            spine.append(e)
            e = e.get("l")
        value = self.eval(e)
        first, prefix = e, ""                        # the text the concatenation starts with
        lead, after = value, None                    # the first operand; the text after it, if it is unread
        for node in reversed(spine):
            self.step()
            op = node.get("op")
            if op in ("&&", "||"):
                start = dict(self.state)
                self.skippable += 1
                self.eval(node.get("r"))
                self.skippable -= 1
                self.state = _merge_state(start, self.state)
                value = None
                continue
            right = self.eval(node.get("r"))
            if op != "+":
                value = None if op in _NO_TAINT_OPS else Taint.merge(value, right)
                prefix, first, after = _MORE, None, None
                continue
            if first is not None:
                prefix, first = self.extend(prefix, first), None
                after = "" if prefix == _MORE else None
            prefix = self.extend(prefix, node.get("r"))
            if after is not None:
                after = self.extend(after, node.get("r"))
            merged = Taint.merge(value, right)
            if merged is not None:
                # what starts the value decides its host: the constant text, else the leftmost operand
                fixed = _fixed(prefix) or (value is not None and value.host_done)
                source = value.host_from if value is not None and value.host_ends else None
                if after is not None and _PATH_START.match(after):
                    # `x + "/..."`: the host is all in `x`, whatever that is
                    source = frozenset() if lead is None else lead.host_from
                    fixed = fixed or lead is None
                merged = replace(_reshaped(merged, prefix, fixed),
                                 reshaped=fixed or value is None or value.reshaped, host_from=source, host_ends=source is not None)
                merged = taint_web.prefixed(merged, prefix)
            value = merged
        return value

    def field(self, e: dict) -> Taint | None:
        obj, name = e.get("obj"), e.get("name") or ""
        if isinstance(obj, dict) and obj.get("k") in ("this", "super"):
            key = self.field_key(name)
            return self.read_field(key) if key else None
        base = self.eval(obj)
        type_q = self.env.type_of(obj)
        if type_q and type_q.endswith("]") and name == "length":
            return None
        decl = self.repo_type(type_q)
        key = self.field_key(name, decl) if decl is not None else None
        return _join(base, self.read_field(key) if key else None)

    def assign(self, e: dict) -> Taint | None:
        target, line = e.get("target") or {}, e.get("line", 0)
        value = self.eval(e.get("value"))
        compound = e.get("op") != "="
        k = target.get("k")
        if compound and k != "name":
            value = Taint.merge(self.eval(target), value)
        if value is not None:
            label = target.get("id") or target.get("name")
            value = value.hop(self.f.path, line, f"assigned to {label}" if label else "stored")
        if k == "name":
            name = target.get("id") or ""
            key = None if self.declared(name) else self.field_key(name)
            head = None
            if compound:
                old = self.read_name(name)
                head = self.joined([target, e.get("value")]) if e.get("op") == "+=" else None
                fixed = old.host_done if old is not None else _fixed(head)
                value = _reshaped(Taint.merge(old, value), head, fixed)
            value = _marked(value, not compound and self.normalizes(e.get("value")))
            if not compound:
                head = self.head(e.get("value"))
            self.keep(name, None if compound else e.get("value"))
            self.constants.pop(name, None)     # a reassigned local is no longer a constant
            # A local given two different starts keeps only what both promise.
            if name not in self.heads:
                self.heads[name] = head
            elif compound and head is not None and self.always_runs(name):
                self.heads[name] = head      # in the block that declares it, so nothing skipped this
            elif not (compound and _fixed(self.heads[name])):
                self.heads[name] = _either(self.heads[name], head)
            if key:
                self.write_field(key, value)
            else:
                self.note_lib(name, e.get("value"))
                self.set(name, value)
                self.hold(name, e.get("value"))
            return value
        if k == "field":
            obj, name = target.get("obj"), target.get("name") or ""
            if isinstance(obj, dict) and obj.get("k") == "this":
                key = self.field_key(name)
            else:
                self.eval(obj)
                decl = self.repo_type(self.env.type_of(obj))
                key = self.field_key(name, decl) if decl is not None else None
                self.taint_root(obj, value)    # whole value: the holder is tainted too
            if key:
                self.write_field(key, value)
            return value
        if k == "index":
            self.eval(target.get("idx"))
            self.eval(target.get("obj"))
            self.store(target, e.get("value"), value)
            self.taint_root(target.get("obj"), value)
            return value
        self.eval(target)
        return value

    def store(self, target: dict, expr: dict, value: Taint | None) -> None:
        """`c[1] = x` on an array whose elements are followed."""
        obj, idx = target.get("obj") or {}, target.get("idx") or {}
        items = self.elements.get(obj.get("id") or "") if obj.get("k") == "name" else None
        if items is None:
            return
        i = idx.get("v") if idx.get("k") == "lit" and idx.get("t") == "int" else None
        if not isinstance(i, int) or not 0 <= i < len(items):
            self.elements.pop(obj["id"])
            return
        word = self.constant(expr)
        if word is not None:
            expr = {"k": "lit", "t": "str", "v": word}
        self.taint_of[id(expr)] = value
        self.elements[obj["id"]] = [*items[:i], expr, *items[i + 1:]]

    def taint_root(self, e: dict | None, value: Taint | None) -> None:
        """Store `value` in the variable or field a receiver chain starts from."""
        value = _marked(value, False)
        if value is None:
            return
        while isinstance(e, dict):
            k = e.get("k")
            if k == "name":
                name = e.get("id") or ""
                if self.declared(name):
                    self.set(name, Taint.merge(self.state.get(name), value))
                else:
                    key = self.field_key(name)
                    if key:
                        self.write_field(key, value)
                return
            if k == "field":
                obj, name = e.get("obj"), e.get("name") or ""
                if isinstance(obj, dict) and obj.get("k") == "this":
                    key = self.field_key(name)
                    if key:
                        self.write_field(key, value)
                    return
                decl = self.repo_type(self.env.type_of(obj))
                key = self.field_key(name, decl) if decl is not None else None
                if key:
                    self.write_field(key, value)    # and on to the root: the holder is tainted too
            if k == "call" and (e.get("obj") is None or e["obj"].get("k") == "this"):
                key = "()" + (e.get("name") or "")   # what an own method hands out
                self.set(key, Taint.merge(self.state.get(key), _unknown_taint(value)))
                return
            if k in ("call", "field", "index"):
                e = e.get("obj")
            elif k == "cast":
                e = e.get("e")
            else:
                return

    # -- lambdas, method references, inner classes ---------------------

    def find_method(self, name: str) -> Method | None:
        stack = [self.t]
        while stack:
            t = stack.pop()
            for m in t.methods:
                if m.name == name and m.synthetic == "lambda":
                    return m
            stack.extend(t.inner)
        return None

    def run_lambda(self, e: dict, incoming: Taint | None, lib: bool = False,
                   entry: str | None = None) -> Taint | None:
        """Walk the body in place; `incoming` is what the parameters may receive."""
        if id(e) in self.walking:
            return incoming
        self.walking.add(id(e))
        method = self.find_method(e.get("method") or "")
        types = {p.name: p.type for p in method.params} if method is not None else {}
        start = dict(self.state)
        self.push()
        self.ret.append(None)
        exits, self.exits = self.exits, []
        try:
            for name in e.get("params") or []:
                if lib:
                    self.lib_vars.add(name)
                self.declare(name, types.get(name) or entry or "", incoming)
            body = e.get("body")
            if isinstance(body, dict):
                if body.get("k") == "unknown":
                    self.opaque_stmt(body, body.get("line", 0))
                self.ret[-1] = Taint.merge(self.ret[-1], self.eval(body))
            else:
                self.block(body)
        finally:
            self.pop()
            result = self.ret.pop()
            self.exits = exits
            self.walking.discard(id(e))
        # The lambda may run never or later: nothing it assigns cleans the state outside.
        self.state = _merge_state(start, self.state)
        return result

    def run_mref(self, e: dict, incoming: Taint | None) -> Taint | None:
        """`obj::name` applied to a tainted value is the call `obj.name(value)`."""
        obj, name, line = e.get("obj"), e.get("name") or "", e.get("line", 0)
        passed = {"k": "name", "id": "<mref>", "line": line}
        if name == "new":
            if incoming is None:
                return None
            node = {"k": "new", "type": e.get("type") or _dotted(obj), "args": [passed], "anon": None,
                    "outer": None, "line": line}
            return self.apply(node, None, [incoming])
        if incoming is None:
            # A bound reference runs on its receiver later (`new Thread(file::delete)`).
            receiver = self.eval(obj) if obj is not None else None
            if receiver is None:
                return None
            return self.apply({"k": "call", "obj": obj, "name": name, "line": line, "args": []}, receiver, [])
        if obj is None:
            obj = {"k": "name", "id": re.split(r"[<\[]", e.get("type") or "")[0], "line": line}
        call = {"k": "call", "obj": obj, "name": name, "line": line, "args": [passed]}
        receiver = self.eval(obj)
        if isinstance(obj, dict) and obj.get("k") == "name" and obj.get("id", "")[:1].isupper():
            receiver = incoming   # `String::trim`: the value is the receiver
        return self.apply(call, receiver, [incoming])

    def inner_class(self, name: str | None) -> None:
        """Anonymous and local classes capture locals: walk their methods where they are."""
        stack, decl = list(self.t.inner), None
        while stack and decl is None:
            t = stack.pop()
            if name in (t.name, t.qualified):
                decl = t
            stack.extend(t.inner)
        if decl is None or id(decl) in self.walking:
            return
        self.walking.add(id(decl))
        self.push()
        for field in decl.fields:
            self.declare(field.name, field.type, self.eval(field.init), field.init)
        for method in decl.methods:
            if method.synthetic == "lambda" or method.body is None:
                continue
            start = dict(self.state)
            self.push()
            self.ret.append(None)
            exits, self.exits = self.exits, []
            try:
                for p in method.params:
                    self.declare(p.name, p.type, None)
                self.block(method.body)
            finally:
                self.pop()
                self.ret.pop()
                self.exits = exits
            self.state = _merge_state(start, self.state)
        self.pop()
        self.walking.discard(id(decl))

    # -- calls ---------------------------------------------------------

    def call_chain(self, e: dict) -> Taint | None:
        """`a.b().c().d()` is walked from the inside out with a loop, not by recursion."""
        chain = [e]
        while isinstance(chain[-1].get("obj"), dict) and chain[-1]["obj"].get("k") == "call":
            chain.append(chain[-1]["obj"])
        obj = chain[-1].get("obj")
        value = None
        if isinstance(obj, dict) and obj.get("k") not in ("this", "super"):
            value = self.eval(obj)
        for call in reversed(chain):
            self.step()
            value = self.call(call, value)
        self.appended(e, chain)
        return value

    def always_runs(self, name: str) -> bool:
        """Whether nothing can skip this point once `name` is declared: same block, no `&&` or ternary."""
        return name in self.scopes[-1] and not self.skippable

    def appended(self, e: dict, chain: list[dict]) -> None:
        """The text a string buffer starts with, after a chain of calls on it."""
        root = chain[-1].get("obj")
        name = root.get("id") if isinstance(root, dict) and root.get("k") == "name" else None
        if name not in self.heads or self.env.type_of(root) not in _BUFFERS:
            return
        names = {c.get("name") for c in chain}
        if names & _BUFFER_EDITS or any(c.get("name") == "append" and len(c.get("args") or []) != 1 for c in chain):
            self.heads[name] = None
        elif "append" in names:
            self.buffer_heads.pop(id(e), None)
            head = self.head(next(c for c in chain if c.get("name") == "append"))
            self.buffer_heads[id(e)] = self.head(e)
            old = self.heads[name]
            self.heads[name] = head if self.always_runs(name) else _either(old, head)

    def call(self, e: dict, recv: Taint | None) -> Taint | None:
        obj, name, exprs = e.get("obj"), e.get("name") or "", e.get("args") or []
        args: list[Taint | None] = [None] * len(exprs)
        closures = []
        for i, a in enumerate(exprs):
            if isinstance(a, dict) and a.get("k") in ("lambda", "mref"):
                closures.append(i)
            else:
                args[i] = self.element(a)
        if closures:
            incoming = _join(recv, *args)
            if obj is not None and self.env.type_of(obj) == _PATH:
                incoming = _rewritten(incoming)      # `path.forEach`: its components
                entry = _PATH
            else:
                entry = self.env.entries_of(obj) if obj is not None and name in _ENTRY_LAMBDAS else None
            lib = self.lib_type(self.env.type_of(obj)) or self.libish(obj) if obj is not None else False
            for i in closures:
                a = exprs[i]
                run = self.run_mref if a["k"] == "mref" else None
                args[i] = run(a, incoming) if run else self.run_lambda(a, incoming, lib, entry)
        result = self.apply(e, recv, args)
        # A method of the project may add to a list it is handed.
        if any(a.get("k") == "name" and a.get("id") in self.elements for a in exprs) and (
                obj is None or obj.get("k") == "this" or self.index.resolve_call(self.f, self.t, self.m, e)):
            for a in exprs:
                if a.get("k") == "name":
                    self.elements.pop(a.get("id"), None)
        if obj is None or obj.get("k") == "this":
            result = Taint.merge(result, self.state.get("()" + name))
        # A lambda held in a variable runs when that variable is invoked.
        if isinstance(obj, dict) and obj.get("k") == "name" and obj.get("id") in self.lambdas:
            incoming = _join(*args)
            for held in list(self.lambdas[obj["id"]]):
                run = self.run_mref if held["k"] == "mref" else self.run_lambda
                result = Taint.merge(result, run(held, incoming))
        return result

    def receiver_type(self, e: dict, env: TypeEnv | None = None) -> str | None:
        """The class a call (not a `new`) is made on."""
        env = env or self.env
        obj = e.get("obj")
        if obj is None:
            if not self.index.resolve_call(self.f, self.t, self.m, e):
                for imp in self.f.static_imports:
                    owner, _, member = imp.rpartition(".")
                    if member in (e.get("name"), "*") and self.index.resolve_type(owner, self.f) is None:
                        if member != "*" or self.knows(owner, e.get("name") or "", env.wide):
                            return owner
            return self.t.qualified
        if obj.get("k") == "this":
            return self.t.qualified
        return env.type_of(obj)

    def knows(self, owner: str, name: str, wide: bool) -> bool:
        return bool([r for r in taint_tables.lookup_sinks(owner, name) if wide or r.cls in OLD_CLASSES] or taint_tables.lookup_propagators(owner, name)
                    or taint_tables.lookup_source(owner, name))

    def apply(self, e: dict, recv: Taint | None, args: list[Taint | None]) -> Taint | None:
        """One call or `new`, with the taint of its receiver and arguments known."""
        value = self.invoke(e, recv, args)
        if value is not None and not value.built_url and taint_web.url_builder(self, e):
            value = replace(value, built_url=True)
        if value is not None and e.get("k") != "new" and not value.cleansed >= ALL and self.rewrites(e):
            value = _rewritten(value)
        if value is not None and e.get("k") == "call":
            value = self.encoded(e, taint_web.built(self, e, recv, value))
        if (value is not None and e.get("k") == "call" and e.get("name") == "getResource"
                and self.receiver_type(e) in _SHIPPED):
            value = replace(value, cleansed=value.cleansed | {"ssrf"})
        if value is not None and value.filtered and e.get("k") == "call" and DECODES.match(e.get("name") or ""):
            value = replace(value, filtered=frozenset())       # what was checked is not what comes out
        self.weigh(e, recv, args)        # after the sinks of this call itself
        return value

    def encoded(self, e: dict, value: Taint) -> Taint:
        """The classes an encoder of the newer rules cleans, on top of what the call does for the older
        ones: `URLEncoder.encode` is to them a library call like any other."""
        type_q = self.receiver_type(e, self.wide)
        rows = taint_tables.lookup_sanitizer(type_q, e.get("name") or "",
                                             self.wide.supers(type_q) if type_q else [])
        cleans = frozenset().union(*[r.cleans for r in rows if not r.cleans & OLD_CLASSES])
        return replace(value, cleansed=value.cleansed | cleans) if cleans else value

    def invoke(self, e: dict, recv: Taint | None, args: list[Taint | None]) -> Taint | None:
        line = e.get("line", 0)
        ctor = e.get("k") == "new"
        obj = e.get("obj")
        if ctor:
            name = "<init>"
            type_q = self.env.type_of(e)
            if e.get("anon"):
                type_q = self.env.type_of({"k": "new", "type": e.get("type")})
        else:
            name = e.get("name") or ""
            type_q = self.receiver_type(e)
        supers = self.env.supers(type_q) if type_q else []
        label = f"{(type_q or '?').rsplit('.', 1)[-1]}.{name}(...)"
        if ctor:
            label = f"new {(type_q or '?').rsplit('.', 1)[-1]}(...)"

        outcome = self.on_call(e, self.stamp(recv), [self.stamp(a) for a in args])
        for hit in outcome.sink_hits:
            self.add_hit(hit.sink, hit.taint, hit.file, hit.line, hit.method_key, hit.program)
        targets = [] if ctor else self.index.resolve_call(self.f, self.t, self.m, e)
        if targets:        # a method of the project may move the host of a builder it is handed
            for x in e.get("args") or []:
                held = self.env.type_of(x) or "" if x.get("k") == "name" and x.get("id") in self.heads else ""
                if _BUILDER in held or held in _BUFFERS:
                    self.heads[x["id"]] = None
        if not (outcome.resolved and targets and all(x.body is not None for _, x in targets)):
            self.check_sinks(e, type_q, name, supers, ctor, recv, args)
        if outcome.resolved:
            self.taint_root(obj, outcome.recv)
            self.args_after(e, outcome.args_after)
            ret = outcome.ret
            return ret.hop(self.f.path, line, f"passes through {label}") if ret is not None else None

        self.args_after(e, outcome.args_after)
        everything = _join(recv, *args)
        through = f"passes through {label}"
        if not ctor and name in _BUILDER_MOVES_HOST:
            root = obj
            while isinstance(root, dict) and root.get("k") == "call":
                root = root.get("obj")
            if isinstance(root, dict) and root.get("k") == "name" and root.get("id") in self.heads:
                self.heads[root["id"]] = None

        if not ctor and targets and all(x.synthetic == "accessor" for _, x in targets):
            keys = [f"{owner.qualified}#{meth.name}" for owner, meth in targets]
            value = _join(recv, *[self.read_field(k) for k in keys])
            if value is not None and self.env.type_of(e) in _NUMBERS:
                value = replace(value, cleansed=ALL)
            return value

        if not ctor and taint_tables.is_unknown_call(type_q, name, supers):
            self.lib_calls.add(id(e))
            value = _reshaped(_unknown_taint(everything))
            return value.hop(self.f.path, line, through + _REFLECTION) if value is not None else None

        sources = [] if ctor else taint_tables.lookup_source(type_q, name, supers)
        if sources:
            self.lib_calls.add(id(e))
            src = sources[0]
            api = f"{src.type.rsplit('.', 1)[-1]}.{name}"
            origin = Origin(src.kind, f"{src.type}.{name}", self.f.path, line)
            value = Taint(frozenset({origin}), hops=(Hop(self.f.path, line, f"source: {api}(...)"),))
            self.mutate(e, type_q, name, args, recv)
            return Taint.merge(recv, self.seen(value))

        if (not ctor and type_q is None and name in taint_tables.UNKNOWN_RECEIVER_SOURCES
                and (name != "getInputStream" or _asks_for_request(self.f))):
            origin = Origin("request", f"request.{name}", self.f.path, line)
            hop = Hop(self.f.path, line, f"source: {name}(...){_UNKNOWN_RECEIVER}")
            self.mutate(e, type_q, name, args, recv)
            return Taint.merge(recv, Taint(frozenset({origin}), via_unknown=True, hops=(hop,)))

        if (not ctor and type_q is None and name == "getName" and not args and obj is not None
                and _archive_file(self.f)):
            origin = Origin("archive", "entry.getName", self.f.path, line)
            hop = Hop(self.f.path, line, f"source: {name}(...){_UNKNOWN_RECEIVER}")
            return Taint.merge(recv, Taint(frozenset({origin}), via_unknown=True, hops=(hop,)))

        sanitizers = [] if ctor else [r for r in taint_tables.lookup_sanitizer(type_q, name, supers)
                                      if r.cleans & OLD_CLASSES]
        if sanitizers or (not ctor and self.is_enum_value_of(e, type_q)):
            self.lib_calls.add(id(e))
            cleans = frozenset().union(*[s.cleans for s in sanitizers]) if sanitizers else ALL
            if everything is None:
                return None
            self.cleaned = True
            return replace(everything, cleansed=everything.cleansed | cleans)

        rows = taint_tables.lookup_propagators(type_q, name, supers)
        if rows:
            self.lib_calls.add(id(e))
            out = {"ret": None, "recv": None}
            for row in rows:
                if row.src == "recv":
                    value = recv
                elif row.src == "args":
                    value = _join(*args)
                else:
                    index = int(row.src[3:])
                    value = args[index] if index < len(args) else None
                out[row.dst] = Taint.merge(out[row.dst], value)
            if not ctor:
                self.taint_root(obj, self.shaped(e, type_q, name, out["recv"]))
            out["ret"] = self.shaped(e, type_q, name, out["ret"])
            return out["ret"].hop(self.f.path, line, through) if out["ret"] is not None else None

        # A template's variables are encoded into it: they cannot move a host the template fixes.
        if not ctor and name in ("buildAndExpand", "expand") and _BUILDER in (type_q or "") \
                and _fixed(self.head(obj)):
            return self.shaped(e, type_q, name, recv)

        unresolved = self.unresolved(e, type_q, ctor, targets)
        if not unresolved:
            self.lib_calls.add(id(e))
        if not ctor:
            self.mutate(e, type_q, name, args, recv)
        if everything is None:
            return None
        if unresolved:
            value = _reshaped(_unknown_taint(everything), self.head(e))
            value = value.hop(self.f.path, line, through + _UNRESOLVED)
            # The callee may fill any argument it can write into.
            self.args_after(e, tuple(value if self.is_mutable(x) else None for x in e.get("args") or []))
            return value
        return self.shaped(e, type_q, name, everything).hop(self.f.path, line, through)

    def args_after(self, e: dict, after: tuple[Taint | None, ...] | None) -> None:
        for expr, value in zip(e.get("args") or [], after or ()):
            self.taint_root(expr, value)

    def is_mutable(self, expr: dict) -> bool:
        type_q = self.env.type_of(expr)
        if type_q is None or ("." not in type_q and not type_q.endswith("]") and type_q not in _PRIMITIVES):
            # A plain name of unknown type, or a collection named without proof of its package.
            return expr.get("k") == "name" or type_q in _COLLECTIONS
        if type_q.endswith("]"):
            return True
        return any(t in _MUTABLE for t in (type_q, *self.env.supers(type_q)))

    def unresolved(self, e: dict, type_q: str | None, ctor: bool, targets: list) -> bool:
        """An in-repo-looking call: its receiver is an in-repo type or unknown."""
        if ctor:
            decl = self.repo_type(type_q)
            if decl is not None:   # a class without a written constructor only holds its arguments
                return any(m.is_constructor for m in decl.methods)
            return not self.lib_type(type_q)
        if targets or self.repo_type(type_q) is not None:
            return True
        if self.lib_type(type_q):
            return False
        obj = e.get("obj")
        if type_q is None and self.libish(obj):
            return (e.get("name"), len(e.get("args") or [])) in _method_names(self.index)
        return True

    def mutate(self, e: dict, type_q: str | None, name: str, args: list, recv: Taint | None) -> None:
        """Side effects of a call with no table row: containers and out-parameters."""
        obj, exprs = e.get("obj"), e.get("args") or []
        if name == "arraycopy" and len(args) == 5:
            self.taint_root(exprs[2], args[0])
        elif name == "addAll" and type_q == "java.util.Collections" and args:
            self.taint_root(exprs[0], _join(*args[1:]))
        elif name in ("copy", "copyLarge") and len(args) >= 2:
            self.taint_root(exprs[1], args[0])
        if name in _READS and recv is not None:
            for x in exprs:
                self.taint_root(x, recv)
        if obj is not None and _WRITES.match(name):
            self.write_through(obj, _join(*args))
        self.change_list(e, name, args)
        if obj is None or not _MUTATOR.match(name) or type_q in _NOT_MUTATED:
            return
        # `ps.setString(1, q)` binds a parameter; it does not make the statement a tainted string.
        if re.match(r"set[A-Z]", name) and exprs and exprs[0].get("k") == "lit" and exprs[0].get("t") == "int":
            return
        self.taint_root(obj, _join(*args))

    def write_through(self, writer: dict, value: Taint | None) -> None:
        """What a wrapping writer is given reaches the buffer behind it."""
        if writer.get("k") == "new":
            self.taint_root(_wrapped(writer), value)
            return
        name, seen = writer.get("id") if writer.get("k") == "name" else None, set()
        while name in self.wraps and name not in seen:
            seen.add(name)
            name = self.wraps[name]
            self.taint_root({"k": "name", "id": name}, value)

    def is_enum_value_of(self, e: dict, type_q: str | None) -> bool:
        if e.get("name") != "valueOf" or e.get("obj") is None:
            return False
        decl = self.repo_type(type_q)
        if decl is not None:
            return decl.kind == "enum" and not any(m.name == "valueOf" for m in decl.methods)
        return type_q in _LIBRARY_ENUMS

    # -- sinks ---------------------------------------------------------

    def sinks_of(self, type_q: str | None, name: str, supers: list[str], ctor: bool, args: list,
                 older: bool) -> list[Sink]:
        """The sinks of one call among the older rules' rows, or among the others."""
        rows = [r for r in taint_tables.lookup_sinks(type_q, name, supers, ctor=ctor)
                if (r.cls in OLD_CLASSES) == older]
        if type_q is None and not ctor and name not in _NAME_MATCH_SKIP:   # by name, when the call has every argument the row checks
            rows = [r for r in _SINKS_BY_NAME.get(name, ()) if r.type != _FILE_UTILS    # static helpers only
                    and (r.cls in OLD_CLASSES) == older
                    and (r.args is None or all(i < len(args) for i in r.args))]
            # `template.execute(sql)`: an HTTP client only where the file uses one, unless nothing else
            # would report the call.
            rows = [r for r in rows if r.cls != "ssrf" or _imports(self.f, r.type)] or rows
        return rows

    def check_sinks(self, e: dict, type_q: str | None, name: str, supers: list[str], ctor: bool,
                    recv: Taint | None, args: list[Taint | None]) -> None:
        exprs = e.get("args") or []
        rows = [(r, type_q, self.env) for r in self.sinks_of(type_q, name, supers, ctor, args, True)]
        if ctor:
            wide = self.wide.type_of({"k": "new", "type": e.get("type")} if e.get("anon") else e)
        else:
            wide = self.receiver_type(e, self.wide)
        more = self.wide.supers(wide) if wide else []
        rows += [(r, wide, self.wide) for r in self.sinks_of(wide, name, more, ctor, args, False)]
        for sink, owner, env in rows:
            unknown_receiver = owner is None and not ctor
            positions = range(len(args)) if sink.args is None else sink.args
            found = None
            for i in positions:
                if i == RECV:
                    value = recv
                elif i < len(args) and self.marker_allows(sink, exprs[i], env):
                    value = args[i]
                    if exprs[i].get("k") in ("lambda", "mref"):
                        value = _unknown_taint(value)    # what a closure hands back is not the value itself
                else:
                    continue
                if value is not None and not value.clean_for(sink.cls):
                    if sink.cls == "ssrf" and (sink.type in _ROOTED_CLIENTS and i == 0
                                               or sink.method == "uri" and sink.type.endswith("UriSpec")):
                        head = self.head(exprs[i])
                        if head is not None and _RELATIVE.match(head):
                            value = replace(value, fixed_host=True, configured=True)
                    found = Taint.merge(found, value)
            if sink.cls == "ssrf" and sink.args == (0,) and len(args) > 1:
                template = self.constant(exprs[0])
                if template is not None and _HOST_VARIABLE.match(template):
                    for i in range(1, len(args)):
                        if args[i] is not None and not args[i].clean_for("ssrf"):
                            found = Taint.merge(found, _reshaped(args[i]))
            if found is not None:
                sink = taint_web.adjust(self, sink, exprs, found)
                if sink is None:
                    continue
                program = frozenset()
                if sink.rule == "JAVA-INJ-003":
                    self.program_params = set()
                    sink = replace(sink, severity=self.command_severity(sink, e))
                    program = frozenset(self.program_params)
                if unknown_receiver:
                    found = _unknown_taint(found)
                self.add_hit(sink, found, self.f.path, e.get("line", 0), self.method_key(), program)
        if not ctor:
            taint_web.called(self, e, wide, name, args)

    def method_key(self) -> str:
        return f"{self.t.qualified}#{self.m.name}:{self.m.line}"

    def marker_allows(self, sink: Sink, expr: dict, env: TypeEnv) -> bool:
        if sink.detail not in ("strings", "paths", "names", "files", "urls"):
            return True
        type_q = env.type_of(expr)
        if sink.detail == "urls":
            return type_q in _URI_TYPES
        if type_q is None:
            return True
        if sink.detail in ("names", "files"):     # `new PrintWriter(String|File)`, `new Scanner(File|Path)`
            wanted = ("java.lang.String", "java.io.File") if sink.detail == "names" else ("java.io.File", _PATH)
            return type_q in wanted
        if sink.detail == "paths":
            return not _CONTAINER_TYPES.intersection([type_q, *env.supers(type_q)])
        base = type_q.replace("[]", "")
        if "." not in base:
            return base not in _PRIMITIVES       # a simple name the typer could not place
        return base in ("java.lang.String", "java.lang.CharSequence")

    def add_hit(self, sink: Sink, value: Taint, file: str, line: int, method_key: str,
                program: frozenset[str] = frozenset()) -> None:
        if sink.cls not in OLD_CLASSES:
            value = self.stamp(value)
        # one hit per line and rule, and apart from it one for flows that need review
        key = (file, line, sink.rule, method_key, value.built_url, value.via_unknown or value.truncated)
        old = self.hits.get(key)
        if old is not None:
            value = Taint.merge(old.taint, value)
            if _SEVERITY.get(old.sink.severity, 0) >= _SEVERITY.get(sink.severity, 0):
                sink = old.sink
            program = program | old.program
        self.hits[key] = SinkHit(sink, value, file, line, method_key, program)

    # -- new -----------------------------------------------------------

    def new(self, e: dict) -> Taint | None:
        outer = self.eval(e.get("outer"))
        args = [self.element(a) for a in e.get("args") or []]
        if self.new_args is not None:
            self.new_args.append(_join(*args))
        value = self.apply(e, None, args)
        if e.get("anon"):
            self.inner_class(e["anon"])
        return Taint.merge(outer, value)


def _collapse(hits: dict[tuple, SinkHit]) -> list[SinkHit]:
    """One hit per line and rule where a certain flow covers every input of the one needing review;
    otherwise both stay, so a caller that passes a clean value into one still sees the other."""
    out = dict(hits)
    for key in sorted(hits):
        certain = out.get((*key[:-1], False))
        if not key[-1] or certain is None:
            continue
        review = out[key]
        if not review.taint.truncated and review.taint.origins <= certain.taint.origins:
            del out[key]
            if _SEVERITY.get(review.sink.severity, 0) > _SEVERITY.get(certain.sink.severity, 0):
                out[(*key[:-1], False)] = replace(certain, sink=review.sink)
    return [out[k] for k in sorted(out)]


def analyze_method(env: TypeEnv, f: FileIR, t: TypeDecl, m: Method, seeds: dict[str, Taint],
                   fields: Callable[[str], Taint | None],
                   on_call: Callable[[dict, Taint | None, list[Taint | None]], CallOutcome],
                   tainted_field: Callable[[str], bool] | None = None) -> MethodFacts:
    """Walk `m` with `seeds` as the taint of its parameters. `on_call` sees every call and `new`;
    an outcome with `resolved=False` leaves the call to the tables. `tainted_field` says whether a
    field is known to hold taint; without it every field is taken to, so none vouches for a path base."""
    walk = _Walk(env, f, t, m, seeds, fields, on_call, tainted_field)
    cut = ""
    env.push()
    walk.wide.push()
    try:
        walk.later.append((m.body or [], 0))
        for i, s in enumerate(m.body or []):
            walk.later[-1] = (m.body, i + 1)
            walk.stmt(s)
    except _Cut as stop:
        cut = str(stop)
    except RecursionError:
        cut = "recursion"
    finally:
        env.pop()
        walk.wide.pop()
    cut = cut or walk.cut
    if not cut and m.partial:
        cut = "parse error"
    hits = _collapse(walk.hits)
    writes = {k: walk.field_writes[k] for k in sorted(walk.field_writes)}
    after = {p.name: walk.stamp(walk.state[p.name]) for p in m.params if p.name in walk.state}
    return MethodFacts(walk.ret[0], hits, writes, cut, after, walk.cleaned)
