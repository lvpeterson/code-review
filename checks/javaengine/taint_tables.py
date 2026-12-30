"""Data tables of the Java taint engine: sources, sinks, sanitizers, propagators.
Plain data plus lookups; adding a library call is a one-row change.

Keys are qualified type names. Conventions:
- A constructor has method "<init>" (sinks also carry ctor=True).
- Sink args are argument positions; None means every argument; RECV means the
  receiver (`file.delete()`, `url.openStream()`).
- Sink severity is the row's default. Task 7 splits command rows by their
  detail: "exec" (Runtime.exec, high; a String[] without a shell is medium),
  "argv" (argument arrays, medium; high through `sh -c` / `cmd /c`).
- The propagator rows of one (type, method) together say where taint goes.
  A library call with no row is passed through by the walk.
- javax and jakarta, and the Apache HttpClient 4 and 5 packages, are one
  namespace (PACKAGE_ALIASES), so twin types do not make a simple name ambiguous.

Lookup rule: a qualified name matches exactly. A simple (unqualified) name,
such as "Runtime" or "Request.Builder", matches only when exactly one table
type has that simple name; between two types the lookup never guesses.
Sanitizers are the exception: they match only on a qualified type or a qualified
supertype, so a foreign class that shares a name never cleans.

Known limit: existence and metadata reads (Files.exists, notExists, size,
isDirectory, isRegularFile, isReadable, readAttributes, getAttribute,
probeContentType, getLastModifiedTime, readSymbolicLink, isSameFile) are not
sinks.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

ALL = frozenset({"sql", "cmd", "path", "ssrf"})
RECV = -1

PACKAGE_ALIASES: tuple[tuple[str, str], ...] = (
    ("javax.servlet.", "jakarta.servlet."),
    ("javax.ws.rs.", "jakarta.ws.rs."),
    ("javax.persistence.", "jakarta.persistence."),
    ("org.apache.http.client.fluent.", "org.apache.hc.client5.http.fluent."),
    ("com.squareup.okhttp.", "okhttp3."),
    ("org.apache.http.client.methods.", "org.apache.hc.client5.http.classic.methods."),
    ("org.springframework.web.servlet.function.", "org.springframework.web.reactive.function.server."),
)


@dataclass(frozen=True)
class Source:
    type: str
    method: str
    kind: str = "request"


@dataclass(frozen=True)
class Sink:
    """detail narrows how a row is read:
    "exec" / "argv" (command rows, see the module docstring);
    "strings": only arguments typed String or of unknown type are checked,
    others (List<Object[]>, setters) are skipped;
    "paths": arguments typed InputStream or OutputStream (or a subtype the
    tables know) are skipped, unknown-typed arguments are still checked;
    "names" / "files": only arguments typed String or File / File or Path, or of
    unknown type, are checked;
    "urls": only arguments typed URL or URI are checked.
    """

    cls: str
    type: str
    method: str
    args: tuple[int, ...] | None
    rule: str
    severity: str
    ctor: bool = False
    detail: str = ""
    # Rows built from a mapper or repository statement: what the finding says instead of
    # "Type.method", where the text is, and why it needs review.
    title: str = ""
    where: str = ""
    review: str = ""


@dataclass(frozen=True)
class Sanitizer:
    type: str
    method: str
    cleans: frozenset[str]
    on: str = "ret"


@dataclass(frozen=True)
class Propagator:
    type: str
    method: str
    src: str
    dst: str


def _sources(type_q: str, methods: str, kind: str = "request") -> list[Source]:
    return [Source(type_q, m, kind) for m in methods.split()]


def _sql(type_q: str, methods: str) -> list[Sink]:
    return [Sink("sql", type_q, m, (0,), "JAVA-INJ-001", "high") for m in methods.split()]


def _cmd(type_q: str, method: str, args: tuple[int, ...] | None, severity: str, detail: str = "") -> Sink:
    return Sink("cmd", type_q, method, args, "JAVA-INJ-003", severity, method == "<init>", detail)


def _path(type_q: str, methods: str, args: tuple[int, ...] = (0,), detail: str = "") -> list[Sink]:
    return [Sink("path", type_q, m, args, "JAVA-PATH-001", "high", m == "<init>", detail) for m in methods.split()]


def _ctor(type_q: str, detail: str = "") -> list[Sink]:
    return _path(type_q, "<init>", (0,), detail)


def _jooq(type_q: str, methods: str) -> list[Sink]:
    # Only the String forms are templates: field(Name) and fetch(Table) are not.
    return [Sink("sql", type_q, m, (0,), "JAVA-INJ-001", "high", detail="strings") for m in methods.split()]


def _batch(type_q: str) -> list[Sink]:
    # batchUpdate(String... sql): every String argument is SQL.
    return [Sink("sql", type_q, "batchUpdate", None, "JAVA-INJ-001", "high", detail="strings")]


def _ssrf(type_q: str, methods: str, args: tuple[int, ...] = (0,)) -> list[Sink]:
    return [Sink("ssrf", type_q, m, args, "JAVA-SSRF-001", "high", m == "<init>") for m in methods.split()]


def _url_reads(type_q: str, methods: str) -> list[Sink]:
    # Overloaded with streams, files and bytes: only the URL and URI forms open a connection.
    return [Sink("ssrf", type_q, m, (0,), "JAVA-SSRF-001", "high", detail="urls") for m in methods.split()]


def _clean(type_q: str, methods: str, cleans: frozenset[str] = ALL) -> list[Sanitizer]:
    return [Sanitizer(type_q, m, cleans) for m in methods.split()]


def _flow(type_q: str, methods: str, *flows: tuple[str, str]) -> list[Propagator]:
    return [Propagator(type_q, m, src, dst) for m in methods.split() for src, dst in flows]


_ARGS_RET = ("args", "ret")
_RECV_RET = ("recv", "ret")
_ARGS_RECV = ("args", "recv")

# -- sources -------------------------------------------------------------

_SERVLET_REQ = "getParameter getParameterValues getParameterMap getParameterNames getInputStream getReader"

SOURCES: tuple[Source, ...] = tuple(
    _sources("jakarta.servlet.ServletRequest", _SERVLET_REQ)
    + _sources("jakarta.servlet.http.HttpServletRequest", _SERVLET_REQ
               + " getHeader getHeaders getHeaderNames getCookies getQueryString getRequestURI getRequestURL"
                 " getServletPath getPathInfo getPathTranslated getPart getParts getServerName")
    # The address of the current request, its Host header included.
    + _sources("org.springframework.web.servlet.support.ServletUriComponentsBuilder",
               "fromCurrentContextPath fromCurrentServletMapping fromCurrentRequest fromCurrentRequestUri"
               " fromContextPath fromServletMapping fromRequest fromRequestUri")
    + _sources("jakarta.servlet.http.Cookie", "getValue")
    + _sources("jakarta.servlet.http.Part", "getSubmittedFileName getInputStream getHeader")
    + _sources("org.springframework.web.multipart.MultipartFile", "getOriginalFilename getInputStream getBytes")
    + _sources("org.springframework.web.reactive.function.server.ServerRequest",
               "pathVariable pathVariables queryParam queryParams param params bodyToMono bodyToFlux body"
               " formData multipartData headers cookies uri path requestPath")
    + _sources("org.springframework.http.server.reactive.ServerHttpRequest",
               "getQueryParams getHeaders getCookies getBody getURI getPath")
    + _sources("org.springframework.web.server.ServerWebExchange", "getRequest getFormData getMultipartData")
    + _sources("jakarta.ws.rs.core.UriInfo",
               "getPathParameters getQueryParameters getPath getPathSegments getRequestUri getRequestUriBuilder"
               " getAbsolutePath getAbsolutePathBuilder")
    + _sources("jakarta.ws.rs.core.HttpHeaders", "getRequestHeader getRequestHeaders getHeaderString getCookies")
    + _sources("jakarta.ws.rs.container.ContainerRequestContext",
               "getHeaderString getHeaders getCookies getUriInfo getEntityStream")
    # Zip slip: an entry name is attacker-controlled whatever opened the archive.
    + _sources("java.util.zip.ZipEntry", "getName", "archive")
    + _sources("java.util.jar.JarEntry", "getName", "archive")
    + _sources("org.apache.commons.compress.archivers.ArchiveEntry", "getName", "archive")
    + _sources("org.apache.commons.compress.archivers.zip.ZipArchiveEntry", "getName", "archive")
    + _sources("org.apache.commons.compress.archivers.tar.TarArchiveEntry", "getName", "archive")
)

# Source names distinctive enough to count when the receiver type cannot be told (REVIEW).
# "getInputStream" counts only in a file that also calls one of the others.
UNKNOWN_RECEIVER_SOURCES = frozenset(
    "getParameter getParameterValues getParameterMap getHeader getHeaders getQueryString getRequestURI"
    " getRequestURL getPathInfo getCookies getInputStream getReader getPart getParts queryParam queryParams"
    " pathVariable pathVariables getQueryParameters getPathParameters".split())

# -- sinks ---------------------------------------------------------------

_JDBC_TEMPLATE = ("query queryForObject queryForList queryForMap queryForRowSet queryForStream update"
                  " execute")
_HIBERNATE = ("createQuery createNativeQuery createSQLQuery createSelectionQuery createMutationQuery"
              " createNativeMutationQuery")
_FILES_ONE = ("readAllBytes readAllLines readString lines newInputStream newOutputStream newBufferedReader"
              " newBufferedWriter newByteChannel newDirectoryStream list walk walkFileTree find delete"
              " deleteIfExists write writeString createFile createDirectory createDirectories createTempFile"
              " createTempDirectory setPosixFilePermissions setAttribute setOwner setLastModifiedTime")
_FILES_TWO = "createLink createSymbolicLink mismatch"
_FILES_STREAMS = "copy move"  # copy also takes (InputStream, Path) and (Path, OutputStream)
_REST_TEMPLATE = ("getForObject getForEntity postForObject postForEntity postForLocation exchange execute put"
                  " delete patchForObject headForHeaders optionsForAllow")
_APACHE = "org.apache.hc.client5.http.classic.methods."
_APACHE_VERBS = "get post put delete patch head options trace setUri"
_APACHE_ASYNC = "org.apache.hc.client5.http.async.methods."
_FILE_UTILS = "org.apache.commons.io.FileUtils"

SINKS: tuple[Sink, ...] = tuple(
    # SQL
    _sql("java.sql.Statement", "execute executeQuery executeUpdate executeLargeUpdate addBatch")
    + _sql("java.sql.Connection", "prepareStatement prepareCall nativeSQL")
    + _sql("org.springframework.jdbc.core.JdbcTemplate", _JDBC_TEMPLATE)
    + _batch("org.springframework.jdbc.core.JdbcTemplate")
    + _sql("org.springframework.jdbc.core.JdbcOperations", _JDBC_TEMPLATE)
    + _batch("org.springframework.jdbc.core.JdbcOperations")
    + _sql("org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate", _JDBC_TEMPLATE)
    + _batch("org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate")
    + _sql("org.springframework.jdbc.core.namedparam.NamedParameterJdbcOperations", _JDBC_TEMPLATE)
    + _batch("org.springframework.jdbc.core.namedparam.NamedParameterJdbcOperations")
    + _sql("org.springframework.jdbc.core.simple.JdbcClient", "sql")
    + _sql("jakarta.persistence.EntityManager", "createQuery createNativeQuery")
    + _sql("org.hibernate.Session", _HIBERNATE)
    + _sql("org.hibernate.StatelessSession", _HIBERNATE)
    + _sql("org.hibernate.SharedSessionContract", _HIBERNATE)
    + _jooq("org.jooq.impl.DSL", "sql field condition query")
    + _jooq("org.jooq.DSLContext", "fetch fetchOne fetchAny fetchSingle fetchOptional fetchStream fetchLazy"
                                   " fetchValue fetchMany execute resultQuery query")
    # Command
    + [
        _cmd("java.lang.Runtime", "exec", (0,), "high", "exec"),
        _cmd("java.lang.ProcessBuilder", "<init>", None, "medium", "argv"),
        _cmd("java.lang.ProcessBuilder", "command", None, "medium", "argv"),
        _cmd("org.apache.commons.exec.CommandLine", "<init>", (0,), "high"),
        _cmd("org.apache.commons.exec.CommandLine", "parse", (0, 1), "high"),
        _cmd("org.apache.commons.exec.CommandLine", "addArgument", (0,), "medium", "argv"),
        _cmd("org.apache.commons.exec.CommandLine", "addArguments", (0,), "medium", "argv"),
    ]
    # Path: access calls only; building a path is a propagator.
    + _path("java.nio.file.Files", _FILES_ONE)
    + _path("java.nio.file.Files", _FILES_TWO, (0, 1))
    + _path("java.nio.file.Files", _FILES_STREAMS, (0, 1), "paths")
    + _path("java.io.FileInputStream", "<init>")
    + _path("java.io.FileOutputStream", "<init>")
    + _path("java.io.FileReader", "<init>")
    + _path("java.io.FileWriter", "<init>")
    + _path("java.io.RandomAccessFile", "<init>")
    + _path("java.io.File", "delete deleteOnExit mkdir mkdirs createNewFile list listFiles setReadable"
                            " setWritable setExecutable", (RECV,))
    + _path("java.io.File", "renameTo", (RECV, 0))
    + _ctor("java.util.zip.ZipFile")
    + _ctor("java.util.jar.JarFile")
    + _ctor("java.io.PrintWriter", "names")
    + _ctor("java.io.PrintStream", "names")
    + _ctor("java.util.Scanner", "files")
    # commons-io: the path arguments.
    + _path(_FILE_UTILS, "readFileToString readFileToByteArray readLines lineIterator openInputStream"
                         " openOutputStream write writeStringToFile writeByteArrayToFile writeLines delete"
                         " deleteQuietly deleteDirectory cleanDirectory forceDelete forceDeleteOnExit forceMkdir"
                         " listFiles listFilesAndDirs iterateFiles iterateFilesAndDirs streamFiles")
    + _path(_FILE_UTILS, "copyFile copyDirectory copyFileToDirectory copyDirectoryToDirectory copyToDirectory"
                         " moveFile moveDirectory moveFileToDirectory moveDirectoryToDirectory moveToDirectory",
            (0, 1))
    + _path(_FILE_UTILS, "copyURLToFile copyInputStreamToFile copyToFile", (1,))
    + _path("org.springframework.web.multipart.MultipartFile", "transferTo")
    + _path("jakarta.servlet.http.Part", "write")
    + _path("org.springframework.core.io.ResourceLoader", "getResource")
    + _path("org.springframework.core.io.support.ResourcePatternResolver", "getResource getResources")
    + _path("org.springframework.context.ApplicationContext", "getResource getResources")
    + _path("org.springframework.core.io.FileSystemResource", "<init>")
    + _path("org.springframework.core.io.UrlResource", "<init>")
    + _path("jakarta.servlet.ServletContext", "getResource getResourceAsStream getResourcePaths getRealPath")
    # SSRF
    + _ssrf("org.springframework.web.client.RestTemplate", _REST_TEMPLATE)
    + _ssrf("org.springframework.web.client.RestOperations", _REST_TEMPLATE)
    + _ssrf("org.springframework.web.reactive.function.client.WebClient", "create")
    + _ssrf("org.springframework.web.reactive.function.client.WebClient.Builder", "baseUrl")
    + _ssrf("org.springframework.web.reactive.function.client.WebClient.UriSpec", "uri")
    + _ssrf("org.springframework.web.reactive.function.client.WebClient.RequestHeadersUriSpec", "uri")
    + _ssrf("org.springframework.web.reactive.function.client.WebClient.RequestBodyUriSpec", "uri")
    + _ssrf("org.springframework.web.client.RestClient", "create")
    + _ssrf("org.springframework.web.client.RestClient.Builder", "baseUrl")
    + _ssrf("org.springframework.web.client.RestClient.UriSpec", "uri")
    + _ssrf("org.springframework.web.client.RestClient.RequestHeadersUriSpec", "uri")
    + _ssrf("org.springframework.web.client.RestClient.RequestBodyUriSpec", "uri")
    + _ssrf("java.net.URL", "openConnection openStream getContent", (RECV,))
    + _ssrf("java.net.http.HttpRequest", "newBuilder")
    + _ssrf("java.net.http.HttpRequest.Builder", "uri")
    + _ssrf(_APACHE + "HttpGet", "<init>")
    + _ssrf(_APACHE + "HttpPost", "<init>")
    + _ssrf(_APACHE + "HttpPut", "<init>")
    + _ssrf(_APACHE + "HttpDelete", "<init>")
    + _ssrf(_APACHE + "HttpPatch", "<init>")
    + _ssrf(_APACHE + "HttpHead", "<init>")
    + _ssrf(_APACHE + "HttpOptions", "<init>")
    + _ssrf(_APACHE + "RequestBuilder", _APACHE_VERBS)
    + _ssrf("org.apache.hc.core5.http.io.support.ClassicRequestBuilder", _APACHE_VERBS)
    + _ssrf(_APACHE_ASYNC + "SimpleRequestBuilder", "get post put delete patch head options")
    # (method, uri) or (method, host, path): the method is argument 0.
    + _ssrf(_APACHE_ASYNC + "SimpleHttpRequest", "create <init>", (1, 2))
    + _ssrf("org.apache.hc.core5.http.message.BasicClassicHttpRequest", "<init>", (1, 2))
    + _ssrf("okhttp3.Request.Builder", "url")
    + [row for name in ("HttpRequestBase", "HttpUriRequestBase", "HttpGet", "HttpPost", "HttpPut", "HttpDelete",
                        "HttpPatch", "HttpHead", "HttpOptions") for row in _ssrf(_APACHE + name, "setURI setUri")]
    # (host), (URI) or (scheme or host, host or port, ...)
    + [row for type_q in ("org.apache.http.HttpHost", "org.apache.hc.core5.http.HttpHost")
       for row in _ssrf(type_q, "<init>", (0, 1)) + _ssrf(type_q, "create")]
    + _ssrf("jakarta.ws.rs.client.Client", "target")
    + _ssrf("org.jsoup.Jsoup", "connect")
    + _ssrf("org.apache.hc.client5.http.fluent.Request",
            "Get Post Put Delete Patch Head Options get post put delete patch head options")
    + [row for name in ("GetMethod", "PostMethod", "PutMethod", "DeleteMethod", "HeadMethod")
       for row in _ssrf("org.apache.commons.httpclient.methods." + name, "<init>")]
    + _ssrf("cn.hutool.http.HttpUtil", "get post createGet createPost downloadString downloadFile downloadBytes")
    + _ssrf("cn.hutool.http.HttpRequest", "get post put delete patch head options")
    + _url_reads("javax.imageio.ImageIO", "read")
    + _url_reads("org.apache.commons.io.IOUtils", "toByteArray toString")
)

# Types with static calls only: a call on a value of unknown type is never one of these.
STATIC_ONLY = frozenset({"org.jsoup.Jsoup", "org.apache.hc.client5.http.fluent.Request", "cn.hutool.http.HttpUtil",
                         "cn.hutool.http.HttpRequest", "javax.imageio.ImageIO", "org.apache.commons.io.IOUtils"})

# -- sanitizers ----------------------------------------------------------

SANITIZERS: tuple[Sanitizer, ...] = tuple(
    _clean("java.lang.Integer", "parseInt parseUnsignedInt valueOf decode")
    + _clean("java.lang.Long", "parseLong parseUnsignedLong valueOf decode")
    + _clean("java.lang.Short", "parseShort valueOf decode")
    + _clean("java.lang.Byte", "parseByte valueOf decode")
    + _clean("java.lang.Float", "parseFloat valueOf")
    + _clean("java.lang.Double", "parseDouble valueOf")
    + _clean("java.lang.Boolean", "parseBoolean valueOf")
    + _clean("java.util.UUID", "fromString")
    + _clean("org.apache.commons.io.FilenameUtils", "getName", frozenset({"path"}))
    + _clean("java.nio.file.Path", "getFileName", frozenset({"path"}))
    + _clean("java.io.File", "getName", frozenset({"path"}))
)

# -- propagators ---------------------------------------------------------

PROPAGATORS: tuple[Propagator, ...] = tuple(
    _flow("java.lang.StringBuilder", "<init>", _ARGS_RET)
    + _flow("java.lang.StringBuilder", "append insert", _ARGS_RECV, _ARGS_RET, _RECV_RET)
    + _flow("java.lang.StringBuilder", "toString", _RECV_RET)
    + _flow("java.lang.StringBuffer", "<init>", _ARGS_RET)
    + _flow("java.lang.StringBuffer", "append insert", _ARGS_RECV, _ARGS_RET, _RECV_RET)
    + _flow("java.lang.StringBuffer", "toString", _RECV_RET)
    + _flow("java.lang.String", "format valueOf join", _ARGS_RET)
    + _flow("java.lang.String", "formatted concat", _RECV_RET, _ARGS_RET)
    # Path construction.
    + _flow("java.nio.file.Paths", "get", _ARGS_RET)
    + _flow("java.nio.file.Path", "of", _ARGS_RET)
    + _flow("java.nio.file.Path", "resolve resolveSibling", _RECV_RET, _ARGS_RET)
    + _flow("java.nio.file.Path", "normalize toAbsolutePath toFile toUri toString", _RECV_RET)
    + _flow("java.io.File", "<init>", _ARGS_RET)
    + _flow("java.io.File", "toPath", _RECV_RET)
    # URL construction.
    + _flow("org.springframework.web.util.UriComponentsBuilder",
            "path pathSegment queryParam queryParams queryParamIfPresent query replaceQuery replaceQueryParam"
            " replacePath fragment host scheme port userInfo uri uriComponents uriVariables",
            _ARGS_RECV, _ARGS_RET, _RECV_RET)
    + _flow("java.net.URI", "<init> create", _ARGS_RET)
    + _flow("java.net.URL", "<init>", _ARGS_RET)
    + _flow("okhttp3.HttpUrl", "parse get", _ARGS_RET)
)

# -- JDK container reads: what the container holds comes out ---------------

_MAPS = tuple("java.util." + n for n in (
    "Map HashMap LinkedHashMap TreeMap SortedMap Hashtable Properties concurrent.ConcurrentMap"
    " concurrent.ConcurrentHashMap").split()) + ("org.springframework.util.MultiValueMap",
                                                "org.springframework.util.LinkedMultiValueMap")
_LISTS = ("java.util.List", "java.util.ArrayList", "java.util.LinkedList")
_COLLECTIONS = _LISTS + tuple("java.util." + n for n in (
    "Collection Set HashSet LinkedHashSet TreeSet SortedSet Queue Deque ArrayDeque").split())

PROPAGATORS += tuple(
    [row for t in _MAPS for row in _flow(t, "get values entrySet keySet", _RECV_RET)
     + _flow(t, "getOrDefault", _RECV_RET, ("arg1", "ret"))]
    + [row for t in _MAPS[-2:] for row in _flow(t, "getFirst", _RECV_RET)]
    + [row for t in _LISTS for row in _flow(t, "get", _RECV_RET)]
    + [row for t in _COLLECTIONS for row in _flow(t, "stream iterator toArray", _RECV_RET)]
    + _flow("java.util.Iterator", "next", _RECV_RET)
    + _flow("java.util.Optional", "get orElseThrow", _RECV_RET)
    + _flow("java.util.Optional", "orElse orElseGet map", _RECV_RET, _ARGS_RET)
)

# -- calls whose result the walk cannot follow ----------------------------

# Reflection: the walk passes taint through and marks it via_unknown (REVIEW).
UNKNOWN_CALLS: tuple[tuple[str, str], ...] = (
    ("java.lang.reflect.Method", "invoke"),
    ("java.lang.reflect.Constructor", "newInstance"),
    ("java.lang.invoke.MethodHandle", "invoke"),
    ("java.lang.invoke.MethodHandle", "invokeExact"),
    ("java.lang.invoke.MethodHandle", "invokeWithArguments"),
)

# -- lookups -------------------------------------------------------------


def _canon(type_q: str) -> str:
    for old, new in PACKAGE_ALIASES:
        if type_q.startswith(old):
            return new + type_q[len(old):]
    return type_q


def _simple(type_q: str) -> str:
    """The name without its package: "okhttp3.Request.Builder" -> "Request.Builder"."""
    parts = type_q.split(".")
    for i, part in enumerate(parts):
        if part[:1].isupper():
            return ".".join(parts[i:])
    return type_q


def _index(rows: Iterable, key) -> dict[tuple[str, str], list]:
    out: dict[tuple[str, str], list] = {}
    for row in rows:
        type_q, method = key(row)
        out.setdefault((_canon(type_q), method), []).append(row)
    return out


def _row_key(row) -> tuple[str, str]:
    return row.type, row.method


_SOURCE_INDEX = _index(SOURCES, _row_key)
_SINK_INDEX = _index(SINKS, _row_key)
_SANITIZER_INDEX = _index(SANITIZERS, _row_key)
_PROPAGATOR_INDEX = _index(PROPAGATORS, _row_key)
_UNKNOWN_INDEX = _index(UNKNOWN_CALLS, lambda row: row)


def _by_simple_name() -> dict[str, str]:
    names: dict[str, list[str]] = {}
    for index in (_SOURCE_INDEX, _SINK_INDEX, _SANITIZER_INDEX, _PROPAGATOR_INDEX, _UNKNOWN_INDEX):
        for type_q, _method in index:
            types = names.setdefault(_simple(type_q), [])
            if type_q not in types:
                types.append(type_q)
    return {name: types[0] for name, types in names.items() if len(types) == 1}


_UNIQUE_SIMPLE = _by_simple_name()


def _lookup(index: dict, type_q: str | None, method: str, supers: Iterable[str],
            simple_names: bool = True) -> list:
    out: list = []
    for name in (type_q, *supers):
        if not name:
            continue
        key = _canon(name)
        if simple_names and _simple(key) == key:
            key = _UNIQUE_SIMPLE.get(key, key)
        for row in index.get((key, method), ()):
            if row not in out:
                out.append(row)
    return out


def lookup_source(type_q: str | None, method: str, supers: Iterable[str] = ()) -> list[Source]:
    return _lookup(_SOURCE_INDEX, type_q, method, supers)


def lookup_sinks(type_q: str | None, method: str, supers: Iterable[str] = (), ctor: bool = False) -> list[Sink]:
    """Sinks of `type_q.method(...)`, or of `new type_q(...)` when ctor (method is then ignored)."""
    rows = _lookup(_SINK_INDEX, type_q, "<init>" if ctor else method, supers)
    return [row for row in rows if row.ctor == ctor]


def lookup_sanitizer(type_q: str | None, method: str, supers: Iterable[str] = ()) -> list[Sanitizer]:
    """Qualified names only: there is no simple-name fallback."""
    return _lookup(_SANITIZER_INDEX, type_q, method, supers, simple_names=False)


def lookup_propagators(type_q: str | None, method: str, supers: Iterable[str] = ()) -> list[Propagator]:
    """A constructor is looked up with method "<init>"."""
    return _lookup(_PROPAGATOR_INDEX, type_q, method, supers)


def is_unknown_call(type_q: str | None, method: str, supers: Iterable[str] = ()) -> bool:
    return bool(_lookup(_UNKNOWN_INDEX, type_q, method, supers))
