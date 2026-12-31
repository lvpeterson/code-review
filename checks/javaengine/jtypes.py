"""Expression typer for the Java taint engine.

`TypeEnv.type_of` gives a qualified name when the source proves it (import, in-repo type,
java.lang, a known type behind a wildcard import), the simple name when it does not, and None
when the type is unknown. Arrays keep their `[]` suffix (varargs too), generics are dropped.

Name precedence is Java's: member and file types, single-type imports and in-repo types of the
package come before java.lang, so a project class called `Integer` is never java.lang.Integer."""
from __future__ import annotations

import re

from checks.javaengine import taint_tables
from checks.javaengine.ir import FileIR, Method, TypeDecl

_J = "jakarta.servlet."
_JH = "jakarta.servlet.http."
_WS = "jakarta.ws.rs."
_SQL = "java.sql."
_JDBC = "org.springframework.jdbc.core."
_NAMED = _JDBC + "namedparam."
_WEB = "org.springframework.web."
_REACT = _WEB + "reactive.function."
_WC = _REACT + "client.WebClient"
_RC = _WEB + "client.RestClient"
_APACHE = "org.apache.hc.client5.http.classic.methods."
_ASYNC = "org.apache.hc.client5.http.async.methods."
_CLASSIC = "org.apache.hc.core5.http.io.support.ClassicRequestBuilder"
_EXEC = "org.apache.commons.exec.CommandLine"
_COMPRESS = "org.apache.commons.compress.archivers."
_STR = "java.lang.String"
_PATH = "java.nio.file.Path"
_URI = "java.net.URI"
_IN = "java.io.InputStream"

LIB_RETURNS: dict[tuple[str, str], str] = {}
# Added for the newer taint rules: the older ones are not typed with these.
_NEW_RETURNS: set[tuple[str, str]] = set()


def _returns(type_q: str, result: str, methods: str) -> None:
    for method in methods.split():
        LIB_RETURNS[(type_q, method)] = result


# servlet, multipart, WebFlux, JAX-RS
_returns(_J + "ServletRequest", _STR, "getParameter getRemoteAddr getServerName getContentType")
_returns(_J + "ServletRequest", _STR + "[]", "getParameterValues")
_returns(_J + "ServletRequest", _J + "ServletInputStream", "getInputStream")
_returns(_J + "ServletRequest", "java.io.BufferedReader", "getReader")
_returns(_J + "ServletRequest", _J + "ServletContext", "getServletContext")
_returns(_J + "ServletRequest", "java.util.Collection", "getParts")
_returns(_J + "ServletRequest", _JH + "Part", "getPart")
_returns(_JH + "HttpServletRequest", _STR,
         "getHeader getQueryString getRequestURI getServletPath getPathInfo getPathTranslated getContextPath")
_returns(_JH + "HttpServletRequest", "java.lang.StringBuffer", "getRequestURL")
_returns(_JH + "HttpServletRequest", _JH + "Cookie[]", "getCookies")
_returns(_JH + "HttpServletRequest", _JH + "HttpSession", "getSession")
_returns(_JH + "HttpServletRequest", "java.util.Collection", "getParts")
_returns(_JH + "HttpServletRequest", _JH + "Part", "getPart")
_returns(_JH + "HttpSession", _J + "ServletContext", "getServletContext")
_returns(_J + "ServletConfig", _J + "ServletContext", "getServletContext")
_returns(_JH + "HttpServlet", _J + "ServletContext", "getServletContext")
_returns(_JH + "Cookie", _STR, "getValue getName")
_returns(_JH + "Part", _IN, "getInputStream")
_returns(_JH + "Part", _STR, "getSubmittedFileName getHeader getName")
_MULTIPART = _WEB + "multipart.MultipartFile"
_returns(_MULTIPART, _IN, "getInputStream")
_returns(_MULTIPART, _STR, "getOriginalFilename getName getContentType")
_returns(_MULTIPART, "byte[]", "getBytes")
_returns(_MULTIPART, "org.springframework.core.io.Resource", "getResource")
_returns(_WEB + "multipart.MultipartHttpServletRequest", _MULTIPART, "getFile")
_returns(_WEB + "server.ServerWebExchange", "org.springframework.http.server.reactive.ServerHttpRequest",
         "getRequest")
_returns(_REACT + "server.ServerRequest", _WEB + "server.ServerWebExchange", "exchange")
_returns(_REACT + "server.ServerRequest", _URI, "uri")
_returns(_REACT + "server.ServerRequest", _STR, "pathVariable path")
_returns("org.springframework.http.server.reactive.ServerHttpRequest", _URI, "getURI")
_returns(_WS + "core.UriInfo", _URI, "getRequestUri getAbsolutePath")
_returns(_WS + "core.UriInfo", _WS + "core.UriBuilder", "getRequestUriBuilder getAbsolutePathBuilder")
_returns(_WS + "core.HttpHeaders", _STR, "getHeaderString")
_returns(_WS + "container.ContainerRequestContext", _STR, "getHeaderString")
_returns(_WS + "container.ContainerRequestContext", _WS + "core.UriInfo", "getUriInfo")
_returns(_WS + "container.ContainerRequestContext", _IN, "getEntityStream")

_returns(_WEB + "context.request.ServletRequestAttributes", _JH + "HttpServletRequest", "getRequest")
_returns("org.springframework.boot.web.client.RestTemplateBuilder", _WEB + "client.RestTemplate", "build")

# archives
_returns("java.util.zip.ZipInputStream", "java.util.zip.ZipEntry", "getNextEntry")
_returns("java.util.zip.ZipFile", "java.util.zip.ZipEntry", "getEntry")
_returns("java.util.jar.JarInputStream", "java.util.jar.JarEntry", "getNextJarEntry")
_returns("java.util.jar.JarInputStream", "java.util.zip.ZipEntry", "getNextEntry")
_returns("java.util.jar.JarFile", "java.util.jar.JarEntry", "getJarEntry")
_returns(_COMPRESS + "ArchiveInputStream", _COMPRESS + "ArchiveEntry", "getNextEntry")
_returns(_COMPRESS + "zip.ZipArchiveInputStream", _COMPRESS + "zip.ZipArchiveEntry", "getNextZipEntry")
_returns(_COMPRESS + "zip.ZipFile", _COMPRESS + "zip.ZipArchiveEntry", "getEntry")
_returns(_COMPRESS + "tar.TarArchiveInputStream", _COMPRESS + "tar.TarArchiveEntry",
         "getNextTarEntry getNextEntry")
for _type in ("java.util.zip.ZipEntry", _COMPRESS + "ArchiveEntry"):
    _returns(_type, _STR, "getName")

# SQL, JPA, Hibernate, jOOQ
_returns("javax.sql.DataSource", _SQL + "Connection", "getConnection")
_returns(_SQL + "DriverManager", _SQL + "Connection", "getConnection")
_returns(_SQL + "Connection", _SQL + "Statement", "createStatement")
_returns(_SQL + "Connection", _SQL + "PreparedStatement", "prepareStatement")
_returns(_SQL + "Connection", _SQL + "CallableStatement", "prepareCall")
_returns(_SQL + "Statement", _SQL + "Connection", "getConnection")
_returns(_JDBC + "JdbcTemplate", "javax.sql.DataSource", "getDataSource")
_returns(_NAMED + "NamedParameterJdbcTemplate", _JDBC + "JdbcOperations", "getJdbcOperations")
_returns(_NAMED + "NamedParameterJdbcTemplate", _JDBC + "JdbcTemplate", "getJdbcTemplate")
_returns(_NAMED + "NamedParameterJdbcOperations", _JDBC + "JdbcOperations", "getJdbcOperations")
_returns(_JDBC + "support.JdbcDaoSupport", _JDBC + "JdbcTemplate", "getJdbcTemplate")
_returns(_JDBC + "support.JdbcDaoSupport", _SQL + "Connection", "getConnection")
_returns(_JDBC + "simple.JdbcClient", _JDBC + "simple.JdbcClient", "create")
_returns("jakarta.persistence.EntityManagerFactory", "jakarta.persistence.EntityManager", "createEntityManager")
_returns("org.hibernate.SessionFactory", "org.hibernate.Session", "openSession getCurrentSession")
_returns("org.hibernate.SessionFactory", "org.hibernate.StatelessSession", "openStatelessSession")
_returns("org.jooq.impl.DSL", "org.jooq.DSLContext", "using")

# processes
# script engines and XPath, made through a factory
for _type, _result, _names in (
        ("javax.script.ScriptEngineManager", "javax.script.ScriptEngine",
         "getEngineByName getEngineByExtension getEngineByMimeType"),
        ("javax.xml.xpath.XPathFactory", "javax.xml.xpath.XPathFactory", "newInstance"),
        ("javax.xml.xpath.XPathFactory", "javax.xml.xpath.XPath", "newXPath")):
    _returns(_type, _result, _names)
    _NEW_RETURNS.update((_type, _name) for _name in _names.split())
_returns("java.lang.Runtime", "java.lang.Runtime", "getRuntime")
_returns("java.lang.Runtime", "java.lang.Process", "exec")
_returns("java.lang.ProcessBuilder", "java.lang.ProcessBuilder",
         "command directory inheritIO redirectErrorStream redirectError redirectInput redirectOutput")
_returns("java.lang.ProcessBuilder", "java.lang.Process", "start")
_returns(_EXEC, _EXEC, "parse addArgument addArguments")

# strings, numbers
for _type in ("java.lang.StringBuilder", "java.lang.StringBuffer"):
    _returns(_type, _type, "append insert reverse replace delete deleteCharAt")
    _returns(_type, _STR, "toString substring")
_returns(_STR, _STR, "trim strip stripLeading stripTrailing substring toLowerCase toUpperCase replace replaceAll"
                     " replaceFirst concat formatted format valueOf join intern repeat")
_returns(_STR, _STR + "[]", "split")
_returns(_STR, "byte[]", "getBytes")
for _type, _primitive, _parse in (
        ("Integer", "int", "parseInt parseUnsignedInt"), ("Long", "long", "parseLong parseUnsignedLong"),
        ("Short", "short", "parseShort"), ("Byte", "byte", "parseByte"), ("Float", "float", "parseFloat"),
        ("Double", "double", "parseDouble"), ("Boolean", "boolean", "parseBoolean")):
    _returns("java.lang." + _type, _primitive, _parse)
    _returns("java.lang." + _type, "java.lang." + _type, "valueOf" + ("" if _type in ("Boolean", "Float", "Double")
                                                                     else " decode"))
_returns("java.util.UUID", "java.util.UUID", "fromString randomUUID")
_returns("org.apache.commons.io.FilenameUtils", _STR, "getName")

# files and paths
_returns("java.nio.file.Paths", _PATH, "get")
_returns(_PATH, _PATH, "of resolve resolveSibling normalize toAbsolutePath getParent getFileName relativize"
                       " toRealPath getRoot")
_returns(_PATH, "java.io.File", "toFile")
_returns(_PATH, _URI, "toUri")
_returns(_PATH, _STR, "toString")
_returns("java.nio.file.FileSystems", "java.nio.file.FileSystem", "getDefault newFileSystem")
_returns("java.nio.file.FileSystem", _PATH, "getPath")
_returns("java.nio.file.Files", _PATH, "createFile createDirectory createDirectories createTempFile"
                                       " createTempDirectory write writeString")
_returns("java.nio.file.Files", _IN, "newInputStream")
_returns("java.nio.file.Files", "java.io.OutputStream", "newOutputStream")
_returns("java.nio.file.Files", "java.io.BufferedReader", "newBufferedReader")
_returns("java.nio.file.Files", "java.io.BufferedWriter", "newBufferedWriter")
_returns("java.nio.file.Files", _STR, "readString")
_returns("java.io.File", _PATH, "toPath")
_returns("java.io.File", "java.io.File[]", "listFiles")
_returns("java.io.File", "java.io.File", "getParentFile getAbsoluteFile getCanonicalFile")
_returns("java.io.File", _URI, "toURI")
_returns("java.io.File", _STR, "getName getPath getAbsolutePath getCanonicalPath getParent")
_returns("org.springframework.core.io.ResourceLoader", "org.springframework.core.io.Resource", "getResource")
_returns(_J + "ServletContext", _IN, "getResourceAsStream")
_returns(_J + "ServletContext", "java.net.URL", "getResource")
_returns(_J + "ServletContext", _STR, "getRealPath")
_returns("org.springframework.core.io.Resource", _IN, "getInputStream")
_returns("org.springframework.core.io.Resource", "java.io.File", "getFile")

# URLs and HTTP clients
_returns(_URI, _URI, "create resolve normalize")
_returns(_URI, "java.net.URL", "toURL")
_returns("java.net.URLConnection", _IN, "getInputStream")
_returns("java.net.URL", _URI, "toURI")
_returns("java.net.URL", "java.net.URLConnection", "openConnection")
_returns("java.net.URL", _IN, "openStream")
_returns("java.net.http.HttpClient", "java.net.http.HttpClient", "newHttpClient")
_returns("java.net.http.HttpClient", "java.net.http.HttpClient.Builder", "newBuilder")
_returns("java.net.http.HttpClient.Builder", "java.net.http.HttpClient.Builder",
         "connectTimeout followRedirects version proxy sslContext authenticator executor")
_returns("java.net.http.HttpClient.Builder", "java.net.http.HttpClient", "build")
_HRB = "java.net.http.HttpRequest.Builder"
_returns("java.net.http.HttpRequest", _HRB, "newBuilder")
_returns(_HRB, _HRB, "uri header headers setHeader timeout version expectContinue GET POST PUT DELETE method")
_returns(_HRB, "java.net.http.HttpRequest", "build")
_OK = "okhttp3.Request.Builder"
_returns(_OK, _OK, "url header addHeader removeHeader headers get post put delete patch head method tag"
                   " cacheControl")
_returns(_OK, "okhttp3.Request", "build")
_returns("okhttp3.Request", _OK, "newBuilder")

_returns(_WC, _WC, "create")
_returns(_WC, _WC + ".Builder", "builder mutate")
_returns(_WC + ".Builder", _WC + ".Builder",
         "baseUrl defaultHeader defaultHeaders defaultCookie defaultUriVariables uriBuilderFactory filter"
         " clientConnector codecs exchangeStrategies clone")
_returns(_WC + ".Builder", _WC, "build")
_returns(_RC, _RC, "create")
_returns(_RC, _RC + ".Builder", "builder mutate")
_returns(_RC + ".Builder", _RC + ".Builder",
         "baseUrl defaultHeader defaultHeaders defaultCookie defaultUriVariables uriBuilderFactory"
         " requestInterceptor requestFactory messageConverters clone")
_returns(_RC + ".Builder", _RC, "build")
for _client in (_WC, _RC):
    _returns(_client, _client + ".RequestHeadersUriSpec", "get head delete options")
    _returns(_client, _client + ".RequestBodyUriSpec", "post put patch method")
    _returns(_client + ".UriSpec", _client + ".RequestHeadersSpec", "uri")
    _returns(_client + ".RequestHeadersUriSpec", _client + ".RequestHeadersSpec", "uri")
    _returns(_client + ".RequestBodyUriSpec", _client + ".RequestBodySpec", "uri")

for _type in (_APACHE + "RequestBuilder", _CLASSIC, _ASYNC + "SimpleRequestBuilder"):
    _returns(_type, _type, "get post put delete patch head options trace create setUri setHeader addHeader"
                           " setEntity setBody addParameter setConfig setPath setHttpHost")
_returns(_APACHE + "RequestBuilder", _APACHE + "HttpUriRequest", "build")
_returns(_CLASSIC, "org.apache.hc.core5.http.ClassicHttpRequest", "build")
_returns(_ASYNC + "SimpleRequestBuilder", _ASYNC + "SimpleHttpRequest", "build")
_returns(_ASYNC + "SimpleHttpRequest", _ASYNC + "SimpleHttpRequest", "create")

_UCB = _WEB + "util.UriComponentsBuilder"
_UC = _WEB + "util.UriComponents"
_returns(_UCB, _UCB, "fromHttpUrl fromUriString fromUri fromPath newInstance path pathSegment queryParam"
                     " queryParams queryParamIfPresent query replaceQuery replaceQueryParam replacePath fragment"
                     " host scheme port userInfo uri uriComponents uriVariables encode cloneBuilder")
_returns(_UCB, _UC, "build buildAndExpand")
_returns(_UCB, _STR, "toUriString")
_returns(_UC, _UC, "expand encode normalize")
_returns(_UC, _URI, "toUri")
_returns(_UC, _STR, "toUriString toString")

_returns("okhttp3.HttpUrl", "okhttp3.HttpUrl", "parse get")
_returns("okhttp3.HttpUrl", "okhttp3.HttpUrl.Builder", "newBuilder")
_returns("okhttp3.HttpUrl.Builder", "okhttp3.HttpUrl.Builder",
         "addQueryParameter addEncodedQueryParameter addPathSegment addPathSegments addEncodedPathSegment"
         " addEncodedPathSegments scheme host port")
_returns("okhttp3.HttpUrl.Builder", "okhttp3.HttpUrl", "build")

_returns(_WS + "client.ClientBuilder", _WS + "client.Client", "newClient build")
_returns(_WS + "client.ClientBuilder", _WS + "client.ClientBuilder", "newBuilder register property")
_returns(_WS + "client.Client", _WS + "client.WebTarget", "target")

# reflection
_returns("java.lang.Class", "java.lang.Class", "forName")
_returns("java.lang.Class", "java.lang.reflect.Method", "getMethod getDeclaredMethod")
_returns("java.lang.Class", "java.lang.reflect.Constructor", "getConstructor getDeclaredConstructor")
_returns("java.lang.invoke.MethodHandles", "java.lang.invoke.MethodHandles.Lookup", "lookup")
_returns("java.lang.invoke.MethodHandles.Lookup", "java.lang.invoke.MethodHandle",
         "findVirtual findStatic findConstructor findSpecial unreflect")
_returns("java.lang.invoke.MethodHandle", "java.lang.invoke.MethodHandle", "bindTo asType")

_CONTEXT = "org.springframework.context."
_RESOURCES = "org.springframework.core.io.support.ResourcePatternResolver"

LIB_SUPERS: dict[str, list[str]] = {
    _SQL + "PreparedStatement": [_SQL + "Statement"],
    _SQL + "CallableStatement": [_SQL + "PreparedStatement"],
    _JH + "HttpServletRequest": [_J + "ServletRequest"],
    _JH + "HttpServlet": [_J + "GenericServlet"],
    _J + "GenericServlet": [_J + "ServletConfig"],
    _JH + "HttpServletRequestWrapper": [_JH + "HttpServletRequest"],
    _WEB + "multipart.MultipartHttpServletRequest": [_JH + "HttpServletRequest"],
    _NAMED + "NamedParameterJdbcTemplate": [],
    _JDBC + "JdbcTemplate": [_JDBC + "JdbcOperations"],
    _WEB + "client.RestTemplate": [_WEB + "client.RestOperations"],
    "org.hibernate.Session": ["org.hibernate.SharedSessionContract", "jakarta.persistence.EntityManager"],
    "org.hibernate.StatelessSession": ["org.hibernate.SharedSessionContract"],
    _CONTEXT + "ApplicationContext": [_RESOURCES],
    _CONTEXT + "ConfigurableApplicationContext": [_CONTEXT + "ApplicationContext"],
    _WEB + "context.WebApplicationContext": [_CONTEXT + "ApplicationContext"],
    _RESOURCES: ["org.springframework.core.io.ResourceLoader"],
    "org.springframework.core.io.DefaultResourceLoader": ["org.springframework.core.io.ResourceLoader"],
    "java.util.jar.JarEntry": ["java.util.zip.ZipEntry"],
    "java.util.jar.JarFile": ["java.util.zip.ZipFile"],
    _COMPRESS + "zip.ZipArchiveEntry": ["java.util.zip.ZipEntry", _COMPRESS + "ArchiveEntry"],
    _COMPRESS + "tar.TarArchiveEntry": [_COMPRESS + "ArchiveEntry"],
    _COMPRESS + "zip.ZipArchiveInputStream": [_COMPRESS + "ArchiveInputStream"],
    "java.net.HttpURLConnection": ["java.net.URLConnection"],
    "javax.net.ssl.HttpsURLConnection": ["java.net.HttpURLConnection"],
    _J + "ServletInputStream": [_IN],
    _J + "ServletOutputStream": ["java.io.OutputStream"],
}
for _client in (_WC, _RC):
    LIB_SUPERS[_client + ".RequestHeadersUriSpec"] = [_client + ".UriSpec", _client + ".RequestHeadersSpec"]
    LIB_SUPERS[_client + ".RequestBodyUriSpec"] = [_client + ".RequestHeadersUriSpec", _client + ".RequestBodySpec"]
    LIB_SUPERS[_client + ".RequestBodySpec"] = [_client + ".RequestHeadersSpec"]
for _name in ("FileInputStream", "ByteArrayInputStream", "FilterInputStream", "ObjectInputStream",
              "SequenceInputStream"):
    LIB_SUPERS["java.io." + _name] = [_IN]
for _name in ("BufferedInputStream", "DataInputStream", "PushbackInputStream"):
    LIB_SUPERS["java.io." + _name] = ["java.io.FilterInputStream"]
for _name in ("FileOutputStream", "ByteArrayOutputStream", "FilterOutputStream", "ObjectOutputStream"):
    LIB_SUPERS["java.io." + _name] = ["java.io.OutputStream"]
for _name in ("BufferedOutputStream", "DataOutputStream", "PrintStream"):
    LIB_SUPERS["java.io." + _name] = ["java.io.FilterOutputStream"]
for _name in ("java.util.zip.ZipInputStream", "java.util.zip.GZIPInputStream"):
    LIB_SUPERS[_name] = ["java.io.FilterInputStream"]
LIB_SUPERS["java.util.jar.JarInputStream"] = ["java.util.zip.ZipInputStream"]
for _name in ("java.util.zip.ZipOutputStream", "java.util.zip.GZIPOutputStream"):
    LIB_SUPERS[_name] = ["java.io.FilterOutputStream"]

# Calls that hand on the same entries: `entries().asIterator()`, `stream().filter(...)`.
_SAME_ENTRIES = frozenset("asIterator iterator stream filter sorted peek distinct limit skip findFirst findAny"
                          " toList".split())
_ONE_ENTRY = frozenset("nextElement next get orElseThrow".split())

# Types whose single generic argument is the type of an element.
_ITERABLES = ("java.lang.Iterable", "java.util.Collection", "java.util.List", "java.util.Set")

_JAVA_LANG = frozenset(
    "AutoCloseable Boolean Byte CharSequence Character Class ClassLoader Cloneable Comparable Double Enum Error"
    " Exception Float IllegalArgumentException IllegalStateException Integer Iterable Long Math"
    " NullPointerException Number Object Process ProcessBuilder Record Runnable Runtime RuntimeException"
    " SecurityException Short String StringBuffer StringBuilder System Thread ThreadLocal Throwable Void".split())


def _known_types(wide: bool) -> frozenset[str]:
    """Qualified types a wildcard import may be resolved to. Not `wide`: without the names only the
    newer taint rules added, which is what the four older ones are typed with."""
    old = taint_tables.OLD_CLASSES
    out = [row.type for rows in (taint_tables.SOURCES, taint_tables.PROPAGATORS) for row in rows]
    out += [row.type for row in taint_tables.SINKS if wide or row.cls in old]
    out += [row.type for row in taint_tables.SANITIZERS if wide or row.cleans & old]
    out += [type_q for type_q, _ in taint_tables.UNKNOWN_CALLS]
    returns = [(k, r) for k, r in LIB_RETURNS.items() if wide or k not in _NEW_RETURNS]
    out += [k[0] for k, _ in returns] + [r.replace("[]", "") for _, r in returns]
    for name, supers in LIB_SUPERS.items():
        out += [name, *supers]
    out += _ITERABLES
    return frozenset(t for t in out if "." in t)


_KNOWN = _known_types(True)
_KNOWN_OLD = _known_types(False)
# `<T> T name(.., Class<T>)`: the result is the class literal passed last.
_CLASS_ARGUMENT = {
    "unwrap": ("jakarta.persistence.EntityManager", "java.sql.Wrapper", "java.sql.Connection",
               "javax.sql.DataSource"),
    "getBean": ("org.springframework.beans.factory.BeanFactory", "org.springframework.context.ApplicationContext"),
}
_PRIMITIVES = frozenset("boolean byte char short int long float double void".split())
_LITERALS = {"str": _STR, "int": "int", "float": "double", "bool": "boolean", "char": "char"}
_BOOLEAN_OPS = frozenset(("==", "!=", "<", ">", "<=", ">=", "&&", "||"))
_TYPE_ANNOTATION = re.compile(r"@[\w.]+(\s*\([^)]*\))?\s*")


def _simple(type_q: str) -> str:
    return taint_tables._simple(type_q)


# Receivers whose qualified name could not be proven still name their return type, simply.
def _simple_returns(wide: bool) -> dict[tuple[str, str], str | None]:
    out: dict[tuple[str, str], str | None] = {}
    for (type_q, method), result in LIB_RETURNS.items():
        if not wide and (type_q, method) in _NEW_RETURNS:
            continue
        key, value = (_simple(type_q), method), _simple(result)
        out[key] = value if out.get(key, value) == value else None
    return out


_SIMPLE_RETURNS = _simple_returns(True)
_SIMPLE_RETURNS_OLD = _simple_returns(False)


class TypeEnv:
    """Types of expressions inside one method. `push`/`pop` open and close a block scope and
    `declare` adds a local to the innermost one, in statement order."""

    def __init__(self, index, f: FileIR, t: TypeDecl, m: Method, wide: bool = True) -> None:
        self.wide = wide
        self.known = _KNOWN if wide else _KNOWN_OLD
        self.index = index
        self.f = f
        self.t = t
        self.m = m
        self._type_vars = (*t.type_vars, *m.type_vars)
        self._scopes: list[dict[str, str | None]] = [{}]
        self._entries: list[dict[str, str | None]] = [{}]    # variable -> the archive entry type it holds
        for p in m.params:
            text = p.type + "[]" if p.varargs and p.type and not p.type.endswith(("]", "...")) else p.type
            self.declare(p.name, text)

    # -- declarations --------------------------------------------------

    def push(self) -> None:
        self._scopes.append({})
        self._entries.append({})

    def pop(self) -> None:
        if len(self._scopes) > 1:
            self._scopes.pop()
            self._entries.pop()

    def declare(self, name: str, type_text: str, init: dict | None = None) -> None:
        """`var` takes the type of `init`; an empty type (untyped lambda parameter) is unknown."""
        if type_text == "var":
            ty = self.type_of(init)
        else:
            ty = self._own(type_text)
        self._entries[-1][name] = self.entries_of(init)
        self._scopes[-1][name] = ty

    def entries_of(self, e: dict | None) -> str | None:
        """The entry type behind an enumeration, stream or list of zip, jar or compress entries."""
        while isinstance(e, dict):
            k = e.get("k")
            if k == "cast":
                e = e.get("e")
            elif k == "name":
                name = e.get("id") or ""
                return next((scope[name] for scope in reversed(self._entries) if name in scope), None)
            elif k != "call" or e.get("obj") is None:
                return None
            else:
                name, obj = e.get("name"), e["obj"]
                if name in ("entries", "stream", "getEntries", "getEntriesInPhysicalOrder"):
                    found = self._archive_entry(self.type_of(obj))
                    if found:
                        return found
                if (name == "list" and len(e.get("args") or []) == 1
                        and "Collections" in (obj.get("id"), obj.get("name"))):
                    e = e["args"][0]
                elif name in _SAME_ENTRIES or name in _ONE_ENTRY:
                    e = obj
                else:
                    return None
        return None

    def _archive_entry(self, type_q: str | None) -> str | None:
        if not type_q:
            return None
        for name in (type_q, *self.supers(type_q)):
            if name in ("java.util.jar.JarFile", "JarFile"):
                return "java.util.jar.JarEntry"
            if name == _COMPRESS + "zip.ZipFile":
                return _COMPRESS + "zip.ZipArchiveEntry"
            if name in ("java.util.zip.ZipFile", "ZipFile"):
                return "java.util.zip.ZipEntry"
        return None

    def element_type(self, type_q: str | None) -> str | None:
        """The type of one element: `T[]` gives `T`; `List<T>` and other known iterables, written
        with their argument, give `T`. Anything else is unknown."""
        text = (type_q or "").strip()
        if text.endswith("[]"):
            return text[:-2]
        head, _, rest = text.partition("<")
        if not rest.endswith(">") or self._own(head) not in _ITERABLES:
            return None
        argument, depth = rest[:-1].strip(), 0
        for ch in argument:
            depth += (ch == "<") - (ch == ">")
            if ch == "," and depth == 0:
                return None
        argument = _TYPE_ANNOTATION.sub("", argument)
        if argument.startswith("?"):
            bound = argument[1:].split(None, 1)
            if len(bound) != 2 or bound[0] != "extends":
                return None
            argument = bound[1]
        return self._own(argument)

    # -- type names ----------------------------------------------------

    def _own(self, text: str | None) -> str | None:
        """The type written as `text` in the method being typed."""
        return self._qualify(text, self.f, self.t, self._type_vars)

    def _qualify(self, text: str | None, f: FileIR, cls: TypeDecl | None,
                 type_vars: tuple[str, ...] | None = None) -> str | None:
        """The type written as `text` in file `f`, inside class `cls`. A type variable (of
        `type_vars`, by default those of `cls`) is unknown."""
        if not text:
            return None
        text = _TYPE_ANNOTATION.sub("", text)
        out, depth = [], 0
        for ch in text:
            if ch == "<":
                depth += 1
            elif ch == ">":
                depth = max(0, depth - 1)
            elif depth == 0:
                out.append(ch)
        base = "".join(out)
        dims = base.count("[]") + base.count("...")
        base = "".join(base.replace("[]", "").replace("...", "").split())
        if not base or base == "var" or "&" in base or "|" in base:
            return None
        if type_vars is None:
            type_vars = cls.type_vars if cls is not None else ()
        if base.partition(".")[0] in type_vars:
            return None
        name = base if base in _PRIMITIVES else self._qualify_name(base, f, cls)
        return name + "[]" * dims

    def _qualify_name(self, base: str, f: FileIR, cls: TypeDecl | None) -> str:
        head, _, rest = base.partition(".")
        if rest:
            decl = self.index.resolve_type(base, f)
            if decl is not None:
                return decl.qualified
            if not head[:1].isupper():
                return base  # written in full
            outer = self._qualify_name(head, f, cls)
            return f"{outer}.{rest}" if "." in outer else base
        member = self._member_type(base, cls)
        if member is not None:
            return member.qualified
        decl = self.index.resolve_type(base, f)
        if decl is not None:
            return decl.qualified
        for imp in f.imports:
            if not imp.endswith(".*") and imp.rsplit(".", 1)[-1] == base:
                return imp
        if base in _JAVA_LANG:
            return "java.lang." + base
        found = []
        for imp in f.imports:
            if imp.endswith(".*"):
                candidate = imp[:-1] + base
                if taint_tables._canon(candidate) in self.known and candidate not in found:
                    found.append(candidate)
        return found[0] if len(found) == 1 else base

    def _member_type(self, name: str, cls: TypeDecl | None) -> TypeDecl | None:
        """A member type of `cls`, of an enclosing class or of their in-repo supertypes."""
        if cls is None:
            return None
        for scope in self.index._enclosing(cls):
            for owner in [scope, *self.index.supertypes(scope)]:
                for inner in owner.inner:
                    if inner.name == name:
                        return inner
        return None

    # -- supertypes ----------------------------------------------------

    def supers(self, type_q: str) -> list[str]:
        """In-repo supertypes (with the library types they name) plus `LIB_SUPERS`."""
        if not type_q or type_q.endswith("]"):
            return []
        out: list[str] = []
        seen = {type_q}

        def add(name: str) -> None:
            if name not in seen:
                seen.add(name)
                out.append(name)

        decl = self.index._qualified.get(type_q)
        if decl is not None:
            for cur in [decl, *self.index.supertypes(decl)]:
                add(cur.qualified)
                cf = self.index.file_of(cur)
                for written in [*cur.extends, *cur.implements]:
                    if self.index.resolve_type(written, cf) is None:
                        name = self._qualify(written, cf, cur)
                        if name:
                            add(name)
        i = -1
        while i < len(out):  # `out` grows while it is walked: transitive
            current = type_q if i < 0 else out[i]
            for name in LIB_SUPERS.get(taint_tables._canon(current), ()):
                add(name)
            i += 1
        return out

    # -- expressions ---------------------------------------------------

    def type_of(self, expr: dict) -> str | None:
        """Post-order over an explicit stack, so long call chains and concatenations are safe."""
        if not isinstance(expr, dict):
            return None
        done: dict[int, str | None] = {}
        stack = [(expr, False)]
        while stack:
            e, ready = stack.pop()
            if ready:
                done[id(e)] = self._type(e, done)
                continue
            stack.append((e, True))
            for child in self._children(e):
                if isinstance(child, dict):
                    stack.append((child, False))
        return done[id(expr)]

    @staticmethod
    def _children(e: dict) -> tuple:
        k = e.get("k")
        if k in ("call", "field", "index"):
            return (e.get("obj"),)
        if k == "bin" and e.get("op") == "+":
            return (e.get("l"), e.get("r"))
        if k == "cond":
            return (e.get("a"), e.get("b"))
        if k == "assign":
            return (e.get("target"),)
        if k == "unary":
            return (e.get("e"),)
        return ()

    def _type(self, e: dict, done: dict[int, str | None]) -> str | None:
        def of(key: str) -> str | None:
            return done.get(id(e.get(key)))

        k = e.get("k")
        if k == "lit":
            if e.get("t") == "int" and str(e.get("text", "")).endswith(("l", "L")):
                return "long"
            return _LITERALS.get(e.get("t"))
        if k == "name":
            return self._name(e.get("id") or "")
        if k == "call":
            return self._call(e, of("obj"))
        if k == "field":
            return self._field(e, of("obj"))
        if k == "new":
            return e.get("anon") or self._own(e.get("type"))
        if k == "newarray":
            element = self._own(e.get("type"))
            return element + "[]" * max(1, len(e.get("dims") or [])) if element else None
        if k == "index":
            obj = of("obj")
            return obj[:-2] if obj and obj.endswith("[]") else None
        if k == "cast":
            return self._own(e.get("type"))
        if k == "bin":
            if e.get("op") in _BOOLEAN_OPS:
                return "boolean"
            return _STR if e.get("op") == "+" and _STR in (of("l"), of("r")) else None
        if k == "cond":
            a, b = of("a"), of("b")
            for this, other in (("a", b), ("b", a)):
                branch = e.get(this)
                if isinstance(branch, dict) and branch.get("k") == "lit" and branch.get("t") == "null":
                    return other
            return a if a == b else None
        if k == "assign":
            return of("target")
        if k == "unary":
            return "boolean" if e.get("op") == "!" else of("e")
        if k == "instanceof":
            return "boolean"
        if k == "class_lit":
            return "java.lang.Class"
        if k == "this":
            return self.t.qualified
        if k == "super":
            return self._own(self.t.extends[0]) if self.t.extends else None
        return None

    def _variable(self, name: str) -> tuple[bool, str | None]:
        """(is a variable, its type): locals, then fields, outer scopes and static imports."""
        for scope in reversed(self._scopes):
            if name in scope:
                return True, scope[name]
        found = self.index._find_field(self.t, name)
        if found is not None:
            return True, self._field_type(found)
        kind, text, tf = self.index._lookup_var(name, self.f, self.t, None)
        if kind:
            return True, self._qualify(text, tf, None, self._type_vars)
        for owner in self.index._static_import_types(name, self.f):
            found = self.index._find_field(owner, name)
            if found is not None:
                return True, self._field_type(found)
        return False, None

    def _field_type(self, found) -> str | None:
        field, owner = found
        return self._qualify(field.type, self.index.file_of(owner), owner)

    def _name(self, ident: str) -> str | None:
        is_var, ty = self._variable(ident)
        if is_var:
            return ty
        # Not a variable: a capitalised name is a class used as a static receiver.
        return self._qualify(ident, self.f, self.t) if ident[:1].isupper() else None

    def _field(self, e: dict, obj_type: str | None) -> str | None:
        name, obj = e.get("name") or "", e.get("obj")
        if name == "this":  # `X.this`: an enclosing class
            written = obj
            while isinstance(written, dict) and written.get("k") == "field":
                written = {"id": written.get("name")}
            ident = written.get("id") if isinstance(written, dict) else None
            return next((c.qualified for c in self.index._enclosing(self.t) if c.name == ident), None)
        if isinstance(obj, dict) and obj.get("k") == "this":
            obj_type = self.t.qualified
        if obj_type:
            if obj_type.endswith("[]"):
                return "int" if name == "length" else None
            decl = self.index._qualified.get(obj_type)
            if decl is not None:
                found = self.index._find_field(decl, name)
                if found is not None:
                    return self._field_type(found)
        return self._class_reference(e)

    def _class_reference(self, e: dict) -> str | None:
        """`java.nio.file.Files` or `Request.Builder` written as a field chain."""
        parts: list[str] = []
        while isinstance(e, dict) and e.get("k") == "field":
            parts.append(e.get("name") or "")
            e = e.get("obj")
        if not isinstance(e, dict) or e.get("k") != "name":
            return None
        parts.append(e.get("id") or "")
        parts.reverse()
        if not parts[-1][:1].isupper() or self._variable(parts[0])[0]:
            return None
        path = ".".join(parts)
        decl = self.index.resolve_type(path, self.f)
        if decl is not None:
            return decl.qualified
        if parts[0][:1].isupper():
            path = self._qualify_name(path, self.f, self.t)
            return path if taint_tables._canon(path) in self.known else None
        return path if taint_tables._canon(path) in self.known else None

    # -- calls ---------------------------------------------------------

    def _declared(self, targets) -> str | None:
        """The one return type of the in-repo candidates, else None."""
        found = []
        for owner, meth in targets:
            ty = self._qualify(meth.return_type, self.index.file_of(owner), owner,
                               (*owner.type_vars, *meth.type_vars))
            if ty not in found:
                found.append(ty)
        return found[0] if len(found) == 1 else None

    def _outward(self, name: str, n: int) -> str | None:
        """An unqualified library call: the class itself, then the enclosing classes. It stops at a
        class with a supertype nothing is known about, which may declare the method."""
        for scope in self.index._enclosing(self.t):
            result = self._library(scope.qualified, name, n)
            if result is not None:
                return result
            if any(s not in self.known and not s.startswith("java.lang.") and s not in self.index._qualified
                   for s in self.supers(scope.qualified)):
                break
        return None

    def _call(self, e: dict, recv: str | None) -> str | None:
        name, obj, n = e.get("name") or "", e.get("obj"), len(e.get("args") or [])
        if name in _ONE_ENTRY and obj is not None:
            entry = self.entries_of(obj)
            if entry:
                return entry
        if obj is None or (isinstance(obj, dict) and obj.get("k") in ("this", "super")):
            targets = self.index.resolve_call(self.f, self.t, self.m, e)
            if targets:
                return self._declared(targets)
            if obj is None:
                result = self._outward(name, n)
            else:
                result = self._library(self.t.qualified, name, n)
            if result is None and obj is None:
                for imp in self.f.static_imports:
                    owner, _, member = imp.rpartition(".")
                    if member in (name, "*"):
                        result = self._library(owner, name, n)
                        if result:
                            break
            return result
        if recv:
            decl = self.index._qualified.get(recv)
            if decl is not None:
                for cur in [decl, *self.index.supertypes(decl)]:
                    targets = self.index._methods_named(cur, name, n)
                    if targets:
                        return self._declared(targets)
            result = self._class_argument(recv, name, e) or self._library(recv, name, n)
            if result is not None:
                return result
        if n == 0 and name == "toString":
            return _STR  # every object's
        return None

    def _class_argument(self, recv: str, name: str, e: dict) -> str | None:
        args = e.get("args") or []
        if name not in _CLASS_ARGUMENT or not args or args[-1].get("k") != "class_lit":
            return None
        if not any(taint_tables._canon(t) in _CLASS_ARGUMENT[name] for t in (recv, *self.supers(recv))):
            return None
        return self._qualify(args[-1].get("type"), self.f, self.t)

    def _library(self, recv: str, name: str, n: int) -> str | None:
        if "." not in recv or (recv[:1].isupper() and recv not in self.index._qualified):
            return (_SIMPLE_RETURNS if self.wide else _SIMPLE_RETURNS_OLD).get((recv, name))  # unproven receiver: a simple name only
        for type_q in (recv, *self.supers(recv)):
            key = taint_tables._canon(type_q)
            result = None if not self.wide and (key, name) in _NEW_RETURNS else LIB_RETURNS.get((key, name))
            if result is None:
                continue
            if key == "java.lang.ProcessBuilder" and name == "command" and n == 0:
                return "java.util.List"
            # A javax receiver returns javax types.
            for old, new in taint_tables.PACKAGE_ALIASES:
                if type_q.startswith("javax.") and old.startswith("javax.") and result.startswith(new):
                    return old + result[len(new):]
            return result
        return None
