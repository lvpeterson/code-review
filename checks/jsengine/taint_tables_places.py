"""The tables of the rules about places and addresses: paths, outbound addresses, redirect targets and
response headers. Data only, written as `taint_tables` describes. Each sink names one argument, so that
a flow says which argument it reached; only `redirect` takes any of them (`redirect(status, url)`).
"""
from __future__ import annotations

from checks.jsengine.taint_tables import MODELS, SANITIZERS
from checks.jsengine.taint_types import Model, Sanitizer, Sink

PATH, SSRF, REDIRECT, HEADER = "path", "ssrf", "redirect", "header"
_RULES = {PATH: "JS-PATH-001", SSRF: "JS-SSRF-001", REDIRECT: "JS-REDIR-001", HEADER: "JS-INJ-006"}


def _sinks(kind: str, package: str, members: str, *positions: int) -> list[Sink]:
    return [Sink(f"{package}#{m}", (i,), kind, _RULES[kind]) for m in members.split() for i in positions or (0,)]


# -- files -----------------------------------------------------------------------

_FS_ONE = ("readFile writeFile appendFile unlink rm rmdir readdir stat lstat open access mkdir chmod chown "
           "truncate opendir readlink realpath createReadStream createWriteStream")
_FS_TWO = "rename copyFile cp symlink link"
_FS_SYNC_ONE = " ".join(f"{m}Sync" for m in f"{_FS_ONE} exists".split() if not m.startswith("create"))
_FS_SYNC_TWO = " ".join(f"{m}Sync" for m in _FS_TWO.split())
_FS_EXTRA = ("readJson readJSON readJsonSync readJSONSync writeJson writeJSON writeJsonSync outputFile "
             "outputFileSync outputJson outputJsonSync remove removeSync emptyDir emptyDirSync ensureDir "
             "ensureDirSync ensureFile ensureFileSync mkdirp mkdirs pathExists")


def _fs(package: str, one: str, two: str) -> list[Sink]:
    return _sinks(PATH, package, one) + _sinks(PATH, package, two, 0, 1)


def _prefixed(prefix: str, members: str) -> str:
    return " ".join(prefix + m for m in members.split())


_PATH_SINKS = [
    *_fs("node:fs", _FS_ONE, _FS_TWO),
    *_fs("node:fs", _FS_SYNC_ONE, _FS_SYNC_TWO),
    *_fs("node:fs", _prefixed("promises.", _FS_ONE), _prefixed("promises.", _FS_TWO)),
    *_fs("node:fs/promises", _FS_ONE, _FS_TWO),
    *_fs("npm:fs-extra", f"{_FS_ONE} {_FS_EXTRA}", f"{_FS_TWO} copy copySync move moveSync"),
    *_fs("npm:fs-extra", _FS_SYNC_ONE, _FS_SYNC_TWO),
    *_fs("npm:graceful-fs", _FS_ONE, _FS_TWO),
    *_fs("npm:graceful-fs", _FS_SYNC_ONE, _FS_SYNC_TWO),
    *_sinks(PATH, "npm:rimraf", "default sync rimraf rimrafSync"),
    *_sinks(PATH, "npm:express", "Response.sendFile Response.sendfile Response.download static"),
    *_sinks(PATH, "npm:fastify", "Reply.sendFile Reply.download"),
    *_sinks(PATH, "npm:serve-static", "default"),
    *_sinks(PATH, "npm:send", "default", 1),
    *_sinks(PATH, "npm:koa-send", "default", 1),
    # the options, or the root itself, after the file name: the rule looks for a `root`
    *_sinks(PATH, "npm:express", "Response.sendFile Response.sendfile", 1),
    *_sinks(PATH, "npm:express", "Response.download", 1, 2),
    *_sinks(PATH, "npm:fastify", "Reply.sendFile", 1),
    *_sinks(PATH, "npm:send", "default", 2),
    *_sinks(PATH, "npm:koa-send", "default", 2),
    # the archive to open, and where it is unpacked to
    *_sinks(PATH, "npm:adm-zip", "default default.extractAllTo"),
    *_sinks(PATH, "npm:unzipper", "Extract Open.file"),
]

# -- outbound addresses ------------------------------------------------------------

_VERBS = "get post put patch delete head options"


def _each(holders: str, members: str) -> str:
    return " ".join(f"{h}{m}" for h in holders.split() for m in members.split())


_SSRF_SINKS = [
    Sink("global:fetch", (0,), SSRF, "JS-SSRF-001"),
    Sink("global:WebSocket", (0,), SSRF, "JS-SSRF-001"),
    *_sinks(SSRF, "npm:@nestjs/axios", "HttpService.request " + _each("HttpService. HttpService.axiosRef.", _VERBS)
                                        + " HttpService.axiosRef.request"),
    *_sinks(SSRF, "npm:node-fetch", "default"),
    *_sinks(SSRF, "npm:cross-fetch", "default fetch"),
    *_sinks(SSRF, "npm:isomorphic-fetch", "default"),
    *_sinks(SSRF, "npm:axios", "default request create postForm getUri " + _VERBS + " "
                               + _each("create.", _VERBS + " request")),
    # the options after the address: the rule looks for a `baseURL`
    *_sinks(SSRF, "npm:axios", "default get delete head options " + _each("create.", "get delete head options"), 1),
    *_sinks(SSRF, "npm:axios", "post put patch postForm " + _each("create.", "post put patch"), 2),
    *_sinks(SSRF, "npm:got", "default stream paginate " + _VERBS + " " + _each("extend.", _VERBS)),
    *_sinks(SSRF, "npm:ky", "default " + _VERBS),
    *_sinks(SSRF, "npm:undici", "request fetch stream pipeline connect upgrade Client Pool"),
    *_sinks(SSRF, "npm:superagent", "agent.get agent.post del " + _VERBS),
    *_sinks(SSRF, "npm:superagent", "default", 1),
    *_sinks(SSRF, "npm:needle", "get head post put patch delete"),
    *_sinks(SSRF, "npm:needle", "default request", 1),
    *_sinks(SSRF, "npm:request", "default get post put patch delete head del"),
    *_sinks(SSRF, "npm:request-promise", "default get post put patch delete head del"),
    *_sinks(SSRF, "node:http", "request get", 0, 1),
    *_sinks(SSRF, "node:https", "request get", 0, 1),
    *_sinks(SSRF, "node:http2", "connect"),
    *_sinks(SSRF, "node:net", "connect createConnection", 0, 1),
    *_sinks(SSRF, "node:tls", "connect", 0, 1),
    *_sinks(SSRF, "npm:ws", "default WebSocket"),
    *_sinks(SSRF, "npm:puppeteer", "*.goto"),
    *_sinks(SSRF, "npm:puppeteer-core", "*.goto"),
    *_sinks(SSRF, "npm:playwright", "*.goto"),
    *_sinks(SSRF, "npm:playwright-core", "*.goto"),
    *_sinks(SSRF, "npm:next/server", "NextResponse.rewrite"),
]

# -- redirects ---------------------------------------------------------------------

_REDIRECT_SINKS = [
    Sink(symbol, (), REDIRECT, "JS-REDIR-001") for symbol in (
        "npm:express#Response.redirect", "npm:koa#Context.redirect", "npm:koa#Context.response.redirect",
        "npm:hono#Context.redirect", "npm:fastify#Reply.redirect", "npm:next#Response.redirect")
] + [
    *_sinks(REDIRECT, "npm:express", "Response.location"),
    *_sinks(REDIRECT, "npm:next/server", "NextResponse.redirect"),
    *_sinks(REDIRECT, "npm:next/navigation", "redirect permanentRedirect"),
    Sink("global:Response.redirect", (0,), REDIRECT, "JS-REDIR-001"),
    # what a handler returns: the rule reads which of these a redirect is made from
    Sink("return:nestjs#url", (), REDIRECT, "JS-REDIR-001"),
    Sink("return:nestjs", (), REDIRECT, "JS-REDIR-001"),
    Sink("return:nextjs.server_props#redirect.destination", (), REDIRECT, "JS-REDIR-001"),
    Sink("return:nextjs.static_props#redirect.destination", (), REDIRECT, "JS-REDIR-001"),
]

# -- headers -------------------------------------------------------------------------

_HEADER_SINKS = [
    *_sinks(HEADER, "npm:express", "Response.setHeader Response.set Response.header Response.append", 0, 1),
    *_sinks(HEADER, "npm:express", "Response.writeHead", 1, 2),
    *_sinks(HEADER, "node:http", "ServerResponse.setHeader ServerResponse.appendHeader", 0, 1),
    *_sinks(HEADER, "node:http", "ServerResponse.writeHead", 1, 2),
    *_sinks(HEADER, "npm:next", "Response.setHeader", 0, 1),
    *_sinks(HEADER, "npm:next", "Response.writeHead", 1, 2),
    *_sinks(HEADER, "npm:koa", "Context.set Context.append Context.response.set Context.response.append", 0, 1),
    *_sinks(HEADER, "npm:fastify", "Reply.header", 0, 1),
    *_sinks(HEADER, "npm:fastify", "Reply.headers"),
    *_sinks(HEADER, "npm:fastify", "Reply.raw.setHeader Reply.raw.appendHeader", 0, 1),
    *_sinks(HEADER, "npm:fastify", "Reply.raw.writeHead", 1, 2),
    *_sinks(HEADER, "npm:hono", "Context.header", 0, 1),
    # the headers of a Next response that already exists
    *_sinks(HEADER, "npm:next/server", _each("NextResponse. NextResponse.json. NextResponse.next. "
                                             "NextResponse.redirect. NextResponse.rewrite.",
                                             "headers.set headers.append"), 0, 1),
    # the headers given when a response is made: the rule reads them out of the argument
    Sink("global:Response", (1,), HEADER, "JS-INJ-006"),
    Sink("global:Response.json", (1,), HEADER, "JS-INJ-006"),
    *_sinks(HEADER, "npm:next/server", "NextResponse NextResponse.json", 1),
    *_sinks(HEADER, "npm:hono", "Context.body Context.text Context.json Context.html", 1, 2),
]

PLACE_SINKS: tuple = tuple(_PATH_SINKS + _SSRF_SINKS + _REDIRECT_SINKS + _HEADER_SINKS)

# The first entry that matches a symbol is used, so these come before the shared ones.
PLACE_SANITIZERS: tuple = tuple(
    # a file name without its directories
    [Sanitizer(s, (PATH,)) for s in ("node:path#basename", "node:path#extname", "npm:sanitize-filename#default")]
) + SANITIZERS

PLACE_MODELS: tuple = MODELS + (Model("node:url#format", None),)
