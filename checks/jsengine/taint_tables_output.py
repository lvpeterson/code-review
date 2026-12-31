"""The tables of the rules about output and logs: responses and templates that carry HTML, and log calls
that write plain text. Data only, written as `taint_tables` describes. Which responses are HTML is
decided in `rules_output`; here every call that can send a string is listed.

Loggers that write JSON (pino, bunyan, the Fastify and request loggers) escape line breaks, so none of
their calls is a sink.
"""
from __future__ import annotations

from checks.jsengine.taint_tables import MODELS, SANITIZERS
from checks.jsengine.taint_types import Model, Sanitizer, Sink

HTML, LOG = "html", "log"
RESPONSE_RULE, TEMPLATE_RULE, LOG_RULE = "JS-XSS-001", "JS-XSS-002", "JS-LOG-001"


def _sinks(kind: str, rule: str, package: str, members: str, args: tuple = (0,)) -> list[Sink]:
    return [Sink(f"{package}#{m}", args, kind, rule) for m in members.split()]


def _responses(package: str, members: str) -> list[Sink]:
    return _sinks(HTML, RESPONSE_RULE, package, members)


def _views(package: str, members: str) -> list[Sink]:
    """The data a template is rendered with."""
    return _sinks(HTML, TEMPLATE_RULE, package, members, (1,))


def _logs(package: str, members: str) -> list[Sink]:
    return _sinks(LOG, LOG_RULE, package, members, ())


_RESPONSE_SINKS = [
    *_responses("npm:express", "Response.send Response.write Response.end"),
    *_responses("npm:http", "ServerResponse.write ServerResponse.end"),
    *_responses("npm:next", "Response.send Response.write Response.end"),
    *_responses("npm:fastify", "Reply.send"),
    *_responses("npm:koa", "Context.body= Context.response.body="),
    *_responses("npm:hono", "Context.html Context.body"),
    *_responses("npm:next/server", "NextResponse"),
    Sink("global:Response", (0,), HTML, RESPONSE_RULE),
    # what the handler returns is sent
    Sink("return:nestjs", (0,), HTML, RESPONSE_RULE),
    Sink("return:fastify", (0,), HTML, RESPONSE_RULE),
]

_VIEW_SINKS = [
    *_views("npm:express", "Response.render"),
    *_views("npm:koa", "Context.render"),
    *_views("npm:fastify", "Reply.view"),
    *_views("npm:ejs", "render renderFile"),
    *_views("npm:pug", "renderFile"),
]

_LEVELS = "log info warn error debug trace"
_WINSTON = "log info warn error debug verbose silly http"


def _on(holders: str, members: str) -> str:
    return " ".join(f"{h}{m}" for h in ["", *holders.split()] for m in members.split())


_LOG_SINKS = [
    *[Sink(f"global:console.{m}", (), LOG, LOG_RULE) for m in _LEVELS.split()],
    *_logs("node:console", _LEVELS),
    *_logs("npm:winston", _on("createLogger. loggers.get. loggers.add.", _WINSTON)),
    *_logs("npm:log4js", _on("getLogger.", "trace debug info warn error fatal mark")),
    *_logs("npm:@nestjs/common", "Logger.log Logger.warn Logger.error Logger.debug Logger.verbose Logger.fatal"),
]

OUTPUT_SINKS: tuple = tuple(_RESPONSE_SINKS + _VIEW_SINKS + _LOG_SINKS)


def _clean(symbols: str, *kinds: str) -> list[Sanitizer]:
    return [Sanitizer(s, kinds) for s in symbols.split()]


# The first entry that matches a symbol is used, so these come before the shared ones.
OUTPUT_SANITIZERS: tuple = tuple(
    # entities for the characters that end HTML text
    _clean("npm:escape-html#default npm:he#encode npm:he#escape npm:html-entities#encode "
           "npm:lodash#escape npm:lodash-es#escape npm:lodash.escape#default npm:lodash/escape#default "
           "npm:validator#escape npm:dompurify#sanitize npm:dompurify#*.sanitize "
           "npm:isomorphic-dompurify#sanitize npm:isomorphic-dompurify#*.sanitize npm:sanitize-html#default "
           "npm:xss#default npm:xss#filterXSS npm:xss#FilterXSS.process npm:xss-filters#inHTMLData "
           "npm:react-dom/server#renderToString npm:react-dom/server#renderToStaticMarkup", HTML)
    # percent encoding and JSON leave no line break; only percent encoding leaves no `<`
    + _clean("global:encodeURIComponent global:encodeURI global:escape npm:querystring#stringify "
             "node:querystring#stringify", HTML, LOG)
    + _clean("global:JSON.stringify node:util#inspect", LOG)
) + SANITIZERS

OUTPUT_MODELS: tuple = MODELS + (Model("npm:hono/html#raw", (0,)),)
