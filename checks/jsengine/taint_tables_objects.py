"""The tables of the rules about objects and parsers: prototype pollution, regular expressions, unsafe
deserialization and XML entity expansion. Data only, written as `taint_tables` describes.

The keys of nested writes, first-party recursive merges and setters and regular expression literals are no library
calls: `rules_objects` finds those in the code and gives them the sinks `KEY`, `MERGE_OWN` and `PATTERN`.

A version range is (from, up to but not): the releases a published advisory covers. A limit is listed only
where it is known; a package without one is REVIEW.
"""
from __future__ import annotations

from checks.jsengine.taint_tables import MODELS, SANITIZERS, SINKS
from checks.jsengine.taint_types import Sanitizer, Sink

PROTO_KEY, PROTO_MERGE, PROTO_PATH = "proto-key", "proto-merge", "proto-path"
REGEX, PATTERN_KIND = "regex", "pattern"
DESER, XXE, ENTITIES = "deser", "xxe", "entities"
_PROTO, _RES, _DESER, _XXE = "JS-PROTO-001", "JS-RES-004", "JS-DESER-001", "JS-XXE-001"

KEY = Sink("any:[key]", (0,), PROTO_KEY, _PROTO)
MERGE_OWN = Sink("any:merge", (0,), PROTO_MERGE, _PROTO)
PATTERN = Sink("any:pattern", (0,), PATTERN_KIND, _RES)
PATH_OWN = Sink("any:path", (0,), PROTO_PATH, _PROTO)

# -- versions ----------------------------------------------------------------------

_ALL = (((0, 0, 0), (10 ** 6, 0, 0)),)


def _below(*fixed) -> tuple:
    return (((0, 0, 0), fixed),)


# symbol of a sink -> (the package that is installed, the releases that let the call write to a prototype;
# None: not known)
VULNERABLE: dict = {}


def _merges(package: str, symbol: str, positions: tuple, ranges, kind: str = PROTO_MERGE) -> list[Sink]:
    VULNERABLE[symbol] = (package, ranges)
    return [Sink(symbol, (i,), kind, _PROTO) for i in positions]


_SOURCES = (1, 2, 3, 4)
_MERGE_SINKS: list = []
for _package in ("lodash", "lodash-es"):
    for _name, _positions, _ranges, _kind in (
            ("merge", _SOURCES, _below(4, 17, 11), PROTO_MERGE),
            ("mergeWith", _SOURCES[:3], _below(4, 17, 11), PROTO_MERGE),
            ("defaultsDeep", _SOURCES, _below(4, 17, 12), PROTO_MERGE),
            ("set", (1,), _below(4, 17, 19), PROTO_PATH),
            ("setWith", (1,), _below(4, 17, 19), PROTO_PATH),
            ("zipObjectDeep", (0,), _below(4, 17, 19), PROTO_PATH)):
        _MERGE_SINKS += _merges(_package, f"npm:{_package}#{_name}", _positions, _ranges, _kind)
        # `require('lodash/merge')`
        _MERGE_SINKS += _merges(_package, f"npm:{_package}/{_name}#default", _positions, _ranges, _kind)

for _package, _member, _positions, _ranges, _kind in (
        ("lodash.merge", "default", _SOURCES, _below(4, 6, 2), PROTO_MERGE),
        ("lodash.mergewith", "default", _SOURCES[:3], _below(4, 6, 2), PROTO_MERGE),
        ("lodash.defaultsdeep", "default", _SOURCES, _below(4, 6, 1), PROTO_MERGE),
        ("lodash.set", "default", (1,), _ALL, PROTO_PATH),  # no fixed release
        ("deep-extend", "default", (0, 1, 2, 3), _below(0, 5, 1), PROTO_MERGE),
        ("merge", "default", (0, 1, 2, 3), _below(2, 1, 1), PROTO_MERGE),
        ("merge", "recursive", (0, 1, 2, 3), _below(2, 1, 1), PROTO_MERGE),
        ("merge-deep", "default", _SOURCES, _below(3, 0, 3), PROTO_MERGE),
        ("mixin-deep", "default", _SOURCES, (((0, 0, 0), (1, 3, 2)), ((2, 0, 0), (2, 0, 1))), PROTO_MERGE),
        ("defaults-deep", "default", _SOURCES, None, PROTO_MERGE),
        ("merge-recursive", "recursive", (0, 1, 2), None, PROTO_MERGE),
        ("dot-prop", "set", (1,), (((0, 0, 0), (4, 2, 1)), ((5, 0, 0), (5, 1, 1))), PROTO_PATH),
        ("set-value", "default", (1,), (((0, 0, 0), (2, 0, 1)), ((3, 0, 0), (4, 0, 1))), PROTO_PATH),
        ("object-path", "set", (1,), _below(0, 11, 8), PROTO_PATH)):
    _MERGE_SINKS += _merges(_package, f"npm:{_package}#{_member}", _positions, _ranges, _kind)

# `extend(true, target, source)`: deep only when the first argument is true
_MERGE_SINKS += _merges("extend", "npm:extend#default", (2, 3, 4), (((0, 0, 0), (2, 0, 2)), ((3, 0, 0), (3, 0, 2))))

# -- regular expressions -------------------------------------------------------------

_REGEX_SINKS = [Sink("global:RegExp", (0,), REGEX, _RES)]

# the filters of a MongoDB or Mongoose query: what `$regex` holds there is a pattern
QUERY_SINKS = tuple(Sink(s.symbol, s.args, REGEX, _RES) for s in SINKS
                    if s.kind == "nosql" and s.symbol.startswith(("npm:mongoose#", "npm:mongodb#",
                                                                  "npm:@typegoose/typegoose#"))
                    and not s.symbol.endswith(".command"))
# `text.match(pattern)` and its like: no library call, `rules_objects` finds them
ASKED = Sink("any:match", (0,), REGEX, _RES)

_ESCAPERS = ("npm:lodash#escapeRegExp npm:lodash-es#escapeRegExp npm:lodash/escapeRegExp#default "
             "npm:lodash.escaperegexp#default npm:escape-string-regexp#default npm:escape-regexp#default "
             "npm:regex-escape#default npm:regexp.escape#default global:RegExp.escape")

# -- deserialization -------------------------------------------------------------------

_DESER_SINKS = [
    *[Sink(s, (0,), DESER, _DESER) for s in (
        "npm:node-serialize#unserialize", "npm:funcster#deepDeserialize", "npm:serialize-to-js#deserialize",
        "npm:js-yaml#load", "npm:js-yaml#loadAll", "node:v8#deserialize",
        "npm:yaml#parse", "npm:yaml#parseDocument", "npm:yaml#parseAllDocuments")],
]
# these run code whatever they are given, so a value that was not traced is worth a look
RUNS_CODE = ("npm:node-serialize#unserialize", "npm:funcster#deepDeserialize", "npm:serialize-to-js#deserialize")
YAML_SAFE = ("SAFE_SCHEMA", "DEFAULT_SAFE_SCHEMA", "FAILSAFE_SCHEMA", "JSON_SCHEMA", "CORE_SCHEMA")

# -- XML -------------------------------------------------------------------------------

_XML_SINKS = [
    *[Sink(f"npm:{package}#{member}", (0,), XXE, _XXE, (option, True))
      for package in ("libxmljs", "libxmljs2") for member in ("parseXml", "parseXmlString", "parseXmlAsync")
      for option in ("noent", "replaceEntities")],
    # entity expansion only: judged by how the parser is made
    Sink("npm:fast-xml-parser#XMLParser.parse", (0,), ENTITIES, _XXE),
]

OBJECT_SINKS: tuple = tuple(_MERGE_SINKS + _REGEX_SINKS + list(QUERY_SINKS) + _DESER_SINKS + _XML_SINKS)
OBJECT_SANITIZERS: tuple = SANITIZERS + tuple(Sanitizer(s, (REGEX,)) for s in _ESCAPERS.split())
OBJECT_MODELS: tuple = MODELS
