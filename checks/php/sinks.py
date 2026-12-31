"""The other dangerous calls, for the walk of `flow.py`: files and uploads, `unserialize`, outbound requests (whose
replies are a source of their own), XML, redirects, LDAP, XPath, MongoDB, variable names, templates from text, logs,
patterns and sort order. Names are in `tables.py`; `values.py` judges the values.
"""
from __future__ import annotations

import re
from dataclasses import replace

from checks.php import tables
from checks.php.tables import Use
from checks.php.values import PLAIN, PLAIN_VALUE, TAINTED, UNKNOWN_STATE, Value, concat, is_number, join, judge, lit

GENERATED = Value(marks=frozenset({"generated"}))       # a name that the program made up
# an extension read from the content of an upload, or a name that ends in one: it can be "php"
GUESSED = Value(marks=frozenset({"generated", "guessed"}))
_SHORT = 300            # bytes of an argument whose text is looked at


def lead(value: Value) -> str | None:
    """The constant text a value begins with; None when it begins with something else."""
    if value.const is not None:
        return value.const
    if value.parts and not value.either:
        return value.parts[0].const
    return None


def whole_array(value: Value) -> bool:
    """An array that is logged as it is: its elements are context, not the message."""
    return not value.parts and bool(value.marks & {"array", "bag"})


# a path below a configured base_uri: it names no scheme and no host
_BELOW_BASE = re.compile(r"/?[\w~-][\w.~%-]*[/?#]")


def starts_with_input(value: Value) -> bool:
    while value.parts:
        if value.either:
            return any(starts_with_input(choice) for choice in value.parts)
        value = value.parts[0]
    return value.state == TAINTED and not is_number(value)


def redirect_target(value: Value) -> Value | None:
    """Where the header sends the browser; None when it is another header."""
    if value.either and value.parts:
        out = None
        for choice in value.parts:
            found = redirect_target(choice)
            if found is not None:
                out = found if out is None else join(out, found)
        return out
    if value.const is not None:
        return None
    if not value.parts:
        return value        # the whole header comes from somewhere else
    start = value.parts[0].const
    found = re.match(r"\s*(?:location\s*:\s*|refresh\s*:[^;]*;\s*url\s*=\s*)", start or "", re.I)
    if found is None:
        return None
    return concat([lit(start[found.end():]), *value.parts[1:]])


# an address that stays on this site, whatever follows: not on the list of safe forms, so never certain
_RELATIVE = re.compile(r"(?:/(?![/\\])[^\s]|[?#]|\.{1,2}/|[\w.~-]+[/?#]|[\w-]+\.php)")


def _based(value) -> bool:
    """Whether every way to the address begins with something that is neither written here nor the client's."""
    if value.either:
        return all(_based(choice) for choice in value.parts if choice.state == TAINTED)
    if not value.parts:
        return False
    first = value.parts[0]
    if first.either and all(choice.const is not None for choice in first.parts):
        return False        # every base is written here, and the walk has judged each
    return first.state != TAINTED and first.const is None


def address_in_doubt(value) -> bool:
    """Whether a request value in this address may still not choose the server."""
    start = lead(value)
    return bool(start and _RELATIVE.match(start)) or _based(value)


def unchosen_reply(source: str | None) -> bool:
    """Whether this is the reply of a server that the request is not known to choose."""
    return (source or "").startswith(tables.REPLY) and not source.startswith(tables.CHOSEN_REPLY)


def picks_server(value) -> bool:
    """Whether the request surely picks who answers at this address: what SSRF-001 calls certain."""
    certain = (leaf for leaf, soft in judge(value, Use.URL) if leaf.state == TAINTED and not soft)
    return any(not unchosen_reply(leaf.source) for leaf in certain) and not address_in_doubt(value)


def _is_stored(value) -> bool:
    """Whether the app has stored a part of this address."""
    todo = [value]
    while todo:
        current = todo.pop()
        if current.marks & {"record", "fetched", "stored"} \
                or (current.source or "").startswith(tables.STORED_REPLY):
            return True
        todo.extend(current.parts)
    return False


def reply_label(address) -> str | None:
    """How the reply to a call with this address starts; None: of another server, nothing more is known."""
    if address is None:
        return None
    if picks_server(address):
        return tables.CHOSEN_REPLY
    return tables.STORED_REPLY if _is_stored(address) else None


class Sinks:
    """Methods of the walker."""

    def reply(self, node, call: str, label: str | None = None) -> Value:
        """What an outbound call answered; `label` from `reply_label`."""
        return self.source(node, f"{label or tables.REPLY}to {call}")

    def handle(self, node, address) -> None:
        """The curl handle written as `node` got this address. A handle that is not followed stays unknown."""
        self.handles[self.func, self.text(node)] = reply_label(address)

    def _path(self, node, label: str, value: Value, mode: str) -> None:
        self.hit(Use.PATH_WRITE if mode == "w" else Use.PATH_READ, node, label, value)

    def _xml(self, node, label: str, values: list, nodes: list) -> None:
        for n in nodes[1:]:
            if n.end_byte - n.start_byte < _SHORT and (tables.XML_FLAGS.search(self.text(n))
                                                       or n.type == "variable_name"
                                                       and self.text(n)[1:] in self.xml_flags):
                self.hit(Use.XML, node, label, values[0])
                return

    def _upload(self, node, label: str, folder: Value, name: Value) -> None:
        self.hit(Use.UPLOAD, node, label, concat([folder, lit("/"), name]))

    def other_function(self, name: str, node, values: list, nodes: list, arg) -> None:
        """A function of PHP or of a framework, by its name. `arg(position)` is what it gets there."""
        label = f"{name}()"
        self._xml(node, label, values, nodes) if values else None

        def give(use: Use, position: int, kind: str = "") -> None:
            value = arg(position)
            if value is not None:
                self.hit(use, node, label, value, kind)

        if name in tables.FILE_FUNCTIONS:
            for position, mode in tables.FILE_FUNCTIONS[name]:
                value = arg(position)
                if value is None:
                    continue
                if name in tables.OPENERS and len(values) > 1 and tables.WRITE_MODE.search(values[1].const or ""):
                    mode = "w"
                if tables.URL_START.match(lead(value) or ""):
                    if name in tables.FETCHERS:
                        self.hit(Use.URL, node, label, value)
                    continue
                self._path(node, label, value, mode)
                self.hit(Use.PHAR, node, label, value)
                if name in tables.FETCHERS and mode == "r" and starts_with_input(value):
                    self.hit(Use.URL, node, label, value)
        elif name in tables.FILE_QUESTIONS:
            give(Use.PHAR, tables.FILE_QUESTIONS[name])
        elif name == "move_uploaded_file":
            give(Use.UPLOAD, 1)
        elif name == "unserialize":
            kind = self._classes(nodes[1]) if len(nodes) > 1 else ""
            if kind is not None:
                give(Use.SERIAL, 0, kind)
        elif name == "curl_init":
            give(Use.URL, 0)
            self.handle(node, arg(0))
            if node.parent is not None and node.parent.type == "assignment_expression":
                self.handle(node.parent.child_by_field_name("left"), arg(0))
        elif name == "curl_setopt" and len(nodes) > 2 and self.text(nodes[1]).lstrip("\\") == "CURLOPT_URL":
            give(Use.URL, 2)
            self.handle(nodes[0], arg(2))
        elif name == "curl_setopt_array" and len(values) > 1:
            for key, value in values[1].fields or ():
                if key == "CURLOPT_URL":
                    self.hit(Use.URL, node, label, value)
                    self.handle(nodes[0], value)
        elif name in ("header", "redirect") and values:
            value = redirect_target(values[0]) if name == "header" else values[0]
            if value is not None:
                self.hit(Use.HEADER, node, label, value)
        elif name in tables.LDAP_FUNCTIONS:
            give(Use.LDAP, 2)
        elif name == "extract" and values:
            keys = values[0].keys if values[0].keys is not None else values[0]
            flags = self.text(nodes[1]).lstrip("\\") if len(nodes) > 1 else "EXTR_OVERWRITE"
            self.hit(Use.VARS, node, label, keys, "" if flags == "EXTR_OVERWRITE" else "flags")
        elif name in ("parse_str", "mb_parse_str") and len(values) == 1:
            give(Use.VARS, 0)
        elif name in tables.PATTERN_FUNCTIONS:
            give(Use.REGEX, 0)
        elif name == "error_log":
            give(Use.LOG, 0)
        elif name in ("logger", "info") and values and not whole_array(values[0]):
            give(Use.LOG, 0)
        elif name == "syslog":
            give(Use.LOG, 1)
        elif name == "template_from_string" and values:
            give(Use.TEMPLATE, len(values) - 1)

    def _classes(self, options) -> str | None:
        """Of the options of unserialize: None when no class may be made, "classes" when only listed ones."""
        found = ""
        for entry in options.named_children:     # of two entries with this key, the last counts
            parts = [c for c in entry.named_children if c.type != "comment"]
            if len(parts) == 2 and self._key(parts[0]) == "allowed_classes":
                written = "".join(self.text(parts[1]).split()).lower()
                found = None if written in ("false", "[]", "array()") else "" if written == "true" else "classes"
        return found

    def other_method(self, node, method: str, cls: str, receiver: str, holder: Value, values: list, nodes: list,
                     static: bool) -> Value | None:
        """A method that is not the project's. A value when that is what the call gives."""
        short = cls.rpartition("\\")[2]
        label = f"{receiver}{'::' if static else '->'}{method}()" if receiver and len(receiver) < 40 else f"{method}()"
        first = values[0] if values else None
        if first is not None:
            self._xml(node, label, values, nodes)
        if static and cls in tables.FILE_FACADE and method in tables.FILE_FACADE_METHODS \
                and self.project.cls(cls) is None:
            for value, mode in zip(values, tables.FILE_FACADE_METHODS[method]):
                self._path(node, label, value, mode)
            return None
        if cls in tables.STORAGE_CLASSES or "storage" in holder.marks:
            if method in ("disk", "drive", "cloud", "build"):
                return Value(marks=frozenset({"storage"}))
            if method == "putfileas" and len(values) > 2:
                self._upload(node, label, values[0], values[2])
            elif method in tables.STORAGE_METHODS and first is not None:
                for value in values[:2 if method in ("copy", "move") else 1]:
                    self._path(node, label, value, tables.STORAGE_METHODS[method])
            return None
        if "upload" in holder.marks and method in tables.UPLOAD_NOT_NAMES:
            return GUESSED if method in ("hashname", "extension", "guessextension") else Value()
        http = "http" in holder.marks or cls in tables.HTTP_CLASSES
        if http:
            url = 0 if method in tables.HTTP_VERBS else 1 if method in tables.HTTP_REQUESTS else None
            based = holder.marks & {"based"}
            if url is None:
                return Value(marks=frozenset({"http"}) | based)
            asked = None
            if len(values) > url:
                address = values[url]
                if based and _BELOW_BASE.match(lead(address) or ""):
                    address = concat([PLAIN_VALUE, lit("/"), address])
                self.hit(Use.URL, node, label, address)
                asked = reply_label(address)
            if method != "baseurl":
                return self.reply(node, label, asked)
            if first is not None and first.state == PLAIN:
                based = frozenset({"based"})
            return Value(marks=frozenset({"http"}) | based)
        if "process" not in holder.marks and method in tables.REPLY_NUMBERS and holder.state == TAINTED \
                and (holder.source or "").startswith(tables.REPLY):
            return Value(TAINTED, holder.source, safe=tables.NUMBER_SAFE, marks=frozenset({"num"}))
        mongo = "mongo" in holder.marks or cls.startswith("mongodb\\")
        if method in tables.MONGO_METHODS and (mongo or receiver.lower().endswith("collection")):
            if first is not None:       # by the name alone it may be any collection
                self.hit(Use.MONGO, node, label, first, "" if mongo else "guess")
            return None
        if mongo:
            return Value(marks=frozenset({"mongo"}))
        if method == "createquerybuilder":
            return Value(marks=frozenset({"doctrine"}))
        # what a Twig template file prints of its values is not read: not the values as they are, and not proven safe
        if method == "render" and ("twig" in holder.marks or cls == "twig\\environment"):
            return Value()
        if method in ("where", "orwhere") and first is not None and first.state == TAINTED and not is_number(first):
            keys = first.keys if len(values) == 1 and first.keys is not None else first
            limited = nodes[0].end_byte - nodes[0].start_byte < _SHORT \
                and re.search(r"(->|::)(only|validated|safe)\(", self.text(nodes[0]))
            self.hit(Use.SORT, node, label, keys, "limited" if limited else "")
        if method == "getmetadata" and "phar" in holder.marks:
            self.hit(Use.SERIAL, node, label, holder)
        if first is None:
            return None
        if method in tables.ORDER_METHODS:
            if judge(first, Use.SORT) or len(values) < 2:
                self.hit(Use.SORT, node, label, first)
            else:       # Laravel refuses another direction than the two; Doctrine joins it into the query
                sure = "doctrine" in holder.marks or cls.startswith("doctrine\\")
                self.hit(Use.SORT, node, label, values[1], "" if sure else "direction")
        elif method in ("download", "file") and (receiver == "response()" or short == "response"):
            self._path(node, label, first, "r")
        elif method == "extractto":
            self._path(node, label, first, "w")
        elif method in ("storeas", "storepubliclyas") and len(values) > 1:
            self._upload(node, label, concat([lit("public/"), first]) if "publicly" in method else first, values[1])
        elif method == "move" and ("upload" in holder.marks or holder.state == TAINTED and len(values) > 1
                                   and values[1].state == TAINTED):
            self._upload(node, label, first, values[1] if len(values) > 1 else holder)
        elif method in tables.COLUMN_METHODS:
            sure = tables.BUILDER.search(receiver) and not tables.NOT_BUILDER.search(receiver)
            self.hit(Use.SORT, node, label, first, "" if sure else "guess")
        elif method == "xpath" or short == "domxpath" and method in ("query", "evaluate"):
            self.hit(Use.XPATH, node, label, first)
        elif method == "createtemplate" or short == "blade" and method in ("render", "compilestring"):
            self.hit(Use.TEMPLATE, node, label, first)
        elif method in tables.LOG_METHODS and (short in ("log", "logger", "loggerinterface")
                                               or tables.LOG_RECEIVERS.search(receiver)
                                               or receiver.lower().startswith("log::")):
            if method != "log" or len(values) > 1:
                message = values[1] if method == "log" else first
                if not whole_array(message):
                    self.hit(Use.LOG, node, label, message)
        elif (method in ("to", "away", "intended", "guest") and (receiver == "redirect()" or short == "redirect")
              or method == "redirectto" and (receiver == "response()" or short in ("response", "redirect"))
              or method == "redirect" and receiver == "$this"):
            self.hit(Use.HEADER, node, label, first)
        return None

    def other_object(self, node, cls: str, values: list, nodes: list, result: Value) -> Value:
        """`new C(...)` of a class that is not the project's."""
        short = cls.rpartition("\\")[2]
        label = f"new {short}()"
        if cls in tables.HTTP_CLASSES or cls.startswith("guzzlehttp\\"):
            base = dict(values[0].fields or ()).get("base_uri") if values else None
            based = {"based"} if base is not None and base.state == PLAIN else set()
            return replace(result, marks=result.marks | {"http"} | based)
        if cls == "twig\\environment":
            return replace(result, marks=result.marks | {"twig"})
        if cls == "mongodb\\client" or cls == "mongodb\\driver\\manager":
            return Value(marks=frozenset({"mongo"}))
        if not values:
            return result
        self._xml(node, label, values, nodes)
        if short in ("phar", "phardata"):
            return replace(values[0], marks=values[0].marks | {"phar"}) if values[0].state != "plain" else result
        if short in ("splfileobject", "binaryfileresponse"):
            mode = "w" if len(values) > 1 and short == "splfileobject" \
                and tables.WRITE_MODE.search(values[1].const or "") else "r"
            self._path(node, label, values[0], mode)
        elif short == "redirectresponse":
            self.hit(Use.HEADER, node, label, values[0])
        elif cls == "mongodb\\driver\\query":
            self.hit(Use.MONGO, node, label, values[0])
        return result

    def texted(self, value: Value) -> Value:
        """What is certainly no array: it cannot hold the operators of a MongoDB filter."""
        if value.parts:
            if not value.either:
                return value
            return replace(value, parts=tuple(self.texted(p) for p in value.parts))
        if value.state == UNKNOWN_STATE or value.state == TAINTED:
            return replace(value, safe=value.safe | {Use.MONGO})
        return value
