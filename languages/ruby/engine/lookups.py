"""Record lookups: which calls find a database record by an id, and the ones whose id is request data.

`record` is the evaluator's part: a lookup whose key carries request data (or a parameter of the method being
summarised) becomes a hit of kind "lookup", so it goes through method summaries and runs like every other hit.
`rules_idor.py` judges the call itself; this module does not decide whether it is scoped."""
from __future__ import annotations

import re

from checks.idor import _is_id_like
from languages.ruby.engine.ir import Expr
from languages.ruby.engine.taint_tables import HTTP_CALLS
from languages.ruby.engine.taint_values import Flow, Origin

LOOKUP = "lookup"
COLUMN = "column:"          # label prefix of a lookup through another column (slug, name ..)
_BY_COLUMN = frozenset("find_by find_by! where destroy_by delete_by find_or_create_by find_or_create_by! "
                       "find_or_initialize_by find_sole_by".split())
_SQL_TAKERS = frozenset("where find_by find_by! find_sole_by destroy_by delete_by".split())
# only who was given such a value has it: the lookup is the check itself (a bare `code` is a coupon or a country)
_SECRET = re.compile(r"(?:\w*_)?token|\w*_digest|api_key|secret|hashed_(?:\w+_)?(?:key|secret)|(?:\w*_)?token_hash"
                     r"|otp(?:_\w+)?|passcode|(?:\w*_)?(?:invite|invitation|reset|verification|confirmation|activation"
                     r"|unlock|recovery|backup|authorization|access|login|magic|security|secret|auth)_code")
# a `code` is a secret when the model, the column or the parameter says what it is for
_CODE_FOR = ("invit", "reset", "confirm", "verif", "activat", "otp", "login", "magic")
_GOODS = ("coupon", "promo", "discount", "voucher", "gift", "product", "bonus", "card", "countr", "currenc")
_JOINS = frozenset("joins left_joins left_outer_joins includes eager_load references from merge".split())
# `slug = ? AND user_id = :u`, and nothing else
_EQUAL = r"""\s*["`]?\w+["`]?\s*=\s*(?:\?|:\w+)\s*"""
_ONLY_EQUALS = re.compile(rf"{_EQUAL}(?:\band\b{_EQUAL})*", re.I)
_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")
_LAST_KEY = re.compile(r"(?::|\")(\w+)\"?\]$")
_POSITIONAL = frozenset("find find! get get! [] exists? find_sole with_pk with_pk! find_one destroy delete update "
                        "update!".split())
_KEYED = frozenset("find_by find_by! where exists? destroy_by delete_by find_or_create_by find_or_create_by! "
                   "find_or_initialize_by find_sole_by".split())
# on anything but a model or records these names mean something else (`hash.delete(k)`, `jar[:k]`)
_MODEL_ONLY = frozenset("destroy delete update update! exists? get get! []".split())
_NOT_MODELS = frozenset("File Dir Array Hash Rails ENV Regexp String Symbol Time Date DateTime JSON YAML I18n Kernel Set "
                        "Integer Float BigDecimal Benchmark Base64 Digest OpenSSL URI CGI Math Process Marshal Logger "
                        "IO Pathname FileUtils Tempfile SecureRandom ERB Nokogiri CSV Thread Struct Current".split())
_NOT_ROWS = frozenset({"params", "hash", "array", "request", "env", "http_client", "http_response", "pathname"})
_REQUEST_ROOTS = frozenset("params session cookies request headers env flash logger".split())
_SEALED = (".signed", ".encrypted")


def _sql_key(e: Expr) -> str | None:
    """`where("id = ?", x)`, `where("post_id = #{x}")`: the id column the text compares."""
    text = str(e.value) if e.kind == "str" else " ".join(str(p.value) for p in e.parts if p.kind == "str") \
        if e.kind == "interp" else ""
    words = text.replace("=", " = ").replace("(", " ").replace(".", " ").replace('"', " ").replace("`", " ").split()
    for i, word in enumerate(words[:-1]):
        if words[i + 1].lower() in ("=", "in") and _is_id_like(word):
            return word
    return None


def lookup_keys(e: Expr) -> list:
    """[(the key, its expression)] when `e`, as written, may look a record up by an id."""
    name, r = e.name, e.receiver
    if e.kind != "call" or r is not None and r.kind == "call" and r.receiver is None and r.name in _REQUEST_ROOTS:
        return []
    kwargs = dict(e.kwargs)
    positional = []
    for a in e.args:
        if a.kind == "hash":
            kwargs.update(a.kwargs)
        else:
            positional.append(a)
    out: list = []
    if name in _KEYED:
        out = [(k.lstrip(":"), v) for k, v in kwargs.items() if _is_id_like(k.lstrip(":"))]
        if name == "where" and positional and positional[0].kind in ("str", "interp"):
            key = _sql_key(positional[0])
            if key:
                values = [*positional[1:], *kwargs.values(), *(p for p in positional[0].parts if p.kind != "str")]
                out += [(key, v) for v in values]
    if name.startswith("find_by_") and _is_id_like(name[len("find_by_"):].rstrip("!")) and positional:
        out.append((name[len("find_by_"):].rstrip("!"), positional[0]))
    if name in _POSITIONAL and positional:
        many = name in ("find", "find!")
        out += [("id", a) for a in (positional if many else positional[:1])]
    return out


def _sql_columns(e: Expr) -> list:
    """`where("slug = ?", x)`, `where("lower(name) LIKE :n", n: x)`: [(column, the placeholder's number or name)]. Text
    with the value written into it is SQL injection, reported as that."""
    if e.kind != "str":
        return []
    text = re.sub(r"'%'\s*\|\||\|\|\s*'%'", " ", str(e.value))      # `'%' || ? || '%'`
    for mark in ("(", ")", ".", ",", '"', "`"):
        text = text.replace(mark, " ")
    words = [w for w in text.replace("=", " = ").split() if w.lower() not in ("lower", "upper", "trim")]
    out, number = [], -1
    for i, w in enumerate(words):
        if w == "?":
            number += 1
        elif len(w) < 2 or not w.startswith(":"):
            continue
        if i >= 2 and words[i - 1].lower() in ("=", "in", "like", "ilike") and words[i - 2].isidentifier() \
                and words[i - 2].lower() != "not":
            out.append((words[i - 2], number if w == "?" else w[1:]))
    return out


def _named(a: Expr) -> dict:
    """The named values written in an array: `{s: x}`, or the bare pair `s: x`."""
    if a.kind == "hash":
        return a.kwargs
    pair = a.kind == "other" and a.value == "pair" and len(a.args) == 2 and a.args[0].kind in ("sym", "str")
    return {str(a.args[0].value).lstrip(":"): a.args[1]} if pair else {}


def _sql_keys(positional: list, kwargs: dict) -> list:
    """[(column, its value)] of SQL text with placeholders; a value of a placeholder that was not read goes to every
    column that is no secret."""
    if not positional:
        return []
    text, binds = positional[0], positional[1:]
    if text.kind == "array" and text.args:
        text, binds = text.args[0], [*text.args[1:], *binds]
        kwargs = dict(kwargs)
        for a in binds:
            kwargs.update(_named(a))
        binds = [a for a in binds if not _named(a)]
    columns = _sql_columns(text)
    out = []
    for column, key in columns:
        value = (binds[key] if key < len(binds) else None) if isinstance(key, int) else kwargs.get(key)
        if value is not None:
            out.append((column, value))
    used = {key for _, key in columns}
    spare = [v for i, v in enumerate(binds) if i not in used]
    return out + [(c, v) for c, _ in out if not secret_column(c) for v in spare]


def _arguments(e: Expr) -> tuple:
    """(positional, keywords); a hash written as an argument counts as keywords."""
    kwargs = dict(e.kwargs)
    positional = []
    for a in e.args:
        if a.kind == "hash":
            kwargs.update(a.kwargs)
        else:
            positional.append(a)
    return positional, kwargs


def _sql_text(e: Expr) -> str:
    """The SQL text a condition call is given, "" when it is given none."""
    positional, _ = _arguments(e)
    if e.name not in _SQL_TAKERS or not positional:
        return ""
    text = positional[0]
    if text.kind == "array" and text.args:
        text = text.args[0]
    return str(text.value) if text.kind == "str" else ""


def _either(e: Expr) -> bool:
    """SQL text with OR: a row may be picked without the secret column."""
    return re.search(r"\bor\b", _sql_text(e), re.I) is not None


def sql_equals(e: Expr) -> dict:
    """{column: value} of SQL text that is nothing but `column = ?` parts joined by AND, about the model's own table."""
    if not _ONLY_EQUALS.fullmatch(_sql_text(e)):
        return {}
    r = e.receiver
    while r is not None and r.kind == "call":
        if r.name in _JOINS:
            return {}
        r = r.receiver
    return dict(_sql_keys(*_arguments(e)))


def column_keys(e: Expr) -> list:
    """[(the column, its expression)] when `e`, as written, may pick a record by something other than an id."""
    name, r = e.name, e.receiver
    by_name = name.startswith("find_by_") and name != "find_by_sql"
    if e.kind != "call" or not (by_name or name in _BY_COLUMN) \
            or r is not None and r.kind == "call" and r.receiver is None and r.name in _REQUEST_ROOTS:
        return []
    positional, kwargs = _arguments(e)
    if by_name:
        out = list(zip(name[len("find_by_"):].rstrip("!").split("_and_"), positional))
    else:
        out = [(k.lstrip(":").strip("\"'"), v) for k, v in kwargs.items()]
        if name in _SQL_TAKERS:
            out = _sql_keys(positional, kwargs) or out
    return [(k, v) for k, v in out if not _is_id_like(k)]


def secret_column(name: str) -> bool:
    return _SECRET.fullmatch(name) is not None


def _says(text: str) -> bool:
    """`InvitationRequest`, `reset_code`; not the state a thing is in (`ActivatedCoupon`, `confirmed`)."""
    words = [w.lower() for w in _WORD.findall(text)]
    return any(w.startswith(_CODE_FOR) and not w.endswith("ed") for w in words)


def _proves(ev, e: Expr, column: str, x: Expr, values: dict) -> bool:
    """The visitor fills a column that only its holder knows."""
    code = column == "code" or column.endswith("_code")
    if not (code or secret_column(column)):
        return False
    flows = _flows(ev, e, x, values)
    if not flows or secret_column(column):
        return bool(flows)
    r, root = e.receiver, chain_root(e.receiver)
    # a scope between the model and the lookup (`Coupon.activated`) says nothing about the code
    model = str(root.value) if root is not None and root.kind == "const" else \
        r.name if r is not None and r.kind == "call" else ev.frame.cls or "" if r is None or r.kind == "self" else ""
    keys = [(_LAST_KEY.search(o.detail) or (None, o.detail))[1] for o in flows]
    names = [column, model, *keys]
    chain = list(names)
    while r is not None and r.kind == "call":
        chain.append(r.name)
        r = r.receiver
    goods = any(w.lower().startswith(_GOODS) for name in chain for w in _WORD.findall(name))
    return not goods and any(map(_says, names))


def chain_root(e: Expr | None) -> Expr | None:
    while e is not None and e.kind == "call" and e.receiver is not None:
        e = e.receiver
    return e


def _of_records(ev, e: Expr, recv) -> bool:
    """The receiver may be a model or records."""
    r, name = e.receiver, e.name
    if r is None or r.kind == "self":
        return name not in _MODEL_ONLY and ev.model(r) is not None or ev.in_model() and name not in _MODEL_ONLY
    if recv.tag in _NOT_ROWS or r.kind in ("str", "array", "hash"):
        return False
    root = chain_root(r)
    if root.kind == "const":
        const = str(root.value).lstrip(":")
        if const.split("::")[0] in _NOT_MODELS or const == const.upper():
            return False
        if name not in _MODEL_ONLY or ev.model(root) is not None or recv.tag == "relation":
            return True
        if const in ev.frame.project.classes:
            return False
        # `Note.get(id)` of a Sinatra or Grape app's mapper, `Article.exists?(id)` of a model that is not here
        return name == "exists?" or name in ("get", "get!") and ev.frame.framework in ("sinatra", "grape") \
            and "::" not in const and const not in HTTP_CALLS and const != "HTTP"
    if name in _MODEL_ONLY:
        return recv.tag == "relation"
    # `current_user.posts.find`, `@account.documents.find`, `scope.find`
    # `current_user.every_post.find`: a reader nothing is known about looks like a column
    return (recv.tag in ("relation", "record", "") or recv.tag == "attr" and r.kind == "call") \
        and r.kind in ("lvar", "ivar", "call", "other")


def record(ev, e: Expr, recv, args: list, kwargs: dict) -> None:
    """Add a hit for each request value `e` uses to pick a record: by an id, else through another column."""
    keys, columns = lookup_keys(e), column_keys(e)
    if not (keys or columns) or not _of_records(ev, e, recv):
        return
    if e.block is not None and e.name in ("find", "find!"):
        return
    values = dict(zip(map(id, e.args), args))
    for k, v in e.kwargs.items():
        values[id(v)] = kwargs.get(k)
    for i, a in enumerate(e.args):
        if a.kind == "hash":
            values.update({id(x): args[i].fields.get(k.lstrip(":")) for k, x in a.kwargs.items()})
        elif columns and a.kind == "array" and a.args and a.args[0].kind == "str":
            for x in a.args[1:]:        # `where(["slug = ?", x])`, `["slug = :s", {s: x}]`
                values.update({id(y): ev.expr(y) for y in (_named(x).values() if _named(x) else [x])})
    found: list = []
    for _, x in keys:
        found += _request_values(ev, e, x, values)
    label = e.name
    if not found:
        # a secret only its holder has, filled by the visitor, is the check
        if not _either(e) and any(_proves(ev, e, k, x, values) for k, x in columns):
            return
        label = COLUMN + e.name
        for _, x in columns:
            found += _request_values(ev, e, x, values)
    for origin, flow in found:
        key = (LOOKUP, ev.frame.file, e.line, origin)
        old = ev.hits.get(key)
        if old is not None and old.label.startswith(COLUMN) and not label.startswith(COLUMN):
            del ev.hits[key]        # the id lookup on the same line is the one to keep
        ev.add_hit(LOOKUP, label, ev.frame.file, e.line, origin, flow, flow.weak, "")


def _request_values(ev, e: Expr, x: Expr, values: dict) -> list:
    """[(origin, flow)] of the request data, or of a method's input, in the key expression `x`."""
    return [(o, f) for o, f in _flows(ev, e, x, values).items() if not any(s in o.detail for s in _SEALED)]


def _flows(ev, e: Expr, x: Expr, values: dict) -> dict:
    v = values.get(id(x))
    flows = {} if v is None else {o: f for o, f in v.flows.items() if o.kind in ("source", "param", "ivar")}
    if not flows:       # a route requirement or a check made the key harmless for sinks, not for ownership
        direct = _param_read(x)
        if direct:
            flows = {Origin("source", direct, ev.frame.file, e.line): Flow()}
    return flows


def _param_read(x: Expr) -> str:
    """`params[:id]` written where the key goes, also under a conversion."""
    while x.kind == "call" and x.name in ("to_i", "to_s", "to_param", "presence") and x.receiver is not None:
        x = x.receiver
    if x.kind == "call" and x.name in ("[]", "fetch", "require") and x.receiver is not None and len(x.args) >= 1 \
            and x.receiver.kind == "call" and x.receiver.receiver is None and x.receiver.name == "params" \
            and x.args[0].kind in ("sym", "str"):
        return f"params[:{str(x.args[0].value).lstrip(':')}]"
    return ""
