"""RB-XXE-001, RB-CRY-001..003, RB-INT-002 and RB-AUTH-004. No finding quotes a
value from the code."""
from __future__ import annotations

import re

from languages.ruby.engine.code_walk import (const, ident, key_name, root_of, statements, subtree, target_name,
                                             unconditional, units, walk)
from languages.ruby.engine.config_values import evaluate
from languages.ruby.engine.ir import Expr

_XML = re.compile(r"(?:Nokogiri|LibXML|XML)(?:::|$)")
_NOENT = re.compile(r"(?:ParseOptions|Parser::Options)::NOENT$")
_DTDLOAD = re.compile(r"(?:ParseOptions|Parser::Options)::DTDLOAD$")


_PARSES = {"XML", "HTML", "XML4", "HTML4", "HTML5", "parse", "read_memory", "read_io", "read_file", "from_memory",
           "from_io", "from_string", "fragment", "string", "file", "io", "new"}


def _xml_parse(e: Expr) -> bool:
    """A call that parses a document."""
    return (e.kind == "call" and e.name in _PARSES and bool(_XML.match(const(root_of(e))))
            and not const(e.receiver).endswith("ParseOptions"))


def xxe(project, routes, out) -> None:
    def add(u, line, certain, text="External entities are substituted while XML is parsed."):
        out.add("RB-XXE-001", "high", "XML external entities enabled", text, u.file, line, certain)

    for u in units(project):
        for e, ctx in walk(project, u.stmts):
            name = const(e)
            if _NOENT.search(name) or _DTDLOAD.search(name):
                if not any(p.kind == "call" and p.name in ("~", "&", "^", "&=", "==", "!=") for p in ctx.parents):
                    noent = bool(_NOENT.search(name))
                    sure = noent and any(map(_xml_parse, ctx.parents)) and unconditional(project, u, ctx)
                    add(u, e.line, sure,
                        "The XML parser is given " + name.split("::")[-1] + ".")
            elif e.kind == "call" and e.name in ("noent", "dtdload") and not e.args:
                head = root_of(e)
                parsing = {x for p in ctx.parents if p.block is not None and _xml_parse(p) for x in p.block.params}
                options = head is not None and const(head).endswith("ParseOptions")
                configured = head is not None and head.kind == "lvar" and head.value in parsing
                if configured or options:
                    sure = (e.name == "noent" and (configured or any(map(_xml_parse, ctx.parents)))
                            and unconditional(project, u, ctx))
                    add(u, e.line, sure)
            elif e.kind == "call" and e.name == "default_substitute_entities=" and e.args:
                v = evaluate(project, e.args[0])
                owner = const(e.receiver)
                if v.can_be(lambda x: x is True) and owner in ("XML", "LibXML::XML"):
                    add(u, e.line, False)
            elif (e.kind == "call" and e.name in ("entity_expansion_limit=", "entity_expansion_text_limit=")
                  and const(e.receiver).startswith("REXML") and e.args):
                v = evaluate(project, e.args[0])
                if not v.known or (isinstance(v.value, int) and v.value > 10240):
                    add(u, e.line, False, "REXML's entity expansion limit is raised.")


# -- RB-CRY-001 ----------------------------------------------------------------
_PASSWORD = re.compile(r"(?i)^(?:\w*_)?(?:password|passwd|pwd|passphrase)(?:_confirmation)?$")
_HASH_STORE = re.compile(r"(?i)password|passwd|pwd_|digest|hash|crypted")
_NOT_A_SECRET_HASH = re.compile(r"(?i)cache|etag|checksum|gravatar|avatar|fingerprint")
_TOKEN = re.compile(r"(?i)token|otp|passcode|nonce|(?:^|_)(?:reset|activation|invite|invitation|verification|"
                    r"confirmation|recovery|auth)_?(?:code|key)(?:$|_)")
_DIGEST = re.compile(r"^(?:OpenSSL::)?Digest::(MD5|SHA1|SHA256|SHA384|SHA512|SHA2)$")
_HASHING = ("hexdigest", "digest", "base64digest")
_COMPARE = ("==", "!=", "===", "eql?", "secure_compare")


def _algorithm(project, e: Expr) -> tuple[str, Expr | None]:
    """(algorithm, hashed value) of a digest call, or ("", None)."""
    recv, args = e.receiver, e.args
    m = _DIGEST.match(const(recv))
    if m:
        return m.group(1), args[0] if args else None
    if recv is None:
        return "", None
    if const(recv) == "OpenSSL::Digest" and len(args) == 2:
        v = evaluate(project, args[0])
        return (str(v.value).upper().replace("-", ""), args[1]) if v.known else ("", None)
    if recv.kind == "call" and recv.name == "new":
        m = _DIGEST.match(const(recv.receiver))
        if m:
            return m.group(1), args[0] if args else None
        if const(recv.receiver) == "OpenSSL::Digest" and recv.args:
            v = evaluate(project, recv.args[0])
            return (str(v.value).upper().replace("-", ""), args[0] if args else None) if v.known else ("", None)
    return "", None


_HASHED = re.compile(r"(?i)encrypted|hashed|crypted|digest|_hash")
_SLOW = re.compile(r"(?:BCrypt|Argon2|SCrypt)(?:::|$)")
_RECORD_WRITES = ("update", "update!", "create", "create!", "new", "assign_attributes", "update_columns",
                  "update_attributes", "update_attributes!", "find_by", "find_by!", "where", "find_or_create_by")


def _passwords(value: Expr) -> list[Expr]:
    """The plain passwords in `value`; a column that already holds a hash is not one."""
    return [x for x in subtree(value) if _PASSWORD.match(ident(x)) and not _HASHED.search(ident(x))
            and not (x.kind == "call" and const(x.receiver) in ("Dir", "FileUtils"))]


def _digest_attr(name: str) -> bool:
    return bool(_HASH_STORE.search(name)) and not _NOT_A_SECRET_HASH.search(name)


def _has_digest(project, e: Expr) -> bool:
    return any(x.kind == "call" and x.name in _HASHING and _algorithm(project, x)[0] for x in subtree(e))


def _column(e: Expr) -> str:
    """The attribute of a record that an operand of a comparison reads."""
    if e.kind == "call" and (e.receiver is not None or not e.args):
        return ident(e)
    name = ident(e)
    return name if re.search(r"(?i)digest|encrypted|crypted", name) else ""


def _sink(e: Expr, parent: Expr | None) -> bool:
    """Is the bare digest `e` written to, or compared with, a record's password or digest attribute?"""
    if parent is None or parent.kind != "call":
        return False
    name = parent.name
    if name in _COMPARE:
        others = [x for x in (parent.receiver, *parent.args) if x is not None and x is not e]
        return any(_digest_attr(_column(x)) and const(root_of(x)) not in ("ENV",) for x in others)
    if name in _RECORD_WRITES:
        hashes = [parent.kwargs] + [a.kwargs for a in parent.args if a.kind == "hash"]
        return any(v is e and _digest_attr(key_name(k)) for h in hashes for k, v in h.items())
    if not parent.args or parent.args[-1] is not e:
        return False
    if name in ("update_column", "update_attribute", "write_attribute"):
        return _digest_attr(str(parent.args[0].value))
    if name == "[]=":
        return (parent.receiver is not None and parent.receiver.kind == "self"
                and _digest_attr(str(parent.args[0].value)))
    return name.endswith("=") and parent.receiver is not None and _digest_attr(name[:-1])


_PASSWORD_COLUMN = re.compile(r"(?i)password|passwd|pwd|passphrase|crypted_pass")
_BESIDE_A_PASSWORD = re.compile(r"(?i)token|salt|reset|hint|_at$|_by$|count|length")


def _password_column(name: str) -> bool:
    return bool(_PASSWORD_COLUMN.search(name)) and not (_BESIDE_A_PASSWORD.search(name)
                                                        or _NOT_A_SECRET_HASH.search(name))


def _into_password_column(e: Expr, ctx) -> bool:
    """Is the digest, or what is built from it, written to or compared with a password column? The name of the
    hashed value does not matter then."""
    if any(_password_column(t) for t in ctx.targets):
        return True
    child = e
    for parent in reversed(ctx.parents):
        if parent.kind == "call":
            name, args = parent.name, parent.args
            if name in _COMPARE:
                if any(_password_column(_column(x) or ident(x)) for x in (parent.receiver, *args)
                       if x is not None and x is not child):
                    return True
            elif name in _RECORD_WRITES or name == "update_all":
                hashes = [parent.kwargs] + [a.kwargs for a in args if a.kind == "hash"]
                if any(_password_column(key_name(k)) and any(x is e for x in subtree(v))
                       for h in hashes for k, v in h.items()):
                    return True
            elif name in ("update_column", "update_attribute", "write_attribute", "[]=") and len(args) == 2:
                if args[1] is child and _password_column(str(args[0].value)):
                    return True
            elif name.endswith("=") and args and args[-1] is child and _password_column(name[:-1]):
                return True
        child = parent
    return False


def weak_hash(project, routes, out) -> None:
    for u in units(project):
        for e, ctx in walk(project, u.stmts):
            if e.kind != "call" or e.name not in _HASHING:
                continue
            algorithm, value = _algorithm(project, e)
            if value is None or algorithm not in ("MD5", "SHA1", "SHA256", "SHA384", "SHA512", "SHA2"):
                continue
            target = ctx.targets[-1] if ctx.targets else ""
            if any(_NOT_A_SECRET_HASH.search(n) for n in (u.name, *ctx.targets)):
                continue
            parent = ctx.parents[-1] if ctx.parents else None
            # the fast digest is only the input of a slow hash
            if any(_SLOW.match(const(x)) for p in ctx.parents for x in subtree(p)):
                continue
            # two digests of typed and configured values, compared in constant time: nothing is stored
            if parent is not None and parent.name in _COMPARE and all(
                    _has_digest(project, x) for x in (*parent.args, parent.receiver)
                    if x is not None and const(x) not in ("Rack::Utils", "ActiveSupport::SecurityUtils")):
                continue
            weak = algorithm in ("MD5", "SHA1")
            passwords = _passwords(value)
            if passwords:
                bare = any(value is x for x in passwords)
                certain = (weak or bare) and _sink(e, parent) and unconditional(project, u, ctx)
                out.add("RB-CRY-001", "high", "Password hashed with a fast digest",
                        f"A password is hashed with {algorithm}. Use bcrypt, scrypt or Argon2.",
                        u.file, e.line, certain)
            elif (not any(const(x) == "SecureRandom" for x in subtree(value))
                  and _into_password_column(e, ctx)):
                out.add("RB-CRY-001", "high", "Password hashed with a fast digest",
                        f"A password column is filled from, or compared with, a bare {algorithm} digest. Use "
                        "bcrypt, scrypt or Argon2.", u.file, e.line, False)
            elif (weak and (_TOKEN.search(target) or _TOKEN.search(u.name))
                  and not any(const(x) == "SecureRandom" for x in subtree(value))):
                out.add("RB-CRY-001", "medium", "Token made with a weak digest",
                        f"A token is derived with {algorithm}. Generate it with SecureRandom.",
                        u.file, e.line, False)


# -- RB-CRY-002 ----------------------------------------------------------------
def _cipher(project, e: Expr) -> str:
    """The lower-case algorithm of `OpenSSL::Cipher...new(...)`, or ""."""
    if e.kind != "call" or e.name != "new":
        return ""
    name = const(e.receiver)
    if not name.startswith("OpenSSL::Cipher"):
        return ""
    words = [name.split("::", 2)[2]] if name.count("::") == 2 and not name.endswith("::Cipher") else []
    for a in e.args:
        v = evaluate(project, a)
        if v.known:
            words.append(str(v.value))
    return "-".join(words).lower()


def _weakness(algorithm: str) -> str:
    """What is weak. REVIEW only: key wrapping and file formats force these on their users."""
    if "ecb" in algorithm:
        return "ECB mode"
    if re.match(r"des-?ede|des3", algorithm):
        return "triple DES"
    m = re.match(r"(des|rc4|rc2)(?![a-z])", algorithm)
    return m.group(1).upper() if m else ""


def _literal_iv(project, e: Expr) -> bool:
    if e.kind == "call" and e.name == "*" and e.receiver is not None:
        e = e.receiver
    v = evaluate(project, e)
    return v.known and isinstance(v.value, str)


def ciphers(project, routes, out) -> None:
    for u in units(project):
        nodes = list(walk(project, u.stmts))
        for e, ctx in nodes:
            algorithm = _cipher(project, e)
            if not algorithm:
                continue
            var = target_name(ctx.stmt) if ctx.stmt is not None and ctx.stmt.expr is e else ""
            used: dict = {}
            passed = False
            for x, _ in nodes:
                if x.kind != "call" or not var:
                    continue
                if x.receiver is not None and ident(x.receiver) == var:
                    used.setdefault(x.name, []).append(x)
                for a in (*x.args, *x.kwargs.values()):
                    held = a.args or list(a.kwargs.values()) if a.kind in ("array", "hash") else [a]
                    passed = passed or any(ident(y) == var and y.receiver is None for y in held)
            what = _weakness(algorithm)
            if what:
                out.add("RB-CRY-002", "high", "Weak cipher", f"{what} is used. Use AES-256-GCM.",
                        u.file, e.line, False)
            if "encrypt" not in used:
                continue
            for x in used.get("iv=", []):
                if x.args and _literal_iv(project, x.args[0]):
                    out.add("RB-CRY-002", "high", "Fixed initialization vector",
                            "The IV is a fixed value, so equal plaintexts give equal ciphertexts. Use random_iv.",
                            u.file, x.line, False)
            last = u.stmts[-1].expr if u.stmts else None
            returned = last is not None and ident(last) == var
            if not {"iv=", "random_iv"} & set(used) and not passed and not returned and "ecb" not in algorithm:
                out.add("RB-CRY-002", "medium", "Cipher used without an initialization vector",
                        "Data is encrypted and no IV is set, so a zero IV is used. Call random_iv.",
                        u.file, e.line, False)


# -- RB-CRY-003 ----------------------------------------------------------------
_SECRET_NAME = re.compile(
    r"(?i)token|otp(?![a-z])|passcode|nonce|secret|password|api_?key|access_?key|session_id|one_time|"
    r"(?:^|_)(?:salt|pin|pin_code)(?:$|_)|(?:reset|activation|invite|invitation|verification|confirmation|"
    r"recovery|auth)_?(?:code|key|number)")
_NOT_SECRET = re.compile(r"(?i)jitter|sample|colou?r|test|fake|demo|dummy|retry|delay|backoff|question|length|size|"
                         r"index|count|interval")


def _insecure_random(e: Expr) -> bool:
    if e.kind != "call":
        return False
    r = e.receiver
    if e.name == "rand":
        return r is None or const(r) in ("Random", "Kernel") or \
            (r.kind == "call" and r.name == "new" and const(r.receiver) == "Random")
    return e.name in ("sample", "shuffle") and r is not None and "random" not in e.kwargs


def weak_random(project, routes, out) -> None:
    for u in units(project):
        for e, ctx in walk(project, u.stmts):
            if not _insecure_random(e):
                continue
            names = [*ctx.targets, u.name]
            names += [key_name(k) for p in ctx.parents for k, v in p.kwargs.items() if any(x is e for x in subtree(v))]
            if any(_NOT_SECRET.search(n) for n in names if n) or not any(_SECRET_NAME.search(n) for n in names):
                continue
            out.add("RB-CRY-003", "medium", "Security value from a predictable generator",
                    "rand / sample are predictable. Use SecureRandom.", u.file, e.line, False)


# -- RB-INT-002 ----------------------------------------------------------------
# certain only for these clients
_CLIENT = re.compile(r"(?:Net::HTTP|Faraday|HTTParty|RestClient|Excon|Redis|RedisClient)(?:::|$)")
_HTTP = re.compile(r"(?:Typhoeus|HTTP)(?:::|$)")
_VERIFY_NONE = re.compile(r"(?:^|::)VERIFY_NONE$")


def _is_none(e: Expr) -> bool:
    return bool(_VERIFY_NONE.search(const(e)))


def _off(project, e: Expr) -> bool:
    v = evaluate(project, e)
    return v.known and v.value is False


def _none_mode(project, e: Expr) -> bool:
    lit = evaluate(project, e)
    return _is_none(e) or (lit.known and str(lit.value).lower() in ("none", "verify_none"))


def _connections(project, u) -> dict:
    """Variable name -> "client", "tls" (a client's TLS context) or "server", for the variables of a class or file."""
    hit = project.cache.get("rb_connections")
    if hit is None:
        hit = project.cache["rb_connections"] = {}
        for other in units(project):
            names = hit.setdefault((other.file, other.cls), {})
            nodes = list(walk(project, other.stmts))
            for e, ctx in nodes:
                made = ctx.stmt.expr if ctx.stmt is not None and ctx.stmt.kind in ("assign", "opassign") else None
                if made is e and e.kind == "call" and e.name == "new":
                    if const(e.receiver) == "Net::HTTP":
                        names[target_name(ctx.stmt)] = "client"
                    elif const(e.receiver) == "OpenSSL::SSL::SSLContext":
                        names.setdefault(target_name(ctx.stmt), "context")
                if e.kind == "call" and e.name in ("start", "new") and const(e.receiver) == "Net::HTTP" \
                        and e.block is not None and e.block.params:
                    names[e.block.params[0]] = "client"
            for e, _ in nodes:
                if e.kind == "call" and e.name == "new" and const(e.receiver).startswith("OpenSSL::SSL::SSL"):
                    role = "server" if const(e.receiver).endswith("Server") else "tls"
                    for a in e.args:
                        if names.get(ident(a)) in ("context", "tls"):
                            names[ident(a)] = role
    return hit.get((u.file, u.cls), {})


def tls_verify(project, routes, out) -> None:
    def add(u, line, certain):
        out.add("RB-INT-002", "high", "TLS certificate verification disabled",
                "The server certificate is not checked, so the connection can be intercepted.",
                u.file, line, certain)

    for u in units(project):
        httparty = u.cls is not None and "HTTParty" in project.ancestors(u.cls)
        for e, ctx in walk(project, u.stmts):
            # a server's verify mode is about client certificates, and asking for none is the default
            if any(p.kind == "call" and p.name in ("ssl_bind", "==", "!=", "===") for p in (*ctx.parents, e)):
                continue
            sure = unconditional(project, u, ctx)
            if _is_none(e):
                # a fallback for any use of the constant that the forms below do not name
                writer = next((p for p in ctx.parents if p.kind == "call" and p.name == "verify_mode="), None)
                if writer is None or _connections(project, u).get(ident(writer.receiver or writer)) != "server":
                    add(u, e.line, False)
                continue
            if e.kind not in ("call", "hash"):
                continue
            receiver = _connections(project, u).get(ident(e.receiver)) if e.receiver is not None else None
            if e.name == "const=" and len(e.args) == 2 and const(e.args[0]).endswith("VERIFY_PEER") \
                    and _is_none(e.args[1]):
                add(u, e.line, False)
            elif e.name == "verify_mode=" and e.args and _is_none(e.args[-1]) and receiver != "server":
                add(u, e.args[-1].line, sure and receiver in ("client", "tls"))
            elif e.name == "verify_hostname=" and e.args and _off(project, e.args[0]):
                add(u, e.line, False)
            head = root_of(e)
            own = httparty and (e.name in ("get", "post", "put", "patch", "delete") and e.receiver is not None
                                and ident(e.receiver) == "class" or head is not None and head.name == "default_options")
            client = bool(_CLIENT.match(const(head))) or own
            http = client or bool(_HTTP.match(const(head))) or httparty and e.name in ("get", "post", "put", "delete")
            if e.name == "[]=" and len(e.args) == 2 and _off(project, e.args[1]):
                key = str(e.args[0].value)
                if key in ("ssl_verify_peer", "verify", "verify_ssl") and client:
                    add(u, e.line, sure)
            hashes = list(e.kwargs.items())
            if e.name == "redis=":                               # Sidekiq's `config.redis = {...}`
                hashes += [kv for a in e.args if a.kind == "hash" for kv in a.kwargs.items()]
                client = http = True
            for key, v in hashes:
                key = key_name(key)
                if key in ("verify_mode", "ssl_verify_mode", "openssl_verify_mode"):
                    if _none_mode(project, v):
                        add(u, v.line, sure and client)
                elif key in ("ssl_verifypeer", "ssl_verify_peer") and _off(project, v):
                    add(u, v.line, sure and client)
                elif key == "verify_ssl" and _off(project, v):
                    add(u, v.line, sure and client)
                elif key == "verify_peer" and _off(project, v):
                    add(u, v.line, False)
                elif key == "verify" and _off(project, v) and http:
                    add(u, v.line, sure and client)
                elif key in ("ssl", "ssl_params") and v.kind == "hash":
                    for k, x in v.kwargs.items():
                        k = key_name(k)
                        if k == "verify" and _off(project, x) or k == "verify_mode" and _none_mode(project, x):
                            add(u, x.line, sure and client)


# -- RB-AUTH-004 ---------------------------------------------------------------
def _jwt(e: Expr) -> str:
    return e.name if e.kind == "call" and const(e.receiver) == "JWT" else ""


def _options(args: list[Expr], kwargs: dict) -> dict:
    out = {key_name(k): v for a in args if a.kind == "hash" for k, v in a.kwargs.items()}
    out.update({key_name(k): v for k, v in kwargs.items()})
    return out


def _unverified(project, e: Expr) -> bool:
    if len(e.args) < 3:
        return False
    return evaluate(project, e.args[2]).can_be(lambda v: v is False)


def _none_algorithm(project, algorithm: Expr | None) -> bool:
    if algorithm is None:
        return False
    v = evaluate(project, algorithm)
    items = v.value if v.known and isinstance(v.value, list) else [v]
    return any(x.can_be(lambda a: str(a).lower() == "none") for x in items)


def _verifies_token(project, e: Expr) -> bool:
    """A decode that checks the signature: by a key, a key block or a JWKS."""
    if _jwt(e) != "decode" or not e.args or _unverified(project, e):
        return False
    opts = _options(e.args[3:], e.kwargs)
    if _none_algorithm(project, opts.get("algorithm") or opts.get("algorithms")):
        return False
    keyed = len(e.args) > 1 and e.args[1].kind != "nil"
    return keyed or len(e.args) > 2 or e.block is not None or "jwks" in opts


def _same(e: Expr) -> str:
    """What a token expression reads, so that two reads of one token can be matched."""
    return ".".join(str(ident(x) or const(x)) for x in subtree(e) if ident(x) or const(x))


def _covers(project, u, verified: tuple, peek: tuple) -> bool:
    """Is the token verified on every way on from the unverified read? A condition that the read is not under
    counts only when it raises otherwise; `None` is a branch of its own."""
    raising = {id(x.cond) for x in statements(project, u.stmts) if x.kind == "if" and x.then and not x.orelse
               and (x.then[-1].kind == "raise" or x.then[-1].expr is not None and x.then[-1].expr.kind == "call"
                    and x.then[-1].expr.name in ("raise", "fail", "error!"))}
    if None in peek:                    # a fallback: rescue, `||`, a ternary or a `case`
        return False
    under = {(id(c[0]), c[1]) for c in peek}
    return all(c is not None and ((id(c[0]), c[1]) in under or id(c[0]) in raising) for c in verified)


def jwt(project, routes, out) -> None:
    def add(u, line, text):
        out.add("RB-AUTH-004", "high", "JWT accepted without verification", text, u.file, line, False)

    seen = [(u, e, ctx) for u in units(project) for e, ctx in walk(project, u.stmts) if _jwt(e)]
    verified = [(u, e, ctx) for u, e, ctx in seen if _verifies_token(project, e)]
    for u, e, ctx in seen:
        kind = _jwt(e)
        opts = _options(e.args[2 if kind == "encode" else 3:], e.kwargs)
        algorithm = opts.get("algorithm") or opts.get("algorithms")
        if kind == "encode" and len(e.args) > 2:
            algorithm = e.args[2]
        if algorithm is not None:
            if _none_algorithm(project, algorithm):
                add(u, e.line, "The algorithm `none` signs nothing.")
            elif any(ident(x) in ("alg", "header") for x in subtree(algorithm)):
                add(u, e.line, "The algorithm comes from the token's own header.")
        if kind != "decode" or not _unverified(project, e):
            continue
        token = _same(e.args[0])
        if any(v is u and _same(d.args[0]) == token and _covers(project, u, c.conds, ctx.conds) for v, d, c in verified):
            continue
        text = "The signature is not verified, so anyone can write the token's claims."
        if verified:
            v, d, _ = next((x for x in verified if x[0] is u), verified[0])
            text += f" A verified decode is at {v.file}:{d.line}; check that it covers this token."
        add(u, e.line, text)


RULES = (xxe, weak_hash, ciphers, weak_random, tls_verify, jwt)
