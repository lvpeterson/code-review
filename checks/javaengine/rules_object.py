"""Object-level and property-level findings.

JAVA-AUTHZ-004  an object loaded or changed by an id from the request with no ownership check (IDOR)
JAVA-AUTHZ-006  a role or admin decision read from client input
JAVA-AUTHZ-009  mass assignment: a persistent object bound from the request, or copied onto one
JAVA-AUTHZ-010  an object with a password, secret or token returned from an API route

AUTHZ-004 and 009 share one walk: each handler is read in source order and followed into the project's
own methods (interfaces to their implementations, `_MAX_DEPTH` levels, each method once per set of
argument kinds). A value is a set of tags: `("id", label)` comes from a request id, `("obj", label)`
is an object found by one, `("user",)` comes from the signed-in user, `("req", key)` is an object bound
from the request, `("in", name)` is a request value and `("check", label, negated)` is the result of a
comparison between the user and the object of `label`. `("many", class)` is a list read from a store.

What AUTHZ-004 leaves out needs a proof from the closed list in object_proofs.py. A write is proven by
the checks in force where it stands; a read only if no return and no end of the method is reached
without one. Every finding of this module is REVIEW: the code cannot show what a field means to the
business. Several findings of one cause in one class are one finding that names every handler."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from checks.javaengine import object_proofs, routes_spring, security_spring, sites
from checks.javaengine.object_proofs import checks, only_throws, refusal, refuses, terminates
from checks.javaengine.findings import java_finding
from checks.javaengine.ir import iter_types

_MAX_DEPTH = 4
_USER = ("user",)
_DIRTY = ("dirty",)         # a comparison of this value proves nothing
_NONE: frozenset = frozenset()
_MULTI = ("multi",)         # more than one object or id may be behind the value: no check covers it
# a repository method that answers the signed-in user's own record when it is given the principal
_SELF_LOOKUP = re.compile(r"^(find|get|load|read)(One)?By(Username|UserName|Name|Email|Login|LoginName|Id|UserId)$")
_REQUEST_READS = {"getParameter", "getParameterValues", "getParameterMap", "getHeader", "getHeaders",
                  "getCookies", "getQueryString", "getInputStream", "getReader", "getFirst", "queryParam",
                  "pathVariable", "getPart"}
_EITHER = {"orElse", "orElseGet", "or", "requireNonNullElse", "requireNonNullElseGet", "firstNonNull",
           "defaultIfNull"}
_MAP_BODIES = {"Map", "JsonNode", "ObjectNode", "JSONObject"}

_STORE_TYPES = {"EntityManager", "Session", "JdbcTemplate", "NamedParameterJdbcTemplate", "JdbcClient",
                "SqlSession", "SqlSessionTemplate", "MongoTemplate"}
_STORE_PACKAGES = ("jakarta.persistence.", "javax.persistence.", "org.hibernate.",
                   "org.springframework.jdbc.", "org.apache.ibatis.", "org.mybatis.",
                   "org.springframework.data.")
_STORE_NAME = re.compile(r"(Repository|Repo|Dao|DAO|Mapper)(Impl)?$")
_NOT_STORE = {"ObjectMapper", "ModelMapper", "JsonMapper", "XmlMapper", "YAMLMapper", "BeanMapper",
              "RowMapper", "DozerBeanMapper"}
_DELETE = re.compile(r"^(delete|remove|destroy|purge|erase)")
_WRITE = re.compile(r"^(update|save|insert|merge|persist|set|modify|change|reset|enable|disable|cancel|"
                    r"approve|reject|mark|increment|decrement|add|create)")
_READ = re.compile(r"^(find|get|select|load|query|read|fetch|search|list|one|retrieve)")
_CHECK_NAME = re.compile(r"^(check|verify|assert|validate|ensure|authori[sz]e|require|can[A-Z]|has[A-Z]|"
                         r"is[A-Z]\w*(Owner|Allowed|Permitted))")
_USER_CALLS = {"getCurrentUser", "getCurrentUserId", "getLoginUser", "getLoginName", "getSysUser",
               "getUserId", "currentUser", "getCurrentUsername", "getPrincipal", "getUsername",
               "getLoginUserId", "getAuthenticatedUser", "getAuthentication"}
_USER_TYPES = {"Principal", "Authentication", "UserDetails", "JwtAuthenticationToken", "OAuth2User",
               "Jwt", "SecurityContext", "OidcUser", "UsernamePasswordAuthenticationToken"}
_USER_ANNOTATION = re.compile(r"AuthenticationPrincipal|CurrentUser|LoginUser|AuthUser|CurrentAccount")
_REQUEST_BINDING = {"RequestBody", "ModelAttribute"}
_VALUE_BINDING = {"RequestParam", "QueryParam", "FormParam", "MatrixParam", "RequestHeader",
                  "HeaderParam", "CookieValue", "CookieParam", "RequestPart"}
_PATH_BINDING = {"PathVariable", "PathParam"}
_HARMLESS = {"Valid", "Validated", "NotNull", "NotEmpty", "NotBlank", "Nullable", "NonNull"}
_SIMPLE = {"String", "Long", "Integer", "Short", "Byte", "UUID", "BigInteger", "BigDecimal", "Boolean",
           "long", "int", "short", "byte", "boolean", "char", "double", "float", "Double", "Float"}
_FRAMEWORK = {"HttpServletRequest", "HttpServletResponse", "HttpSession", "Model", "ModelMap", "Map",
              "BindingResult", "Errors", "Pageable", "Sort", "Locale", "RedirectAttributes",
              "ServerWebExchange", "ServerHttpRequest", "WebRequest", "MultipartFile", "UriInfo",
              "SessionStatus", "UriComponentsBuilder", "InputStream", "Reader", "OutputStream", "Writer"}
_COLLECTIONS = {"List", "Set", "Collection", "Iterable", "ArrayList", "HashSet"}
_ID_WORDS = {"id", "ids", "uid", "uuid", "guid"}
_KEY_WORDS = _ID_WORDS | {"slug", "key", "code", "number", "no", "ref", "reference", "token", "username",
                          "email", "login", "name"}
_OWNER_WORDS = ("user", "owner", "author", "account", "customer", "tenant", "createdby", "createby")
_OWNER_IDS = {"userid", "accountid", "customerid", "ownerid", "tenantid", "memberid"}
_SENSITIVE = {"role", "roles", "roleid", "roleids", "rolename", "admin", "superuser", "authorities",
              "permissions", "enabled", "disabled", "active", "locked", "verified", "passwordhash",
              "hashedpassword", "salt", "balance", "credit", "owner", "ownerid", "userid", "status",
              "tenantid", "createdby", "createby"}
_SECRET = re.compile(r"(password|passwordhash|passwd|pwd|secret|token|salt|apikey|privatekey)$|^hash$")
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_MANY = {"List", "Set", "Collection", "Iterable", "Page", "Slice", "Stream", "Flux"}
_MAX_NAMES = 20
# calls that make another object out of the one they are given
_CONVERTERS = {"map", "convertValue", "updateValue"}
# a class that extends one of these MyBatis-Plus types stores objects
_PLUS_STORES = {"IService", "ServiceImpl", "BaseMapper"}


def _simple(name: str | None) -> str:
    return (name or "").split("<", 1)[0].replace("[]", "").replace("...", "").strip().rsplit(".", 1)[-1]


def _words(name: str) -> list[str]:
    return [w.lower() for w in _CAMEL.sub("_", name).replace("-", "_").split("_") if w]


def _flat(name: str) -> str:
    out = name.replace("_", "").lower()
    return out[2:] if out.startswith("is") and len(out) > 4 else out


def _idish(name: str, keys: bool = False) -> bool:
    words = _words(name)
    return bool(words) and words[-1] in (_KEY_WORDS if keys else _ID_WORDS)


def _ann(annotations, *names: str):
    return sites.annotation(annotations, *names)


def _field_label(key, prop: str):
    """The label of the field `prop` of a request object; in a callee the key is a label itself."""
    return f"{key}.{prop}" if isinstance(key, str) else ("f", key, prop)


def _ids(tags) -> frozenset:
    return frozenset(t[1] for t in tags if t[0] in ("id", "obj"))


def _not_user(tags: frozenset) -> frozenset:
    """The same value, no longer known to be the signed-in user."""
    return (tags - {_USER}) | {("other",)} if _USER in tags else tags


def _several(tags: frozenset) -> frozenset:
    """A value that may be one of several: not the user, and no comparison of it proves anything."""
    tags = _not_user(tags)
    return tags | {_DIRTY, _MULTI} if any(t[0] in ("id", "obj", "req") for t in tags) else tags


def _shape(n):
    """An expression without its positions."""
    if isinstance(n, dict):
        return tuple((k, _shape(v)) for k, v in sorted(n.items()) if k != "line")
    return tuple(map(_shape, n)) if isinstance(n, list) else n


def _more_than_one(cond: dict) -> bool:
    """The arms of `c ? a : b`, nested ones too, may give two different objects. `null` and a refusal
    are none; `.get()` and `.orElseThrow()` give the object of what they are called on."""
    shapes, stack = set(), [cond]
    while stack:
        e = stack.pop()
        if not isinstance(e, dict):
            continue
        while e.get("k") == "cast" or e.get("k") == "call" and isinstance(e.get("obj"), dict) and \
                (e.get("name") == "orElseThrow" or e.get("name") == "get" and not e.get("args")):
            e = e["e"] if e["k"] == "cast" else e["obj"]
        if e.get("k") == "cond":
            stack += [e.get("a"), e.get("b")]
        elif not (e.get("k") == "lit" and e.get("t") == "null" or refusal(e)):
            shapes.add(repr(_shape(e)))
    return len(shapes) > 1


def _assigned_twice(m) -> frozenset:
    """The names that get a value more than once anywhere in the method."""
    count: dict = {p.name: 1 for p in m.params}
    for n in sites.walk(m.body or []):
        k, name = n.get("k"), None
        if k == "local" and n.get("init") is not None or k == "foreach":
            name = n.get("name")
        elif k == "assign":
            name = (n.get("target") or {}).get("id")
        elif k == "unary" and str(n.get("op")).endswith(("++", "--")):
            name = (n.get("e") or {}).get("id")
        if name:
            count[name] = count.get(name, 0) + 1
    return frozenset(n for n, c in count.items() if c > 1)


@dataclass
class _Sink:
    labels: frozenset
    kind: str                  # "read" | "write" | "delete"
    text: str
    entity: object = None      # TypeDecl of the object, when known
    checked: frozenset = _NONE
    store: tuple | None = None     # (receiver type, method, FileIR) of a store call
    state: str = ""                # of a read: "bad" (given out unchecked), "safe" or undecided
    loose: bool = False            # one of several ids reaches it: no check is a proof


@dataclass
class _Out:
    """What one method does with its arguments."""
    sinks: list = field(default_factory=list)
    checked: set = field(default_factory=set)      # labels checked on every path to this place
    thrown: set = field(default_factory=set)       # those whose failed check also stops the callers
    must: set | None = None                        # `thrown` at every return
    compared: frozenset | None = None              # the comparisons that every returned value carries
    false_return: bool = False                     # some path returns the literal false
    other_return: bool = False                     # some path returns what is not the current user
    notes: dict = field(default_factory=dict)      # text -> None, in order
    saves: list = field(default_factory=list)      # (req key, store is a MyBatis mapper, fields set before)
    passed: list = field(default_factory=list)     # (req key, store type, method, FileIR): store calls
    escaped: set = field(default_factory=set)      # req keys handed to code that was not read
    used: set = field(default_factory=set)         # request values handed to a call or stored elsewhere
    nulled: set = field(default_factory=set)       # fields set to null
    sets: dict = field(default_factory=dict)       # req key -> {field: always}
    roles: dict = field(default_factory=dict)      # (file, line) -> text: a role set from request input
    copies: list = field(default_factory=list)     # (file, line, req key, target TypeDecl)
    returns: frozenset = _NONE


class _Project:
    """Facts about the project's types, read once."""

    def __init__(self, model) -> None:
        self.model = model
        self.index = model.index
        self.bodies = {id(b.m): b for b in sites.bodies(model)}
        self.methods = {}
        for f in model.files:
            for t in iter_types(f):
                for m in t.methods:
                    if not m.name.startswith("lambda$"):
                        self.methods.setdefault((f.path, m.line), (t, m))
        self.repos = routes_spring._Discovery(model)
        self.memo: dict = {}
        self._mapped: set | None = None
        self._fields: dict = {}

    def kind_of_type(self, t) -> str:
        """"entity" for a JPA entity, mapped superclass or Mongo document, else ""."""
        for x in [t, *self.index.supertypes(t)]:
            if _ann(x.annotations, "Entity", "Document", "MappedSuperclass"):
                return "entity"
        return ""

    def fields(self, t) -> dict:
        """name -> (field, declaring type), supertypes included."""
        got = self._fields.get(id(t))
        if got is None:
            got = self._fields[id(t)] = {}
            for x in [t, *self.index.supertypes(t)]:
                for fld in x.fields:
                    if "static" not in fld.modifiers:
                        got.setdefault(fld.name, (fld, x))
        return got

    def accessor(self, t, prefixes: tuple, name: str):
        wanted = {p + name[0].upper() + name[1:] for p in prefixes}
        if name.startswith("is") and len(name) > 2 and name[2].isupper():
            wanted |= {p + name[2:] for p in prefixes}
        for x in [t, *self.index.supertypes(t)]:
            for m in x.methods:
                if m.name in wanted and "static" not in m.modifiers:
                    return m
        return None

    def lombok(self, t, fld, *names: str) -> bool:
        for a in [*fld.annotations, *[a for x in [t, *self.index.supertypes(t)] for a in x.annotations]]:
            if a.name.rsplit(".", 1)[-1] in names:
                return "NONE" not in str(a.args.get("value", ""))
        return False

    def ignored_names(self, t) -> set:
        out: set = set()
        for x in [t, *self.index.supertypes(t)]:
            a = _ann(x.annotations, "JsonIgnoreProperties")
            if a is None or "allowGetters" in a.args:
                continue
            f = self.index.file_of(x)
            value = a.args.get("value")
            out |= set((value and self.index.string_values(value, f, x)) or [])
        return out

    def hidden(self, t, name: str, fld, direction: str) -> bool:
        """Jackson keeps the field out of requests ("in") or responses ("out")."""
        getter = self.accessor(t, ("get", "is"), name)
        setter = self.accessor(t, ("set",), name)
        annotations = [*fld.annotations, *(getter.annotations if getter else []),
                       *(setter.annotations if setter else [])]
        # @JsonProperty on the accessor of this direction opens what @JsonIgnore on the other one closed
        mine = setter if direction == "in" else getter
        opened = mine is not None and _ann(mine.annotations, "JsonProperty") is not None \
            and _ann([*fld.annotations, *mine.annotations], "JsonIgnore") is None
        if name in self.ignored_names(t) or \
                (not opened and _ann(annotations, "JsonIgnore", "JsonbTransient")):
            return True
        if direction == "out" and any("JsonIgnore" in str(a.args) for a in
                                      [*fld.annotations, *t.annotations] if a.name.rsplit(".", 1)[-1]
                                      in ("Getter", "Data", "Value")):
            return True
        prop = _ann(annotations, "JsonProperty")
        access = prop.args.get("access") if prop else None
        wanted = "READ_ONLY" if direction == "in" else "WRITE_ONLY"
        if access is not None and (access.get("name") or access.get("id")) == wanted:
            return True
        return direction == "out" and _ann(annotations, "JsonView") is not None

    def unstored(self, fld) -> bool:
        """The field is no column that a save writes."""
        if "transient" in fld.modifiers or _ann(fld.annotations, "Transient"):
            return True
        a = _ann(fld.annotations, "Column", "JoinColumn")
        return a is not None and all((a.args.get(n) or {}).get("v") is False
                                     for n in ("insertable", "updatable"))

    def sensitive(self, t, form: bool) -> list:
        """The sensitive fields a request can set on `t`."""
        out = []
        for name, (fld, owner) in self.fields(t).items():
            key = _flat(name)
            if key not in _SENSITIVE or "final" in fld.modifiers or _ann(fld.annotations, "Id") or \
                    self.unstored(fld) or \
                    (len(key) > 2 and key.endswith("id") and t.name.lower().endswith(key[:-2])
                     and key[:-2] != "user") or (key == "userid" and t.name.lower().endswith("user")):
                continue
            settable = ("public" in fld.modifiers or self.accessor(t, ("set",), name)
                        or self.lombok(t, fld, "Data", "Setter")
                        or (not form and self.accessor(t, ("get", "is"), name)))
            if settable and (form or not self.hidden(t, name, fld, "in")):
                out.append(name)
        return out

    def exposed(self, t) -> list:
        """The secret fields that a response of `t` contains."""
        out = []
        for name, (fld, owner) in self.fields(t).items():
            if not _SECRET.search(name.replace("_", "").lower()) or \
                    _simple(fld.type) not in ("String", "byte", "char"):
                continue
            getter = self.accessor(t, ("get",), name)
            body = getter.body if getter else None
            if body and len(body) == 1 and body[0].get("k") == "return" \
                    and (body[0].get("e") or {}).get("k") == "lit":
                continue        # the getter answers a constant
            readable = ("public" in fld.modifiers or getter
                        or self.lombok(t, fld, "Data", "Getter", "Value") or t.kind == "record")
            if readable and not self.hidden(t, name, fld, "out"):
                out.append(name)
        return out

    def mapper_types(self) -> set:
        """ids of the classes a MyBatis-style mapper takes or returns."""
        if self._mapped is None:
            self._mapped = set()
            for f in self.model.files:
                for t in iter_types(f):
                    if t.kind == "class" and _ann(t.annotations, "TableName"):
                        self._mapped.add(id(t))
                    if t.kind == "interface" and not self.mapstruct(t) \
                            and (t.name.endswith("Mapper") or _ann(t.annotations, "Mapper")):
                        for m in t.methods:
                            for text in [m.return_type or "", *[p.type for p in m.params]]:
                                got = self.index.resolve_type(_inner(text), f)
                                if got is not None and got.kind == "class":
                                    self._mapped.add(id(got))
            # supertypes come without their type arguments: what MyBatis-Plus stores is read off the calls
            for body in self.bodies.values():
                for s in body.calls:
                    if s.node["k"] == "call" and _WRITE.match(s.name) and self.plus_store(s.owner, body.f):
                        for a in s.args:
                            q = body.type_of(a)
                            got = self.index.resolve_type(q, body.f) if q else None
                            if got is not None and got.kind == "class":
                                self._mapped.add(id(got))
        return self._mapped

    def mapstruct(self, t) -> bool:
        return any(a.name.startswith("org.mapstruct") for a in t.annotations) or \
            any(i.startswith("org.mapstruct") for i in self.index.file_of(t).imports)

    def plus_store(self, type_q: str | None, f) -> bool:
        t = self.index.resolve_type(type_q, f) if type_q else None
        return t is not None and any(_simple(x) in _PLUS_STORES for y in [t, *self.index.supertypes(t)]
                                     for x in [*y.extends, *y.implements])

    def store(self, type_q: str | None, f) -> str:
        """"" when the receiver is not a place objects are kept, else "jdbc", "em", "mapper" or "repo"."""
        if not type_q:
            return ""
        name = _simple(type_q)
        t = self.index.resolve_type(type_q, f)
        if t is None:
            if name in _STORE_TYPES:
                if "." in type_q and not type_q.startswith(_STORE_PACKAGES):
                    return ""
                return "em" if name in ("EntityManager", "Session") else "jdbc"
            if name in _NOT_STORE or not _STORE_NAME.search(name):
                return ""
            return "mapper" if name.endswith("Mapper") else "repo"
        if self.mapstruct(t):
            return ""
        if t.kind == "interface" and (self.repos._repo_entity(t)[0] or _ann(t.annotations, "Mapper",
                                                                            "Repository")):
            return "mapper" if _ann(t.annotations, "Mapper") else "repo"
        if any(_simple(x).startswith("PanacheEntity") or _simple(x).startswith("PanacheRepository")
               for x in [*t.extends, *t.implements]):
            return "repo"
        if name in _NOT_STORE or not _STORE_NAME.search(name):
            return ""
        return "mapper" if name.endswith("Mapper") else "repo"

    def entity_of(self, type_q: str, f, call: dict, targets: list):
        """The class of the object a store call is about."""
        t = self.index.resolve_type(type_q, f)
        if t is not None:
            entity = self.repos._repo_entity(t)[1]
            if entity:
                return self.index.resolve_type(entity, self.index.file_of(t))
        for a in call.get("args") or []:
            if a.get("k") == "class_lit":
                return self.index.resolve_type(a["type"], f)
        for owner, m in targets:
            of = self.index.file_of(owner)
            for text in [m.return_type or "", *[p.type for p in m.params]]:
                got = self.index.resolve_type(_inner(text), of)
                if got is not None and got.kind == "class":
                    return got
        return None


def _inner(text: str) -> str:
    """`Optional<List<a.B>>` -> `a.B`."""
    while "<" in text and ">" in text:
        text = text[text.index("<") + 1:text.rindex(">")]
    return text.split(",")[-1].replace("? extends ", "").replace("[]", "").strip()


def _leaves(stmts, *kinds: str) -> bool:
    """A statement of one of these kinds is somewhere in `stmts` (lambdas not entered)."""
    stack = list(stmts or [])
    while stack:
        n = stack.pop()
        if isinstance(n, list):
            stack.extend(n)
        elif isinstance(n, dict) and n.get("k") != "lambda":
            if n.get("k") in kinds:
                return True
            stack.extend(v for v in n.values() if isinstance(v, (dict, list)))
    return False


def _arm(case: dict, kind: str) -> list:
    """The statements of a switch case; `case X -> expr;` has the expression alone."""
    body = case.get("body")
    return [{"k": kind, "e": body}] if isinstance(body, dict) else body


class _Walk:
    """One method, read in source order."""

    def __init__(self, project: _Project, body, env: dict, out: _Out, depth: int, fields: dict,
                 changing: bool) -> None:
        self.p = project
        self.body = body
        self.env = env
        self.out = out
        self.depth = depth
        self.fields = fields            # req key -> the TypeDecl bound from the request
        self.changing = changing        # the route is PUT, PATCH or DELETE
        self.branch = 0
        self.lambdas = 0                # a return in one does not leave the method
        self.inside: list = []          # what is checked at each way out of the lambda being read
        self.held: set = set()          # what every way out of the last lambda had checked
        self.done: dict = {}            # req key -> the fields set on every path up to here
        self.twice = _assigned_twice(body.m)

    # -- statements -------------------------------------------------------

    def run(self, stmts) -> None:
        """The whole method."""
        self.block(stmts)
        if not terminates(stmts):
            self.leave()
            self.arrive()
        for s in self.out.sinks:
            s.state = s.state or "safe"

    def leave(self) -> None:
        """A way out of the method or the round: what was read and is not checked here is given out."""
        for s in self.out.sinks:
            if s.kind == "read" and not s.state and not s.labels <= self.out.checked:
                s.state = "bad"

    def arrive(self) -> None:
        out = self.out
        out.must = set(out.thrown) if out.must is None else out.must & out.thrown

    def block(self, stmts) -> None:
        for s in stmts or []:
            if isinstance(s, dict):
                self.statement(s)

    def statement(self, s: dict) -> None:
        k = s.get("k")
        if k == "local":
            init = s.get("init") or {}
            got = self.value(s.get("init"))
            if not got and init and init.get("t") != "null":
                got = frozenset({("other",)})      # holds something, if not on every path the current user
            self.env[s["name"]] = got
        elif k == "expr":
            self.value(s.get("e"))
        elif k == "return":
            self.returned(s.get("e"))
        elif k == "throw":
            self.value(s.get("e"))
        elif k == "continue":
            self.leave()
        elif k == "if":
            self.condition(s["c"], s.get("then"), s.get("else"))
        elif k == "foreach":
            self.env[s["name"]] = _not_user(self.value(s.get("iter")))
            self.partly(s.get("body"))
        elif k == "switch":
            self.value(s.get("e"))
            for case in s.get("cases") or []:
                self.partly(_arm(case, "expr"))
        elif k == "try":
            self.block(s.get("resources"))
            before = set(self.out.checked), set(self.out.thrown)
            if catches := s.get("catches"):
                # a catch may swallow the refusal: nothing checked inside holds after it
                self.partly(s.get("body"), seal=False)
                for c in catches:
                    self.partly(c.get("body"))
            else:
                self.block(s.get("body"))
            if fin := s.get("fin"):       # it runs when a check in the body has thrown, too
                after = self.out.checked, self.out.thrown
                self.out.checked, self.out.thrown = set(before[0]), set(before[1])
                self.block(fin)
                self.out.checked |= after[0]
                self.out.thrown |= after[1]
        elif k in ("while", "do"):
            self.value(s.get("c"))
            self.partly(s.get("body"))
        elif k == "for":
            self.block(s.get("init"))
            self.value(s.get("c"))
            self.partly(s.get("body"))
            self.branch += 1
            for u in s.get("update") or []:
                self.value(u)
            self.branch -= 1
        elif k in ("block", "sync", "labeled"):
            self.block(s.get("body"))
        elif k == "yield":
            self.returned(s.get("e"), leaves=False)

    def returned(self, e, leaves: bool = True) -> None:
        if leaves and e and e.get("k") == "cond":       # `c ? a : b` returns from one arm or the other
            got = checks(self.value(e.get("c")))
            for arm, negated in (("a", False), ("b", True)):
                before = set(self.out.checked), set(self.out.thrown)
                self.out.checked |= {t[1] for t in got if t[2] == negated}
                self.branch += 1
                self.returned(e.get(arm))
                self.branch -= 1
                self.out.checked, self.out.thrown = before
            if _more_than_one(e):
                self.out.returns = _several(self.out.returns)
            return
        got = self.value(e)
        compared = checks(got)
        self.out.returns |= got - compared
        if self.lambdas:
            self.out.returns |= compared
            if leaves and not refusal(e):
                self.inside.append(set(self.out.checked))
            return
        if e and e.get("k") == "lit" and e.get("v") is False:
            # a false answer that no comparison gave: false shows nothing about the object
            self.out.false_return = True
        else:
            if e and not (e.get("k") == "lit" and e.get("t") == "null") and got != {_USER}:
                self.out.other_return = True
            self.out.compared = compared if self.out.compared is None else self.out.compared & compared
        if leaves:
            # a comparison, unlike the object, can be given out
            if not refusal(e) and not (compared and not _ids(got)):
                self.leave()
            self.arrive()

    def partly(self, stmts, held=_NONE, seal: bool = True) -> None:
        """Statements that run only on some paths: what is checked in them ends with them."""
        out = self.out
        checked, thrown, first = set(out.checked), set(out.thrown), len(out.sinks)
        out.checked |= held
        self.branch += 1
        self.block(stmts)
        self.branch -= 1
        if seal:        # read and checked within: no path leads past it unchecked
            for s in out.sinks[first:]:
                if s.kind == "read" and not s.state and s.labels <= out.checked:
                    s.state = "safe"
        out.checked, out.thrown = checked, thrown

    def condition(self, c: dict, then, other) -> None:
        got = checks(self.value(c))
        holds = {t[1] for t in got if not t[2]}       # shown when the condition is true
        fails = {t[1] for t in got if t[2]}           # shown when it is false
        self.partly(then, holds)
        self.partly(other, fails)
        for held, branch in ((fails, then), (holds, other)):
            if refuses(branch):
                self.out.checked |= held
                if only_throws(branch):
                    self.out.thrown |= held

    # -- expressions ------------------------------------------------------

    def value(self, e) -> frozenset:
        if not isinstance(e, dict):
            return _NONE
        k = e.get("k")
        if k == "name":
            got = self.env.get(e["id"], _NONE)
            return _several(got) if e["id"] in self.twice else got
        if k == "lit":
            return _NONE
        if k == "call":
            return self.call(e)
        if k == "field":
            base = e.get("obj") or {}
            if base.get("k") == "this":
                return self.env.get(e["name"], _NONE)
            return self.member(self.value(base), e["name"])
        if k == "assign":
            got = self.value(e.get("value"))
            target = e.get("target") or {}
            if self.branch:      # a flag set on one path only proves nothing
                got = got - checks(got)
            if target.get("k") == "name":
                self.env[target["id"]] = _not_user(self.assigned(e.get("op"),
                                                             self.env.get(target["id"], _NONE), got))
            else:
                self.value(target)
                self.handed(got)
                self.taken([got])
                base = target.get("obj") or {}
                if target.get("k") == "field" and base.get("k") == "name":
                    self.env[base["id"]] = self.env.get(base["id"], _NONE) | {("set", target.get("name"))}
            return _not_user(got)
        if k == "bin":
            if e.get("op") in ("&&", "||"):
                left = self.value(e.get("l"))
                before = set(self.out.checked), set(self.out.thrown)
                right = self.value(e.get("r"))          # may be skipped
                self.out.checked, self.out.thrown = before
                got = left | right
                return _not_user(got - checks(got)) | object_proofs.combine(e["op"], left, right)
            if e.get("op") in ("==", "!="):
                return self.compare(self.value(e.get("l")), self.value(e.get("r")), e["op"] == "!=")
            parts, stack = [], [e]
            while stack:
                n = stack.pop()
                if isinstance(n, dict) and n.get("k") == "bin" and n.get("op") not in ("==", "!="):
                    stack += [n.get("r"), n.get("l")]
                else:
                    parts.append(n)
            got = frozenset().union(*[self.value(x) for x in parts])
            return _not_user(got - checks(got))
        if k == "unary":
            got = self.value(e.get("e"))
            if e.get("op") == "!":
                return frozenset(("check", t[1], not t[2]) if t[0] == "check" else t for t in _not_user(got))
            return _not_user(got)
        if k == "cond":
            self.value(e.get("c"))
            arms = [self.arm(e.get("a")), self.arm(e.get("b"))]
            got = arms[0] | arms[1]
            got -= checks(got)
            nothing = any((e.get(x) or {}).get("t") == "null" for x in ("a", "b"))
            return _not_user(got) if nothing else _several(got)
        if k in ("cast", "instanceof"):
            return self.value(e.get("e"))
        if k == "index":
            self.value(e.get("idx"))
            return self.value(e.get("obj"))
        if k in ("new", "newarray", "array"):
            got = [self.value(x) for x in (e.get("args") or e.get("items") or [])]
            if k == "new":
                self.taken(got)
            return _not_user(frozenset().union(*got)) if got else _NONE
        if k == "lambda":
            self.lambda_value(e, _NONE)
            return _NONE
        if k == "switch":       # the value is what its arms yield
            returns, self.out.returns = self.out.returns, _NONE
            compared = self.out.compared
            self.value(e.get("e"))
            for case in e.get("cases") or []:
                self.partly(_arm(case, "yield"))
            got, self.out.returns, self.out.compared = self.out.returns, returns, compared
            return _several(got - checks(got))
        return _NONE

    def assigned(self, op: str, old: frozenset, got: frozenset) -> frozenset:
        """What a variable holds after `v op= got`."""
        if op == "=" and not self.branch:
            return got
        both = old | got
        out = both - checks(both)
        if op == "=":       # set on one path only: either value
            # two different objects in one name: a comparison of it says nothing about either
            if old and _ids(old) != _ids(got):
                out |= {_DIRTY}
        elif op in ("|=", "&="):
            out |= object_proofs.combine(op[0] * 2, old, got)
        return out

    def arm(self, e) -> frozenset:
        before = set(self.out.checked), set(self.out.thrown)
        self.branch += 1
        got = self.value(e)
        self.branch -= 1
        self.out.checked, self.out.thrown = before
        return got

    def member(self, base: frozenset, name: str) -> frozenset:
        """A field or getter of a value."""
        out = set()
        if ("set", name[0].lower() + name[1:]) in base:     # written here: not what the store holds
            out.add(_DIRTY)
        for t in base:
            if t[0] == "req":
                prop = name[0].lower() + name[1:]
                if (t[1], prop) in self.env:
                    out |= self.env[(t[1], prop)]
                    continue
                out.add(("in", prop))
                if _idish(prop):
                    out.add(("id", _field_label(t[1], prop)))
                elif self.holds_object(t[1], prop):
                    out.add(("sub", f"{t[1] if isinstance(t[1], str) else 'argument'}.{prop}"))
            elif t[0] == "sub":         # a property of an object inside the request body
                prop = name[0].lower() + name[1:]
                out.add(("in", prop))
                path = f"{t[1]}.{prop}"
                out.add(("id", path) if _idish(prop) else ("sub", path))
            elif t[0] in ("id", "obj", "user", "in", "many", "dirty", "multi"):
                out.add(t)
        return frozenset(out)

    def holds_object(self, key, prop: str) -> bool:
        """The property of the request body may be an object with an id of its own: the bound class
        declares it with a class of the project, or nothing is known (a map)."""
        t = self.fields.get(key)
        if t is None:
            return True
        got = self.p.fields(t).get(prop)
        if got is None:
            return False
        inner = self.p.index.resolve_type(_inner(got[0].type), self.p.index.file_of(got[1]))
        return inner is not None and inner.kind in ("class", "record")

    def compare(self, a: frozenset, b: frozenset, negated: bool) -> frozenset:
        out = set()
        for mine, other in ((a, b), (b, a)):
            labels = _ids(other)
            # a request id next to another one (a key object, a merged value) is no single object
            if _DIRTY in other or (len(labels) > 1 and any(t[0] == "id" for t in other)):
                continue
            if mine == {_USER} and labels:          # the current user and nothing else
                out |= {("check", label, negated) for label in _ids(other)}
        return frozenset(out)

    def lambda_value(self, lam: dict, seed: frozenset) -> frozenset:
        names = lam.get("params") or []
        saved = {n: self.env.get(n) for n in names}
        for n in names:
            self.env[n] = _not_user(seed)
        returns, self.out.returns = self.out.returns, _NONE
        body = lam.get("body")
        before = set(self.out.checked), set(self.out.thrown)
        self.branch += 1
        self.lambdas += 1
        outer, self.inside = self.inside, []
        if isinstance(body, dict):      # an expression lambda: its value is what it returns
            self.out.returns |= self.value(body)
            self.inside.append(set(self.out.checked))
        else:
            self.block(body)
            if not terminates(body):
                self.inside.append(set(self.out.checked))
        self.held = set.intersection(*self.inside) if self.inside else set()
        self.inside = outer
        self.lambdas -= 1
        self.branch -= 1
        self.out.checked, self.out.thrown = before
        got, self.out.returns = self.out.returns, returns
        for n, v in saved.items():
            if v is None:
                self.env.pop(n, None)
            else:
                self.env[n] = v
        return got

    # -- calls ------------------------------------------------------------

    def call(self, e: dict) -> frozenset:
        name, obj, args = e.get("name") or "", e.get("obj"), e.get("args") or []
        first = len(self.out.sinks)
        recv = self.value(obj)
        looked_up = self.out.sinks[first:]
        type_q = self.body.type_of(obj) if obj is not None else None
        values = []
        for a in args:
            if a.get("k") == "lambda":
                values.append(self.lambda_value(a, recv))
                # `findById(id).map(o -> { guard; .. })`: the object goes nowhere but into the lambda
                if name in ("map", "flatMap", "ifPresent") and (obj or {}).get("k") == "call":
                    for s in looked_up:
                        if s.kind == "read" and not s.state and s.labels <= self.held:
                            s.state = "safe"
            elif a.get("k") == "mref":
                before = set(self.out.checked), set(self.out.thrown)
                values.append(self.method_ref(a, recv))
                self.out.checked, self.out.thrown = before
            else:
                values.append(self.value(a))
        flowing = frozenset().union(recv, *values)

        if name in ("equals", "equalsIgnoreCase", "contains", "isEquals"):
            sides = (recv, values[0]) if len(values) == 1 else \
                (values[0], values[1]) if len(values) == 2 else None
            if sides and (found := self.compare(*sides, False)):
                return found
        flowing -= checks(flowing)          # a comparison given to a call is only a value
        values = [v - checks(v) for v in values]
        if self.current_user(e, type_q, recv):
            return frozenset({_USER})
        inside = any(t[0] in ("req", "sub") for t in recv)
        if inside and not args and self.component(type_q, name):
            return self.member(recv, name)
        if inside and name in ("get", "getOrDefault", "path") and args \
                and isinstance(sites.literal(args[0]), str):
            return self.member(recv, sites.literal(args[0]))
        if name in ("getParameter", "queryParam", "pathVariable") and len(args) == 1 \
                and _simple(type_q).endswith("Request"):
            lit = sites.literal(args[0])
            if isinstance(lit, str):
                return frozenset({("in", lit)} | ({("id", lit)} if _idish(lit, name == "pathVariable") else set()))
        if name == "getHeader" and len(args) == 1 and _simple(type_q).endswith("Request"):
            lit = sites.literal(args[0])
            return frozenset({("in", lit if isinstance(lit, str) else "header")})
        if obj is not None and not args and (name.startswith("get") and len(name) > 3
                                             or name.startswith("is") and len(name) > 2) \
                and not (name in _USER_CALLS and not recv and self.has_body(e)):
            if _USER in recv and not self.plain_getter(e):
                recv = _not_user(recv)
            return self.member(recv, name[3:] if name.startswith("get") else name[2:])
        if recv == {_USER} and not args and self.component(type_q, name):
            return recv
        if name.startswith("set") and len(name) > 3 and len(args) == 1 and obj is not None:
            self.setter(e, obj, recv, name[3].lower() + name[4:], args[0], values[0])
        if name == "copyProperties" and len(args) >= 2 and \
                (_simple(type_q) == "BeanUtils" or (obj or {}).get("name") == "BeanUtils"):
            self.copy(e, type_q, args, values)

        targets = self.p.index.resolve_call(self.body.f, self.body.t, self.body.m, e)
        with_body = [(t, m) for t, m in targets if m.body is not None and id(m) in self.p.bodies]
        store = self.p.store(type_q, self.body.f) if obj is not None else ""
        if not store and not with_body and obj is not None and self.p.plus_store(type_q, self.body.f):
            store = "mapper"        # a method inherited from MyBatis-Plus
        if with_body or not store:      # whatever takes a request object may write its fields
            own = obj is not None and name.startswith(("get", "set", "is"))
            self.taken(values if own else [recv, *values])
        if not store or not (_READ.match(name) or _WRITE.match(name) or _DELETE.match(name)):
            self.converted(e, type_q, args, values, targets)
        if with_body:
            before = len(self.out.sinks)
            got = self.follow(e, with_body, values)
            if store and len(self.out.sinks) == before:
                self.store_call(e, store, type_q, values, targets)
            return got
        if not store and name == "setParameter" and len(values) == 2 and _ids(values[1]):
            self.sink(_ids(values[1]), "read", f"a query parameter ({self.where(e)})", None)
        if store:
            return self.store_call(e, store, type_q, values, targets)
        self.handed(flowing if obj is None else frozenset().union(_NONE, *values))
        self.unread(e, type_q, recv, values, targets)
        if recv == {_USER} and name in ("get", "orElseThrow"):
            return recv
        got = frozenset().union(recv, *[frozenset(t for t in v if t[0] != "sub") for v in values])
        got -= checks(got)
        other = frozenset().union(_NONE, *[_ids(v) for v in values])
        # a fallback from the same ids is no second object
        either = name in _EITHER and any(a.get("t") != "null" for a in args) \
            and not (other and other <= _ids(recv))
        return _several(got) if either or len(_ids(got)) > 1 else _not_user(got)

    def has_body(self, e: dict) -> bool:
        """The call is one of the project's own methods, so it can be read."""
        return any(m.body is not None and id(m) in self.p.bodies
                   for _, m in self.p.index.resolve_call(self.body.f, self.body.t, self.body.m, e))

    def component(self, type_q: str | None, name: str) -> bool:
        """`name()` reads a component of a record."""
        t = self.p.index.resolve_type(type_q, self.body.f) if type_q else None
        return t is not None and t.kind == "record" and name in self.p.fields(t) \
            and not any(m.name == name and not m.params and m.synthetic != "accessor" for m in t.methods)

    def plain_getter(self, e: dict) -> bool:
        """Not one of the project's own methods that does more than hand out a field."""
        for _, m in self.p.index.resolve_call(self.body.f, self.body.t, self.body.m, e):
            if m.body is None:
                continue
            got = (m.body[0].get("e") or {}) if len(m.body) == 1 and m.body[0].get("k") == "return" else {}
            # `return id;`, `return 1L;`, `return this.user.getId();`
            while got.get("k") == "cast" or got.get("k") == "call" and not got.get("args") \
                    and got.get("obj") is not None and str(got.get("name")).startswith(("get", "is")):
                got = (got.get("e") if got["k"] == "cast" else got["obj"]) or {}
            if got.get("k") not in ("name", "field", "lit", "this"):
                return False
        return True

    def taken(self, values: list) -> None:
        """A request object is given to something that may write it: what was set before does not count."""
        for v in values:
            for t in v:
                if t[0] == "req":
                    self.done.pop(t[1], None)
                    for n in self.out.sets.get(t[1], {}):
                        self.out.sets[t[1]][n] = False

    def handed(self, tags) -> None:
        """Values given to code that was not read, or stored in a field."""
        for t in tags:
            if t[0] == "req":
                self.out.escaped.add(t[1])
            elif t[0] == "in":
                self.out.used.add(t[1])

    def where(self, e: dict) -> str:
        return f"{self.body.f.path}:{e.get('line') or self.body.m.line}"

    def current_user(self, e: dict, type_q: str | None, recv: frozenset) -> bool:
        name, obj = e.get("name"), e.get("obj")
        if name in ("getUserPrincipal", "getRemoteUser", "getCallerPrincipal"):
            return True
        if _simple(type_q) == "SecurityContextHolder" or \
                (name == "getAttribute" and _simple(type_q).endswith("Session")
                 and sites.strings(self.body, (e.get("args") or [None])[0], self.p.model) is not None):
            return True
        # anything else is followed into its code, or is not known to be the user
        return name in _USER_CALLS and not e.get("args") and recv == {_USER} and self.plain_getter(e)

    def setter(self, e, obj, recv, prop: str, arg: dict, value: frozenset) -> None:
        if arg.get("k") == "lit" and arg.get("t") == "null":
            self.out.nulled.add(prop)
        if obj.get("k") == "name" and not any(t[0] == "req" for t in recv):
            self.env[obj["id"]] = self.env.get(obj["id"], _NONE) | {("set", prop)}
        for t in recv:
            if t[0] == "req":
                self.env[(t[1], prop)] = value
                sets = self.out.sets.setdefault(t[1], {})
                if any(x[0] in ("in", "req") for x in value):       # the client still chooses it
                    sets[prop] = False
                    self.done.get(t[1], set()).discard(prop)
                    continue
                sets[prop] = sets.get(prop, False) or not self.branch
                if not self.branch:
                    self.done.setdefault(t[1], set()).add(prop)
        role = _flat(prop) in ("role", "roles", "admin", "authorities", "superuser")
        if not role and _flat(prop) in ("roleid", "roleids"):    # elsewhere a plain reference to a role
            role = any(w in _simple(self.body.type_of(obj)) for w in ("User", "Account", "Member"))
        if role and any(t[0] == "in" for t in value):
            self.out.roles.setdefault(
                (self.body.f.path, e.get("line") or self.body.m.line),
                f"{e['name']}() takes a value sent by the client")
        ids = frozenset(("obj", t[1]) for t in value if t[0] == "id")
        if ids and obj.get("k") == "name" and _idish(prop):
            self.env[obj["id"]] = self.env.get(obj["id"], _NONE) | ids

    def copy(self, e, type_q, args, values) -> None:
        apache = "apache" in (type_q or "") and "commons" in (type_q or "")
        source, target = (1, 0) if apache else (0, 1)
        keys = [t[1] for t in values[source] if t[0] == "req"]
        entity_q = self.body.type_of(args[target])
        entity = self.p.index.resolve_type(entity_q, self.body.f) if entity_q else None
        ignored = [sites.literal(a) for a in args[2:]]
        ignored = () if apache or not all(isinstance(x, str) for x in ignored) else tuple(ignored)
        if keys:
            self.copied(e, keys[0], entity, ignored, "BeanUtils.copyProperties")

    def converted(self, e, type_q, args, values, targets) -> None:
        """`mm.map(dto, User.class)`, `mm.map(dto, user)` or a MapStruct method."""
        keys = [t[1] for v in values for t in v if t[0] == "req"]
        receiver = self.p.index.resolve_type(type_q, self.body.f) if type_q else None
        # the annotation's package is not kept: any @Mapper interface counts as one that converts
        if not keys or not (e.get("name") in _CONVERTERS
                            or (receiver is not None and receiver.kind == "interface"
                                and (self.p.mapstruct(receiver) or _ann(receiver.annotations, "Mapper")))):
            return
        if receiver is not None and receiver.kind == "interface" and not self.p.mapstruct(receiver) \
                and any(i.startswith("org.apache.ibatis") for i in self.p.index.file_of(receiver).imports) \
                and e.get("name") not in _CONVERTERS:
            return
        found = [self.p.index.resolve_type(a["type"], self.body.f) for a in args
                 if a.get("k") == "class_lit"]
        for a, v in zip(args, values):
            if not any(t[0] == "req" for t in v):
                q = self.body.type_of(a)
                found.append(self.p.index.resolve_type(q, self.body.f) if q else None)
        found += [self.p.index.resolve_type(_inner(m.return_type or ""), self.p.index.file_of(t))
                  for t, m in targets]
        for entity in found:
            self.copied(e, keys[0], entity, (), f"{e.get('name')}()")

    def copied(self, e, key, entity, ignored: tuple, how: str) -> None:
        if entity is not None and entity.kind == "class" and \
                (self.p.kind_of_type(entity) or id(entity) in self.p.mapper_types()):
            self.out.copies.append((self.body.f.path, e.get("line") or self.body.m.line, key, entity,
                                    ignored, how))

    def method_ref(self, ref: dict, seed: frozenset) -> frozenset:
        """`ids.forEach(repo::deleteById)`: the reference is called with what flows through."""
        target = ref.get("obj") or ({"k": "name", "id": ref["type"]} if ref.get("type") else None)
        if target is None or not seed:
            return seed
        type_q = self.body.type_of(target) if ref.get("obj") else None
        store = self.p.store(type_q, self.body.f)
        fake = {"k": "call", "obj": target, "name": ref["name"], "args": [{"k": "unknown"}],
                "line": ref.get("line")}
        targets = self.p.index.resolve_call(self.body.f, self.body.t, self.body.m, fake)
        with_body = [(t, m) for t, m in targets if m.body is not None and id(m) in self.p.bodies]
        if not store or not (_READ.match(ref["name"]) or _WRITE.match(ref["name"])):
            self.converted(fake, type_q, fake["args"], [seed], targets)
        if with_body:
            self.taken([seed])
            return self.follow(fake, with_body, [seed])
        if store:
            return self.store_call(fake, store, type_q, [seed], targets)
        self.handed(seed)
        self.taken([seed])
        return _not_user(seed)

    def sink(self, labels: frozenset, kind: str, text: str, entity, store=None, values: list = ()) -> None:
        self.out.sinks.append(_Sink(labels, kind, text, entity, frozenset(self.out.checked), store,
                                    loose=any(_MULTI in v for v in values)))

    def store_call(self, e, store: str, type_q: str, values: list, targets: list) -> frozenset:
        name = e.get("name") or ""
        labels = frozenset().union(_NONE, *[_ids(v) for v in values])
        user = any(v == {_USER} for v in values)
        several = any(_MULTI in v for v in values)
        for v in values:
            for t in v:
                if t[0] == "req":
                    self.out.passed.append((t[1], type_q, name, self.body.f))
                if t[0] == "in" and not _READ.match(name):
                    self.out.used.add(t[1])
                if t[0] == "req" and _WRITE.match(name):
                    self.out.saves.append((t[1], store == "mapper", frozenset(self.done.get(t[1], ()))))
                    if self.changing and not _DELETE.match(name):
                        owner = self.fields.get(t[1])
                        if owner is not None and any(_idish(n) for n in self.p.fields(owner)):
                            labels |= {_field_label(t[1], "id")}
        kind = "delete" if _DELETE.match(name) else "write" if _WRITE.match(name) else \
            "read" if _READ.match(name) else ""
        if store == "jdbc":
            sql = sites.strings(self.body, (e.get("args") or [None])[0], self.p.model)
            head = (sql[0].lstrip().lower() if sql else "")
            if name in ("update", "batchUpdate", "execute"):
                kind = "delete" if head.startswith("delete") else "write"
        if store == "em":
            kind = {"find": "read", "getReference": "read", "get": "read", "load": "read",
                    "remove": "delete", "merge": "write", "delete": "delete", "update": "write"}.get(name, "")
        scoped = object_proofs.scoped_query(name)
        if labels and user and scoped and name.startswith("exists") and not several:
            return frozenset(("check", label, False) for label in labels)     # a guard may rest on it
        # what comes back: never the user, unless it is the principal's own record
        flowing = _not_user(frozenset(t for v in values for t in v if t[0] != "sub"))
        if not kind:
            return _NONE if name.startswith(("exists", "count")) else flowing
        many = self.listed(e, type_q, targets) if kind == "read" and not user else _NONE
        if labels and user and scoped:
            return frozenset(("obj", x) for x in labels) | {_USER}       # the query is scoped to the user
        # an id already compared with the user scopes the query like the user itself
        if labels and labels - self.out.checked and scoped and not several and any(
                _ids(v) and _ids(v) <= self.out.checked for v in values):
            return frozenset(("obj", x) for x in labels) | many
        if labels:
            if user:
                self.out.notes[f"{name}() also takes the current user; check that the query restricts the "
                               "object to that user"] = None
            entity = self.p.entity_of(type_q, self.body.f, e, targets) if type_q else None
            self.sink(labels, kind, f"{_simple(type_q)}.{name}() ({self.where(e)})", entity,
                      (type_q, name, self.body.f), values)
            got = frozenset(("obj", x) for x in labels) | many
            return got | {_DIRTY, _MULTI} if several else got
        if _SELF_LOOKUP.match(name) and values and all(v == {_USER} for v in values):
            return frozenset({_USER})
        return many | flowing

    def listed(self, e: dict, type_q: str | None, targets: list) -> frozenset:
        """("many", class) when the store call returns several objects."""
        types = [m.return_type or "" for _, m in targets]
        several = all(_simple(x) in _MANY or x.endswith("[]") for x in types) if types \
            else (e.get("name") or "").startswith("findAll")
        entity = self.p.entity_of(type_q, self.body.f, e, targets) if several and type_q else None
        return frozenset({("many", entity.qualified)}) if entity is not None else _NONE

    def unread(self, e, type_q, recv, values: list, targets: list) -> None:
        """A call whose code is not available, given a request id or a found object."""
        name = e.get("name") or ""
        labels = frozenset().union(_NONE, *[_ids(v) for v in values])
        if not labels:
            return
        if any(_USER in v and not _ids(v) for v in [recv, *values]):
            self.out.notes[f"{name}() takes the current user and the object ({self.where(e)}); its code "
                           "could not be read, check whether it is an ownership check"] = None
        elif _CHECK_NAME.match(name):
            self.out.notes[f"{name}() is called with the id ({self.where(e)}); it was not recognised as an "
                           "ownership check"] = None
        kind = "delete" if _DELETE.match(name) else "write" if _WRITE.match(name) else \
            "read" if _READ.match(name) else ""
        if kind and (targets or re.search(r"(Service|Client|Manager|Facade|Gateway)$", _simple(type_q))):
            self.sink(labels, kind, f"{_simple(type_q)}.{name}() ({self.where(e)}), which could not be "
                                    "followed", None, values=values)

    def follow(self, e, targets: list, values: list) -> frozenset:
        name = e.get("name") or ""
        labels = frozenset().union(_NONE, *[_ids(v) for v in values])
        if not any(values):
            values = [_NONE] * len(values)
        if self.depth >= _MAX_DEPTH:
            self.handed(frozenset().union(_NONE, *values))
            kind = "delete" if _DELETE.match(name) else "write" if _WRITE.match(name) else \
                "read" if _READ.match(name) else ""
            if labels and kind:
                self.sink(labels, kind, f"{name}() ({self.where(e)}), more than {_MAX_DEPTH} calls deep "
                                        "and not followed", None, values=values)
            return _not_user(frozenset().union(_NONE, *values))
        results = [self.one(t, m, values) for t, m in targets]
        out = self.out
        kinds_of = [_ids(v) for v in values]

        def back(label) -> frozenset:
            if isinstance(label, tuple) and label[0] == "f":    # a field of the callee's request object
                _, inner, prop = label
                keys = [t[1] for t in values[inner[1]] if t[0] == "req"] \
                    if inner[0] == "p" and inner[1] < len(values) else []
                return frozenset(_field_label(k, prop) for k in keys) if keys else back(inner)
            if isinstance(label, tuple):      # ("p", i): the callee's i-th argument
                got = kinds_of[label[1]] if label[1] < len(kinds_of) else _NONE
                if not got and label[1] < len(values):     # an id field of a request object
                    got = frozenset(_field_label(t[1], "id") for t in values[label[1]] if t[0] == "req")
                return got
            return frozenset({label})

        def mapped(found) -> set:
            return {x for label in found for x in back(label)}

        musts = [mapped(r.must or ()) for r in results]
        compared = [{("check", x, t[2]) for t in r.compared or () if not (r.false_return and t[2])
                     for x in back(t[1])} for r in results]
        here = frozenset(out.checked)
        for r in results:
            given = {t[1] for t in r.returns if t[0] == "obj"}
            # a read that the callee hands back unchecked is judged where the caller gives it out
            out.sinks += [_Sink(frozenset(mapped(s.labels)), s.kind, s.text, s.entity,
                                frozenset(mapped(s.checked)) | here, s.store,
                                "safe" if mapped(s.labels) <= here          # checked before the call
                                else "" if s.state == "bad" and s.labels & given else s.state, s.loose)
                          for s in r.sinks if mapped(s.labels)]
            out.used |= r.used
            out.notes.update(r.notes)
            out.nulled |= r.nulled
            out.roles.update(r.roles)

        def reqs(key) -> list:
            return [x[1] for x in (values[key[1]] if key[1] < len(values) else ()) if x[0] == "req"]

        # a helper may compute its answer in ways that are not followed: what went in is still in it
        returned = {x for v in values for x in v if x[0] == "in"}
        before = {key: frozenset(done) for key, done in self.done.items()}
        every: dict = {}                # req key -> the fields every implementation sets
        for r in results:
            mine: dict = {}
            for key, fields in r.sets.items():
                for real in reqs(key):
                    mine.setdefault(real, set()).update(n for n, ok in fields.items() if ok)
            for i, v in enumerate(values):
                for x in v:
                    if x[0] == "req":
                        got = mine.get(x[1], set())
                        every[x[1]] = every[x[1]] & got if x[1] in every else got
        for r, (t, m) in zip(results, targets):
            for tag in r.returns:
                if tag[0] == "in" or (tag == _USER and r.other_return):
                    if tag[0] == "in":
                        returned.add(tag)
                    continue
                if tag[0] in ("multi", "dirty", "sub"):
                    returned.add(tag)
                    continue
                if tag[0] in ("id", "obj"):
                    returned |= {(tag[0], x) for x in back(tag[1])}
                elif tag[0] in ("user", "many"):
                    returned.add(tag)
                elif tag[0] == "req" and isinstance(tag[1], tuple) and tag[1][1] < len(values):
                    returned |= {x for x in values[tag[1][1]] if x[0] == "req"}
            for key, fields in r.sets.items():
                for real in reqs(key):
                    sets = out.sets.setdefault(real, {})
                    for n in fields:
                        sets[n] = sets.get(n, False) or (not self.branch and n in every.get(real, ()))
            for key, mapper, set_there in r.saves:
                for real in reqs(key):
                    out.saves.append((real, mapper, set_there | before.get(real, _NONE)))
            for key, type_q, method, f in r.passed:
                out.passed += [(real, type_q, method, f) for real in reqs(key)]
            for key in r.escaped:
                out.escaped.update(reqs(key))
            for path, line, key, *rest in r.copies:
                out.copies += [(path, line, real, *rest) for real in reqs(key)]
        if not self.branch:
            for key, got in every.items():
                self.done.setdefault(key, set()).update(got)
        # a check counts only when every implementation makes it
        everywhere = set.intersection(*musts)
        out.checked |= everywhere
        out.thrown |= everywhere
        returned |= set.intersection(*compared)
        if labels and _CHECK_NAME.match(name) and not everywhere and not checks(returned):
            out.notes[f"{name}() is called with the id ({self.where(e)}); it was not recognised as an "
                      "ownership check"] = None
        got = frozenset(returned)
        # a helper is the user only with one return that is, and no read of the request
        if not all(r.returns == {_USER} and self.one_source(m) for r, (_, m) in zip(results, targets)):
            got = _not_user(got)
        if any(sum(n["k"] == "return" and not refusal(n.get("e")) for n in object_proofs._returns(m.body)) > 1
               for _, m in targets):
            got = _several(got)         # it may hand back one object or another
        return got

    def one_source(self, m) -> bool:
        return sum(n["k"] == "return" for n in object_proofs._returns(m.body)) == 1 \
            and not any(n.get("k") == "call" and n.get("name") in _REQUEST_READS for n in sites.walk(m.body))

    def one(self, t, m, values: list) -> _Out:
        """The summary of one method for arguments of these kinds; labels are ("p", i)."""
        sig = tuple(frozenset(x if x[0] in ("many", "in", "set", "sub") else x[0] for x in v
                              if x[0] in ("id", "obj", "user", "req", "in", "many", "set", "dirty", "multi",
                                          "sub"))
                    for v in values)
        keys = tuple(sorted((i, str(self.fields.get(x[1]) and self.fields[x[1]].qualified))
                            for i, v in enumerate(values) for x in v if x[0] == "req"))
        memo = (id(m), sig, keys, self.changing)
        got = self.p.memo.get(memo)
        if got is not None:
            return got
        self.p.memo[memo] = _Out()                                   # recursion ends here
        env, fields = {}, {}
        for i, (param, value) in enumerate(zip(m.params, values)):
            tags = set()
            for x in value:
                if x[0] in ("id", "obj", "req"):
                    tags.add((x[0], ("p", i)))
                elif x[0] in ("user", "in", "many", "set", "dirty", "multi", "sub"):
                    tags.add(x)
                if x[0] == "req" and self.fields.get(x[1]) is not None:
                    fields[("p", i)] = self.fields[x[1]]
            env[param.name] = frozenset(tags)
        out = _Out()
        walk = _Walk(self.p, self.p.bodies[id(m)], env, out, self.depth + 1, fields, self.changing)
        walk.run(m.body)
        _apply_spel(self.p, out, t, t, m, {prm.name: ("p", i) for i, prm in enumerate(m.params)})
        self.p.memo[memo] = out
        return out


# -- security expressions ---------------------------------------------------

_SECURITY = ("PreAuthorize", "PostAuthorize", "Secured", "RolesAllowed")


def _meta_security(p: _Project, t, name: str, depth: int = 0) -> bool:
    decl = p.index.resolve_type(name, p.index.file_of(t))
    if decl is None or decl.kind != "annotation" or depth > 3:
        return False
    return any(a.name.rsplit(".", 1)[-1] in _SECURITY or _meta_security(p, decl, a.name, depth + 1)
               for a in decl.annotations)


def _effective(p: _Project, t, controller, m) -> list:
    """(annotation name, strings) of the security annotations in force: a method's replaces the
    class's of the same name, and a method's @PermitAll the class's role annotations."""
    out = []
    levels = [(t, m.annotations), (controller, controller.annotations), (t, t.annotations)]
    # an annotation of the project that carries a security rule replaces what stands further out; its own
    # rule is not read, so it grants nothing
    for i, (x, annotations) in enumerate(levels):
        if any(_meta_security(p, x, a.name) for a in annotations):
            del levels[i + 1:]
            break
    for name in _SECURITY:
        for x, annotations in levels:
            a = _ann(annotations, name)
            if a is None:
                if annotations is m.annotations and name in ("Secured", "RolesAllowed") \
                        and _ann(annotations, "PermitAll"):
                    break
                continue
            value = a.args.get("value")
            items = value.get("items", []) if value and value.get("k") == "array" else [value]
            got = [p.index.string_values(v, p.index.file_of(x), x, m) if v else None for v in items]
            if got and all(got):
                out.append((name, [s for v in got for s in v]))
            break
    return out


def _admin(p: _Project, t, controller, m, route=None) -> bool:
    path = p.index.file_of(controller).path
    return any(object_proofs.admin_only(name, values) and object_proofs.enforced(p.model, name, path, route)
               for name, values in _effective(p, t, controller, m))


def _apply_spel(p: _Project, out: _Out, t, controller, m, params: dict) -> None:
    """A @PreAuthorize or @PostAuthorize that as a whole ties the owner to the principal covers what
    it names; @PostAuthorize runs after the method, so it covers reads only."""
    for name, values in _effective(p, t, controller, m):
        if name not in ("PreAuthorize", "PostAuthorize") \
                or not object_proofs.enforced(p.model, name, p.index.file_of(controller).path):
            continue
        found = set.intersection(*[object_proofs.ties(v) for v in values])
        named = set()
        for root, path in found:
            for i, (param, label) in enumerate(params.items()):
                if root in (f"#{param}", f"#p{i}", f"#a{i}"):
                    if not path:
                        named.add(label)
                    elif isinstance(label, str):        # a callee's argument has no property labels
                        named.add(f"{label}.{path}")
        if name == "PostAuthorize" and any(root == "returnObject" for root, _ in found):
            named |= _ids(out.returns)
        out.sinks = [s for s in out.sinks
                     if s.loose or not (s.labels <= named and (name == "PreAuthorize" or s.kind == "read"))]


# -- handlers ---------------------------------------------------------------

@dataclass
class _Handler:
    route: object
    t: object
    m: object
    out: _Out
    admin: bool
    bound: list            # (param, TypeDecl, binding) of the objects filled from the request


def _url_admin(model, route) -> bool:
    source = route.auth_matcher_verdict or ""
    if not source.endswith(" role"):
        return False
    rules = [r for c in security_spring.build(model).chains for r in c.rules
             if r.verdict == "role" and f"SecurityFilterChain {c.name} (" in source
             and (", ".join(r.patterns) if r.patterns is not None else "anyRequest") + " role" in source]
    return bool(rules) and all(r.needs and all(object_proofs.full_admin(str(n)) for n in r.needs)
                               for r in rules)


def _bound_type(p: _Project, f, text: str):
    if _simple(text) in _COLLECTIONS or text.endswith("[]"):
        text = _inner(text) if "<" in text else text.replace("[]", "")
    if _simple(text) in _SIMPLE | _FRAMEWORK:
        return None
    t = p.index.resolve_type(text.split("<", 1)[0], f)
    return t if t is not None and t.kind in ("class", "record") else None


def _inputs(p: _Project, route, t, m, f, env: dict, fields: dict, out: _Out) -> list:
    """Tag the handler's parameters; returns the objects bound from the request."""
    bound = []
    for param in m.params:
        names = {a.name.rsplit(".", 1)[-1]: a for a in param.annotations}
        kind = _simple(param.type)
        if any(_USER_ANNOTATION.search(n) for n in names) or kind in _USER_TYPES:
            env[param.name] = frozenset({_USER})
            continue
        binding = next((n for n in names if n in _PATH_BINDING | _VALUE_BINDING | _REQUEST_BINDING), None)
        external = param.name
        if binding and (value := names[binding].args.get("value") or names[binding].args.get("name")):
            got = p.index.string_values(value, f, t)
            external = got[0] if got else external
        declared = _bound_type(p, f, param.type)
        simple_value = kind in _SIMPLE or (kind in _COLLECTIONS and _simple(_inner(param.type)) in _SIMPLE) \
            or param.type.replace("[]", "") in _SIMPLE
        if binding in _PATH_BINDING:
            if declared is not None and p.kind_of_type(declared):     # Spring Data loads it by the id
                env[param.name] = frozenset({("obj", param.name)})
                out.sinks.append(_Sink(frozenset({param.name}), "read",
                                       f"the {declared.name} loaded from the path", declared))
            elif _idish(external, True) or _idish(param.name, True):
                env[param.name] = frozenset({("id", param.name), ("in", external)})
        elif binding in _VALUE_BINDING or (binding is None and not names.keys() - _HARMLESS and simple_value
                                           and route.meta.get("kind") != "jaxrs"):
            tags = {("in", external)}
            if _idish(external) or _idish(param.name):
                tags.add(("id", param.name))
            env[param.name] = frozenset(tags)
        elif binding in _REQUEST_BINDING or not names.keys() - _HARMLESS:
            if declared is not None:
                env[param.name] = frozenset({("req", param.name)})
                fields[param.name] = declared
                how = "body" if binding == "RequestBody" or \
                    (binding is None and route.meta.get("kind") == "jaxrs") else "form"
                bound.append((param, declared, how))
            elif simple_value and _idish(param.name):
                env[param.name] = frozenset({("id", param.name)})
            elif kind in _MAP_BODIES and binding == "RequestBody":
                env[param.name] = frozenset({("req", param.name)})
    return bound


def _model_attributes(p: _Project, walk: _Walk, route, t) -> None:
    """A @ModelAttribute method of the controller runs before the handler, with the path values."""
    for x in [t, *p.index.supertypes(t)]:
        for m in x.methods:
            if _ann(m.annotations, "ModelAttribute") is None or id(m) not in p.bodies \
                    or _ann(m.annotations, "RequestMapping", "GetMapping", "PostMapping"):
                continue
            env = {}
            for param in m.params:
                a = _ann(param.annotations, "PathVariable")
                if a is None or not _idish(param.name, True):
                    continue
                value = a.args.get("value") or a.args.get("name")
                external = (sites.literal(value) or param.name) if value else param.name
                if "{" + str(external) + "}" in route.path:
                    env[param.name] = frozenset({("id", param.name)})
            if not env:
                continue
            inner = _Walk(p, p.bodies[id(m)], env, walk.out, 1, {}, walk.changing)
            inner.lambdas = 1           # it returns a model value, not the response
            returns, walk.out.returns = walk.out.returns, _NONE
            checked = set(walk.out.checked)
            inner.block(m.body)
            walk.out.checked = checked | walk.out.thrown
            walk.out.returns = returns


def _handlers(p: _Project, routes: list) -> list:
    out, seen = [], set()
    for route in routes:
        if route.meta.get("kind") == "springdata":
            continue
        got = p.methods.get((route.file, route.line))
        if got is None:
            continue
        t, m = got
        controller = p.index.resolve_type(route.meta.get("controller") or t.qualified, p.index.file_of(t)) or t
        if (id(m), controller.qualified) in seen or id(m) not in p.bodies:
            continue
        seen.add((id(m), controller.qualified))
        f = p.index.file_of(t)
        env, fields, result = {}, {}, _Out()
        bound = _inputs(p, route, t, m, f, env, fields, result)
        changing = bool({"PUT", "PATCH", "DELETE"} & {v.upper() for v in route.methods})
        walk = _Walk(p, p.bodies[id(m)], env, result, 0, fields, changing)
        if route.meta.get("kind") in (None, "spring", "webflux"):
            _model_attributes(p, walk, route, controller)
        walk.run(m.body)
        admin = _admin(p, t, controller, m, route) or _url_admin(p.model, route)
        _apply_spel(p, result, t, controller, m, {prm.name: prm.name for prm in m.params})
        out.append(_Handler(route, t, m, result, admin, bound))
    return out


def _verbs(route) -> str:
    return "/".join(route.methods) or "any method"


# -- AUTHZ-004 ----------------------------------------------------------------

def _owner_field(p: _Project, t) -> bool:
    if t is None:
        return False
    for name in p.fields(t):
        words = _words(name)
        if words[-1:] != ["name"] and (name.replace("_", "").lower() in ("createdby", "createby")
                                       or any(w.rstrip("s") in _OWNER_WORDS for w in words)):
            return True
    return False


@dataclass
class _Item:
    """A finding of one handler, before those of one cause in one class are put together."""
    key: tuple                  # () keeps it on its own
    severity: str
    title: str
    text: str                   # the whole description, when it stays on its own
    short: str                  # what is particular to this handler
    tail: str                   # what the handlers of one group share
    route: object


class _Facts:
    """What AUTHZ-009 left out, and why."""

    def __init__(self, p: _Project) -> None:
        self.p = p
        self.statements = object_proofs.Statements(p.model)
        self.left: dict = {}        # reason -> {handler: None}

    def leave(self, reason: str, h) -> None:
        self.left.setdefault(reason, {})[f"{h.t.name}.{h.m.name}"] = None

    def notes(self) -> None:
        parts = []
        for reason, names in self.left.items():
            listed = ", ".join(list(names)[:_MAX_NAMES])
            if len(names) > _MAX_NAMES:
                listed += f", and {len(names) - _MAX_NAMES} more"
            parts.append(f"{len(names)} handler(s), {reason}: {listed}")
        note = "JAVA-AUTHZ-009: not reported for " + "; and for ".join(parts)
        if parts and note not in self.p.model.notes:
            self.p.model.notes.append(note)


def _shiro(h) -> bool:
    return any(a.name.rsplit(".", 1)[-1].startswith("Requires") for a in [*h.m.annotations, *h.t.annotations])


def _grouped(rule: str, items: list) -> list:
    groups: dict = {}
    for i, item in enumerate(items):
        groups.setdefault(item.key or (i,), []).append(item)
    out = []
    for found in groups.values():
        found.sort(key=lambda x: (x.route.file, x.route.line))
        first = found[0]
        text = first.text
        if len(found) > 1:
            text = f"{len(found)} handlers of one class, with the same cause. " + " | ".join(
                f"{x.route.file}:{x.route.line} {x.short}" for x in found) + f" | {first.tail}"
        # shown low: most need a person to judge (the severity above only orders and groups them)
        out.append(java_finding(rule, "low", first.title, text, first.route.file, first.route.line,
                                route=first.route, confidence="REVIEW"))
        # every handler the finding stands for, so that an older finding on one of them is not repeated
        out[-1].places = [(x.route.file, x.route.line) for x in found]
    return out


def _idor(p: _Project, handlers: list) -> list:
    items = []
    for h in handlers:
        if h.admin:
            continue
        r = h.out
        open_ = [s for s in r.sinks
                 if s.loose or (s.state != "safe" if s.kind == "read" else not s.labels <= s.checked)]
        if not open_:
            continue
        rank = {"delete": 2, "write": 1, "read": 0}
        worst = max(open_, key=lambda s: rank[s.kind])
        verbs = {v.upper() for v in h.route.methods}
        state = (h.route.meta.get("auth") or {}).get("state", "unknown")
        owner_id = any(_flat(str(x).rsplit(".", 1)[-1]) in _OWNER_IDS for s in open_ for x in s.labels)
        owned = owner_id or any(_owner_field(p, s.entity) for s in open_)
        if state in ("public", "unprotected") and _shiro(h):
            state = "unknown"      # a Shiro annotation, which the auth rules do not judge
        severity = "medium" if worst.kind != "read" or owned else "low"
        labels = ", ".join(f"`{x}`" for x in sorted(
            {str(x) for x in worst.labels if not isinstance(x, tuple)}) or ["id"])
        did = {"read": "loads", "write": "changes", "delete": "deletes"}[worst.kind]
        short = (f"{_verbs(h.route)} {h.route.path} ({h.route.handler_name}): the request value {labels} reaches "
                 f"{worst.text}, which {did} the object")
        check = "Check that one user cannot reach another user's object."
        text = short + ", and no check that it belongs to the current user was found on the way. " + check
        tail = "In none of them was a check found that the object belongs to the current user. " + check
        more = ""
        if state in ("public", "unprotected"):
            more += " The scan found no login requirement on the route."
        extra = "; ".join(list(r.notes)[:3])
        if extra:
            short += f" ({extra})"
        entity = worst.entity.qualified if worst.entity is not None else \
            _simple(worst.store[0]) if worst.store else ""
        items.append(_Item((h.t.qualified, entity, severity, state in ("public", "unprotected")), severity, "Object loaded by request id with no ownership check",
                           text + more + (f" {'; '.join(list(r.notes)[:3])}." if r.notes else ""), short,
                           tail + more, h.route))
    return _grouped("JAVA-AUTHZ-004", items)


# -- AUTHZ-009 ----------------------------------------------------------------

_MASS = "Mass assignment: request data bound to a persistent object"


def _binder(p: _Project, t, param) -> tuple:
    """(names in setAllowedFields, or None without an allow list; whether it could be read;
    whether there is a deny list) for one bound parameter of a controller."""
    types = [t, *p.index.supertypes(t)]
    types += [x for f in p.model.files for x in iter_types(f)
              if _ann(x.annotations, "ControllerAdvice", "RestControllerAdvice")]
    allowed, readable, denied = None, True, False
    for x in types:
        for m in x.methods:
            a = _ann(m.annotations, "InitBinder")
            if a is None or id(m) not in p.bodies:
                continue
            value = a.args.get("value")
            names = p.index.string_values(value, p.index.file_of(x), x) if value else None
            if names and param.name not in names and \
                    _simple(param.type).lower() not in [n.lower() for n in names]:
                continue
            for s in p.bodies[id(m)].calls:
                if s.name == "setDisallowedFields":
                    denied = True
                elif s.name == "setAllowedFields":
                    allowed = allowed or set()
                    for arg in s.args:
                        got = sites.strings(s, arg, p.model)
                        readable = readable and got is not None
                        allowed |= set(got or [])
    if allowed is not None and "*" in allowed:
        allowed = None          # every field is allowed: that is no allow list
    return allowed, readable, denied


def _written(facts: _Facts, r: _Out, key: str) -> set | None:
    """The names the mapper statements that receive `key` take from it; None when not all of the
    object's way is known."""
    saves = [x for x in r.saves if x[0] == key]
    if not saves or not all(x[1] for x in saves) or key in r.escaped:
        return None
    out: set = set()
    for k, type_q, method, f in r.passed:
        if k == key:
            got = facts.statements.written(type_q, f, method)
            if got is None:
                return None
            out |= got
    return {_flat(n) for n in out}


def _mass(p: _Project, handlers: list, facts: _Facts) -> list:
    items, copies = [], {}
    for h in handlers:
        r = h.out
        found = []      # (likely, severity, text, class)
        proven = []     # why a bound object needs no finding
        for param, t, how in h.bound:
            form = how == "form"
            entity = p.kind_of_type(t)
            saves = [x for x in r.saves if x[0] == param.name]
            saved = [x[1] for x in saves]
            if saves:       # set on every path before every save
                always = {_flat(n) for n in frozenset.intersection(*[x[2] for x in saves])}
            else:
                always = {_flat(n) for n, ok in r.sets.get(param.name, {}).items() if ok}
            settable = p.sensitive(t, form)
            fields = [n for n in settable if _flat(n) not in always]
            if not entity:
                # every save is a mapper's, and every store call that takes the object is a plain read or write
                complete = bool(saves) and all(saved) and param.name not in r.escaped \
                    and all(_WRITE.match(m) or _READ.match(m) for k, _, m, _ in r.passed if k == param.name)
                written = _written(facts, r, param.name) if complete else None
                if written is not None:
                    fields = [n for n in fields if _flat(n) in written or n in r.used]
                if settable and not fields and complete:
                    proven.append("every sensitive field is overwritten before the save, or is not written by "
                                  "the mapper statement")
                    continue
            allowed, readable, denied = _binder(p, h.t, param) if form else (None, True, False)
            if allowed is not None:
                if readable:
                    fields = [n for n in fields if n in allowed or f"{n}.*" in allowed]
                    if not fields:
                        continue
            listed = ", ".join(fields[:6])
            if entity:
                likely = bool(fields and saved and not h.admin and not denied and readable)
                text = f"`{param.name}` binds the persistent class {t.name} from the request"
                if fields:
                    text += f"; a client can set {listed}"
                text += " and the object is saved." if saved else \
                    ". Where it is saved was not found; check what is stored from it."
                if h.admin:
                    text += " The route is for administrators only."
                if not readable:
                    text += " The setAllowedFields list could not be read."
                if denied:
                    text += " setDisallowedFields is a deny list; check that it names every such field."
                severity = "high" if likely else "medium" if fields else "low"
                found.append((likely, severity, text, t))
            elif any(saved) and not (fields == [] and re.search(r"(Request|DTO|Dto|Form|Param|Cmd)$", t.name)):
                text = f"`{param.name}` ({t.name}) is bound from the request and passed to a mapper insert or " \
                       "update"
                text += f"; a client can set {listed}." if fields else "."
                tail = "Check which columns the statement writes."
                found.append((False, "medium" if fields else "low", f"{text} {tail}", t))
        if found:
            likely, severity, text, t = sorted(found, key=lambda x: not x[0])[0]
            short = f"{_verbs(h.route)} {h.route.path} ({h.route.handler_name}): {text}"
            tail = "Check which of these each save writes."
            items.append(_Item(() if likely else (h.t.qualified, t.qualified, severity), severity, _MASS, short,
                               short.replace(" Check which columns the statement writes.", ""), tail, h.route))
        else:
            for reason in proven:
                facts.leave(reason, h)
        for path, line, key, entity, ignored, how in r.copies:
            source = next((t for param, t, _ in h.bound if param.name == key), None)
            if source is None or p.kind_of_type(source) or source is entity:
                continue
            stored = p.fields(entity)
            both = [n for n in p.sensitive(source, False)
                    if n in stored and n not in ignored and not p.unstored(stored[n][0])]
            if both:
                copies.setdefault((path, line), (source, entity, both, h.route, how))
    out = _grouped("JAVA-AUTHZ-009", items)
    for (path, line), (source, entity, both, route, how) in copies.items():
        out.append(java_finding(
            "JAVA-AUTHZ-009", "low", _MASS,
            f"{how} copies the request object {source.name} onto {entity.name}; {', '.join(both[:6])} would "
            f"be set from what the client sent ({route.handler_name}).", path, line, confidence="REVIEW"))
    return out


def _role_setters(handlers: list) -> list:
    found = {}
    for h in handlers:
        if not h.admin:
            for place, text in h.out.roles.items():
                found.setdefault(place, (text, h.route))
    return [java_finding(
        "JAVA-AUTHZ-006", "low", "Role or admin flag taken from client input",
        f"{text}, on the way from {_verbs(route)} {route.path} ({route.handler_name}), which is not limited "
        "to administrators. Check who may choose this value.", path, line, confidence="REVIEW")
        for (path, line), (text, route) in found.items()]


# -- AUTHZ-006 ----------------------------------------------------------------

_ROLE_LITERAL = re.compile(r"(?i)^(role_)?(admin|administrator|superadmin|super_admin|superuser|root|"
                           r"manager|moderator|staff)$")
_ROLE_INPUT = re.compile(r"(?i)role|admin|privilege|superuser|usertype|user_type|user-type|authority|"
                         r"accesslevel")
_WHO_INPUT = re.compile(r"(?i)user|name|login|email")
_GATEWAY = re.compile(r"(?i)^(x-forwarded|x-auth|x-remote|x-authenticated|remote[-_]user)")
_PRIVILEGED = re.compile(r"^(delete|remove|update|save|insert|create|grant|revoke|set|add|reset|approve|"
                         r"export|execute|promote|disable|enable|drop|purge)")
_WRAPPERS = {"toString", "trim", "toLowerCase", "toUpperCase", "parseBoolean", "valueOf", "getFirst"}


def _input_of(p: _Project, body, e, env: dict):
    """(input name, is a header) when `e` is a value the client chose."""
    for _ in range(8):
        if not isinstance(e, dict):
            return None
        k = e.get("k")
        if k == "name":
            return env.get(e["id"])
        if k == "cast":
            e = e.get("e")
            continue
        if k == "field":
            base = e.get("obj") or {}
            got = env.get(base.get("id")) if base.get("k") == "name" else None
            return (e["name"], False) if got == ("", False) else None
        if k != "call":
            return None
        name, obj, args = e.get("name") or "", e.get("obj"), e.get("args") or []
        type_q = _simple(body.type_of(obj)) if obj is not None else ""
        first = sites.literal(args[0]) if args else None
        if name in ("getParameter", "getHeader") and isinstance(first, str) and type_q.endswith("Request"):
            return first, name == "getHeader"
        if name == "getFirst" and isinstance(first, str) and isinstance(obj, dict) and obj.get("name") == "getHeaders":
            return first, True
        if name == "getValue" and type_q in ("Cookie", "HttpCookie"):
            return "cookie", False
        if isinstance(obj, dict) and obj.get("k") == "name" and env.get(obj["id"]) == ("", False) \
                and not args and name.startswith(("get", "is")):
            prop = name[3:] if name.startswith("get") else name[2:]
            return prop[:1].lower() + prop[1:], False
        if name in _WRAPPERS:
            e = args[0] if name in ("parseBoolean", "valueOf") and args else obj
            continue
        return None
    return None


def _role_literal(p: _Project, body, e) -> str | None:
    if not isinstance(e, dict):
        return None
    if e.get("k") == "call" and e.get("name") in ("name", "toString", "getName", "getValue"):
        e = e.get("obj") or {}
    if e.get("k") == "field":
        base = (e.get("obj") or {}).get("id") or (e.get("obj") or {}).get("name") or ""
        if re.search(r"(Role|Authority|UserType)", base) and _ROLE_LITERAL.match(e["name"]):
            return f"{base}.{e['name']}"
    got = sites.strings(body, e, p.model)
    return got[0] if got and all(_ROLE_LITERAL.match(v) for v in got) else None


def _comparisons(p: _Project, body, c, env: dict) -> list:
    """[(input, header, compared with, negated)] in a condition."""
    out, stack = [], [(c, False)]
    while stack:
        e, negated = stack.pop()
        if not isinstance(e, dict):
            continue
        k = e.get("k")
        if k == "unary" and e.get("op") == "!":
            stack.append((e.get("e"), not negated))
        elif k == "bin" and e.get("op") in ("&&", "||"):
            stack += [(e.get("r"), negated), (e.get("l"), negated)]
        else:
            pairs, flip = [], False
            if k == "bin" and e.get("op") in ("==", "!="):
                pairs, flip = [(e.get("l"), e.get("r"))], e["op"] == "!="
            elif k == "call" and e.get("name") in ("equals", "equalsIgnoreCase", "contains"):
                args = e.get("args") or []
                pairs = [(e.get("obj"), args[0])] if len(args) == 1 else \
                    [(args[0], args[1])] if len(args) == 2 else []
            found = False
            for a, b in pairs:
                for x, y in ((a, b), (b, a)):
                    got = _input_of(p, body, x, env)
                    if got is None or got == ("", False):
                        continue
                    lit = _role_literal(p, body, y)
                    truth = sites.literal(y) is True or str(sites.literal(y)).lower() == "true"
                    if lit or (truth and _ROLE_INPUT.search(got[0])):
                        out.append((got[0], got[1], lit or "true", negated != flip))
                        found = True
                        break
            if not found:
                got = env.get(("cmp", e.get("id"))) if k == "name" else None
                if got:
                    out.append((*got[:3], negated != got[3]))
                    continue
                got = _input_of(p, body, e, env)
                if got and re.search(r"(?i)admin|superuser|isroot", got[0]):
                    out.append((got[0], got[1], "true", negated))
    return out


def _privileged(stmts) -> bool:
    for n in sites.walk(stmts or []):
        if n.get("k") == "return" and sites.literal(n.get("e")) is True:
            return True
        if n.get("k") == "call" and _PRIVILEGED.match(n.get("name") or ""):
            return True
    return False


def _client_roles(p: _Project, routes: list) -> list:
    handlers = {(r.file, r.line) for r in routes}
    found = {}
    for body in sites.bodies(p.model):
        env = {}
        is_handler = (body.f.path, body.m.line) in handlers
        for param in body.m.params:
            names = {a.name.rsplit(".", 1)[-1]: a for a in param.annotations}
            binding = next((n for n in names if n in _VALUE_BINDING | _PATH_BINDING), None)
            if binding and binding not in _PATH_BINDING:
                value = names[binding].args.get("value") or names[binding].args.get("name")
                external = (sites.literal(value) or param.name) if value else param.name
                env[param.name] = (str(external), binding in ("RequestHeader", "HeaderParam"))
            elif "RequestBody" in names:
                env[param.name] = ("", False)
            elif is_handler and not names and _simple(param.type) in ("String", "boolean", "Boolean"):
                env[param.name] = (param.name, False)
        filtering = any(_simple(x).endswith(("Filter", "Interceptor"))
                        for x in [*body.t.extends, *body.t.implements])
        stack = list(reversed(body.m.body or []))
        while stack:
            s = stack.pop()
            if not isinstance(s, dict):
                continue
            k = s.get("k")
            if k == "local":
                got = _input_of(p, body, s.get("init"), env)
                if got:
                    env[s["name"]] = got
                elif compared := _comparisons(p, body, s.get("init"), env):
                    env[("cmp", s["name"])] = compared[0]
            tests = []      # (condition, then, else)
            if k == "if":
                tests.append((s.get("c"), s.get("then"), s.get("else")))
            elif k == "return" and (s.get("e") or {}).get("k") in ("call", "bin", "unary", "name"):
                tests.append((s.get("e"), None, None))
            for n in sites.walk([v for key, v in s.items() if key not in ("then", "else", "body")]):
                if n.get("k") == "cond":
                    tests.append((n.get("c"), [n.get("a")], [n.get("b")]))
            for c, then, other in tests:
                for name, header, literal, negated in _comparisons(p, body, c, env):
                    named = bool(_ROLE_INPUT.search(name))
                    if not named and _WHO_INPUT.search(name):
                        continue        # a user name compared with "admin" is not a role decision
                    if k == "return" and then is None:
                        guards_ = body.m.return_type in ("boolean", "Boolean")
                    else:
                        allowed = other if negated else then
                        refused = then if negated else other
                        guards_ = _privileged(allowed) or _leaves(refused, "throw") \
                            or (negated and _leaves(then, "throw", "return"))
                    gateway = filtering or (header and _GATEWAY.match(name))
                    admins = _admin(p, body.t, body.t, body.m)
                    certain = (named or header) and guards_ and not gateway and not admins
                    line = c.get("line") or s.get("line") or body.m.line
                    found.setdefault((body.f.path, line), (certain, name, header, literal, gateway, body.m.name))
            for key in ("body", "then", "else", "resources", "fin", "catches", "cases", "init"):
                part = s.get(key)
                if isinstance(part, list):
                    stack.extend(reversed(part))
    out = []
    for (path, line), (certain, name, header, literal, gateway, method) in found.items():
        what = f"the request header `{name}`" if header else f"the request value `{name}`"
        text = f"{method} decides by comparing {what} with {literal}."
        if gateway:
            text += (" A gateway or an authenticating proxy may set it; check that a client cannot send it "
                     "itself.")
        elif certain:
            text += " The client chooses this value; check that it grants nothing."
        else:
            text += " Check whether this grants access or rights."
        out.append(java_finding("JAVA-AUTHZ-006", "low",
                                "Role or admin decision read from client input", text, path, line,
                                confidence="REVIEW"))
    return out


# -- AUTHZ-010 ----------------------------------------------------------------

_WRAPPED = {"ResponseEntity", "HttpEntity", "List", "Set", "Collection", "Iterable", "Page", "Slice",
            "Optional", "Flux", "Mono", "Stream", "CompletableFuture", "Callable", "DeferredResult", "Map",
            "ArrayList"}
_ENVELOPES = {"ok", "body", "success", "of", "created", "status", "data", "put", "just", "ResponseEntity",
              "AjaxResult"}
_EXPOSE = "Sensitive field returned in an API response"


def _returned(p: _Project, f, text: str):
    """(TypeDecl the declared return type serialises, proven) or (None, False)."""
    proven = True
    for _ in range(6):
        if "<" in text:
            outer = _simple(text)
            if outer not in _WRAPPED:
                proven = False      # a wrapper of the project's own: what it writes is not known here
            text = text[text.index("<") + 1:text.rindex(">")].split(",")[-1].replace("? extends ", "").strip()
        else:
            break
    t = p.index.resolve_type(text.replace("[]", ""), f)
    return (t, proven) if t is not None and t.kind in ("class", "record") else (None, False)


def _enveloped(expr):
    """The expressions that a `return` puts into the response body."""
    stack, depth = [expr], 0
    while stack and depth < 40:
        e, depth = stack.pop(), depth + 1
        if not isinstance(e, dict):
            continue
        yield e
        if e.get("k") in ("call", "new") and \
                (e.get("name") or _simple(e.get("type"))) in _ENVELOPES:
            stack.extend(e.get("args") or [])
            if isinstance(e.get("obj"), dict) and e["obj"].get("k") == "call":
                stack.append(e["obj"])
        elif e.get("k") == "cond":
            stack += [e.get("a"), e.get("b")]


def _loaded(p: _Project, body, e):
    """The entity of `repo.findById(x).get()` and the like, whose type the source does not spell."""
    for _ in range(4):
        if not isinstance(e, dict) or e.get("k") != "call" or e.get("obj") is None:
            return None
        type_q = body.type_of(e["obj"])
        if p.store(type_q, body.f):
            return p.entity_of(type_q, body.f, e, []) if _READ.match(e.get("name") or "") else None
        if e.get("name") not in ("get", "orElse", "orElseThrow", "orElseGet"):
            return None
        e = e["obj"]
    return None


def _clean(p: _Project, body, m, t) -> set:
    """The secret fields of `t` that the one returned object surely does not carry: set to a constant
    on every path before the return, or never set on an object made here."""
    stmts = m.body or []
    values = [n for n in sites.walk(stmts) if n.get("k") == "return" and not refusal(n.get("e"))]
    if not stmts or values != [stmts[-1]]:
        return set()
    names = set()
    for e in _enveloped(stmts[-1].get("e")):
        k = e.get("k")
        if k == "name" and not e["id"][:1].isupper():
            names.add(e["id"])
        elif not (k in ("lit", "cond", "class_lit", "name") or
                  (k == "field" and (e.get("name") or "").isupper()) or
                  (k in ("call", "new") and (e.get("name") or _simple(e.get("type"))) in _ENVELOPES)):
            return set()        # something else goes out with it
    if len(names) != 1:
        return set()
    name = names.pop()

    def constant(e) -> bool:
        return (e.get("k") == "lit") or sites.strings(body, e, p.model) is not None

    def on(n, var) -> bool:
        return n.get("k") == "call" and (n.get("obj") or {}).get("k") == "name" and n["obj"]["id"] == var

    def blanking(s) -> list:
        """The setters that a top-level statement surely runs on the object or on each of its items."""
        e = s.get("e") if s.get("k") == "expr" else None
        if s.get("k") == "foreach" and (s.get("iter") or {}).get("id") == name:
            var, inner = s.get("name"), s.get("body") or []
        elif e and e.get("k") == "call" and e.get("name") == "forEach" and on(e, name) \
                and (e.get("args") or [{}])[0].get("k") == "lambda" and e["args"][0].get("params"):
            var, lam = e["args"][0]["params"][0], e["args"][0].get("body")
            inner = [{"k": "expr", "e": lam}] if isinstance(lam, dict) else lam or []
        else:
            return [e] if e and on(e, name) else []
        # a jump before it, at any depth, may skip the setter for this item
        out = []
        for x in inner:
            if any(n.get("k") in ("continue", "break", "return", "throw") for n in sites.walk(x)):
                break
            if x.get("k") == "expr" and x.get("e") and on(x["e"], var):
                out.append(x["e"])
        return out

    def bare(e) -> str | None:
        while isinstance(e, dict) and e.get("k") == "cast":
            e = e.get("e")
        return e.get("id") if isinstance(e, dict) and e.get("k") == "name" else None

    def written(nodes, var: str) -> bool:
        """`var` is used for anything but reading it or setting a constant on it."""
        stack = [nodes]
        while stack:
            n = stack.pop()
            if isinstance(n, list):
                stack.extend(n)
            elif isinstance(n, dict):
                if n.get("k") == "name" and n.get("id") == var:
                    return True
                if n.get("k") == "call" and on(n, var):
                    args, verb = n.get("args") or [], n.get("name") or ""
                    if verb.startswith(("get", "is")) and not args or \
                            verb.startswith("set") and all(constant(a) for a in args):
                        stack.extend(args)
                        continue
                    return True
                stack.extend(v for v in n.values() if isinstance(v, (dict, list)))
        return False

    def inside(s) -> tuple:
        """(variable, statements) that a blanking statement runs."""
        if s.get("k") == "foreach":
            return s.get("name"), s.get("body") or []
        e = s.get("e") or {}
        if e.get("name") == "forEach":
            lam = e["args"][0]
            body = lam.get("body")
            return lam["params"][0], [{"k": "expr", "e": body}] if isinstance(body, dict) else body or []
        return name, [s]

    top = [c for s in stmts for c in blanking(s)]
    fresh, escaped = False, False
    every = list(sites.walk(stmts[:-1]))
    # a second name for the object: what is done through it is not followed
    if any(n.get("k") == "local" and bare(n.get("init")) == name or
           n.get("k") == "assign" and bare(n.get("value")) == name for n in every):
        return set()
    for n in every:
        if n.get("k") == "local" and n.get("name") == name:
            init = n.get("init") or {}
            fresh = init.get("k") == "new" and not init.get("args") and not init.get("anon")
        if n.get("k") == "call" and any(a.get("k") == "name" and a.get("id") == name
                                        for a in n.get("args") or []):
            escaped = True
    reassigned = [i for i, s in enumerate(stmts) for n in sites.walk(s) if n.get("k") == "assign"
                  and (n.get("target") or {}).get("id") == name]
    out = set()
    for field_name in p.exposed(t):
        setter = "set" + field_name[0].upper() + field_name[1:]
        setters = [n for n in every if n.get("k") == "call" and n.get("name") == setter]
        if any(not constant((n.get("args") or [{}])[0]) for n in setters):
            continue
        blanked = [i for i, s in enumerate(stmts) for c in blanking(s) if c.get("name") == setter]
        if blanked and not any(i > blanked[-1] for i in reassigned) \
                and not any(written(inside(s)[1], inside(s)[0]) if blanking(s) else written(s, name)
                            for s in stmts[blanked[-1]:-1]):
            out.add(field_name)
        elif fresh and not escaped and not reassigned and p.fields(t)[field_name][0].init is None \
                and all(n.get("name", "").startswith(("set", "get", "is")) for n in every if on(n, name)):
            out.add(field_name)
    return out


def _exposure_finding(route, t, fields: list, certain: bool, how: str):
    return java_finding(
        "JAVA-AUTHZ-010", "high" if certain else "medium", _EXPOSE,
        f"{_verbs(route)} {route.path} ({route.handler_name}) {how} {t.name}, whose {', '.join(fields[:6])} "
        "has nothing that keeps it out of the response.", route.file, route.line, route=route,
        confidence="REVIEW")


def _exposure(p: _Project, routes: list, handlers: list) -> list:
    out, done = [], set()
    outs = {(h.route.file, h.route.line): h.out for h in handlers}
    for route in routes:
        place = (route.file, route.line)
        if place in done:
            continue
        if route.meta.get("kind") == "springdata":
            done.add(place)
            got = route.meta.get("handler") or ("",)
            file = next((f for f in p.model.files if f.path == route.file), None)
            repo = p.index.resolve_type(got[0], file) if file else None
            if repo is None or any("excerptProjection" in a.args for a in repo.annotations):
                continue
            name = p.repos._repo_entity(repo)[1]
            t = p.index.resolve_type(name, file) if name else None
            if t is not None and (fields := p.exposed(t)):
                out.append(_exposure_finding(route, t, fields, False, "is a Spring Data REST export of"))
            continue
        if not route.meta.get("api_surface") or route.meta.get("kind") == "servlet" \
                or place not in p.methods or id(p.methods[place][1]) not in p.bodies:
            continue
        done.add(place)
        owner, m = p.methods[place]
        f = p.index.file_of(owner)
        declared, proven = _returned(p, f, m.return_type or "")
        nulled = {_flat(n) for n in outs[place].nulled} if place in outs else set()
        candidates = [(declared, proven, "returns")] if declared is not None else []
        body = p.bodies[id(m)]
        if declared is None or not p.exposed(declared):
            for s in sites.walk(m.body):
                if s.get("k") == "return":
                    for e in _enveloped(s.get("e")):
                        type_q = body.type_of(e)
                        t = p.index.resolve_type(_inner(type_q), f) if type_q else _loaded(p, body, e)
                        if t is not None:
                            candidates.append((t, False, "puts into the response"))
        for t, sure, how in candidates:
            entity = p.kind_of_type(t)
            if not entity and id(t) not in p.mapper_types():
                # one level: an entity that a returned object holds is serialised with it
                for name, (fld, holder) in p.fields(t).items():
                    inner = p.index.resolve_type(_inner(fld.type), p.index.file_of(holder))
                    if inner is not None and inner is not t and p.kind_of_type(inner) and p.exposed(inner) \
                            and not p.hidden(t, name, fld, "out"):
                        out.append(_exposure_finding(route, inner, p.exposed(inner), False,
                                                     f"returns {t.name}.{name}, a"))
                        break
                continue
            clean = _clean(p, body, m, t)
            fields = [n for n in p.exposed(t) if n not in clean and not _ann(owner.annotations, "JsonView")]
            if not fields:       # blanked or not: what the object holds is still serialised with it
                for name, (fld, holder) in p.fields(t).items():
                    inner = p.index.resolve_type(_inner(fld.type), p.index.file_of(holder))
                    # blanked: only this object's own fields; a nested one, of the same class too, keeps its own
                    if inner is not None and (clean or inner is not t and p.kind_of_type(inner)) \
                            and p.exposed(inner) and not p.hidden(t, name, fld, "out"):
                        out.append(_exposure_finding(route, inner, p.exposed(inner), False,
                                                     f"returns {t.name}.{name}, a"))
                        break
                if clean:       # one finding for the blanked object, whatever else names its class
                    break
                continue
            certain = sure and bool(entity) and _ann(m.annotations, "JsonView") is None \
                and _ann(t.annotations, "JsonSerialize", "JsonFilter") is None \
                and not any(_flat(n) in nulled for n in fields)
            out.append(_exposure_finding(route, t, fields, certain, how))
            break
    return out


def check(model, routes) -> list:
    p = _Project(model)
    handlers = _handlers(p, routes)
    facts = _Facts(p)
    out = _idor(p, handlers) + _mass(p, handlers, facts) + _exposure(p, routes, handlers)
    facts.notes()
    client = _client_roles(p, routes)
    places = {(f.file, f.line) for f in client}
    out += client + [f for f in _role_setters(handlers) if (f.file, f.line) not in places]
    return out
