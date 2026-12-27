# Go: net_http, gin, echo, chi, gorilla_mux, fiber, grpc

Go analysis runs on a fact model: routers, routes, middleware uses, root
wrappers and functions (schema v4, `data/facts.schema.json`). One framework
analyzer per framework is registered (`analyzers.py`); each reports its
framework's routes and GO-AUTHZ findings from that shared model.

## Fact producers

- **go-ir helper** (`tools/go-ir`, a Go program on `go/packages`): used when Go
  1.26 or newer is on PATH. Types resolve imports, receivers and middleware, so
  facts carry `resolution: "type"`. Run hermetically (no network, no target code
  executed). See `tools/go-ir/README.md`.
- **Degraded front end** (`frontend_ts.py`, tree-sitter-go): used when Go is not
  installed, a module needs a newer Go, or its packages fail to load, and the
  scan was started with `--allow-degraded`. Routers are matched by import alias
  and declarations (`resolution: "name"`). Without `--allow-degraded` a missing
  or too-old Go is a preflight error (exit 2).

`model.py` merges the two when only some modules are degraded; `model.degraded`
holds the reason and every Go `ScanResult` carries it (`ScanResult.degraded`)
plus the model notes (broken files, unresolved modules, unrecognised routers).

## Auth resolution

`auth.py` resolves each route to protected, unprotected or unknown by walking
the effective middleware chain: group and router middleware, `Use` calls
(order-sensitive for gin, fiber and echo groups), root wrappers (net/http,
chi, gorilla wrappers, gRPC interceptors), route-level middleware and the
handler's own check. Middleware behaviour comes from the catalog
(`data/go_tables.json`), then from the producer's analysis, then name
heuristics. Unknown is never clean: an unclassified middleware, an incomplete
router, a conditional or order-unknown registration makes the route unknown
unless something unconditionally denies.

Catalog middleware that takes a `Skipper`, `Next`, `ErrorHandler` or
`ContinueOnIgnoredError` option (echo `BasicAuth`/`KeyAuth`/`JWT`, fiber
`basicauth`/`keyauth`/`jwt`) is treated as denying; the option itself is not
analysed (a skipper can let requests through). The caveat appears in the
auth reasons only.

## Rules (`rules_auth.py`)

- **GO-AUTHZ-001** -- route with no auth found (confidence none) or not
  decidable (`REVIEW`, description lists the reasons). `medium` for
  POST/PUT/PATCH/DELETE or any-method routes, `low` otherwise. Suppressed by
  `--allow-path` like AUTH-001.
- **GO-AUTHZ-004** -- an auth-looking middleware (by name, or one that reads
  credentials) that never rejects a request, reported once per function at its
  definition. `medium`.
- **GO-AUTHZ-007** -- gRPC server with at least one method and no denying
  interceptor. `high`; `REVIEW` when the interceptor chain is unknown or
  conditional.
- **GO-ERR-004** -- an auth middleware that reaches next when its token parse or
  session lookup fails; `high` when proven, `medium` `REVIEW` when not (see the
  error rules below). Web 2025 A10 / Web 2021 A07 / API2.

Every finding is `REVIEW` when the model is degraded, the route or middleware
was matched by name, or the route is flagged degraded. The three rules above map to Web
2025 A01 / Web 2021 A01 / API5.

## Taint rules (`rules_taint.py`)

One finding per selected flow (one flow per rule, sink location and API; the others are counted as
"+n more sources"; the report shows the source, every hop as `file:line (note)`, and the sink). Rules: GO-INJ-001..005 (SQL, command, NoSQL, LDAP, template), GO-XSS-001..003,
GO-PATH-001, GO-REDIR-001, GO-SSRF-001, GO-LOG-001, GO-DESER-001, GO-RES-004 (below), and GO-CONSUME-001 (a value read from an
outbound call reaches a SQL, command, path, redirect or template sink). A flow is `REVIEW` when it was matched
by name, passes through a call that could not be analysed, has an unproven source, an unknown content type,
or the model is degraded. The interim CMD-001, PATH-001, SSRF-001, REDIRECT-001 and IDOR-001 are gone from Go.

- **GO-SSRF-001 and whole requests** -- where `Client.Do` or `Transport.RoundTrip` sends a `*http.Request` is decided by its
  URL and Host alone. `http.NewRequest*` keeps the method, body and context apart from the URL, `WithContext` and `Clone`
  keep the parts of the request they copy, and data that is only in the body, method, context or a header field is no
  SSRF. Data in the URL or Host stays definite, also when it is written later (`req.URL.Host = x`, through an alias too) or
  is in the body as well. When the parts may be mixed again the flow is `REVIEW`: the request was given to a function
  whose body is not in the program, or it sits so deep in a struct (3 steps or more) that the part is lost. A body that
  is read back and used as a URL is a normal flow. A later write to the path or query of a request that the same function
  built is not reported, also when that function calls another one to write it; in a function that gets the request from
  its caller it is. The front end keeps the parts apart
  only for a request the same function builds with `http.NewRequest*`; one that is also kept in another variable or a
  field, written as `&http.Request{...}` or given to a function together with other request data stays `REVIEW`.
  A request that came back from a function (`req := build(body)`, `req = withAuth(req)`) is followed when the function
  that got it writes to its URL itself (`req.URL.Host = x`, `*req.URL = *u`, `u := req.URL; u.Host = x`) or gives
  the URL to a function that does (`setURL(req.URL, x)`).
  Known gaps:
  - verify by hand (helper, a definite finding on body-only data): `req.Body = x` set by hand on a request that sits 3 steps
    or more deep in a struct.
  - silent (helper): the request came back inside a struct (`j := newJob(); j.req.URL.Host = x`), or its URL is changed through a
    struct, an `any` parameter or a closure (`rw{req.URL}.set(x)`, `func() { u.Host = x }()`).
  - silent (both producers): the URL is changed through the result of a function that returns it
    (`urlOf(req).Host = x`); the front end reports it when the request itself came back from a function.
  - silent (front end): with `http.NewRequest*` in the same function and no request data in the body, a change of the URL
    through an alias (`u := req.URL; u.Host = x`) or in another function (`setHost(req, x)`).

- **GO-RES-004** (medium, low where a limit check was seen; Web 2025 / 2021 / API: A06 / A04 / API4, API tag on an API
  surface) -- a request number is used as a query limit or an allocation size that is not proven small (flow class
  `alloc`). Sinks: gorm `Limit`, mongo `SetLimit` (`FindOptions`, `CountOptions` and their builders), squirrel `Limit`,
  the argument that lines up with `LIMIT ?` or `LIMIT $n` (also MySQL `LIMIT off, count`) in a CONSTANT query passed to
  `database/sql`, sqlx, pgx or gorm `Raw`/`Exec` (a value bound to another placeholder is not reported; a LIMIT whose
  position cannot be worked out keeps every argument at `REVIEW`), and the length, capacity, map reserve or channel
  size of `make`. `strconv.Atoi`, conversions and arithmetic keep the taint; `len(x)` of data in memory is not a
  request value. The `alloc` class is solved on its own, by a second pass over the same code; it never changes the
  result of any other class. Each sink value gets one of three grades, decided AT THE SINK from the value that
  reaches it:
  CLEAR (no finding) only when the value is proven small: a constant from 0 to 1,000,000 (`alloc_max_bound` in the
  data file), `min(n, C)`, a value used where a comparison of THIS value with such a constant holds (`if n > C {
  return }`, `if n <= C { use }`, `if n > C { n = C }`), a phi (join) where every path is proven (coming back to a phi that is
  being judged is not a proof), a conversion that cannot change the value (a constant converted to another type counts
  only when it is not negative and the type holds it), a parameter of a function that is only called directly and whose every caller passes a
  proven value, and the result of a package function whose every return is proven (`clamp(n)`, `clampTo(n, 100)`; at
  most 3 calls deep). Nothing else is proven: not a field, a load, arithmetic, or an interface value. SEEN (`REVIEW`,
  LOW, text "a limit check was seen but not proven"): not CLEAR, and a limit check is seen in a function on the way
  of the flow (an ordered comparison or `min`/`max` of the value, a field of the same struct type and name, a
  `binding`/`validate` tag with a bound on a field the request filled, a call named Validate, Check, Clamp, Normalize or
  Sanitize*, or a call of a function of the module, under any name, that compares that parameter (or a field of it) in
  order or with `min`/`max` and whose result is used in a branch or flows on). A check
  against a constant above the maximum names it ("its bound is larger than the accepted maximum (N)"). NONE: no sign
  of a check: medium, definite in the helper, `REVIEW` from the front end. A query limit (not `make`) also needs a
  lower bound, because a negative limit means no limit in GORM and SQLite: a signed value with an upper bound only is
  LOW `REVIEW` saying that only the lower bound is missing (`n < 1`, `max(n, C)` or an unsigned type). When in doubt
  between CLEAR and SEEN the answer is SEEN; a limit kept in a struct field is always SEEN. A closure passed to a
  function without a body (`gorm` `Transaction`, `sync.Once.Do`) counts as called there with the values it captured.
  The degraded front end gives CLEAR only to a plain local (declared once, no `&x`, no closure use, no `goto`,
  `fallthrough`, switch or select around the sink, no loop that writes it, no write between check and sink) with the
  check or `min` directly on it, and to a package function whose every return is that; otherwise it grades SEEN or
  NONE the same way, and every flow it gives is `REVIEW`.
  Known gaps. Every gap carries a label. **silent**: an unsafe case gets no finding. **verify by hand**: the scanner still
  reports the case (usually `REVIEW`) or names the place, so the cost is noise. Each label was checked on 2026-12-19 by
  running a small module through both producers (the go-ir helper and the degraded front end); "not proven" means it was
  not run.
  - silent (helper only): a query argument slice that is changed after its literal (`args := []any{10}; args[0] = n;
    db.Query(q, args...)`). The front end reports it (medium `REVIEW`).
  - silent (helper only): a number read by `fmt.Sscan` or `fmt.Sscanf` into a variable or a field is not a source. The
    front end reports it (medium `REVIEW`).
  - silent (both): on a 32-bit target `int` is taken as 64 bits. `strconv.ParseInt(s, 10, 64)` with only an upper bound,
    then `int(n)`, is cleared by both producers. On a 32-bit build a very negative value wraps to a large one. The scanner
    clearing it is proven by a run; the wrap is by reasoning only.
  - verify by hand (both, low `REVIEW`, "a limit check was seen but not proven"): a limit kept in a struct field, a
    captured variable, arithmetic on a checked value (`make([]byte, n*2)` after `n > 100`), an interface value, and a
    check made by a helper predicate (`validate(n)`) or by a comparison inside a helper one call deep.
  - verify by hand (both, low `REVIEW`): `max(n, 10)` alone. The text says a limit check was seen, but `max` only sets a
    floor, so the size is not bounded.
  - verify by hand (medium): an allowlist `switch` (`case 10, 20, 50:` and `default: n = 10`). The size is safe, but the
    scanner does not prove it. Definite from the helper, `REVIEW` from the front end.
  - verify by hand (front end only, low `REVIEW`): a clamping `switch { case n > 100: n = 100 }`, a condition written
    `!(n > 100)` (or `!(n <= C)`), and a `strconv.ParseUint` value used as a query limit (the front end does not know it
    is unsigned by type). The helper clears all three.

## Object rules (`rules_object.py`)

- **GO-AUTHZ-003** (medium) -- an id from the request reaches a data access. `identity: none` is reported,
  `unknown` is `REVIEW` (an ownership check may exist but could not be proven; a gorm filter is never taken
  as proof; weak evidence also gives `unknown` where `none` would be reported: a helper function that ties the data
  to an identity, the caller's id read from a row loaded with the caller's identity, an administrator check in
  code, and a route limited to administrators by a middleware matched by name), `compare` and `query` are let through unless the flow has a REVIEW cause (matched by name, through
  an unanalysed call, unproven source, or a source that is neither named like an id nor a catalog path
  parameter: a whole `Body`, `URL`, `BasicAuth` or bound struct is `REVIEW` even with `identity: none`). Several routes often share one repository call: the finding names the
  other routes (at most 10) whose own flow is reportable or REVIEW. Every route with an id-like path, query or
  body parameter is accounted for parameter by parameter: a parameter is covered when a flow of the route has a
  source name equal to it (case, `_` and `-` ignored; a flow with an unknown name covers a parameter only when
  the route has a single id-like one). Uncovered parameters (handler not resolved, handler limited, or the id
  never seen reaching a modelled data access) give one `REVIEW` finding on the route naming them. Data layers
  the scanner does not model look exactly like the last case. Path parameters are read with a Go-only
  extractor (`{name}`, `{name...}`, `{name:regex}`, `:name`, `:name?`, `:name<int>`, `*name`). A handler
  served by several routes accounts for all of them, and the finding lists the other routes.
- **GO-AUTHZ-005** (medium) -- a request body bound to a struct (embedded structs included) with a field that is
  not excluded from binding and is named `Role*`, `IsAdmin`, `Admin`, `Permissions`, `Balance`, `OwnerID`,
  `UserID`, `Verified` or `Password*`; a bind into a map is always reported; a struct missing from the facts is
  `REVIEW`. Names are matched on the Go field name or the json tag name, ignoring case, `_` and `-`.
- **GO-AUTHZ-006** (medium) -- a response whose struct is stored (`persisted`), or that nests a stored struct
  within 3 levels, with a field that is not hidden from JSON and is named `Password*`, `*Hash`, `*Token`,
  `*Secret` or `APIKey`. One finding per (response, struct), naming the fields. A struct missing from the
  facts is `REVIEW`. A DTO that is not stored is not reported. A response whose type the helper cannot name
  (an interface parameter such as `writeJSON(w, v any)`, an `any` field or a type parameter inside a known
  response struct, down to 3 levels) has a null type and gives one `REVIEW` finding per call site (the degraded
  front end does the same: it never lists every stored struct for one unresolved value, and resolves
  `make`, `new`, `append`, slice expressions, range variables and structs of another scanned package); generic
  envelopes are resolved through their type arguments, anonymous structs are followed, and values that
  cannot hold a stored struct (constants, strings, numbers, maps of those, errors) give nothing. In an XML
  response `json:"-"` hides nothing.

All three map to Web 2025/2021 A01 and API1 (003) or A06/A04 and API3 (005, 006). Ownership is as for the taint
rules: the analyzer of a route reports its findings; the first analyzer also reports those without a route.

## Configuration rules: crypto (`rules_crypto.py`)

Project-wide rules from the watch facts (`calls`, `composites`), run by the `config` analyzer on every Go project.
A finding is definite only when the type checker resolved the fact, or the deciding value is a literal written at
that spot in a run that is not degraded; anything else is `REVIEW` with the reason in the description. Rules:

- **GO-CRY-006** (high) -- `InsecureSkipVerify` true (a literal, a named constant, or a later field assignment), or a
  `VerifyPeerCertificate` function whose every return is nil. An unknown value, or a callback that returns something
  the scanner cannot read, is `REVIEW`. A `tls.Config` is judged once, at the `tls.Config`, wherever it is used
  (grpc `credentials.NewTLS` included).
- **GO-CRY-005** (medium) -- `MinVersion` below TLS 1.2, or a `CipherSuites` list with a suite from
  `tls.InsecureCipherSuites()` (the table is `watch.cipher_suites`). A missing or zero `MinVersion` is not reported.
- **GO-CRY-003** (medium) -- `des.NewCipher`, `des.NewTripleDESCipher`, `rc4.NewCipher`; a constant or unfilled
  `make([]byte, n)` IV in `cipher.NewCBCEncrypter` or `NewCFBEncrypter`; a constant nonce in `AEAD.Seal`. An IV
  that is a plain variable is fine when `rand.Read` or `io.ReadFull(rand.Reader, ...)` fills it earlier in the same
  function, and `REVIEW` otherwise.
- **GO-CRY-007** (medium) -- `rsa.GenerateKey` below 2048 bits, `elliptic.P224()`.
- **GO-CRY-008** (medium) -- bcrypt cost below 10, scrypt N below 32768, argon2 memory below 19456 KiB, and
  `sha256`/`sha512` `Sum*` of a value named like a password.

- **GO-CRY-001** (medium) -- `md5.Sum`, `md5.New`, `sha1.Sum`, `sha1.New` whose argument or assigned name holds a
  password, token or signature word. A call that names only an ETag, checksum, cache key or fingerprint is not
  reported. Any other md5 or sha1 use is one `REVIEW` finding per function, at low severity; a function whose own name
  suggests a password or token is `REVIEW` at medium.
- **GO-CRY-002** (medium) -- `math/rand` and `math/rand/v2` calls (functions and `*rand.Rand` methods) whose assigned
  name, or whose enclosing function name, holds token, id, key, nonce, password, secret, otp, salt, uuid, session or
  csrf (and the argument of `Read`, `Shuffle` and `Perm`). `shuffleCards` or a dice roll is not reported.
- **GO-CRY-004** (high) -- `aes.NewCipher`, `hmac.New` (key is argument 1), `chacha20poly1305.New` and `NewX`, and a
  JWT `Token.SignedString` (golang-jwt and jwt-go) given a constant key: a literal, `[]byte("...")`, a named constant,
  a package-level `[]byte` that is set once, or a list of constant bytes. A key from `os.Getenv` or a function
  parameter is not reported. The description gives the first 2 characters and the length of the key, never the key.

Every setting of a field is judged on its own. An unsafe setting that a later assignment to the same variable seems
to undo is reported at `REVIEW` (the assignment may be on another path). Two closures of one function never share a
variable. Web 2025 / 2021 / API: GO-CRY-003, 005, 007, 008 map to A04 / A02 / none; GO-CRY-006 to A08 / A08 / API10.

Known gaps (hashes, randomness and keys): a key that is a local variable holding a literal
(`key := []byte("...")` inside the function), a key passed in as a function parameter (the caller's constant is not
followed), a key built by a function, a hash fed through `h.Write` after `md5.New()` (reported only as `REVIEW`),
a `math/rand` value stored in a field (`s.Token = fmt.Sprint(rand.Int())`) in a function that is not named for it, and
keys given to other JWT or cipher libraries. Weak hashes in packages other than md5 and sha1 (for example `crc32` for
a signature) are not looked at.

Known gaps: `MaxVersion` below TLS 1.2, `PreferServerCipherSuites`, `x509` verification options other than the two
above, `sha256.New()` fed a password through `Write`, other plain hashes (md5, sha1) used for passwords, pbkdf2
iteration counts, and an IV or nonce built by a counter or another function (reported `REVIEW`, never silent).
`io.ReadFull` is a watched call and the producers treat a watched call as read-only, so a package-level `[]byte`
that holds a constant initialiser and is later filled only by `io.ReadFull` is still read as that constant (a
possible false positive, never a miss).

## Configuration rules: credentials (`rules_session.py`)

- **GO-SEC-001** (high) -- a constant string stored under a credential-like name (`watch.secret_names`: password,
  secret, token, apikey, privatekey, signingkey, hmackey, dsn and the like): a package, local or `const` value, a struct
  field in a literal, a key of a `map[string]...` literal, or a connection string with a password in it
  (`://user:pass@`, `user:pass@tcp(...)`, `user=... password=...`) given to `sql.Open`, `sqlx`, `pgx` or a gorm driver.
  The description names the variable and shows the first 2 characters and the length of the value, never the value.
  Placeholders are not reported (`""`, `<password>`, `${VAR}`, `xxxx`, `changeme`, the shared test in
  `checks.secrets.is_placeholder`). The names card, ssn, cookie and authorization exist for the logging rule and are
  ignored here. A name that ends in a word that describes a secret (`passwordField`, `tokenURL`, `secretName`) is not
  reported. A value that looks like an environment variable name (`DB_PASSWORD`) or a sentence is `REVIEW`. A `dsn`
  value is reported only when it holds a password, and a DSN constant that is also passed to `sql.Open` is reported
  once, where it is declared. Values in `_test.go` files never arrive. Web 2025 / 2021 / API: A07 / A07 / API2.

Known gaps (credentials): `m["password"] = "x"` (an index assignment is not an assignment fact), a credential built
by concatenation or `fmt.Sprintf` with a literal part, a credential in a struct literal of an unkeyed field, a key
that is only named in a comment, and a hardcoded token whose name has no credential word (`Authorization` is
ignored on purpose). A password a name-suffix rule hides (`passwordName`) is not seen.

## Configuration rules: cookies, sessions, comparison, JWT (`rules_session.py`)

Same confidence rules as above (definite only when type-resolved or the deciding value is a literal written at that
spot; everything else `REVIEW`; a degraded run is all `REVIEW`). Web 2025 / 2021 / API: A07 / A07 / API2 for all five.

- **GO-SESS-001** (medium) -- an `http.Cookie` (also echo), `fiber.Cookie`, gorilla/sessions or gin-contrib `Options`
  literal without `Secure: true` or without `HttpOnly: true`, as one finding naming the missing flags, and
  `SameSite: None` without Secure. A flag set to false by a later assignment (`ck.Secure = false`) is reported at the
  assignment; a false that a later assignment seems to undo is `REVIEW`. gin `c.SetCookie` with argument 5 (secure) or
  6 (httpOnly) false. A flag that comes from a variable is `REVIEW`.
- **GO-SESS-002** (high) -- `sessions.NewCookieStore`, `NewFilesystemStore`, gin-contrib `cookie.NewStore` or
  `securecookie.New` with an empty, nil or constant key (a literal, `[]byte("...")`, a named constant). A hash key
  with no encryption key is `REVIEW` (the scanner cannot tell what the session holds). The key is never printed.
- **GO-SESS-003** (medium) -- `==` or `!=` where a side is named like a secret (`watch.secret_names`; names that end in
  a describing word such as `tokenType` or `TokenURL` are skipped), and `bytes.Equal`, `bytes.Compare`,
  `strings.Compare` and `strings.EqualFold` over such names. Comparisons with `""`, `nil`, a number, a bool or a
  `len(...)`, and values the type checker knows are not strings, are not reported. A value of an unknown or named
  type, or any value in a degraded run, is `REVIEW`. `subtle.ConstantTimeCompare` and `hmac.Equal` are fine.
- **GO-JWT-001** (high) -- `Parse` or `ParseWithClaims` (functions and `Parser` methods of golang-jwt v4 and v5 and
  jwt-go) with a func-literal keyfunc whose source lines never read `.Method`, and no `WithValidMethods`. A named
  keyfunc is `REVIEW`. A `Parser` method call is judged with the parsers built in its own file: one with
  `WithValidMethods` makes it safe, none in the file makes it `REVIEW`. `ParseUnverified` in a route handler is
  reported, elsewhere `REVIEW`. `jwt.UnsafeAllowNoneSignatureType` inside any function body and
  `jws.WithInsecureNoSignature` anywhere are reported.
- **GO-JWT-002** (medium) -- v4 or jwt-go `VerifyExpiresAt(_, false)`; a v5 `jwt.NewParser(...)` without
  `WithExpirationRequired` in a module that also calls `NewWithClaims` with a claims literal that has no `exp` or
  `ExpiresAt` (claims held in a variable make it `REVIEW`); a `time.Time.Add` of more than 30 days in a function that
  calls `NewWithClaims` is `REVIEW` (helper only: the front end cannot evaluate `time.Hour * 24 * 365`).

Known gaps (sessions and JWT): a cookie built for an outgoing request (`AddCookie`) is reported like a response
cookie; cookie flags set by middleware configuration (fiber `session.Config`, gin-contrib `Options` set through
`store.Options(...)`); a keyfunc that checks the method in a helper function it calls (reported); a keyfunc that
checks `token.Header["alg"]` instead of `.Method` (reported); `UnsafeAllowNoneSignatureType` in a package-level
variable (only function bodies are read); `lestrrat-go/jwx` and `go-jose` parsing options other than
`WithInsecureNoSignature`; `ParseUnverified` whose result is used in a helper that is called from a handler;
`jwt.Parse` with `WithExpirationRequired` missing (only `NewParser` is judged); a comparison hidden inside a helper
(`isValid(token, expected)`).

## Stubs and limited functions

The helper type-checks third-party packages against bundled stubs when the real source is not available; a
call or type found only through a stub is matched by name (`resolution: "name"`, `REVIEW`). A function the
helper cannot analyse (`types unresolved`, `taint budget reached`, `analysis failed`) is listed in
`limited_functions`. For those, the front end re-runs the single-function taint and the object extraction:
its flows, responses and (only when the helper lacks them) structs are added with helper function ids, and a
struct the limited function persists becomes `persisted`. A limited function the front end cannot analyse
either is named in a note and makes the scan degraded. In a degraded scan, the front end's own limited
functions are named in the notes too, with those that gave no flows marked "not analysed".

## Known gaps (taint and object rules)

- `template.HTML(x)` and the other `html/template` conversions (`JS`, `CSS`, `URL` ...) of a function's own
  parameter, receiver, package variable or foreign call result give an `unproven` flow (`REVIEW`) in both
  modes, as do the other classes that need no request source; literals, constants and values already escaped
  stay silent. `GO-XSS-001` can therefore be `REVIEW` for a helper that is only ever called with safe values.
- Functions of generated files (`Code generated ... DO NOT EDIT`) are never read by the front end. The helper's
  limited functions in them are named in a note of their own ("generated, not analysed") and do not make the
  scan degraded; a function in any other file that fails still does.

- gRPC messages are not sources; values stored in an object by one request and read in another are not
  traced.
- No rule for XXE (the Go standard library does not resolve external entities) or header injection (the
  standard library rejects newlines in header values).
- `exec.Cmd` values built field by field; `clause.Expr{SQL: ...}`; the ORMs bun, xorm and ent have no rows (an id
  route using them gets `REVIEW`); ssh; the coder/nhooyr websocket package; fiber v3 client APIs other than
  Get, Post, Put, Patch, Delete and Head; fasthttp response writers and `RequestCtx` fields have no rows.
- A Go module with no web framework gets the project-wide config rules (the `go / config` result) but no taint or route rules, so a clean scan of it says nothing about injection or access control. `LANG-COV-001` is not raised for Go: the config analyzer runs on every Go project.
- An array element changed after its container was stored (`a[0] = in; a[0]["u"] = load(); Encode(in)`) is not
  followed.
- In the degraded front end, an import names a scanned package only through the path of a scanned module (go.mod);
  a path that merely ends like a scanned directory, or any import when no go.mod is readable, is an unknown type
  (`REVIEW`).
- A function whose data flow grows too large is stopped and listed as limited (`taint budget reached`), and so are
  the functions that read a package variable it may write. Its callers are not listed: when it takes the whole
  request and returns data from it, an object id or an XSS value in the caller gives no finding. The note that
  names the stopped function says that returned values were not followed.
- An object id decoded from a form value whose own name is not id-like
  (`json.Unmarshal([]byte(r.FormValue("filter")), &f)`, then `f.ID`) gives no finding. The same value read with
  `r.URL.Query().Get` or from a header is `REVIEW`.
- A writer made around a file, a buffer or a hash (`bufio.NewWriter(f)`) is not looked through: a request value
  written to it is `GO-XSS-003` `REVIEW`, because the writer can be reset to a response later.
- An ownership check in a helper function, a caller id read from the caller's own loaded row and an administrator
  check are recognised only as weak evidence: `GO-AUTHZ-003` is `REVIEW`, never let through. It can still be a
  false finding when the owner filter is added by a query builder that keeps its conditions in fields, when the
  administrator test compares a role string (`c.GetString("role") != "admin"`), or when the administrator
  middleware cannot be tied to every function that starts the flow.
- An administrator route is matched by the middleware name, and its handler must be resolved to the function. The
  finding is `REVIEW` with the administrator text, although others can start the flow too, when the same function
  is also registered for everyone in a way the scanner cannot resolve (a table loop, a variable, a registration
  helper, a registry), when a public handler passes it as a value to code outside the module
  (`http.StripPrefix("/x", http.HandlerFunc(a.GetDoc)).ServeHTTP(w, r)`), or when a function cut for type errors
  calls it under another name (a function kept in a field) or is the only place that puts its type behind the
  interface a public handler uses. The finding stays definite, although only
  administrators reach the data, when the handler is a `ServeHTTP` method or not resolved, or when a function
  cut for type errors names a function of the flow (the one that registers the routes does).
- When a package-level variable without a declared type loses its only value to a type error, the type check of
  its package can fail: all its functions are then limited (`types unresolved`) and judged by the front end.
- A sink the helper proved safe through all its callers can still be `REVIEW`: the front end runs over every
  function and keeps its unproven flows where the helper has none at that sink. In the synthetic taint apps no
  safe sink gets such a REVIEW (a test pins the count at 0 per app).
- Only one path is shown per sink: when the same request value reaches a sink directly and through a service
  layer, the flow is reported once, with the best path's hops.
- The front end judges one function at a time. A request id that reaches a data access inside a helper function
  is reported (REVIEW) at the call where the id leaves the handler, not at the data access the helper makes; the
  helper reports the data access. The two agree on the route and the rule, not on the line.
- In the degraded front end every flow is by name, so `GO-INJ-003`, `GO-INJ-004`, `GO-XSS-003`, `GO-DESER-001`,
  `GO-AUTHZ-005` and `GO-AUTHZ-006` are `REVIEW` there; with the helper they are proven only where the library's
  types resolve. In the synthetic apps (which use stub libraries) these six rules only ever appear as `REVIEW`.
- GO-AUTHZ-005 follows embedded structs, not structs nested through a named field; GO-AUTHZ-006 follows
  nesting up to 3 levels only; an embedded type from a library (such as `gorm.Model`) is not read.
- A route whose id is read by a helper function (not the handler) has no flow attributed to it, so it gets
  the "no object access seen" `REVIEW` as well as the flow's own finding.
- `any` fields of a response struct deeper than 3 levels are not looked at.
- A closure, method value or named function that is passed to a library function (`sync.Once.Do`, gorm `Transaction`)
  counts as called there in the main taint pass: request data it captures reaches a sink inside it, and what it writes
  to a captured variable is seen after the call. The parameters the library supplies (`tx`) carry nothing, so request
  data that the library hands to the closure through them is **silent** (`regexp` `ReplaceAllStringFunc(tainted, func(s string) ...)`,
  `slices.SortFunc`, `sync.Map.Range`, `filepath.Walk` with the tainted root, a local helper `each(items, func(s string) ...)`;
  a captured variable that the closure reads is followed). The other arguments of the call do not reach what the closure
  captured when only that call uses the closure (a range-over-func body, `Transaction`, `Once.Do`); when the closure is
  used elsewhere too (`reg(q, f); f()`) they reach the captured variables that hold plain values, not a captured pointer,
  map or slice (a store, a config), so a flow that depends on such a variable is **silent**. So is a captured pointer that the call
  reaches only through another argument's field, map or slice (`h := &wrap{p: st}; reg(q, h, f); f()`). A closure
  kept in a struct field, a map or a slice, or sent on a channel, is not followed there: **silent** in the helper (the
  front end reports the plain shapes at `REVIEW`).
- A "call tree too deep" note on a large app means flows past that depth were not followed. **silent**, not proven (no deep
  app was built).
- Two functions of the same name in one file may be listed as one in the "limited functions" note. **verify by hand**: not
  reproduced (two methods of one name on different types are listed apart and both keep their flows).

## Known gaps after Plan 1

- Early exits written as labelled loops or bare blocks are not modelled when
  deciding whether a middleware denies (deny classification only; route
  ordering and conditional `Use` do model them); such a middleware is
  classified conservatively (never counted as denying).
- A deny counts as credential-tied only when every term of its condition and
  of every enclosing condition (loops excluded) derives from credential data
  and the credential test reads as absent or invalid (`== ""`, `== nil`,
  `len(..) == 0`, `!ok`, `err != nil` from a parse or verify call). A
  non-credential conjunct or disjunct, a non-credential enclosing branch
  (including the `else` of one), or a presence test (`!= ""`, `!= nil`)
  makes the middleware or handler unknown with the reason "deny condition is
  conjunctive, path-scoped or inverted".
- A middleware with an exit that reaches next (gin: also a bare return or falling
  off the end) without a deny, placed before a deny exit in source order, is
  `unknown` with the reason "requests can pass before the credential check at
  <file>:<line>" (the line of that exit), never `denies`. This covers the
  OPTIONS, health-path and optional-auth shapes (`if tok == "" { next; return }`).
  A pass inside an err branch stays the `fail_open` case. The check is positional:
  it does not prove the pass is reachable.
- A router served by more than one `http.Serve*` call is protected by a root
  wrapper only when every serve call is wrapped with a denying middleware: a
  bare serve is recorded as a root wrapper with an empty middleware list and
  the route is unknown ("also served without the wrapper at <file>:<line>").
  A bare default-mux serve (`ListenAndServe`, `ListenAndServeTLS`, `Serve` or
  `ServeTLS` with a nil handler, or an `http.Server` literal whose Handler is unset
  or nil) is recorded the same way on the router the package-level `http.HandleFunc`
  routes use. A server value built outside the function that serves it is not
  followed (a note is recorded).
- In the degraded front end, credential taint follows source order, not the
  control-flow graph (the helper runs the same algorithm over the same
  source order; the parity test checks that the two do not disagree on safety).
- Routers whose parent link cannot be followed (unlinked routers) with
  middleware in the same framework make that framework's other routes
  unknown, so they are reported as `REVIEW`; this is broad on purpose.
- A chi router created with `With(...)` and passed to another function is
  incomplete (unknown) in the degraded front end; the helper may resolve it to
  protected.

## Known misses in ownership facts (Plan 2)

The taint facts label how an object lookup is tied to the caller (`identity`).
`query` and `compare` mean an ownership check was found, so a wrong one hides a
missing check. These shapes are still labelled `query` when they should be
`unknown`:

- Helper, `jinzhu/gorm` only: a raw SQL query chained through `.DB()` after a
  lookup by id, such as `db.First(&d, id).DB().QueryRow("SELECT n FROM quota
  WHERE owner_id = ?", uid)`. The unrelated filter is credited to the lookup.
- Degraded front end only: `UPDATE ... SET ... FROM` in raw SQL, such as
  `UPDATE docs SET x = 1 FROM users u WHERE docs.id = ? AND u.id = ?`. The
  filter on the joined table is credited to the updated one.

By design, a gorm condition never counts as an ownership filter: callbacks,
sessions and shared handles can change the query out of sight, so the label is
`unknown` even when the filter is right. Raw SQL counts only as one whole
statement on one table with `column = placeholder` terms joined by `AND`.

## Known gaps (configuration, error and body-limit rules)

Not labelled; each is noise or a blind spot found in review, kept here so a reader knows them.

- Degraded front end: a function that declares the same-named local twice drops the `REVIEW`; `${` anywhere in a value counts
  as a placeholder; a bcrypt cost of 1 to 3 is noise; `jwt.Parse(opts...)` with spread options is a definite false finding; a
  parser kept in a struct field (`s.p.Parse`) is not matched; a local key passed to a log or printf call is not followed.
- CORS headers written by hand (GO-CFG-002): an origin held in a map or a variable that is not assigned from an `Origin` read in the
  same function (`origin := s.pick(r)`, a field of a struct) is a low `REVIEW` even if it is the request's `Origin` in disguise;
  `Access-Control-Allow-Credentials` set in another function or a middleware that runs earlier is not seen, so a reflected origin
  there stays low. **verify by hand**. A header name held in a variable (`w.Header().Set(hdr, "*")`) is not read. **silent**. The
  literal `null` origin is treated as a fixed origin. **silent**.
- Configuration rules: a CORS constructor kept in a variable (`mk := cors.Default`) is not looked at (**silent**); an `AllowOriginFunc` that does not always return `true` is treated as safe; the echo
  `Debug` fallback reads only files that call `echo.New`; an aliased insecure import (`ins.NewCredentials()`) is not
  recognised. (GO-CFG-004 not looking at gin `Run`, echo `Start` and fiber `Listen` is listed under that rule.)
- Error rules: a `go` statement in a helper the handler calls is not seen; a `recover()` anywhere in a function counts, even
  when it is not deferred; a library call named like `recover` is trusted without being read.
- Body limits (GO-RES-002): an aliased body read is low `REVIEW`; a callee in a file over 1 MiB is not read; fiber `c.Body()`
  is not watched; fiber's own 4 MiB default limit is not modelled.

## What still needs a human

- Ownership checks behind an id parameter whose flow is `REVIEW`, and routes whose data access is not modelled.
- Every function listed as limited (a note names them with file and line): its flows are single-function REVIEW
  flows, and a value that crosses it is REVIEW, so the sink must be read by hand.
- A scan with `--allow-degraded` and no Go: every taint and object finding is `REVIEW`.
- Auth enforced outside the code (gateway, reverse proxy, service mesh).
- Routers the catalog does not know (listed in the model notes).
- Findings marked `REVIEW`: name-matched, degraded or unproven.
- CORS and configuration checks.

## Configuration rules: server and framework settings (`rules_config.py`)

Same confidence rules as above. Web 2025 / 2021 / API: GO-CFG-001..006 A02 / A05 / API8; GO-RES-001, 003 A06 / A04 / API4.
Repo files read (plain reads, each at most 1 MiB, root and `deploy/` only): `Dockerfile*`, `*.env`, `Makefile`, `*.yaml`,
`*.yml`.

- **GO-CFG-001** (low, always `REVIEW`) -- gin without `gin.SetMode(gin.ReleaseMode)` and without `GIN_MODE=release` in a
  deployment file. Reported once per `main` package that creates an engine, so a `SetMode` in one `main` never hides
  another; an engine in a library package is reported only when no module `main` sets release mode. A `SetMode` with a
  variable or a debug constant is still reported. echo `e.Debug = true` is medium (an assignment the producers could not
  tie to an echo value is found in the source text and is `REVIEW`). fiber `EnablePrintRoutes` gives no finding. A `GIN_MODE=release`
  on a `#` comment line of a deployment file does not count.
- **GO-CFG-002** (high with credentials, low without) -- rs/cors and chi cors `Options`, gin-contrib/cors `Config`, echo
  `CORSConfig` and fiber cors `Config` with `"*"` in the origin list (fiber: a comma list), `AllowAllOrigins`, or an
  `AllowOriginFunc` whose every return is `true`. The constructors that allow every origin without a config are low: `cors.Default()`
  (gin-contrib, rs/cors), `cors.AllowAll()` (rs/cors, chi), echo v4 `middleware.CORS()`, echo v5 `middleware.CORS("*")` and
  fiber `cors.New()`.
  An origin list from a variable or a named origin function is `REVIEW`; so is credentials from a variable. CORS headers
  written by hand are read too: `Access-Control-Allow-Origin` (any letter case, or through `http.CanonicalHeaderKey`) set by
  `Header().Set/Add`, a `Header()["..."] = ...` map write (read from the source text, always `REVIEW`), gin `c.Header`, echo
  `c.Response().Header().Set` or fiber `c.Set`. A literal `"*"` is low; the request's `Origin` sent back is high when the same
  function (the closure, for a handler literal) sets `Access-Control-Allow-Credentials` to `true`, low without it; a reflected
  origin is definite only when the written value is the bare `Origin` read (or the variable that holds it) and the origin is used
  nowhere but its assignment and the write; any other mention of it (a map lookup, a comparison, a helper), a value that is
  not the bare origin, or a condition on a call handed the request or the context, is `REVIEW`; comments and raw strings are
  not read; a fixed origin literal gives nothing; a value that cannot be read is low `REVIEW`.
  A write on a line that already has a library finding is not reported again. The libraries
  that default to all origins (every one but gin-contrib) are `REVIEW` when no origin is set. Settings made later on the
  same variable are merged.
- **GO-CFG-003** (medium; `expvar` low) -- `net/http/pprof` or `expvar` imported while the default mux is served (a `nil`
  or `DefaultServeMux` handler, or an `http.Server` with no `Handler`). In the same package it is judged by the listener's
  fact, in another package of the module or with no listener found it is `REVIEW`; a module whose listeners all have
  their own handler gives no finding. A server whose handler cannot be resolved (a variable of unknown type, or an
  `http.Server` built in one file and started in another) makes the import `REVIEW`. gin `pprof.Register`, echo-pprof and the fiber pprof middleware are medium.
- **GO-CFG-004** (medium, always `REVIEW`) -- `http.ListenAndServe`, or an `http.Server` with an `Addr` that the same file
  starts (no `Addr`, or an empty one, means all interfaces), on a non-loopback or unreadable address, in a module that sets cookies or has a `protected` route. A literal that no plain start by its own variable name is matched to is `REVIEW` low
  ("start not matched to this server"), unless TLS starts it by its own name. No finding when
  a deployment file mentions `ingress`, `tls:`, `certificate`, `traefik` or `nginx`. gin `Run`, echo `Start` and fiber
  `Listen` are not looked at.
- **GO-CFG-005** (low) -- a module that renders HTML (`html/template` `Execute`, `ExecuteTemplate`, gin `HTML`, fiber
  `Render`) with no security-header middleware and no `Content-Security-Policy` or `X-Frame-Options` header call. A header
  call with a name the scanner cannot read makes it `REVIEW`.
- **GO-CFG-006** (medium) -- `grpc.NewServer` with no `grpc.Creds` option on a non-loopback `net.Listen` constant; an option
  list passed as `opts...`, a variable listener address or no listener found is `REVIEW`. `grpc.Dial`, `DialContext` and
  `NewClient` with `WithInsecure()` or `insecure.NewCredentials()` to a non-loopback constant target are medium, to a
  variable target `REVIEW`. `grpc.Creds(insecure.NewCredentials())` counts as no credentials. A client with an `opts...`
  spread and no visible credential option is `REVIEW`.
- **GO-RES-001** (medium) -- an `http.Server` (merged by variable, so a later `srv.ReadHeaderTimeout = 0` is judged) with
  neither a non-zero `ReadHeaderTimeout` nor `ReadTimeout`; package-level `http.ListenAndServe` and `ListenAndServeTLS`.
  A timeout from a variable or a config field is `REVIEW` (low: check that its default is non-zero); a constant 0 is a
  finding. A field assigned on a server that is a function parameter or receiver (`srv.TLSConfig = c`) is not a
  construction: it is judged at the construction in each caller of the function (read from the source): a literal there is judged on its own
  (no second finding); when every caller builds a safe literal the field assignment is `REVIEW` low (the callers appear to set timeouts, but the scanner cannot prove the server passed in is that one), `new(http.Server)` or a zero-value variable is a finding, and a call the scanner cannot find or
  follow is `REVIEW` low, whatever else the module builds. A plain `ListenAndServe` on a parameter is mapped to the
  variable each caller passes; a parameter that cannot be mapped keeps every literal in the module reportable. `ListenAndServeTLS` and `ServeTLS` are never GO-CFG-004. With two servers only the unsafe one is reported. A fiber `Config` (or `fiber.New()`
  with no config) with `ReadTimeout` zero or absent is low and `REVIEW`.
- **GO-RES-003** (low) -- `http.Get`, `Post`, `Head`, `PostForm`, and an `http.Client` literal with no `Timeout` (or zero). A
  timeout from a variable or a config field is `REVIEW` (its `Client` calls are not reported again). `http.DefaultClient` is found in the source text (the facts carry no receiver for it) and is
  `REVIEW`, whatever other clients the module builds; a `Client` method call in a module that builds no client with a
  `Timeout` is `REVIEW`. GO-RES-001: a `Server.ListenAndServe`, `ListenAndServeTLS`, `Serve` or `ServeTLS` call in a file with no
  `http.Server` composite fact (a zero value, `new(http.Server)`, a literal in another file) is `REVIEW` medium. `NewRequestWithContext` with a
  deadline context is out of scope and is not reported.

## Error and logging rules (`rules_errors.py`)

Same confidence rules as above (definite only for a type-resolved fact in a run that is not degraded). Web 2025 / 2021 /
API: GO-ERR-001, 003 A10 / A04; GO-ERR-002 A10 / A05 / API8; GO-ERR-004 A10 / A07 / API2; GO-LOG-002, 003 A09 / A09. The log call rows are the taint
table's `log` sinks, copied into `watch.calls` with the rules GO-LOG-002 and GO-LOG-003 (a test keeps the two lists in
step). `watch.flows.login_words` (login, signin, logon, auth, session, token) is read by GO-LOG-003 and is the login
vocabulary later rules reuse.

- **GO-ERR-001** (medium) -- the error of `crypto/rand.Read`, `bcrypt.CompareHashAndPassword`, a JWT `Parse*`,
  `(*sql.Tx).Commit`, `os.Chmod`, `os.Chown`, `(*tls.Conn).Handshake` and `(*sessions.Session).Save` assigned to `_` or
  dropped (also in `defer` and `go`). An explicit `_ = bcrypt.CompareHashAndPassword(...)` is `REVIEW` low (it may be a timing
  guard); a bare call statement stays definite. The same calls with the error checked give nothing. A name-matched call is `REVIEW`.
- **GO-ERR-002** (medium; low with a constant 4xx status) -- `http.Error`, gin `c.JSON`, `c.String`,
  `c.AbortWithStatusJSON`, echo `c.JSON`, `c.String` and fiber `c.Status(n).JSON` / `SendString` with an argument that
  carries error text (`err.Error()`, or `%v`/`%s` of an error), at any depth of a composite. A status from a variable
  is medium. The front end does not read inside a named map literal such as `gin.H{...}`, so an argument whose source text
  calls `.Error()` is reported as `REVIEW` when the producer did not flag it.
- **GO-ERR-003** (medium) -- a `gin.New()` engine with no `gin.Recovery`, `CustomRecovery` or `RecoveryWithWriter` `Use`
  on it, an echo engine with no `middleware.Recover` and a fiber app with no `recover.New` (`gin.Default()` is not
  reported). Each engine is judged on its own, so a safe engine never hides another in the same module. A project
  middleware counts as recovery when its body calls `recover()`. `REVIEW` when a middleware on the engine is not
  readable, the recovery is conditional or only on a route group, the middleware list is incomplete, the engine has no
  router fact, or recovery sits on an engine the scanner could not link to its constructor. A `go` statement in a route
  handler (a function or an inline literal) whose function literal, or the project function it calls, has no
  `recover()` (directly or through a deferred project function) is reported; a goroutine target whose body is not in
  the project (`go lib.Do()`) is `REVIEW`. A watched call run directly by `go` is reported from its `in_go` fact. A
  `go` statement in a function that is not a route handler is out of scope. A handler written `http.HandlerFunc(x)`
  (any import alias of `net/http`) is judged as the same-package function `x`; a route whose handler still cannot be
  resolved gives one `REVIEW` (low) at the registration.
- **GO-ERR-004** (`rules_auth.py`; high proven, medium `REVIEW` unproven, low `REVIEW` when only one specific error is denied) -- a middleware that rejects some requests but
  reaches next when the call that checks the credential fails, one finding per definition at its first line. The fact is
  `middleware_ref.fail_open` (`true`, `false` or `null`, required). `true`: the behaviour is `fail_open` and the error that
  decides the passing branch comes from a token parse or session lookup row (a `taint.identity` row with `verified_by`, or a
  row of `auth_lookups`: the golang-jwt, dgrijalva, jwx and go-jose parses, gorilla `sessions` `Get`), and next is reached on
  that branch (called there, or after a deny call with no return; gin: a response without `Abort`). The proof holds only on
  the branch that tests the error, or directly after it: any later `if`, `switch` or loop ends it (a later check may still
  reject the failed token), and so does an `if`, `switch` or loop between the lookup and its error test, a field that
  shares the error variable's name (`st.err`), a taken address (`&err`), a jump in the error branch (`continue`, `break`,
  `goto`), a gin `Abort` there without `return`, a negated test (`!(err == nil)`), or a lookup inside a condition that is not
  about the credential (a public-path branch). The error variable must
  be assigned only from that call in the function, so a shadowing or reused name does not borrow the proof. `false`: behaviour
  `denies` or `never_denies`. `null`: behaviour `unknown`, or `fail_open` that is not a proven row (a project helper such as
  `parseToken`, a cookie or Basic auth presence read, a deny with no return outside an error branch). The helper proves the
  call by type (any import alias or `/vN`, methods included); the front end only matches a package-qualified call through the
  import name, so a method call such as `store.Get` or a default name that differs from the path (`jwt-go`) stays `null`.
  `true` from the helper is definite; `true` from the front end, on name resolution or in a degraded run is `REVIEW`. A
  `fail_open` with `null` is a medium `REVIEW` that says what to check (a cookie read that only sets an optional login is
  often deliberate). `unknown` gives no GO-ERR-004: the route is already reported as unknown auth (GO-AUTHZ-001). A
  route behind a fail-open middleware gets both GO-ERR-004 and GO-AUTHZ-001. In a gin middleware (a function that has a
  `*gin.Context` parameter itself, not a factory that returns a handler) a `return` does not stop the chain, so a path
  that returns with no `Abort*` call before it reaches the next handler: `if err != nil { return }` is `fail_open` when the
  middleware aborts on another path (`true` only under the proof above), and `never_denies` when no path aborts. A return
  on a failed credential test (`!tok.Valid`, `!validTok(raw)`, `expired(tok)` and similar names) or on any `err != nil`,
  in an `if` or a `switch` case, is `fail_open` with `null`, not
  a deny, whatever the status of the other paths. A path stays a deny when an `Abort*` call (in a nested `if` or `else`
  too), a same-file or same-package helper that aborts on every path, a `defer` of an abort, or a `panic` comes first, or
  when the return sits in a `c.IsAborted()` branch (read as a condition: `!`, `&&` and `||` are understood, `!=` is not a
  negation). The result is `unknown`, never a definite finding, when the abort cannot be read: the context is handed to
  a function whose body is not in the program (also in an `if` condition, a `switch`, type switch, `for` or `range` header or case, or by a helper that passes
  it on), is stored in a struct or variable (`g := resp.Gin{C: c}`), or a function literal that aborts or hands it on is
  made on that path (called, deferred, passed on, or kept in a variable, field or map), or an abort method value is
  (`deny := c.AbortWithStatusJSON`), or a call there may panic or exit (`log.Panic*`, `log.Fatal*`, `os.Exit`, a
  same-package helper that panics); another path that is proven open is still `fail_open`. An abort counts as stopping
  the path only on the context parameter itself and before `c.Next()`: one after `c.Next()`, on `c.Copy()`, in a new
  goroutine, or an `IsAborted()` of another type proves nothing. A middleware whose only deny sits in a closure, a
  stored method value or behind a `goto` is `unknown`, not `never_denies`. A function that only passes `context.Context` on does not
  count. A factory that has no literal with `c.Next()` and returns another handler (`return lib.NewAuth()`, `return f`)
  is `unknown`, not `never_denies`. A plain return that is not on an error or credential branch (a skip for `OPTIONS` or a
  public path) gives no definite finding. net/http, chi, echo, fiber and gorilla are unchanged: there a return without
  next stops the request. The classification itself and every other rule are unchanged.
  In a gin error branch with no `return` the proof also ends (`null`, a medium `REVIEW`, never silent) at a call that may
  stop the chain: the context, or a value made from it (`g := lib.Wrap(c)`), given to a function whose body is not in the
  program (`lib.Fail(c)`, and so also `lib.Log(c, err)`), a function value whose body is not known (a field `d.fail()`, a map
  element, a package variable, a parameter, directly or inside a project function), a function that may stop it given as
  an argument (`once.Do(d.fail)`, `lib.Run(die)`), or `log.Fatal*`, `log.Panic*` and
  `os.Exit`. The branch is the body of the `if`, its `else`, or the rest of the block after an `if err == nil` that always
  returns. A branch with no such call stays definite, and so does one that called next first or that
  gives the context only to the standard library (`slog.ErrorContext(c, ...)`).
- An error tested in a `switch` (`case err != nil:`, `switch err { case nil: ... default: ... }`, `switch err.(type)`) is an
  error branch as in an `if`: the case, a `default` or later case after `err == nil`, and the code after a switch that has
  only the `err == nil` case. `break` and `fallthrough` are followed. A switch gives no proof, so the finding is always
  medium `REVIEW`. The name must be `e` or have a word that ends in `err` or `error`. In gin a 401 or 403 abort on a copy (`c.Copy()`,
  `cp := c.Copy()`) or in a new goroutine counts as a response written without `Abort`: the request goes on.
- `errors.Is(err, X)` and `errors.As(err, &x)` on the error of a credential check are true only on an error, so in an `if` or a
  `switch` case the branch where one is true is an error branch; with `!` in front it is the other branch, or the code
  after the switch (every error but X was denied, X goes on). No proof either: the finding is medium `REVIEW`. The variable may have any name.
  The mark stays on the path until the code shows that the error is nil (`if err != nil { deny }`, `switch err { case nil: }`), or
  a value that came with the error, replaced in the branch, is tested for being empty and denied. A path that reaches next
  with the mark, or on which the error is set to something else outside the branch, is the finding. In the branch
  `err = refresh(raw)` counts as a new check. After an `if err != nil` that denied, an `errors.Is` on a later lookup marks nothing (no entry in
  a revocation list is the good answer). `golang.org/x/xerrors` and `github.com/pkg/errors` are read too.
- Two more branches carry the same mark, medium `REVIEW` too. A token parse or session lookup of `auth_lookups` whose error is
  thrown away (`tok, _ := jwt.Parse(raw, kf)`): golang-jwt returns the token with the error, so only `tok.Valid` clears it, not
  `tok == nil` or the type of the claims; for the other libraries any test of the result does. And the failing side of a
  validity test (`tok.Valid`, `hmac.Equal`, `subtle.ConstantTimeCompare`, a call named valid, verify, authentic, authorize or
  allowed) on the credential. A later credential check that holds clears both. A failed
  validity test is no error on a path where the credential was checked: a validity test held, the credential equals a value named like
  a secret (`raw == cfg.Token`), a call that checks it (a row of `auth_lookups`, or one named verify, validate, authenticate, compare, login,
  session, parse token) gave no error, or a flag is set that is set only where one of these holds. After a mere lookup with it
  (`user, ok := sessions[raw]`, `getUser(raw)`) only a test about a role, permission, email, format or CSRF is no error, and one named
  allowed, authorize or verified only when it is not handed a value of the request (`isAuthorized(user, "admin")`, not `authorized(name, password)`); in the
  branch of a failed test such a lookup is a second way to log in, but not one of the Basic auth user name. Reading or decoding the credential (`r.Cookie`, `extractToken`, `hex.DecodeString`) or
  comparing a name, scheme, issuer, type or length is no check.
  `nil != err` reads as `err != nil`, without proof.
- Only one specific error is denied (`if errors.Is(err, ErrNotFound) { deny }`, `errors.As`, `err == sql.ErrNoRows`, `err == redis.Nil`, the same in a `switch`), and any
  other error of that call goes on to next: **low** `REVIEW` with its own text, and the middleware no longer makes its routes protected. It is no
  finding when the path shows that the error is nil, that a value which came with it is good (`user != nil`, `ok`; for a token parse only
  `tok.Valid`), or that the login was checked: a check as above, or a call without an error whose name finds an account or has a login word (session, token,
  user, auth). Any other name settles nothing (`parseUUID`, `checkRate`, `svc.Allow`),
  nor does a reader of the header (`parseAuthorizationHeader`) or a lookup by the Basic auth user name alone. `http.ErrNoCookie` is the only error of `r.Cookie`, so it does not count. Any other finding of
  GO-ERR-004 on the same middleware comes first.
- Known gaps of GO-ERR-004. Labels as under GO-RES-004 (**silent** or **verify by hand**); each was run through both producers
  by the reviewer or by the 2026-12-19 check. The first five are older classifier gaps: the route is shown as protected.
  - silent: a failed token test that only logs, with a lookup by the same token in its branch (`if !validTok(raw) { user, err := findUser(raw); if err
    != nil { deny }; log }`), which looks like a second way to log in.
  - silent: only one specific error denied on a call that comes after a credential check that held (`jwt.Parse` denied, then
    `user, err := find(tok)` with only not-found denied), in a helper that returns the result (`if !allowed(r)`), or told by its text
    (`err.Error() == "..."`) or a function (`IsNotFound(err)`), or together with something else (`errors.Is(err, X) && strict`), or
    `http.ErrNoCookie` alone on another call than `r.Cookie`; a failed test named allowed or
    authorize that only logs after the user was found, when the password was read in another way than by the request methods
    called directly (`chi.URLParam`, `extractToken(raw)`, `q := r.URL.Query(); q.Get("token")`), decoded first or handed over in a struct; only one
    specific error denied after a call that has a login word in its name but checks only a form (`validateUUID`, `trimToken`); an `errors.Is` whose first argument is not a plain variable (`st.err`), or whose
    result is kept in a variable first; a second lookup error that only logs under `errors.Is` after a check that denied; an error replaced
    under `errors.Is` by another call made with the credential (`err = logExpired(raw)`, which looks like a refresh), or a
    value replaced there by a stand-in (`user = guest()`) that is tested for nil later; an `errors.Is` that is only in a `defer` or `go` closure; a switch on a value made from the error (`switch err != nil { case true: }`,
    `switch status.Code(err)`); an error of another name (`failure != nil`), a looked-up user (`user == nil`) or `ok` (`case false:`)
    in a `switch` that only logs; an `else if err != nil`
    that only logs after a branch with its own `err := ...`; a failed validity test that only logs next to another right check of the credential, or
    whose branch assigns a variable, or that is joined with `&&` (`!tok.Valid && strict`), or that is the tag of a switch (`switch validTok(raw) { case false: ... }`), or
    that tests the variable of a `range` over parts of the credential, or a value not known as a credential (`X-Signature` of a
    webhook), or that comes after a constant-time comparison of the user name only, or that is kept in a variable or has
    another name (`expired(tok)`, `ok := check(raw)`); a parse error thrown away in a call that is no row of `auth_lookups`, or (front end
    only) in a method (`store.Get(r, "s")`, `parser.Parse(raw, kf)`); a session lookup with a fixed
    name after a header check.
  - verify by hand (low): only one specific error denied, then a `switch` on a value that came with it (`switch user.ID { case "": deny }`),
    a comparison with something else than nil or empty (`user.Hash != hashOf(raw)`, `user.ID <= 0`), an inline `comparePw(user.Hash, p) != nil`, or a full
    check whose name has no login word; the error wrapped (`err = wrap(err)`) before the `err != nil` that denies.
  - verify by hand (medium): an `if` or `switch` that only logs the error, followed by a check that does deny it; an
    `errors.Is` on the error of one lookup (a cache miss) that only logs, before the right check of another error; an
    `errors.Is` that only logs, before a test of the value that came with the error (`user == nil`, `!ok`; `!tok.Valid` is understood); a
    password or token test that only logs after `user, ok := sessions[raw]` or `getUser(raw)` denied (also a plan or `isVerified` test there); a
    second login method written as `sessions[raw] != ""`, `p != users[u].Hash` or an inline `comparePw(u, p) != nil`; a login kept as a status (`status = 200`, then `status != 200`);
    `switch tok, _ := jwt.Parse(raw, kf); tok.Valid { case true: ... }`; a function
    with more than 64 open combinations of such tests.
  - verify by hand (GO-AUTHZ-001 reports the route): the same lookup with no header check; a middleware whose only other deny uses status 400; a middleware held in a package variable of
    another package.
  - verify by hand (medium `REVIEW`): an inline key function that assigns its own `err`; `err != nil && !dev`; an unrelated
    `if` after `if err == nil { set user }`; go-jose v3 `ParseSigned` and jwx `ParseHeader` and `ParseCookie`, which have no
    `auth_lookups` row (v4 and `ParseForm` not run); front end only: parser methods, a dot import and `jwt-go` under its
    default name.
  - verify by hand (gin, both producers, GO-AUTHZ-001 `REVIEW`): `if !checkAuth(c) { return }` after an abort elsewhere is
    `unknown` even when `checkAuth` aborts on every failing path: the link between the result of the helper and its abort is
    not modelled. The same holds for a closure or a wrapper that holds the context. A factory whose literal has no
    `c.Next()` and a real bare return is `unknown`. An aborting helper in another package of the module is read by the helper
    (`denies`) but not by the front end (`unknown`).
  - silent (gin, both producers): a bare return on a boolean test of the credential whose name does not say that true is bad
    (`if stale(tok) { return }`); a `select` case that only returns (a timeout);
    `if lib.Check(c) { c.Next(); return }` that falls off the end when `Check` does not abort.
  - verify by hand (gin, both producers, a definite GO-ERR-004 on correct code): a chain that is stopped only after the
    error branch (`if err != nil { c.Set("err", err) }` and then `lib.Finish(c)`), or in the branch by a function of another
    module or an interface method that gets neither the context nor a value made from it (`lib.Die(err)`). Front end only
    (already `REVIEW`, high): a function variable of another package (`hooks.Fail()`).
  - verify by hand (net/http, chi, echo, fiber, a definite GO-ERR-004 on correct code): an error branch with no `return`
    that ends in `log.Panic*` or `log.Fatal*`.
- **GO-LOG-002** (medium) -- a log call with an argument whose names include a secret token (`password`, `token`,
  `secret`, `cookie`, `authorization`, ...), unless the last token of that name is `length`, `len`, `count`, `hash`,
  `valid`, `ok`, `set`, `id`, `ids`, `type`, `kind`, `name`, `exp`, `expiry`, `expires`, `at` or `url`. A call named
  `Has*`, `Is*`, `Can*` or `Should*`, or returning bool, is not a secret. A key/value logger pair whose key is a secret word
  (`slog.Info("x", "password", pw)`, `slog.String("token", e.Token)`) is `REVIEW` low. `httputil.DumpRequest` and `DumpRequestOut` whose result is passed to a log call in the same function are
  reported at the dump; a result used on a line that looks like a logger the scanner does not model is `REVIEW`.
- **GO-LOG-003** (low, always `REVIEW`) -- a project middleware classified `denies` whose function has no log call
  fact, and a login handler (route path or handler name in `login_words`, a logout word does not exempt it) that denies with 401 or 403 (the status in its source, or a
  handler tagged `denies`) and has no log call fact in it. A library middleware is not reported; an inline
  or unreadable middleware is. The log call may be made by a function the handler calls. A login
  handler written `http.HandlerFunc(x)` is judged as `x`; a login route (by path) whose handler cannot be resolved is
  `REVIEW`.

## Inventory and request size rules (`rules_inventory.py`)

Same confidence rules as above (definite only for a type-resolved fact in a run that is not degraded). Web 2025 / 2021 /
API: GO-INV-001..004 A02 / A05 / API9 (always); GO-RES-002, 005 A06 / A04 / API4. `watch.flows.limiters` lists the rate-limit
libraries (`golang.org/x/time/rate`, `ulule/limiter`, `tollbooth`, `httprate`, the fiber limiter middleware, echo
`middleware.RateLimiter`, `throttled`, `go-limiter`); an entry is an import path that matches every major version and its
subpackages, or an import path, `#` and one symbol. GO-RES-005 reads it, and the design rule that follows it (GO-DES-001) reuses it.

- **GO-INV-001** (low) -- a route whose full path starts with `/debug/`, and every pprof and expvar mount of GO-CFG-003
  (the import of `net/http/pprof` or `expvar` on a served default mux, gin, echo and fiber pprof helpers). One finding per
  mount, at the mount's line; it has the confidence of the GO-CFG-003 finding it comes from.
- **GO-INV-002** -- the swaggo `ginSwagger`, `echoSwagger`, `fiberSwagger` and `httpSwagger` handlers, and static mounts
  (`StaticFile`, `Static`, echo `File`, `http.ServeFile`, `http.FileServer`) of a file named `swagger*` or `openapi*`
  (`.json`, `.yaml`, `.yml`) or of a directory in the repository that holds one. Medium when the route's auth is
  `unprotected`; low `REVIEW` when it is `unknown`, when no route covers the call (a gin `StaticFile` registers none), or when
  the directory is not in the repository (named like documentation or not: "check it does not serve API docs or
  specs"); nothing when `protected`, and nothing for a directory in the repository that holds no spec file. The documentation handler itself is left out of the chain the auth verdict is made from.
- **GO-INV-003** (low, always `REVIEW`) -- two or more `/vN` path segments (full path, so a group prefix counts) under one
  prefix that share a path with the same shape (parameter names ignored). One finding per older version, at its first shared
  route, that names the newer versions.
- **GO-INV-004** (low) -- a `reflection.Register` or `RegisterV1` call.
- **GO-RES-002** (medium; low on echo) -- per route: the handler (a function, an inline literal, or `x` of
  `http.HandlerFunc(x)`) or a project function it calls (three levels, by name) reads the body with `io.ReadAll`,
  `ioutil.ReadAll` or `json.NewDecoder` on a `.Body` of the handler's request (the `*http.Request` parameter, or `c.Request` / `c.Request()` of a gin or echo
  context; a `.Body` of a response the code fetched with `http.Get`, `Do` and the like is ignored, and one whose receiver
  cannot be tied to the request is low `REVIEW`), or calls `ParseMultipartForm` with a constant
  over 32 MiB (a size that is not a constant is `REVIEW`), and nothing on the way limits it: no `http.MaxBytesReader` call in
  the handler or in a callee named once, no `http.MaxBytesHandler`, echo `middleware.BodyLimit`, gin-contrib `size` or
  project middleware that calls `MaxBytesReader` in the route's chain, root wrapper or registration. A middleware that cannot
  be read, an incomplete chain, a callee name that matches several functions, or a search that hit its cap (three levels,
  60 functions: a name with more candidates than the budget left is not followed) makes the finding `REVIEW`, but a cut-off counts only when a function it left unread may read or limit a body: one
  that holds a read or a limit, passes the request, its body or a framework context (`*http.Request`, `*gin.Context`, `echo.Context`,
  `*fiber.Ctx`, or a local built from one; a `context.Context` or `r.Context()` does not count, in any argument of the call) to a call the scanner cannot resolve, stores the request past the call, or calls
  such a function (a whole-project fixed point over the same name-based graph). A cut-off that cannot reach a read is
  not a truncation, unless the handler or a function it calls stores the request, its body or a value built from them past the call
  (a field, a package variable, a channel, a closure, a composite literal holding it), wherever below the cut-off it sits.
  A store counts only when the stored value is the request, its body or the framework context (or a local alias of one,
  a composite literal or a call that wraps one): a value read from it (`x.Name = r.FormValue("n")`, `r.URL.Path`,
  `r.Header.Get(..)`, `c.Param(..)`) is not the request. Grouped parameters (`ctx, r *http.Request`) all take the group's
  type. A parameter of type `io.Reader` or `io.ReadCloser` that a callee reads (or keeps) counts as a body read when a
  call site in the handler's tree passes `r.Body` (or a local assigned it) to it; matched by a name shared with other
  functions it is `REVIEW`, and a callee that only keeps the reader gives a low `REVIEW`. A limit above the routes counts: an
  `http.MaxBytesHandler(x, n)` around a router variable `x` whose routes in that package all belong to one router limits that
  router and every group below it, and a handler variable assigned a value built around `http.MaxBytesHandler(..)` and then
  registered is limited. A project middleware whose `MaxBytesReader` call sits inside an `if`, `switch` or `for` block
  limits the route only conditionally, so a route that reads the body gets low `REVIEW`. Not seen: a wrapped router that is
  passed to a function in another package, and a wrapper whose variable name stands for several routers in one package. A handler whose search was cut off where a read may lie below is `REVIEW` too. A handler that
  cannot be resolved (a variable, a call result) on a route that takes a body is `REVIEW`, never skipped; documentation
  mounts are not judged. A gin engine `MaxMultipartMemory` over 32 MiB and a fiber `Config.BodyLimit` over 32 MiB are
  reported (a value that is not a constant is `REVIEW`); the front end emits no gin assignment fact, so the assignment is read
  from the source of every file that imports gin and is `REVIEW`. Not read: gin `Bind*`/`ShouldBind*`, echo `Bind`, fiber
  `BodyParser` and other helpers that read the body inside a library.
- **GO-RES-005** (low, one per scan) -- the project has routes, at least one `protected`, and no limiter of the table in any
  middleware chain, import or call fact. A middleware of a chain named like one (`rate limit`, `throttle`, `limiter`) makes
  it `REVIEW`; a project function with such a name that no chain uses suppresses nothing. Reported at the first protected
  route. `REVIEW` in a degraded run or when a middleware could not be read.

## Route flow rules (`rules_flows.py`)

Route-level rules, called from `GoAnalyzer.run_baseline_checks` like the taint and object rules (a finding belongs to the analyzer
of its route and its orphans). Web 2025 / 2021 / API: GO-CSRF-001 A01 / A01 / none; GO-DES-001 A06 / A04 / API6 (always). A route
is dropped only on positive evidence that the rule does not apply; a name that only looks like a control, an unresolved chain, an
unread handler, an unknown method or a conditional control keeps the finding at `REVIEW`. A finding is definite only in a run that
is not degraded, for a type-resolved route, with every deciding fact known. The tables are `watch.flows.flow_words`,
`watch.flows.csrf` and `watch.flows.captcha`, with `limiters` and `login_words` from the rules above; library entries have the form
of `limiters` (an import path matching every major version, or an import path, `#` and one symbol).

- **GO-CSRF-001** (medium) -- a route for POST, PUT, PATCH or DELETE (or for every method: `REVIEW`) whose auth is a cookie
  credential, whose handler (or a function it calls) reads form values (`FormValue`, `PostFormValue`, `ParseForm`, `PostForm`,
  `FormFile`, `MultipartForm`, `MultipartReader`, gin `PostForm*`, `binding.Form`, or a binder: gin `ShouldBind`/`Bind` into a struct
  with `form` tags or with none, because gin falls back to field names; echo `Bind` and fiber `BodyParser` into a struct with no
  `form` tag is `REVIEW`; `ShouldBindJSON`, `BindJSON` and an explicit `binding.JSON`/`XML`/`YAML` binding are not a form read), and
  with no CSRF protection on its own resolved chain. A route is left out only on proof; evidence has three grades (proven, seen but
  not proven = `REVIEW`, absent).
  Credential kind: read from the denying middleware's body and the functions it calls. A cookie read makes it a cookie (also when a
  header is read too); a store or session lookup named like one (`store.Get`) is a cookie only in a file that imports a session
  package (gorilla/sessions, gin-contrib/sessions, scs...), by name alone it proves nothing. A header needs proof: only header
  reads, and no call that is handed the request, the context or a header map whose body the scanner does not read (that is
  `unknown`, `REVIEW`). HTTP Basic (a `BasicAuth` row, or a middleware that calls `r.BasicAuth()`) is kind `basic`, always `REVIEW`:
  a browser attaches cached Basic credentials to cross-site requests by itself. A library middleware reads what its row of
  `watch.flows.credentials` says: `header` only when the config of its own call (the call of that alias and symbol on the
  reference's line; two such calls on one line cannot be told apart) resolves and its token source is a header (a `TokenLookup`/
  `KeyLookup` literal with only `header:` entries), or resolves and names no source and the row's default is `header`. A default of
  `header` counts only for a row with a `source` and a `verified` list (the versions checked, 2026-12-18), and only for a major
  version in that list: gin-jwt v2, echo-jwt v4, echo `KeyAuth` v4, fiber contrib jwt v1, fiber `keyauth` v2 (v3 not checked). Every
  other row (echo-jwt `JWT()`, echo `middleware.JWT` and `JWTWithConfig`), another major, a `cookie:` entry, a config from a variable
  or another file, a non-literal lookup or a query/form/param source is `unknown`, a cookie or `REVIEW`. chi `jwtauth.Verifier`
  reads the header and the `jwt` cookie, so it is a cookie; `jwtauth.Verify(ja, jwtauth.TokenFromHeader)` is a header (the sources
  are the call's own arguments), with `TokenFromCookie` a cookie, a custom extractor `REVIEW`. The `jwtauth.Verify` catalog row
  also moves a chain with only `Verify` from `unknown` to `unprotected` in every auth rule (it only parses a token; accepted and
  pinned by a test). A limiter middleware of `watch.flows.limiters` is not a credential check; a project middleware that limits
  is a credential source of unknown kind. An `unknown` auth chain with a form read is `REVIEW`; with a handler read in full that
  reads no form it is not reported. A POST behind a proven cookie login (resolved by the type checker, no CSRF library on the
  chain, nothing unresolved) whose handler is read in full and reads no form gets its own low `REVIEW` ("Cookie-authenticated
  POST route reads no form and has no CSRF protection"): another site can send a POST with no body, or JSON as `text/plain`,
  unless the handler checks `Content-Type`, a custom header, `Origin` or `SameSite`, which the scanner does not read. PUT, PATCH and DELETE
  with no form read, bearer or header auth, and a route with CSRF middleware stay silent. A call that is handed the request or the context and whose body is not read (`render.Decode(r,
  &f)`, `httpx.Parse(r, &f)`) makes the form state `unknown`, except response writers, loggers, an argument that is only
  `r.Context()` and a name that holds a `context.Context` (declared so, or assigned from a request's `Context()` or fiber's
  `UserContext()`; a framework context such as `ctx *gin.Context`, and fiber's `c.Context()`, still carry the form). A call counts
  as the project's own (read by the caller's reach) only when it is unqualified and defined in the same package, or a function of an
  imported package of the project's modules; a method on a value, or `pkg.Var.Method`, counts only when a project function of that
  name takes the request, a context or a header; a project module path is never the standard library, also with no dot; a call of
  an imported external package is unread whatever a project function is called, and in credential mode a store or session read named like one is never taken as a project call. A
  CSRF library of `watch.flows.csrf` suppresses only on the route's own chain, not conditional, with a config that leaves no route
  out (a `Next`, `Skipper` or `Skip` key, or a config the scanner cannot read at the call site -- a variable, a helper, another
  file -- keeps the finding at `REVIEW` for the `WithConfig` constructors and the fiber and gin-csrf CSRF and fiber limiter
  packages; no config argument or a literal without those keys is covered) and not on a wrapper
  that the router is also served without; a middleware named like CSRF that is not in the table, a chain the scanner could not
  resolve, or a CSRF library used where the scanner cannot place it keeps the finding at `REVIEW`.
- **GO-DES-001** (medium) -- a state-changing route (any method: `REVIEW`) whose path segments or handler name hold a whole word of
  `flow_words` (and `login_words`), with no limiter on its chain and no CAPTCHA verify in its handler. `auth`, `session` and `token`
  (`flow_weak`) count in any segment or the handler name but only as `REVIEW`; a route whose last segment is in `flow_harmless`
  (`logout`, `profile`, `me`...) and has no other flow word is left out. A path the producer could not resolve (an expression, a
  variable or a selector such as `loginPath`, `cfg.LoginPath`, that does not start with `/`) is `REVIEW` if a visible part has a flow
  word, never definite. The route is left out in one case only: a middleware of a limiter package of `watch.flows.limiters`
  (tollbooth, httprate, fiber `limiter`, echo `RateLimiter*`, the ulule and throttled middleware drivers, go-limiter `httplimit`) on
  the route's own resolved chain, not conditional, with a config that leaves no route out (same rule as CSRF: a `Next`, `Skipper`
  or `Skip` key, or an unreadable config, is `REVIEW`) and not on a wrapper the router is also served without. Every other use of a
  limiter or CAPTCHA -- a project middleware or handler (or a function it calls) that calls `lim.Allow()`, `Wait`, a limiter store
  or a wrapper, `recaptcha.Confirm`, a verify method, or posts to a siteverify endpoint (written there or held by a constant) -- is
  `REVIEW` with the note "a limiter or CAPTCHA check appears to be used; check that it blocks the request", whatever the code does
  with the result: whether a result is checked, ignored or conditional is not analysed. A name that only resembles a limiter is not
  evidence (`gorm` `Limit`, `WaitGroup.Wait`, a method of a `not_limiters` or standard-library type, `recaptcha.Init`,
  `captcha.New`, a verify URL in a comment or a log call) and leaves the finding definite; a same-named method of another type
  that the scanner cannot tell apart from a verify is evidence. A limiter used elsewhere in the project, a conditional or name-only
  limiter, an unread middleware or handler, and a chain the scanner could not resolve are `REVIEW`.
  A `REVIEW` whose only reasons are that a limiter or CAPTCHA appears to be used (a conditional or config-skipped limiter, an unproven
  one, the limiter used elsewhere that is the same one) or that only a weak word names the flow has severity `low`; every other
  `REVIEW` keeps `medium`.
- Known gaps of GO-CSRF-001. Labels as under GO-RES-004 (**silent** or **verify by hand**). Checked by running the rule on
  front end facts marked as the helper gives them, or through both producers where the libraries have stubs ("both").
  - silent: a cookie-authenticated PUT, PATCH or DELETE whose handler is read in full and reads no form (a plain HTML form
    cannot send these methods; a permissive CORS policy or a method override would make them forgeable), and a POST of the same
    kind behind a cookie that is not proven (an `unknown` auth chain, HTTP Basic, an auth middleware the type checker did not
    resolve). A proven cookie POST gets the low `REVIEW` described above. The degraded front end never resolves the auth middleware by type, so it gives
    no finding for it. A chain that also needs a header credential (cookie middleware plus bearer middleware) is silent.
  - silent: a lookup string joined from a literal and an expression (`"header:Authorization," + x`) reads only the first
    literal, so a cookie source after it is missed. A config wrapped in a helper that sets the credential source
    (`echojwt.WithConfig(withCookie(echojwt.Config{...}))`) reads as the plain config, and so gets the header default.
  - verify by hand (`REVIEW`): `csrf.New(withDefaults(csrf.Config{...}))`: the helper may set a `Next`, and it is not read.
  - silent: a framework context in an untyped variable (`ctx := wrap(c)`) is dropped when a closure of the same function
    declares `ctx context.Context`, so `render.Decode(ctx, &f)` reads as no form. Fiber v2 `rc := c.Context()` then
    `render.Decode(rc, &f)` is silent too (the same call written `render.Decode(c.Context(), &f)` is `REVIEW`).
  - verify by hand (`REVIEW`): a form read behind a function value, or behind a call handed the request or context in a
    package the scanner does not read. The form-read search follows callees by name (three levels), and an interface method
    of the same module is found by name.
  - verify by hand (`REVIEW`): `nosurf.NewPure` passed as a value; a CSRF middleware built into a variable and registered
    later; HTTP Basic (every Basic row and project middleware); gin-jwt v3, which has no catalog row, so its middleware is
    `unknown` (its login route gets the same GO-DES-001 `REVIEW` as v2); a catalog middleware whose config is not at its
    own call site (for gin-jwt, not in the one `GinJWTMiddleware` literal of the file).
- Known gaps of GO-DES-001. Labels as above.
  - silent: a limit so high that it blocks nothing (`httprate.LimitByIP(1000000000, time.Minute)`); ulule
    `mgin.WithExcludedKey(func...)`, which is not taken as a skip option.
  - verify by hand (`REVIEW`): a limiter or CAPTCHA whose result is ignored or conditional (not analysed); a limiter built
    into a variable and registered later; a limiter behind a handler value the scanner cannot resolve; a gin path with no
    leading slash (read as unresolved).
  - verify by hand: the text readers for limiter and CAPTCHA evidence (receivers tied by name, URL constants). A real
    limiter written in a form the scanner does not know (a custom token bucket named `Take`) leaves the finding definite
    (run). A look-alike counted as evidence changes the finding to `REVIEW` and never removes it (by design, not run).

## Supply chain rules (`rules_sca.py`, `buildfiles.py`, `gomod.py`)

Five rules, all text only: no Go toolchain, no network, no helper, the same result in a degraded run. They read `go.mod`,
`go.sum`, `go.work` and `vendor/modules.txt` (a `go.mod` in `vendor`, `testdata` or `node_modules` is not read) and compare them
with a bundled, dated table (`data/go_advisories.json`). They run on every Go project, with or without a web framework. OWASP:
Web 2025 A03 (software supply chain failures) for all five; GO-SCA-002 also reads as API9.

| Rule | What it reports | Definite | `REVIEW` |
|---|---|---|---|
| GO-SCA-001 | A required module whose version is in the range of an advisory in the table (severity from the table; GitHub's missing rating is read as medium and the finding says so), or a direct requirement on an abandoned module (the table names the successor if there is one) | The version is settled by the file: a vendored version of a module that is not replaced, or a `require` in a `go.mod` with `go` 1.17 or later that is not in a workspace and not replaced | The module is in a `go.work` workspace, the `go` line is before 1.17 or missing, the module is replaced by a fork or a path, the version is a `go.sum`-only version, or the version cannot be compared. The finding names the reason |
| GO-SCA-002 | A Go release past its end-of-support date: a `FROM golang:<tag>` line (medium) and the `go` or `toolchain` directive of a `go.mod` (low) | The Dockerfile image tag | The `go.mod` directive, because it is a minimum and a newer toolchain may build the module |
| GO-SCA-003 | No `go.sum` next to a `go.mod` that requires modules (medium), or required modules with no line in it (low) | `go.sum` missing with no vendor directory and no workspace | A vendor directory or workspace is present; lines missing from an existing `go.sum` |
| GO-SCA-004 | `replace` to a path outside the project or an absolute path, or of a module by another module (a fork); a path inside the project and a change of version only are not reported | none | always: the scanner cannot see what the replacement contains |
| GO-SCA-005 | Checksum protection switched off in a build or CI file: `GOSUMDB=off`, `GOFLAGS=-insecure`, `go get -insecure`, or `GOPRIVATE`, `GONOSUMDB`, `GONOSUMCHECK`, `GOINSECURE` patterns that cover public hosts such as `github.com/*` or `golang.org/x/*` | The value is written in the file | The value is a variable or an expression, or the setting is `GOINSECURE` (plain HTTP) with a pattern that is not public |

Build files read for GO-SCA-005: `Dockerfile*`, `Makefile`, `*.mk`, `*.sh`, `.env*`, `Jenkinsfile`, `go.env`, `Taskfile.y*ml`,
and `*.yml`/`*.yaml` at the scan root or in a CI directory (`.github`, `.circleci`, `.gitlab`, `.azure-pipelines`, `.buildkite`,
`.drone`). A file over 1 MB or unreadable is named in a scan note, never skipped silently.

### The table is partial

The table is a hand-checked list, each row copied from an official page (`pkg.go.dev/vuln`, `vuln.go.dev`,
`github.com/advisories`, `go.dev`) with its URL, dated by `as_of` in `data/go_advisories.json`. It holds advisories for a
few dozen well-known modules, a short list of abandoned modules and the Go release end dates. **It is PARTIAL, and so is the
abandoned-module list. No finding is not proof that a project is safe.** Every scan with a Go module prints a note with the
table date, how many modules it covers and how many of the project's required modules have no row in it; run `--sca`
(osv-scanner) or `govulncheck` for the full check. Nothing is fetched at scan time, so a table that is old misses newer
advisories, and a Go release whose end date was not yet known when the table was made is never reported.

To update it: copy a row from the official page into `data/go_advisories.json` (fields as in the existing rows, `affected` as a
range such as `>=1.0.0 <1.4.2`, an https URL on one of the four official hosts), set `as_of` to the day of the check, and run
`tests/test_go_sca_data.py`, which checks the ranges, the URLs and that each fixed version is outside its range. Never add a row
from memory.

### Known gaps

Labels: **silent** means an unsafe case gets no finding, **verify by hand** means the scanner reports or notes it but cannot settle it.

- silent: advisories in the Go standard library (`net/http`, `crypto/tls`...) are not in the table; only module advisories and
  the end of support of a Go release are. A project on a supported Go release with an old patch version is not reported.
- silent: a module that no row of the table covers (see the note of the scan). The same for a version range the table does not
  list.
- silent: a version that only `go.sum` records without a zip hash, or that is not in `go.mod`, `go.work`, the vendor file or `go.sum`
  at all (for example one that a dependency pulls in under a `go` line before 1.17).
- silent: the module proxy and mirror settings (`GOPROXY`, `GONOPROXY`) are not read; `GOFLAGS` is read for `-insecure` only.
- silent: a build file whose name or place the reader does not know (`build.bash`, `*.ps1`, `*.bat`, a `.yml` in a sub
  directory that is not a CI directory, `justfile`, `Earthfile`, a script with no extension) is not read for GO-SCA-005.
- silent: a Go project with no known web framework gets these rules and the other project-wide rules, but no route, taint or
  object rule: those need a framework from the catalog (unknown routers are listed in the scan notes).
- verify by hand: an abandoned module that is only required indirectly, or that only `go.sum` (with a zip hash) or `vendor/modules.txt`
  records, gets no finding; it is named in the scan note.
- verify by hand: the `go` and `toolchain` directives of a `go.mod` are minimums, so an old one is `REVIEW` (the build may use a
  newer toolchain); a `replace` is `REVIEW` whatever it points at.
- verify by hand: a `go.mod` read through a symbolic link that leaves the scan root is named in a note and not checked.
- silent: `--framework X` runs only that framework's analyzer, so these rules and their note do not run; leave the option out.
- silent: a `go.mod` below the scan root is not found when the scan root has no `go.mod` or `go.work` and no Go source file is found anywhere.
- silent: a one-line Jenkins `environment { GOSUMDB = 'off' }` block is not read for GO-SCA-005.
- silent: a YAML flow map written over several lines (`env: {` then `GOSUMDB: off,` on its own line), or with quoted keys
  (`{"GOSUMDB": "off"}`), is not read for GO-SCA-005; a build file that is itself a symbolic link is skipped without a note.
