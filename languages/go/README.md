# Go: net_http, gin, echo, chi, gorilla_mux, fiber, grpc

Go analysis runs on a fact model: routers, routes, middleware uses, root
wrappers and functions (schema v2, `data/facts.schema.json`). One framework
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

Every finding is `REVIEW` when the model is degraded, the route or middleware
was matched by name, or the route is flagged degraded. All three map to Web
2025 A01 / Web 2021 A01 / API5.

## Interim (until Plan 2)

`dangerous_sinks.py` (CMD-001, PATH-001, SSRF-001, REDIRECT-001) still scans
`.go` files with tree-sitter; the first Go analyzer to run executes it once.
Every analyzer also runs the shared IDOR-001 heuristic on its routes. `_ts_utils.py`
holds the tree-sitter helpers those scans use.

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
- CMD-001, PATH-001, SSRF-001, REDIRECT-001 and IDOR-001 are interim
  presence-only checks until Plan 2 moves them onto the fact model.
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

## What still needs a human

- Ownership checks behind an id parameter (IDOR-001 only flags the parameter).
- Auth enforced outside the code (gateway, reverse proxy, service mesh).
- Routers the catalog does not know (listed in the model notes).
- No SQL injection, CORS or configuration checks yet.
