# JavaScript/TypeScript Frameworks Implementation Plan (Plan 2 of 6)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close the known false-"protected" holes in the auth classifier, then add routes and three-state auth for Next.js, Koa, Fastify and NestJS, a fallback for unrecognised Node servers, and inventory routes, retiring the last tree-sitter route analyzer.

**Architecture:** The two frontends gain the few facts the new frameworks need (assigned-function names, JSX contents, re-exports, default-export expressions). `bindings.py` learns class members and library-instance properties. Koa reuses the `FrameworkSpec` machinery; Next.js, Fastify and NestJS get their own discovery plus resolver modules that return the existing `auth.AuthState`. In-handler checks (Next.js) are proven by a new `guards.py`. `languages/javascript/analyzers.py` runs every framework from one table.

**Tech Stack:** Python 3.10+, pytest, tree-sitter; Node 18+, `typescript` 5.6.3. No new dependency.

**Spec:** `docs/superpowers/specs/2026-11-17-javascript-design.md` (Routes, Auth, Detection, Anti-goals)

**Not in this plan:** taint, IDOR/mass-assignment rules, retiring `dangerous_sinks.py` (Plan 3); configuration and inventory *findings* such as JS-INV-001 (Plan 4); browser analyzer (Plan 5); SCA (Plan 6).

## Global Constraints

- Public repo: fixtures are synthetic and generic; nothing names a client, engagement, target app, local path or person. Docs and comments never name internal plan numbers outside `docs/superpowers/`.
- Prose and comments use `--`, never em-dashes.
- Do not touch `checks/dnl/` or `languages/dotnet*`; `checks/jsengine/` must not import from `checks/dnl/`.
- **Unknown is never protected.** A route is `protected` only when the engine proves a denying check runs before the handler on every way of reaching it. Anything unresolved is `unknown` (REVIEW). A route is never dropped because something did not resolve.
- Every finding from degraded or approximate IR is `confidence="REVIEW"`; findings go through `checks.jsengine.findings.js_finding`.
- Both frontends (`tools/ts-ir/src/*.mjs` and `checks/jsengine/frontend_ts.py`) emit the same facts. Every engine test runs on both through the `js_mode` fixture.
- `tools/ts-ir/SCHEMA.md` changes in this plan are additive and only those listed in Task 2; the schema version stays `1`.
- IR and `Route.file` paths are POSIX-style relative paths; line numbers are 1-based.
- New rule ids are quoted literals with Web 2025, Web 2021 and (where listed) API 2023 tags in `core/owasp_web.py`.
- Existing tests stay green. Do not weaken an existing assertion to pass; if one contradicts this plan, report it.
- Nothing from the scanned target is executed. Nothing needs the network during a scan.
- Subagents run targeted tests in the foreground, no background jobs. The controller runs the full suite.
- Commit messages end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Branch `feature/javascript-frameworks`. No push, merge or PR; never `git add` anything under `.superpowers/`.

## Review Focus

1. A Next.js `matcher` that skips paths containing a dot (`/((?!.*\\..*).*)`): `/api/users/:id` can be requested as `/api/users/a.png`, so the route is `unknown`, never protected (test in Task 6).
2. A Nest global `RolesGuard` that returns `true` when the route has no roles metadata does not protect a route without `@Roles` (test in Task 10).
3. A Fastify hook added inside a plain (not `fastify-plugin`) plugin must not protect routes of a sibling or parent context (test in Task 8).
4. A handler that reads data first and checks the session afterwards is `unknown`, never protected (test in Task 4).
5. A Koa error middleware that sets `ctx.status = 401` in the `catch` around `await next()` is not authentication, even in a file named `auth.js` (test in Task 1).

---

### Task 1: Close the false-"protected" holes in middleware classification

Confirmed on the current branch: each case below is reported `protected` today.

**Files:**
- Modify: `checks/jsengine/auth.py`
- Test: `tests/test_js_auth.py`

**Interfaces:**
- Changes: `_weak_auth(model, origin: Origin) -> str | None` (was `_weak_auth(site)`); update every caller.
- Produces: `auth._sequence(items: list[_Cls]) -> _Cls` for middleware that runs one after another: any `protective` -> protective; else any `unknown` -> unknown; else any `never_denies` -> never_denies; else not_auth. `never` and `files` are merged. `_classify` uses it for `arr`; `_combine` stays for alternatives.

Rules:
- **Options.** For a protective table symbol, every option object of the call is resolved with `bindings.resolve_objects` (file = `origin.file`, fn = that file's module-body function), following spreads. `credentialsRequired: false` or `passthrough: true` is weak. For symbols of packages `express-jwt` and `koa-jwt`, an argument or spread that does not resolve to an object literal, or either key with a non-literal value, is also weak (reason `"options could not be read"`). In one object the last definition of a key wins.
- **Strategies.** `passport.authenticate` (and `koa-passport`) with `"anonymous"` as its strategy, or in an array or a resolved variable holding it, is weak. A strategy argument that is neither a string nor an array of strings is weak.
- **After `next()`.** In `_Scan`, once an unconditional statement in a block is a call of the middleware's `next` parameter (plain, awaited or returned), later deny hits in that block do not count. A `catch` block does not count when its `try` body contains a call of `next`. The `next` names are the parameter called `next`, the third parameter of a 3-parameter function, and the second parameter of a 2-parameter function when it is called with no arguments in the body (Hono, Koa). Error-valued `next(err)` keeps its current deny meaning and is not a pass-through. These pass-through names apply whether or not the function is auth-hinted.

- [ ] **Step 1: Write the failing tests** in `tests/test_js_auth.py` (both frontends; none of the first seven may be `protected`):
  - `test_named_and_spread_weak_options_are_unknown` -- `const opts = { secret: 's', credentialsRequired: false }` with `expressjwt(opts)` and with `expressjwt({ ...opts })`: both `unknown`.
  - `test_unreadable_options_are_unknown` -- `expressjwt(getOptions())` with `getOptions` imported from `./missing`: `unknown`; `expressjwt({ secret: 's', algorithms: ['HS256'] })`: `protected`.
  - `test_anonymous_strategy_is_unknown` -- `passport.authenticate(['jwt', 'anonymous'])`, `passport.authenticate('anonymous')` and `const s = ['jwt', 'anonymous']; passport.authenticate(s)`: `unknown`; `passport.authenticate('jwt')`: `protected`.
  - `test_deny_in_catch_around_next_does_not_protect` -- `async function authErrors(req, res, next) { try { await next() } catch (e) { res.status(401).json({}) } }`.
  - `test_deny_after_next_does_not_protect` -- `function authAfter(req, res, next) { next(); if (res.x) res.status(401) }`.
  - `test_hono_deny_after_next_does_not_protect` -- `const authCheck = async (c, next) => { await next(); if (!c.get('u')) return c.json({}, 401) }`.
  - Review Focus 5, through the classifier until Koa routes exist: `auth.classify` on `async (ctx, next) => { try { await next() } catch (e) { ctx.status = 401 } }` in `auth.js` is not `protective`.
  - `test_middleware_array_is_a_sequence` -- `app.get('/a', [express.json(), requireAuth], h)` is `protected`; `[requireAuth, unknownPkgMw]` is `protected`; `[cors(), unknownPkgMw]` is `unknown`.
  - `test_verify_in_try_with_deny_in_catch_still_protects` -- `function requireAuth(req, res, next) { try { jwt.verify(req.token, k); next() } catch (e) { res.status(401).end() } }`. This common shape calls `next` inside `try`, so the catch rule would reject it. Rule that separates it: a catch counts when, before the `next` call in the `try` body, there is at least one other call that is not rooted at `console` (the check whose failure the catch reports). Expected: `protected` here, and still not protected for `authErrors` above.
- [ ] **Step 2: Run to verify they fail.** `python -m pytest tests/test_js_auth.py -q`
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run to verify they pass.** Also `tests/test_js_routes_express.py tests/test_js_routes_hono.py tests/test_js_analyzers.py`.
- [ ] **Step 5: Commit** -- `"Auth classifier: read weak options and strategies, ignore denies that run after next()"`

---

### Task 2: Frontend facts the new frameworks need

**Files:**
- Modify: `tools/ts-ir/src/lower.mjs`, `tools/ts-ir/SCHEMA.md`, `checks/jsengine/frontend_ts.py`, `checks/jsengine/ir.py`, `checks/jsengine/bindings.py`
- Test: `tests/test_js_helper_ir.py`, `tests/test_js_frontend_ts.py`, `tests/test_js_bindings.py`, `tests/test_js_auth.py`

**Interfaces:**
- Schema (additive; record each in `SCHEMA.md`):
  - `Import.names[]` entries may carry `"exported": name`, with `"local": null`, for re-exports: `export { a as b } from './x'` -> `{"imported": "a", "local": null, "exported": "b"}`; `export * as ns from` -> `{"imported": "*", "local": null, "exported": "ns"}`; `export * from` -> `{"imported": "*", "local": null, "exported": "*"}`.
  - `Export` gains `"value": Expr|null`: the expression of a default export that is not a plain identifier (`export default withAuth(h)`, an anonymous function or class), else null. `ExportIR.value: dict | None = None`.
  - JSX lowers to `{"k": "arr", "line", "items": [tag, attrs, ...children]}`: `tag` is a `str` (lowercase or namespaced tag; `""` for a fragment) or the lowered component expression; `attrs` is an `obj` (a bare attribute has value `bool` true; `{...x}` is a spread prop); `children` are the lowered `{expr}` containers and nested elements. Text and empty containers are skipped.
- `Function.name` is also inferred, looking through parentheses, `as`, `satisfies` and `!`, for a function that is the value of an assignment (`exports.foo = fn`, `a.b = fn`, `x = fn` -> `foo`, `b`, `x`; never `exports` for `module.exports = fn`), an object property (`{ foo: fn }`), or a class field.
- Produces: `bindings.export_origins(model, rel: str, name: str) -> list[Origin] | None` (None when the file has no such export) and `bindings.export_names(model, rel: str) -> set[str]` (including re-exported names and names reached through first-party `export *`; cycle-safe).
- `_find_export` order: an export with a sym; an export with a `value` (evaluated in the module body); a re-export entry whose `exported` equals the name; CommonJS assignments; then `export *` targets (never for `default`). Several first-party `export *` hits are unioned. When nothing first-party matches and some `export *` target is a package or not analysed: `unknown`, reason `"may come from export * of <spec>"`.

- [ ] **Step 1: Write the failing tests:**
  - Parity, the same assertions on helper and tree-sitter output: names for `exports.isAuth = (q, r, n) => {}`, `module.exports.b = function () {}`, `const o = { verify: () => {} }`, `class C { run = async () => {} }`, `const f = ((a) => a) as Handler` are `isAuth`, `b`, `verify`, `run`, `f`; `module.exports = () => {}` has none.
  - `test_jsx_functions_and_calls_are_lowered` -- `<form action={async () => { 'use server'; await save() }}>{items.map(i => <Row key={i.id} {...i} />)}</form>` in a `.tsx` file: the inline function has a fid and its body starts with the `'use server'` string statement; `save` and `items.map` are calls; the spread attribute is present. A JSX expression longer than 400 characters keeps its last call.
  - `test_reexport_records` -- the three re-export forms give exactly the entries above.
  - `test_default_export_value` -- `export default withAuth(h)` has `value.k == "call"`; `export default handler` has `value is None`.
  - Bindings: `test_barrel_reexports_resolve` (named, renamed, `* as ns`, and a two-level `export *` all reach the function), `test_export_star_cycle_is_safe`, `test_export_star_of_package_is_unknown`, `test_default_export_call_is_evaluated` (`export default express()` imported elsewhere is a `call` origin).
  - Auth: `test_guard_assigned_to_exports_is_recognised` -- `exports.isAuthenticated = (req, res, next) => { if (req.isAuthenticated()) return next(); res.redirect('/login') }` in `cfg/passport.js`, used as `cfg.isAuthenticated` on a route: `protected`.
- [ ] **Step 2: Run to verify they fail.**
- [ ] **Step 3: Implement** in both frontends, then `ir.py` and `bindings.py`. The tree-sitter call safety net must not re-add calls that JSX lowering now emits (extend the identity-with-and-without-net test with a `.tsx` file).
- [ ] **Step 4: Run to verify they pass:** the four test files plus `tests/test_js_ir.py tests/test_js_routes_express.py tests/test_js_routes_hono.py`.
- [ ] **Step 5: Commit** -- `"JS IR: assigned function names, JSX contents, re-exports and default-export values"`

---

### Task 3: Class members, library properties, handler unwrapping, shared plumbing

**Files:**
- Create: `checks/jsengine/classes.py`, `checks/jsengine/handlers.py`, `checks/jsengine/common.py`
- Modify: `checks/jsengine/bindings.py`, `checks/jsengine/auth.py`, `checks/jsengine/routes_express.py`, `checks/jsengine/rules_auth.py`
- Test: `tests/test_js_classes.py`, `tests/test_js_handlers.py`, `tests/test_js_bindings.py`, `tests/test_js_routes_express.py`, `tests/test_js_auth.py`

**Interfaces:**
- `common.py` takes over, under public names, what other modules import privately from `routes_express`: `text_of(expr) -> str`, `read_lines(model, rel) -> list[str]` (cached on `model.cache`), `call_sites(model, rel, fid) -> list[tuple[str, FunctionIR, dict]]` (index cached on `model.cache`), `is_test_file(rel) -> bool` (name contains `.test.` or `.spec.`, or a path segment is `__tests__` or `__mocks__`). Nothing outside `routes_express` imports its private names any more, except that `routes_hono` keeps its public ones.
- `classes.find_class(model, origin: Origin) -> tuple[str, ClassIR] | None` (for `class` origins and first-party `new` origins); `classes.method(model, rel, cls, name) -> tuple[str, FunctionIR] | None` (own, then inherited through `extends`, at most 5 levels, cycle-safe); `classes.base_origins(model, rel, cls) -> list[Origin]`; `classes.classes_of(model) -> Iterator[tuple[str, ClassIR]]`.
- `bindings`:
  - A member of a first-party `class` or `new` origin resolves to its method (`func`) or to its field's initialiser; `this.x` directly inside a method does the same. Otherwise `unknown`. A name assigned through `this.<name> = ...` anywhere in the class is `unknown("<name> is reassigned")`.
  - New kind `prop`: property `key` read from a library instance (`const { auth } = NextAuth(cfg)`, `nextAuth.handlers`), with `base` set. Calling a `prop` gives a `method` origin with the same key and base. Nested reads join with dots (`auth.api.getSession()` on a `betterAuth()` instance is `method` `api.getSession`, base that instance).
  - `new` origins carry `site` (the `new` expression), as `call` origins do.
  - `prop` is unknown-equivalent everywhere: update **every** consumer that lists kinds (`auth._analyze_fn_body`, `auth._classify_origin`, `routes_express._handler_shaped`, `rules_cors`).
  - `resolve_value(model, file, expr, fn) -> tuple[str, dict, FunctionIR] | None` follows a name, member, import or export to the single expression that defines it; None when there are several definitions, a reassignment, a parameter, or no definition.
- `handlers.py`:

```python
@dataclass
class Wrapper:
    file: str
    call: dict                                  # the wrapper call expression
    fn: FunctionIR                              # function the call is written in
    origins: list[Origin]                       # of the callee
    closure: tuple[str, FunctionIR] | None      # function a first-party wrapper returns
    param: str | None                           # wrapper parameter that receives the inner handler

@dataclass
class Handler:
    file: str
    fn: FunctionIR                              # innermost first-party handler
    wrappers: list[Wrapper]                     # outermost first

def resolve_handler(model, file: str, expr: dict, fn: FunctionIR) -> Handler | None
```

  `resolve_handler` follows `resolve_value`, then unwraps calls: the inner handler is the call's only argument that itself resolves to a handler (none or several -> None). Depth limit 5. A call with no handler argument that returns a first-party function resolves to that function.
- `routes_express._build_route` uses `resolve_handler` for the displayed source, `handler_fid` and `api_surface`, so `asyncHandler(fn)` is no longer `handler_unresolved`. **Auth never reads this result**: a wrapper around an Express, Hono or Koa handler adds no protection.
- Test files: `discover_routes` ignores every event from a file where `is_test_file` is true (routes and `use` alike) and adds one note per scan: `"{n} route registrations in test files are not listed"`.
- `auth.record(route: Route, state: AuthState, texts: list[str]) -> AuthState` stores `route.meta["auth"]` and `route.auth_decorators`; `auth.resolve` uses it.
- `rules_auth.check(model, routes, context, *, resolve=auth.resolve, never=event_never_denies) -> list[Finding]` where `resolve(model, route, context) -> AuthState` and `never(model, context) -> list[tuple[str, int, str, str]]` (file, line, name, fid). Later frameworks pass their own. A route with `explicit_access == "PermitAll"` gets no JS-AUTHZ-001. The severity is `route.meta.get("auth_severity", "medium")`.

- [ ] **Step 1: Write the failing tests:**
  - `test_instance_method_handler_resolves` (`const c = new OrdersController(); router.get('/o', c.list)` and `c.list.bind(c)`), `test_static_and_inherited_methods_resolve`, `test_field_arrow_resolves`, `test_this_member_resolves_inside_method`, `test_reassigned_this_member_is_unknown`.
  - `test_destructured_library_property_is_prop` (`const { auth } = NextAuth({})`, exported and imported in another file: `auth` is `prop`, `auth()` is `method` key `auth`, base `npm:next-auth#default`), `test_nested_library_member_is_dotted`.
  - `test_prop_middleware_is_unknown` -- `const { guard } = createAuth(); app.get('/a', guard, h)` is `unknown`; a first-party `(req, res, next) => guard(req, res, next)` is `unknown`, not `not_auth`.
  - `test_wrapped_handler_unwraps` (`asyncHandler(fn)`, `withA(withB(fn))`, and a wrapped default export: innermost fn, wrappers outermost first), `test_two_handler_arguments_is_none`, `test_first_party_wrapper_closure_and_param_are_recorded`.
  - `test_wrapper_adds_no_auth_in_express` -- `app.get('/a', requireAuth(h))` is never `protected`.
  - `test_registrations_in_test_files_are_not_listed` -- routes **and** `app.use(requireAuth)` in `app.test.js` have no effect, and the note gives the count.
- [ ] **Step 2: Run to verify they fail.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run to verify they pass:** all `tests/test_js_*.py` except `test_js_helper.py`.
- [ ] **Step 5: Commit** -- `"JS engine: class members, library properties, handler unwrapping, pluggable auth resolvers"`

---

### Task 4: In-handler guard analysis

**Files:**
- Create: `checks/jsengine/guards.py`, `checks/jsengine/session_tables.py`
- Test: `tests/test_js_guards.py` (both frontends)

**Interfaces:**

```python
@dataclass
class Guard:
    state: Literal["guarded", "none", "unknown"]
    reason: str
    line: int = 0
    files: list[str] = field(default_factory=list)   # every file whose code was considered

def analyze(model, file: str, fn: FunctionIR, *, mode: Literal["handler", "middleware"] = "handler",
            sensitive: frozenset[str] = frozenset()) -> Guard

def only_harmless(model, file: str, fn: FunctionIR) -> bool   # no sensitive call (rule 5) anywhere in fn
```

`session_tables.py`:
- `GETTERS: dict[str, frozenset[str]]`, npm symbol -> property paths that prove a session (`""` is the value itself): `next-auth#getServerSession`, `next-auth/next#getServerSession`, `@auth0/nextjs-auth0#getSession` -> `{"", "user"}`; `next-auth/jwt#getToken`, `@clerk/nextjs/server#currentUser` -> `{""}`; `@clerk/nextjs/server#auth`, `@clerk/nextjs/server#getAuth` -> `{"userId"}` (their result object is always truthy).
- `METHOD_GETTERS: dict[tuple[str, str], frozenset[str]]`, (base symbol, dotted method): `("npm:next-auth#default", "auth")` -> `{"", "user"}`; `("npm:better-auth#betterAuth", "api.getSession")` -> `{"", "user"}`; `("npm:@supabase/ssr#createServerClient", "auth.getUser")` -> `{"data.user"}`; `("npm:lucia#Lucia", "validateSession")` -> `{"user", "session"}`. Supabase `auth.getSession` is left out on purpose: it does not verify the token, so it is `unknown`.
- `SELF_DENYING`: `@clerk/nextjs/server#auth.protect`. `TERMINATORS`: `next/navigation#redirect`, `#permanentRedirect`, `#notFound`, `#unauthorized`, `#forbidden`. `HARMLESS`: `next/headers#headers`, `#cookies`, `#draftMode`, and every member of `next/server#NextResponse`.

What `analyze` proves: reading the body top to bottom, a **guard** comes before anything **sensitive**.

1. *Guard:* a top-level `if` whose condition fails closed for a session value and whose `then` branch always leaves, or a top-level statement that calls (awaited or returned) a self-denying function.
2. *Session value:* the result of a getter, reached through `await`, a local `const`, destructuring or optional chaining, at one of its proving paths or any property below one. A `let` or a reassigned variable does not count.
3. *Fails closed:* `!v`; `v == null`, `v === null`, `v === undefined`, `typeof v === "undefined"`; `a || b` when either side qualifies. `a && b` never qualifies.
4. *Always leaves:* ends in `return`, `throw` or a terminator call, and the branch makes only harmless calls.
5. *Harmless calls:* rooted at a parameter of `fn`; rooted at `console`, `JSON`, `Math`, `Number`, `String`, `Boolean`, `Date`, `Object`, `Array`, `URL`, `URLSearchParams`, `Response` or `NextResponse`; named `parse`, `safeParse` or `parseAsync`; in `HARMLESS` or `TERMINATORS`; getters. Everything else is sensitive, and so is any call of a name in `sensitive`. A call of a parameter itself (`handler(req)`) is sensitive. A `new` expression follows the same rule, plus any `*Error` class is harmless.
6. A sensitive call before the guard, or in the guard's own condition, gives `unknown`. A nested function literal's body is sensitive only when it is passed to a call that is not harmless.
7. A top-level `try` is entered only when it is the last statement; its `catch` and `finally` may contain only harmless calls. Any other `try` that contains a guard gives `unknown`: the throw or redirect is swallowed and the code after it still runs.
8. First-party calls (depth 3, cycle-safe): a function is *self-denying* when its own guard leaves by `throw` or a terminator and it was called with `await` if it is async; a guard that merely returns a response ends only that function, so it does not count. It is a *session getter* when every `return` is a session value, `null`, `undefined` or `false`; a function that can return an object or array literal is not one. An un-awaited call of an async guard or getter never counts.
9. *No guard found:* `unknown` when some call has an auth-like name (`AUTH_NAME_HINT`), or cannot be resolved and receives the request, headers or cookies; otherwise `none`.

`mode="middleware"` proves that every way of *passing through* is guarded. In addition: any `return` (or the end of the body) before the guard gives `unknown`; the guard branch must deny (a redirect, or a 401/403 response -- never `NextResponse.next()` or `rewrite`); if the function reads `nextUrl`, `pathname`, `url`, `method` or `headers` anywhere in an `if`, `switch` or conditional test, the result is `unknown` (`"denies only for some requests"`). Testing a cookie value (`req.cookies.get('session')`) is never a session value: reason `"only checks that a cookie is present"`.

- [ ] **Step 1: Write the failing tests** (state per snippet; each is one parametrised case):
  - `guarded`: `getServerSession` + `if (!session) return new Response(null, { status: 401 })`; `if (!session?.user)`; `const { userId } = await auth()` (clerk) + `if (!userId)`; `const { data: { user } } = await supabase.auth.getUser()` + `if (!user) redirect('/login')`, with the client from a first-party `createClient` in another file; Auth.js `auth()` imported from a first-party `auth.ts`; `await auth.protect()`; `await requireUser()` whose body throws; `const user = await getCurrentUser()` (a first-party getter) + `if (!user) return`; `await req.json()` and `schema.parse(body)` before the guard; `if (!session || session.role !== 'admin') return ...`; the whole body in one final `try` with a harmless `catch`.
  - `unknown` (never `guarded`): Review Focus 4, `await db.user.findMany()` before the guard; `if (!session && process.env.X) return`; clerk `const a = await auth(); if (!a) return`; a first-party getter returning `{ user: null }`; `requireUser()` not awaited; a helper that only *returns* a 401 response; a guard inside `if (req.method === 'POST')` followed by a query; `redirect()` inside a `try` followed by a query; `let session = await auth(); session = session || guest; if (!session) return`; a guard branch that only logs; supabase `auth.getSession()`; a guard branch that first calls `db.audit.create()`.
  - `none`: a handler that only calls `db.items.findMany()`.
  - middleware mode: token check + redirect to login is `guarded`; the same after `if (pathname.startsWith('/public')) return NextResponse.next()` is `unknown`; a cookie presence check is `unknown` with the reason above; `if (!token) return NextResponse.next()` is not `guarded`.
- [ ] **Step 2: Run to verify they fail.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run to verify they pass.**
- [ ] **Step 5: Commit** -- `"JS engine: prove in-handler session guards"`

---

### Task 5: Next.js routes

**Files:**
- Create: `checks/jsengine/routes_nextjs.py`
- Test: `tests/test_js_routes_nextjs.py` (both frontends)

**Interfaces:**

```python
@dataclass
class NextRoute:
    kind: str                          # "app_route" | "pages_api" | "page" | "action"
    app_root: str                      # rel dir of the Next app ("" for the target root)
    handler: handlers.Handler | None
    expr: tuple[str, dict, FunctionIR] | None   # (file, exported expression, its function), when there is one

@dataclass
class NextContext:
    routes: dict[int, NextRoute]       # id(Route) -> NextRoute
    roots: list[str]

def discover(model) -> tuple[list[Route], NextContext]
```

Rules:
- *App roots:* every package that depends on `next` or has a `next.config.*`; if there is none, the target root. Under a root, optionally below `src/`, files live in `app/` or `pages/`. A `route.*` or `pages/api` file outside every root is still listed, with `meta["app_root_unverified"] = True`.
- *Paths:* `[x]` and `[user-id]` -> `:x`, `:user-id`; `[...s]` and `[[...s]]` -> `:s` with `meta["catch_all"] = True`; `(group)` and `@slot` are dropped; a folder starting with `_` is not routable; `%5F` at the start of a segment is a literal `_`; a page under an intercepting segment (`(.)x`, `(..)x`, `(...)x`) is not a route of its own, but a `route.*` there is listed with `app_root_unverified`. A literal `basePath` in `next.config.*` is a prefix; a non-literal one sets `meta["prefix_unverified"] = True` on that app's routes.
- *App Router handlers:* every name in `bindings.export_names(route file)` that is an HTTP method (`GET POST PUT PATCH DELETE HEAD OPTIONS`). This covers re-exports, `export { handler as GET, handler as POST }` and `export const { GET, POST } = handlers`. Handlers resolve with `resolve_handler`; an unresolved one is listed with `handler_unresolved`.
- *Pages API:* the default export or `module.exports`, in `.js .jsx .ts .tsx`. Methods come from comparisons with `req.method` (`===`, `==`, `switch` cases, either operand order) anywhere in the handler; none found means `GET POST PUT PATCH DELETE`. An `index` file adds no segment.
- *Pages:* `app/**/page.*` and `pages/**` (not `api`, `_app`, `_document`, `_error`, `404`, `500`) are `GET` routes with `meta["page"] = True`; the handler is the default export, or `getServerSideProps` when exported. A `"use client"` page, and a page whose handler makes only harmless calls (the Task 4 definition, exposed as `guards.only_harmless(model, file, fn) -> bool`), has `meta["static_page"] = True`.
- *Server actions:* in a file whose first statement is `'use server'`, every exported function or value; elsewhere, every function whose body starts with `'use server'` (including inside JSX). Path `/@action/<name>` (`inline-L<line>` when unnamed), method `POST`, `extra_param_names` = the parameter names.
- `meta`: `framework="nextjs"`, `kind`, `api_surface` (True for `app_route`, `pages_api`, `action`; False for `page`), `handler_fid`, plus the flags above. `source_*` and `extra_param_names` are filled as for Express. Test files are skipped as in Task 3.

- [ ] **Step 1: Write the failing tests:** the first eight cases of `tests/test_nextjs_analyzer.py` rewritten against `discover` (all except the global-middleware one, which Task 6 takes; the known-auth-call case asserts only that the route is found), plus: `test_hyphenated_and_slot_segments`, `test_private_and_intercepting_segments`, `test_src_dir_and_monorepo_roots`, `test_route_outside_any_root_is_listed_unverified`, `test_reexported_and_renamed_methods`, `test_destructured_handlers_export` (`export const { GET, POST } = handlers` gives two routes with `handler_unresolved`), `test_wrapped_handler_is_resolved`, `test_pages_api_switch_methods_and_tsx`, `test_base_path_literal_and_dynamic`, `test_server_action_file_and_inline_and_jsx`, `test_pages_listed_and_static_pages_marked`.
- [ ] **Step 2: Run to verify they fail.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run to verify they pass.**
- [ ] **Step 5: Commit** -- `"Next.js routes on the JS IR: handlers, pages, server actions"`

---

### Task 6: Next.js auth

**Files:**
- Create: `checks/jsengine/auth_nextjs.py`, `checks/jsengine/next_matcher.py`
- Test: `tests/test_js_auth_nextjs.py`, `tests/test_js_next_matcher.py`

**Interfaces:**
- `next_matcher.covers(matcher: str, route_path: str, catch_all: bool) -> Literal["yes", "no", "maybe"]`.
- `auth_nextjs.resolve(model, route: Route, ctx: NextContext) -> AuthState` and `auth_nextjs.never(model, ctx) -> list` (always empty). Both fit `rules_auth.check`.

`covers`: supports literal segments, `:name`, `:name?`, `:name*`, `:name+` and parenthesised groups whose text compiles as a Python `re`; anything else, or a compile error, is `maybe`. A route's parameters are replaced by each of `x1`, `a.b`, `a.png`, `favicon.ico`, `_next`, `api` (a catch-all also by `x1/a.png`). All samples match -> `yes`; none -> `no`; mixed -> `maybe`. Literal route segments are used as they are. A root `/` matcher covers only `/`.

`resolve`, per route:
1. *Handler.* Wrappers outermost first: a first-party wrapper with a `closure` is analysed with `guards.analyze(closure, sensitive={param})`; `guarded` protects. A table wrapper protects only if listed in `PROTECTIVE_WRAPPERS`: `npm:@auth0/nextjs-auth0#withApiAuthRequired`, `#withPageAuthRequired`. Any other library wrapper is `unknown`; Auth.js `auth(handler)` only adds `req.auth`. Then `guards.analyze(handler)`.
2. *Middleware* (never for `action` routes: an action is posted to whichever page uses it, so a matcher proves nothing about it). Files `middleware.*` (export `middleware` or default) and `proxy.*` (export `proxy` or default), at the app root or under `src/`. Coverage comes from `export const config = { matcher }`: no config or no matcher covers everything; a string, an array of strings, or objects with a literal `source` are evaluated with `covers`; an object with `has` or `missing`, or any non-literal, is `maybe`. Several entries: any `yes` -> `yes`, else any `maybe` -> `maybe`.
   The middleware itself protects when it is `npm:next-auth/middleware#default` (including `export { default } from`), or `#withAuth` with no `callbacks` option, or a first-party function whose `guards.analyze(mode="middleware")` is `guarded`. Auth.js `auth`, `clerkMiddleware(...)` with any handler, unresolved values and all other library values are `unknown`; `clerkMiddleware()` with no arguments is not auth.
   A protective middleware protects only when coverage is `yes`; `maybe` makes the route `unknown`.
3. Protected by 1 or 2 -> `protected`, unless `app_root_unverified` or `prefix_unverified` is set, where middleware (2) does not count. Otherwise `unknown` if anything above was unknown, if `handler_unresolved`, or if a flag is set; else `unprotected`. Layout checks never count, and a reason says so when a layout on the route's path calls a session getter.
4. `AuthState.files` lists every file considered. Pages: `auth_severity = "low"`; a `static_page` that resolves to `unprotected` gets `explicit_access = "PermitAll"` (nothing to protect).

- [ ] **Step 1: Write the failing tests:**
  - Matcher: `/dashboard/:path*` covers `/dashboard` and `/dashboard/x`, not `/dash`; `/api/:path+` does not cover `/api`; `/((?!api|_next/static|favicon.ico).*)` covers `/settings` and not `/api/x`; Review Focus 1: `/((?!.*\\..*).*)` (as written in JS) against `/api/users/:id` is `maybe`; an unsupported pattern is `maybe`.
  - Resolver: guarded route handler; unguarded -> `unprotected`; `withAuth(handler)` with a first-party guarding closure -> `protected`; a closure that calls the handler before its guard -> `unknown`; Auth.js `auth(handler)` -> `unknown`; `withApiAuthRequired(handler)` -> `protected`; middleware with a covering matcher, a non-covering one, an object matcher with `missing`, and no matcher; `proxy.ts`; `export { default } from 'next-auth/middleware'` with a matcher; `export { auth as middleware } from './auth'` -> `unknown`; `clerkMiddleware()` -> `unprotected`; `clerkMiddleware((auth, req) => {...})` -> `unknown`; a path-conditional middleware -> `unknown`; a cookie-presence middleware -> `unknown`.
  - `test_middleware_never_protects_a_server_action`; `test_layout_guard_does_not_protect_a_route_handler`; `test_middleware_of_another_app_does_not_count` (monorepo); `test_static_page_has_no_finding_and_data_page_is_low`; `test_finding_is_review_when_the_guard_file_is_approximate`.
- [ ] **Step 2: Run to verify they fail.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run to verify they pass.**
- [ ] **Step 5: Commit** -- `"Next.js auth: handler guards, wrappers, scoped middleware matchers"`

---

### Task 7: Koa routes and auth

**Files:**
- Create: `checks/jsengine/routes_koa.py`
- Modify: `checks/jsengine/routes_express.py` (new optional `FrameworkSpec` fields), `checks/jsengine/auth.py`, `checks/jsengine/auth_tables.py`
- Test: `tests/test_js_routes_koa.py`, `tests/test_js_auth.py`

**Interfaces:**
- `routes_koa.discover(model) -> tuple[list[Route], dict[str, list[RouterEvent]]]`; auth uses `auth.resolve` unchanged.
- New `FrameworkSpec` fields, with defaults that leave Express and Hono as they are: `mount_via: frozenset = frozenset()` (methods whose result mounts their receiver), `mount_fns: frozenset = frozenset()` (npm symbols `f(prefix?, target)`), `compose_fns: frozenset = frozenset()` (npm symbols taking an array that runs in sequence), `own_prefix: Callable | None = None` (`(ctx, Origin) -> list[(text, flags)]`, applied to a router's own routes and to everything mounted on it).

Rules:
- App: `new` of `npm:koa#default`. Router: `new` **or** a plain call of `npm:@koa/router#default`, `npm:@koa/router#Router`, `npm:koa-router#default`. Only an app is a root.
- Mounts: `app.use(router.routes())` or `.middleware()`; `router.use('/p', other.routes())`; `app.use(mount('/p', target))` and `mount(target)` from `koa-mount` (an app or router target is a mount; middleware is a `use` with that path). `allowedMethods()` is not auth. Chained `.use(...)` keeps its receiver.
- Prefixes: the constructor's `{ prefix }` and `router.prefix('/p')`; an unreadable prefix is `<dynamic>` with `path_dynamic`. More than one `prefix()` call on a router is `<dynamic>`.
- Verbs as Express, plus `del` (DELETE); `router.register(path, methods, middleware)`. `router.get('name', '/path', ...)`: when the first two arguments are both path-like strings and a handler follows, the first is the route name. `router.all` as Express. Koa path matching is Express-like (segment boundary, case-insensitive).
- `api_surface` is True unless the handler calls `ctx.render`.
- Deny forms, for every framework: `x.throw(401|403)` and `x.assert(value, 401|403)` where `x` is the middleware's first parameter, and assigning 401/403 to `<first parameter>.status`. A name hint is still required for protective.
- `compose([a, b])` is a sequence (`_sequence`); an unreadable argument is `unknown`.
- Tables. Auth: `koa-jwt#default`, `koa-passport#default.authenticate`, `koa-basic-auth#default`. Not auth: `@koa/cors#default`, `koa-bodyparser#default`, `@koa/bodyparser#bodyParser`, `koa-body#default`, `koa-body#koaBody`, `koa-helmet#default`, `koa-static#default`, `koa-logger#default`, `koa-compress#default`, `koa-session#default`, `koa-ratelimit#default`, `koa-passport#default.initialize`, `koa-passport#default.session`. `allowedMethods` and `session` results (`method` on a known router, `call` of `koa-session`) are handled as not auth; any other `method` stays `unknown` (`jwt(...).unless(...)`).
- `rules_cors` also recognises `npm:@koa/cors#default`, whose default **reflects the request origin**: no options or no `origin` key is flagged.

- [ ] **Step 1: Write the failing tests:** `test_router_routes_mounted_on_app`, `test_constructor_and_method_prefix`, `test_nested_routers_compose`, `test_named_route_first_argument`, `test_koa_mount_app_and_middleware`, `test_router_without_new`, `test_unmounted_router_is_marked`, `test_register_method_and_del`; auth: `test_use_before_and_after_routes`, `test_router_level_use_with_path`, `test_koa_jwt_protects_and_passthrough_is_unknown`, `test_koa_jwt_unless_is_unknown`, `test_ctx_throw_assert_and_status`, `test_catch_401_handler_is_not_auth` (Review Focus 5, end to end, in `auth.js`), `test_compose_is_a_sequence`, `test_allowed_methods_is_not_auth`; `test_koa_cors_default_is_flagged` in `tests/test_js_rules_cors.py`.
- [ ] **Step 2: Run to verify they fail.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run to verify they pass.** Also the Express, Hono, auth and CORS test files.
- [ ] **Step 5: Commit** -- `"Koa routes and auth"`

---

### Task 8: Fastify routes and auth

**Files:**
- Create: `checks/jsengine/routes_fastify.py`, `checks/jsengine/auth_fastify.py`
- Modify: `checks/jsengine/auth.py` (Fastify deny forms), `checks/jsengine/auth_tables.py`
- Test: `tests/test_js_routes_fastify.py`, `tests/test_js_auth_fastify.py`

**Interfaces:**

```python
@dataclass
class Hook:
    name: str; expr: dict; file: str; fn: FunctionIR; line: int
    order: int                       # position in the walk
    provable: bool                   # an unconditional statement of its plugin body

@dataclass
class Context:                       # one encapsulation context
    id: str; parent: str | None
    prefix: list[tuple[str, dict]]
    created: int                     # walk position of the register call
    provable: bool
    hooks: list[Hook]
    unresolved: list[str]            # why unseen code may have added hooks or routes

@dataclass
class FastifyRoute:
    context: str
    hooks: list[Hook]                # the route's own hooks
    options_unresolved: bool

@dataclass
class FastifyContext:
    contexts: dict[str, Context]
    routes: dict[int, FastifyRoute]  # id(Route) -> FastifyRoute
    decorators: dict[str, list[tuple[str, dict, FunctionIR]]]

def discover(model) -> tuple[list[Route], FastifyContext]
```

`auth_fastify.resolve(model, route, ctx) -> AuthState`, `auth_fastify.never(model, ctx) -> list`.

Discovery:
- Roots: calls of `npm:fastify#default`, `#fastify`, `#Fastify`. The walk follows the instance through names, parameters and chaining. `withTypeProvider`, `register`, `addHook`, `decorate*`, `after`, `setErrorHandler`, `setNotFoundHandler`, `setValidatorCompiler`, `setSerializerCompiler`, `addSchema`, `addContentTypeParser`, `route` and the verbs return the instance.
- `register(plugin, opts)`: the plugin is resolved through imports, `import('./x')`, `require('./x')` and its default export. A first-party plugin gets a child context and is walked with its first parameter bound to it. A plugin wrapped in `npm:fastify-plugin#default` runs in the **same** context, and its prefix is ignored, as Fastify does. The same plugin registered twice is walked twice. `opts.prefix`: a literal, or a one-level resolved literal, else `<dynamic>`.
- Passing the instance to a first-party function (`routes(app)`) walks it in the same context (depth 8, cycle-safe). Passing it to anything unreadable, or registering an unresolved plugin, appends to `unresolved`. A register of a package not in the tables does the same, because a plugin may add hooks.
- `@fastify/autoload` with a directory readable as `join(__dirname, 'x')`, `path.join(import.meta.dirname, 'x')` or a literal: each file below it is a plugin; subdirectory names are prefixes (`_id` -> `:id`), and a literal exported `autoPrefix` replaces the directory name. Otherwise it is `unresolved`. (Extend the `import.meta` reading with the `unknown` node's text.)
- Routes: verbs (`get post put patch delete head options all`) as `(path, handler)`, `(path, opts)` or `(path, opts, handler)`; `route({ method, url | path, handler, ... })` with a string or array method. Options are resolved with `resolve_objects`. An unresolved object or a spread that cannot be read sets `options_unresolved`. `meta["schema"]` lists which of `body`, `querystring`, `params`, `headers` the schema declares. `api_surface` is True unless the handler calls `reply.view`.
- In a package that depends on `fastify`, a function that no register reached but that makes registration-shaped calls on its first parameter still has its routes listed, with `meta["router_unresolved"] = True`.

Auth. Only `onRequest`, `preParsing`, `preValidation` and `preHandler` can protect. A route is covered by:
- its own hooks;
- its context's hooks, in any order (Fastify assembles them once loading finishes), when `provable`;
- an ancestor's hooks when `provable` and added **before** the child context was registered. A later one is `unknown`, because it depends on `await`.

Context registrations that are conditional make inherited hooks fine but their own routes' prefix `prefix_unverified`. A hook that would protect but is not provable, `options_unresolved`, or an `unresolved` entry on the context or an ancestor makes the route `unknown` unless something else protects it. `router_unresolved` routes are protected only by their own hooks.

Hook classification uses `auth.classify`, plus:
- `fastify.authenticate` looks up `decorators`; several different definitions are alternatives (`_combine`), none is `unknown`.
- `request.jwtVerify()` and `request.authenticate()` deny when awaited or returned in the hook's own body, either outside `try` or in a `try` whose `catch` denies, throws, or calls `reply.send(...)` or `done(err)`. Not awaited, or with a swallowing `catch`, they are not a deny. This needs no name hint.
- `reply.code(401|403)`, `reply.status(...)`, and a callback hook's `done(new Error(...))` are deny forms (name hint required). A hook that is async and also declares `done` is `unknown`.
- `fastify.auth([a, b])` (`@fastify/auth`): the default relation is `or`, so **all** entries must be protective; with `{ relation: 'and' }`, any one is enough. An unreadable relation or list is `unknown`.
- Tables: registering `@fastify/bearer-auth#default` adds a protective `onRequest` hook to the context it is registered on, unless `addHook: false` is set; unreadable options make it unknown. `fastify.basicAuth` and `fastify.verifyBearerAuth` are protective when the matching plugin (`@fastify/basic-auth`, `@fastify/bearer-auth`) is registered. Registering these adds no hooks of interest: `@fastify/cors`, `helmet`, `cookie`, `session`, `secure-session`, `jwt`, `formbody`, `multipart`, `static`, `view`, `rate-limit`, `sensible`, `swagger`, `swagger-ui`, `compress`, `websocket`, `auth`, `basic-auth`, `env`, `postgres`, `redis`, `mongodb`, `under-pressure`.

- [ ] **Step 1: Write the failing tests:**
  - Routes: shorthand forms and `route({...})`; prefixes through nested registers; a plugin registered twice; `fp()` plugin; dynamic `import('./x')`; a helper called with the instance; autoload with `_id` and `autoPrefix`; a dynamic prefix; an unreached plugin listed as `router_unresolved`; schema parts recorded.
  - Auth: Review Focus 3 (a hook in a plain plugin does not cover its sibling or parent: `unprotected`); the same hook in an `fp()` plugin registered first covers the sibling; a same-context hook added after the route covers it; a parent hook before `register` covers the child, and one after it gives `unknown`; a conditional hook gives `unknown`; `onSend` never protects; route-level `onRequest: [fastify.authenticate]` with the documented `try { await request.jwtVerify() } catch (err) { reply.send(err) }` decorator protects; un-awaited `jwtVerify()` and an empty `catch` do not; `fastify.auth([a, anonymous])` is not protected, and with `relation: 'and'` it is; bearer-auth registered globally, scoped to a child, and with `addHook: false`; an unknown plugin makes routes `unknown`; a spread in route options gives `unknown`.
- [ ] **Step 2: Run to verify they fail.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run to verify they pass.** Also `tests/test_js_auth.py`.
- [ ] **Step 5: Commit** -- `"Fastify routes and auth with plugin encapsulation"`

---

### Task 9: NestJS routes

**Files:**
- Create: `checks/jsengine/routes_nestjs.py`
- Test: `tests/test_js_routes_nestjs.py`

**Interfaces:**

```python
@dataclass
class NestRoute:
    kind: str                                     # "http" | "graphql" | "ws"
    controller: tuple[str, ClassIR]
    method: tuple[str, FunctionIR]
    apps: list[str]                               # ids of the apps that reach the controller

@dataclass
class NestApp:
    id: str; file: str; line: int
    modules: list[tuple[str, ClassIR]]            # reachable modules
    unresolved: list[str]                         # imports or providers that could not be read
    global_guards: list[tuple[str, dict, FunctionIR, bool]]   # useGlobalGuards: (file, expr, fn, provable)

@dataclass
class NestContext:
    routes: dict[int, NestRoute]
    apps: dict[str, NestApp]
    module_meta: dict[tuple[str, str], dict]      # (file, class name) -> resolved @Module object

def discover(model) -> tuple[list[Route], NestContext]
def decorators(model, file: str, items: list[dict], fn: FunctionIR) -> list[tuple[str, dict]]
```

`decorators` returns `(npm symbol or "<file>#<fid>" for a first-party decorator, the decorator)`, expanding first-party decorators that return `applyDecorators(...)`; anything unresolved has the symbol `""`.

Rules:
- Decorators are matched by symbol: `npm:@nestjs/common#Controller`, `#Get`, `#Post`, `#Put`, `#Patch`, `#Delete`, `#Head`, `#Options`, `#All`, `#Version`, `#Render`, `#Module`; `npm:@nestjs/graphql#Resolver`, `#Query`, `#Mutation`, `#Subscription`, `#ResolveField`; `npm:@nestjs/websockets#WebSocketGateway`, `#SubscribeMessage`.
- `@Controller()`, `('x')`, `(['a', 'b'])` or `({ path, version })` times the method's path (string or array). Inherited routes of a base class are listed for each concrete controller.
- Apps: `NestFactory.create(X)`. Reachable modules come from `imports`, following `forwardRef(() => X)`, dynamic modules (`X.forRoot(...)`, including the `imports`, `controllers` and `providers` in the object it returns) and spreads of readable arrays. Package modules are ignored; anything else unreadable goes to `unresolved`.
- A controller that no app reaches is listed with `meta["unmounted"] = True` (or `router_unresolved` when some app has `unresolved` entries).
- `app.setGlobalPrefix('api')` applies to that app's HTTP routes. With an `exclude` option, or a non-literal or conditional prefix, it sets `prefix_unverified`. `enableVersioning`: URI versioning (the default) puts `v<version>` before the path (`defaultVersion` and `prefix` are honoured when literal); other types only set `meta["version"]`; `VERSION_NEUTRAL` adds nothing. `RouterModule.register([...])` prefixes the listed modules' controllers, including `children`; an unreadable list sets `prefix_unverified`.
- GraphQL: path `/graphql#<field>`, method `POST`, kind `graphql`. `@ResolveField` is not a route. Gateways: `/ws#<message>`, method `WS`, kind `ws`.
- Parameters: `@Body @Query @Param @Headers @Req @UploadedFile @Args @MessageBody` are request input; their literal names, or else the properties of a first-party DTO class, fill `extra_param_names`. `meta["dto"]` maps a parameter name to `{property: [class-validator decorator names]}`.
- `meta`: `framework="nestjs"`, `kind`, `api_surface` (False with `@Render`), `handler_fid`. `source_*` points at the method.

- [ ] **Step 1: Write the failing tests:** `test_controller_and_method_paths`, `test_array_paths_and_object_controller`, `test_global_prefix_and_exclude`, `test_uri_versioning_and_neutral`, `test_router_module_prefixes`, `test_reachability_through_imports_forward_ref_and_for_root`, `test_unreachable_controller_is_unmounted`, `test_two_apps_in_a_monorepo`, `test_inherited_routes`, `test_graphql_and_gateway_routes`, `test_dto_properties_and_validators`, `test_render_is_not_api_surface`, `test_decorator_named_like_nest_from_another_package_is_ignored`, `test_apply_decorators_is_expanded`.
- [ ] **Step 2: Run to verify they fail.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run to verify they pass.**
- [ ] **Step 5: Commit** -- `"NestJS routes: controllers, modules, versioning, GraphQL and gateways"`

---

### Task 10: NestJS auth

**Files:**
- Create: `checks/jsengine/auth_nestjs.py`
- Test: `tests/test_js_auth_nestjs.py`

**Interfaces:**
- `auth_nestjs.resolve(model, route, ctx: NestContext) -> AuthState`, `auth_nestjs.never(model, ctx) -> list`.

Guards that apply to a route (all of them must pass, so one protective guard is enough): `@UseGuards` on the method and the class (including inherited classes); `APP_GUARD` providers (`npm:@nestjs/core#APP_GUARD`) in a **reachable** module of the app (`useClass`, `useExisting`; `useFactory` and `useValue` are `unknown`); and unconditional `app.useGlobalGuards(...)` calls, for `http` and `graphql` routes only (a conditional one is `unknown`). A route reached by several apps takes the weakest result.

Classifying a guard for **this** route:
- `AuthGuard('jwt')` (`npm:@nestjs/passport#AuthGuard`) is protective, except when a strategy is `'anonymous'` or unreadable: `unknown`. A bare `AuthGuard()` is `unknown`.
- `npm:@nestjs/throttler#ThrottlerGuard` is not auth. Any other package guard is `unknown`.
- A first-party class that extends `AuthGuard(...)` inherits its result. An own `handleRequest` must contain a `throw`, otherwise `unknown` (optional auth). An own `canActivate` must return `super.canActivate(...)` on every path apart from metadata skips (below), otherwise `unknown`.
- Any other first-party class: analyse `canActivate`. It is protective when every reachable `return true` (or other return) outside metadata skips comes after a denying check at body level -- an `if` that always leaves by `throw new UnauthorizedException(...)`, `ForbiddenException(...)` or `return false` -- or when the body is a `try` that ends in `return true` and whose `catch` throws or returns false, with at least one awaited or verifying call before the `return true`. A class or file name matching `AUTH_NAME_HINT` is also required, otherwise `unknown`. If every return is the literal `true` and nothing throws, it is `never_denies` (reported by `never` as JS-AUTHZ-002). Anything else, including `return this.service.check(req)`, is `unknown`.
- *Metadata skip:* `const v = this.reflector.get | getAllAndOverride | getAllAndMerge(KEY, ...)` followed by `if (<test on v>) return true`. `KEY` is a resolved string constant or a `Reflector.createDecorator()` value. Supported tests: `v`, `v === true`, `!v`, `!v || v.length === 0`, `!v || !v.length`. The route's value is read from its decorators (method first, then class): `SetMetadata(KEY, value)`, a first-party decorator returning it, or a `createDecorator` call. A truthy value and an absent value are both decided. A non-literal value, an unresolved decorator (symbol `""`) on the method or class, or an unsupported test makes that guard `unknown` for the route. If the skip applies, the guard does not protect the route. `getAllAndMerge` with an absent value is an empty array, which is truthy: `!v` is false there.

Results:
- A protective guard -> `protected`, unless the controller is `unmounted` or `router_unresolved`, where only `@UseGuards` guards count. `prefix_unverified` does not affect guards.
- Otherwise `unknown` if any guard is `unknown`, the app has `unresolved` imports, or a flag is set.
- A module with a `configure(consumer)` method that calls `consumer.apply(...)` makes a route that would be `unprotected` `unknown`, unless every applied middleware classifies as `not_auth`.
- Otherwise `unprotected`. When the only reason is a skip on a metadata value that is literally `true` and the guard would have protected the route, set `explicit_access = "PermitAll"` (a deliberately public route gets no finding). A skip because roles are **absent** never sets it.

- [ ] **Step 1: Write the failing tests:**
  - `test_use_guards_on_method_class_and_base`, `test_app_guard_in_reachable_module_only` (an `APP_GUARD` in a module no app imports protects nothing), `test_use_global_guards_unconditional_and_conditional`, `test_global_guards_do_not_cover_gateways_but_app_guard_does`.
  - `test_public_decorator_marks_permit_all` (both `SetMetadata('isPublic', true)` behind `Public()` and `Reflector.createDecorator`), `test_set_metadata_false_is_not_public`, Review Focus 2 as `test_roles_guard_without_roles_does_not_protect` (route without `@Roles`: `unprotected`, no `explicit_access`; with `@Roles('admin')` and a guard that throws: `protected`), `test_unresolved_decorator_makes_skip_unknown`, `test_get_all_and_merge_absent_is_truthy`.
  - `test_optional_jwt_guard_is_unknown` (`handleRequest(err, user) { return user }`), `test_can_activate_override_without_super_is_unknown`, `test_anonymous_strategy_is_unknown`, `test_custom_guard_verify_in_try_protects`, `test_guard_that_returns_service_result_is_unknown`, `test_always_true_guard_is_reported_as_never_denies`, `test_throttler_guard_is_not_auth`, `test_use_factory_is_unknown`.
  - `test_consumer_middleware_makes_unprotected_unknown`, `test_route_in_two_apps_takes_weakest`, `test_unmounted_controller_is_at_best_unknown_from_globals`.
- [ ] **Step 2: Run to verify they fail.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run to verify they pass.**
- [ ] **Step 5: Commit** -- `"NestJS auth: guards, global guards, metadata skips"`

---

### Task 11: Node fallback and inventory routes

**Files:**
- Create: `checks/jsengine/routes_node.py`, `checks/jsengine/inventory.py`, `checks/jsengine/rules_node.py`
- Modify: `checks/jsengine/routes_express.py`, `checks/jsengine/routes_fastify.py`, `checks/jsengine/routes_nestjs.py`, `core/owasp_web.py`
- Test: `tests/test_js_routes_node.py`, `tests/test_js_inventory.py`

**Interfaces:**
- `routes_node.discover(model) -> tuple[list[Route], routes_node.NodeContext]`; `routes_node.resolve(model, route, ctx) -> AuthState` (always `unknown`); `routes_node.never(model, ctx) -> list` (empty); `routes_node.unrecognised(model) -> list[tuple[Package | None, str]]` (package, why).
- `rules_node.check(model) -> list[Finding]`.
- `inventory.kind(key: str) -> str | None` ("swagger" or "graphql") and the tables behind it.

Rules:
- A package is *unrecognised* when it has none of the six frameworks in its dependencies and one of: a server framework the engine does not model (`@hapi/hapi`, `restify`, `polka`, `@sveltejs/kit`, `@remix-run/node`, `@remix-run/server-runtime`, `@react-router/node`, `nuxt`, `h3`, `elysia`, `@adonisjs/core`, `@feathersjs/feathers`, `sails`, `@loopback/core`, `micro`, `@trpc/server`); or a first-party call of `createServer` from `http`, `https`, `http2` or their `node:` forms. A call in a file outside every package counts for `None`. `createServer(app)` whose argument is an app of one of the six frameworks does not count. Test files are ignored.
- Every first-party `createServer(handler)` that counts gives one route `*` (all methods) with the resolved handler. For each literal compared with `req.url` or a pathname read from it (`===`, `==`, `switch`, `startsWith`), one more route has that path. All have `meta["framework"] = "node"` and `meta["router_unresolved"] = True`.
- `JS-NODE-001` (info, REVIEW, one per unrecognised package, on its `package.json`, or the first `createServer` file): title `"Server framework not recognised: routes were not fully extracted"`; the description names the reason. OWASP: `_add(["JS-NODE-001"], "A01", "A01", "API9", "always")`.
- Inventory. Express, Hono and Koa `use` or verb events with an argument whose origin is in the tables also give a route with `meta["inventory"] = kind`: the event's path (`/` when absent, with its mount prefix), methods `GET` (swagger) or `GET POST` (graphql), and the middleware before that argument as its own. Auth comes from the normal resolver. Tables: `swagger-ui-express#default.setup`, `#setup`, `@hono/swagger-ui#swaggerUI`, `koa2-swagger-ui#koaSwagger`; `@apollo/server/express4#expressMiddleware`, `@as-integrations/express5#expressMiddleware`, `@as-integrations/koa#koaMiddleware`, `graphql-http/lib/use/express#createHandler`, `express-graphql#graphqlHTTP`, `graphql-yoga#createYoga`, `@hono/graphql-server#graphqlServer`.
- Fastify: registering `@fastify/swagger-ui` (`routePrefix`, default `/documentation`) and `mercurius` (`path`, default `/graphql`) adds an inventory route in that context. A parent's hooks apply as for any child context.
- NestJS: `SwaggerModule.setup(path, app, ...)` adds a route that **no guard covers** (it is mounted on the HTTP adapter): `unprotected`, or `unknown` when that app's bootstrap calls `app.use(...)` with anything not classified as `not_auth`. `GraphQLModule.forRoot(...)` adds `/graphql` (or a literal `path`) with state `unknown`: guards run per resolver.
- A non-literal path is `<dynamic>` with `path_dynamic`.

- [ ] **Step 1: Write the failing tests:** `test_http_server_route_and_url_literals`, `test_create_server_with_express_app_is_not_unrecognised`, `test_unmodelled_framework_gives_js_node_001_once_per_package`, `test_recognised_package_has_no_js_node_001`, `test_js_node_001_tags` (A01:2025, A01:2021 and API9:2023 even without an API surface); inventory: Express swagger behind and in front of `app.use(requireAuth)` (`protected` / `unprotected`), an Apollo `expressMiddleware` mount, Fastify swagger-ui default and custom prefix, Nest swagger `unprotected` despite an `APP_GUARD`, Nest GraphQL endpoint `unknown`.
- [ ] **Step 2: Run to verify they fail.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run to verify they pass.** Also the Express, Hono, Koa, Fastify and Nest route tests, and `tests/test_owasp_web.py`.
- [ ] **Step 5: Commit** -- `"Node server fallback (JS-NODE-001) and inventory routes"`

---

### Task 12: Analyzers, detector, retirement, docs

**Files:**
- Modify: `languages/javascript/analyzers.py`, `languages/javascript/__init__.py`, `languages/javascript/detector.py`, `enumerator.py`, `languages/javascript/README.md`, `README.md`, `tests/test_owasp_all_rules.py`
- Delete: `languages/javascript/nextjs_analyzer.py`, `tests/test_nextjs_analyzer.py`
- Test: `tests/test_js_analyzers.py`, `tests/test_javascript_detector.py`, `tests/test_js_prepare.py`

**Interfaces:**
- In `analyzers.py`, one table drives everything: `_FRAMEWORKS: dict[str, tuple[Callable, Callable, Callable]]` = name -> `(discover, resolve, never)`, in this order: `express`, `hono`, `nextjs`, `fastify`, `koa`, `nestjs`, `node`. Seven registered analyzers, all `_JsAnalyzer` subclasses.
- The first analyzer that runs in a scan still owns the project-wide findings, which now include `rules_node.check`. `detect_dangerous_sinks` therefore runs once per scan, including for Next.js. JS-AUTHZ-002 is deduplicated by file and line across all frameworks. Each framework's discover, resolve and never calls are crash-guarded separately: a crash in `resolve` or `never` keeps that framework's **routes** and adds a note. When `resolve` crashes for a route, that route gets a REVIEW JS-AUTHZ-001, so a crash never makes it look safe.
- `detector.detect_frameworks` returns the six frameworks as today, `node` when `routes_node`-style signals exist (from manifests, plus a text search for `createServer(` so that detection needs no IR), and extends the source-scan fallback to `fastify`, `koa` and `@nestjs/core`. A text-only `node` signal that the IR does not confirm yields a result with no routes and no JS-NODE-001.
- `enumerator._run_frameworks` prepares the model whenever `javascript` runs any framework: a Next.js-only target now needs Node or `--allow-degraded`, as the design says.
- `nextjs` joins neither `API_FRAMEWORKS` nor any name-based rule; `api_surface` comes from each route.

- [ ] **Step 1: Write the failing tests:** `test_every_framework_is_registered`; `test_one_route_of_each_framework_end_to_end` (a seven-package monorepo: each analyzer returns exactly its own route; every finding has OWASP tags; JS-CFG-001 and each sink finding appear once); `test_resolver_crash_keeps_routes_and_is_review`; `test_never_crash_keeps_findings`; `test_nextjs_only_target_exits_2_without_node` and its `--allow-degraded` twin, where every finding is REVIEW; detector tests for `node`, for the new fallbacks and for `createServer(app)` in an Express package (no `node`); Next.js, Fastify, Koa and NestJS rows in `CASES` of `tests/test_owasp_all_rules.py`, each with a `:id` route and `api=True`.
- [ ] **Step 2: Run to verify they fail.**
- [ ] **Step 3: Implement**, delete the retired files, and update both READMEs: frameworks, how auth is resolved for each one, what is always `unknown`, the Node requirement for Next.js, JS-NODE-001, inventory routes, and that registrations in test files are not listed. Regenerate the coverage table from `tests/owasp_inventory.coverage_rows`. Grep for other references to `nextjs_analyzer`.
- [ ] **Step 4: Run** every `tests/test_js_*.py`, `tests/test_javascript_*.py`, `tests/test_owasp_*.py` and `tests/test_entry_points.py`. The controller then runs the full suite.
- [ ] **Step 5: Commit** -- `"Run every JS framework on the engine; retire the Next.js tree-sitter analyzer"`

---

### Task 13: Linux check and smoke run

**Files:** none, except fixes in this branch's code (failing test first).

- [ ] **Step 1: Linux with Node** (`node:22-bookworm`) and **without Node** (`python:3.12-slim`). Copy the tree out of a read-only mount, then run `python -m pytest -q tests/test_js_*.py tests/test_javascript_*.py tests/test_owasp_*.py`. Expected: all pass; without Node only the `requires_node` and helper-mode tests skip. If Docker is unavailable, say so; do not claim Linux verification.
- [ ] **Step 2: Smoke run.** Clone one public app per framework (Next.js, Fastify, Koa, NestJS) and re-scan the Plan 1 Express app, all in the session scratchpad and never named in the repo. For each, record the scan time and the number of protected, unprotected and unknown routes. **Read every route reported `protected`** (a sample of 25 when there are more) and check by hand that a denying check really runs first. Check 10 other routes for correct paths. Any false `protected` must be reported with its code shape.
- [ ] **Step 3: Deliberate attack on the invariant.** For each framework, write five small fixtures that look protected but are not, different from the tests in this plan, and report every one that comes out `protected`.
- [ ] **Step 4: Report** counts, timings, any false `protected` with its code shape, and the largest causes of `unknown`.
