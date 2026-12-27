# JavaScript/TypeScript: express, hono (engine), nextjs (tree-sitter)

## Engine

Express and Hono run on a TypeScript-compiler engine. A Node helper
(`tools/ts-ir`, `typescript` pinned to 5.6.3) lowers every JS/TS file into an
intermediate representation (IR v1, schema in `tools/ts-ir/SCHEMA.md`); the Python
engine in `checks/jsengine/` resolves imports and bindings, router mounts, middleware
order and authentication on that IR. The project model (`checks/jsengine/project.py`)
reads the root and workspace `package.json` files and `tsconfig*.json`, skips
generated/minified/oversized files (each skip is counted in a scan note) and is built
once per scan; both analyzers share it.

### Helper setup

Node 18+ must be on PATH. The helper dependencies are installed on first use
(`npm ci --omit=dev` in `tools/ts-ir`; needs npm). If Node or the install is missing the
scan exits with code 2 and prints the steps.

### Degraded mode (`--allow-degraded`)

With `--allow-degraded` the scan continues without the helper: every file is lowered by
the tree-sitter frontend (no type information), `ScanResult.degraded` is set, a
`DEGRADED:` line is printed and **every finding is `confidence="REVIEW"`**. A single
file the helper cannot parse or check (syntax error, over budget) is lowered by
tree-sitter on its own, its findings are REVIEW and a scan note names it; other files
keep their full IR.

## Detection

`detector.detect_frameworks` reads the root and every workspace `package.json`:
`express`; `hono` or any `@hono/*`; `next` or a `next.config.*`; `fastify`;
`koa`/`@koa/router`/`koa-router`; `@nestjs/core`. Without any manifest signal it falls
back to scanning sources for `express`/`hono` imports. Fastify, Koa and NestJS are
detected but have no analyzer yet.

## Express and Hono: routes and auth model

- **Routes**: apps and routers are found by tracing where a value comes from
  (`express()`, `express.Router()`, `new Hono()`, factory functions that return a
  router, routers passed as arguments), not by variable name. Mount prefixes from
  `app.use('/p', router)` / `app.route('/p', sub)` compose across files and across
  workspace packages. A router made in a class is one router only when there is one `new`
  of the class (subclasses included), at module level; one made by a function, only when the
  function cannot run more than once: one direct call, no other use of it than imports and exports,
  and no call from a class field or (when it returns something) a constructor. A plain function
  that registers everything on its router itself and only returns it, or mounts it on another such
  router, may be called any number of times: each mount is listed with its own prefix. Otherwise the
  routes are listed once, without the mount prefix, as `unknown`, and a scan note says how many. A
  base controller with several subclasses that registers routes on its own router is such a case.
- **Middleware or path**: where `use` has two or more arguments, the first is middleware only when
  it is shown to be: a function, a router, or what a package gives (a call or a member of it).
  Anything else is a path with an unknown value, so what follows it covers no route for certain:
  what Node's own modules give, what `config`, `nconf`, `dotenv`, `convict`, `env-var`, `envalid`,
  `env-schema`, `url-join`, `urljoin`, `join-path` or `path-join` give, a package member named like
  a string method or a settings read (`concat`, `replace`, `join`, `get`, `has`, ...),
  `process.env`, `new RegExp`, and an expression whose values are not all middleware. The first
  argument of Hono's `route` is always a path.
- **One of several routers**: a `use` whose receiver may be more than one router
  (`(x ? a : b).use(mw)`, a reassigned variable) is certain for none of them: their routes are
  `unknown` unless each also gets a guard for certain.
- **Class members** prove authentication only for a plain class used in ways that can be
  followed: `new C()`, member reads and calls, `extends C`, export and import; no accessor,
  static block, decorator, computed member or `new.target`; `this` only as `this.name`; a method that reads
  `this` only called on its own object or bound to it. Anything else is `unknown`, and so is
  `.bind` with a spread argument or on a function whose `.bind` the project assigns.
- **Test files** (`.test.`, `.spec.`, `__tests__`, `__mocks__`) are left out unless the app may
  load them: an import, `package.json` (`main`, `module`, `exports`, `bin`, `imports`, or a name or
  `*` pattern in a script that is not a linter, formatter or test runner; `nyc` and `c8` count as
  the program they run), a workspace entry, an unresolved path alias, a computed `require`,
  `import()` or `.require(...)`, a `._load(...)` call, `import.meta.glob`, `require-dir`,
  `require-all`, `require-directory` or `require-glob`, or `require` used as anything but a direct
  call (comparing `require.main` or reading its `filename` is fine).
- **Routers that are not followed:** routes are not listed on a router
  kept by a class constructor (`this.router = express.Router()`), taken from an array
  (`const [a, b] = [express.Router(), express.Router()]`), stored under a computed name
  (`routers[name] = express.Router()`) or used in the same chain that creates it
  (`express.Router().use(mw).get(...)`). A scan note counts the routers on which no route and no
  mount was found, with one place to look; it also counts routers that are not used.
- **Auth resolution** is three-state per route: `protected`, `unprotected` or
  `unknown`. Middleware is classified from a table of well-known auth packages, a table
  of known non-auth packages, and the middleware's own body (does any path deny the
  request). Registration order matters: auth registered after a route does not cover it,
  and auth registered in another file where call order cannot be proven makes the route
  `unknown`. In-house auth packages that are in neither table are `unknown` too.
  Unknown is never reported as protected and never as a confident finding. A middleware
  variable that is reassigned by an expression the engine cannot follow (`mw ||= x`,
  `cond && (mw = y)`, destructuring assignment) is `unknown` as well.
- **Caveat: `passport.authenticate`** -- routes behind `passport.authenticate(...)`,
  including OAuth callback routes, count as protected only for a registered strategy whose
  library checks the credential before the handler runs; others are `unknown`. A registration
  without a name takes the package's default name only when the strategy is written as
  `passport.use(new X(...))`, or held in a const used nowhere else, with readable options that
  set no `name`. Every strategy name is `unknown` when that is not so, when the passport object is
  used for anything but a direct call of `use`, `authenticate`, `authorize`, `initialize`,
  `session`, `serializeUser`, `deserializeUser` or `transformAuthInfo`, when it is handed to
  first-party code (`require('./config/passport')(passport)` included), or when an analysed file
  loads source by a relative path that the engine did not read (or a computed path while source
  was left out). Registrations in test-named files count like any other.
- **Caveat: `.unless`** -- only express-jwt's `.unless({ path })` with literal strings is read, called
  on the `expressjwt(...)` call itself or on a const used only for `.unless` and as route
  middleware. A route with a parameter or wildcard is `unknown` when a listed string starts with the
  literal text before it, because express-unless reads a backslash as a slash and Express does not.
- **Caveat: conditional denies** -- a deny inside an auth-named middleware counts as
  protective even when it sits in a conditional branch (a heuristic). Verify middleware
  that denies only for some methods or paths.
- **Project-wide findings** (JS-AUTHZ-002, JS-CFG-001, dangerous sinks) are reported
  once, by the first of express/hono that runs in the scan (also under a forced
  `--framework`). Route findings
  (JS-AUTHZ-001, IDOR-001) go to the analyzer owning the route.

## What a route's proof may rest on

Two assumptions are off by default, in `checks/jsengine/assumptions.py`. A result that depends on
one is `unknown` and says why. There is no command-line option for them yet.

- **`TRUST_SERVER_STATE`**: trust login state the server is expected to set (`req.user`,
  `req.session.userId`, `c.get('user')`, `ensureLoggedIn()` and the like).
- **`ASSUME_ENV_SECRETS`**: assume a verifier key read from `process.env.X` is set. This includes
  express-jwt's `secret`: it throws at startup when unset, but an app can swallow that error or
  write the variable itself.

With `TRUST_SERVER_STATE` on, the engine checks the writes to that state that it can read. It does
not see every one, so a route may be reported `protected` when:

- a write reaches the state through an alias, a helper call, a computed key or a default parameter
  that the write scan does not follow;
- a package (installed middleware, or a function given the request) writes it;
- a login route accepts whatever it is given in a way the scan cannot tell from a checked login.

Files left out of the model (generated, third-party, minified or oversized first-party files) and
test-named files that write such a name make every state check `unknown`.

A password comparison is never proof, and `passport.authenticate` is proof only for strategies
whose library checks the credential itself (not `local`, `basic` or `bearer`).

### Known gaps with both switches off

A route may still be reported `protected` when it is not in these cases:

- the first of several `use` arguments is a path that a package builds or keeps, by a name not
  listed under "Middleware or path" (`app.use(require('my-settings').prefix, auth)`,
  `app.use(paths.build('admin'), auth)`): it is read as middleware, and what follows it as covering
  every path;
- a function assigns its own parameter and then uses it as the router or the path
  (`function f(r) { r = other; r.use(auth) }`): the engine reads what the function was called with;
- an async setup function awaits something before it adds the guard, and the route is registered
  outside that function, so the route is live first;
- a source file the engine left out replaces a passport strategy, and is loaded through a tsconfig
  path alias, a package `#import`, `createRequire`, `module.require` or a renamed `require`;
- a test-named file the engine left out replaces a login check, and is loaded through a renamed
  `module.require` or `import.meta` (`const q = module.require.bind(module)`);
- a strategy is registered by a `passport.use(...)` call made in a class field or chained onto
  another one, or the `authenticate` method of a strategy class is replaced;
- the project replaces a library function a check relies on, such as `jwt.verify = ...`;
- a member of an exported object or class instance is changed through `module.require`, or a member
  of an object literal is changed by a library helper such as `_.set`;
- a getter of an object literal looks like a login check;
- a file re-exports a check and also writes `exports.<name>`;
- a member is changed through an `export import` alias;
- code run from a string (`eval`, `new Function`) changes something a proof rests on.

## Rules emitted

- **JS-AUTHZ-001** (A01): a route with no authentication before its handler
  (`medium`), or one whose authentication could not be resolved (`REVIEW`, with the
  reasons listed).
- **JS-AUTHZ-002** (A01): auth-looking middleware on which no path denies a request
  (no 401/403, no thrown auth error, no redirect to login, no `next(error)`).
- **JS-CFG-001** (Web 2025 A02): CORS configured for any origin (`cors()` with no options,
  `origin: true`, `'*'`, a match-all regex, an origin callback that reflects the request),
  `high` when credentials are enabled; options that cannot be resolved are `REVIEW`.
- **IDOR-001**: id-like path or body parameter, as for the other languages.
- **CMD-001/PATH-001/SSRF-001/REDIRECT-001**: see "Dangerous sinks".

A crash in one rule module does not stop the scan: it becomes a scan note
(`<module> failed (<Type>: <msg>); its findings are missing`).

## Dangerous sinks (CMD-001/PATH-001/SSRF-001/REDIRECT-001)

One shared module, `languages/javascript/dangerous_sinks.py`, called once per scan
by the project-wide owner analyzer (Express/Hono) and by the Next.js analyzer -- these scans look at raw
Node/browser-fetch APIs that show up identically no matter which framework
registered the route that (maybe) calls them, so duplicating the scan
per-analyzer (like the small CORS check does) wasn't worth it here; this is
substantial enough to share. Same philosophy as every other dangerous-sink
check in this tool (`checks/injection.py`): presence-only, flags a call
with a non-literal argument, never a real taint trace.

- **CMD-001**: `exec()`/`execSync()` (shell-interpreted, so a non-literal
  command argument is the whole risk) are flagged directly. `spawn()`/
  `execFile()` are safe by default (array args, no shell) and only flagged
  when their options object sets `shell: true`.
- **PATH-001**: `fs.readFile/readFileSync/writeFile/writeFileSync/unlink/
  unlinkSync/createReadStream/createWriteStream` called with a non-literal
  first argument -- the string-to-path construction moment, same idea as
  Java's `new File(...)`. A `path.join(base, userInput)` argument is
  itself a non-literal `call_expression`, so it's caught with no extra
  tracing across statements needed.
- **SSRF-001**: bare `fetch(url)`, plus `<obj>.get/post/put/patch/delete/
  request(url)` restricted to `<obj>` being literally named `axios`/
  `http`/`https` -- deliberately narrow, since `get`/`post`/etc are far too
  generic a method name to flag on any object (Express's/Hono's own
  `app.get(path, handler)` route registrations would otherwise match; a
  regression test for exactly this exists).
- **REDIRECT-001**: any `<obj>.redirect(nonLiteralArg)` call, matched by
  method name alone regardless of the object -- catches Express's
  `res.redirect()`, Hono's `c.redirect()`, and Next's
  `NextResponse.redirect()` in one check with no framework branching.
- **Not covered**: `axios(url)`/`axios({ url })` (only `axios.<method>()`
  is checked), WebSocket-based outbound connections, and (as always) SQL
  injection -- no template-literal-built-query check exists for JS at all.

## Next.js

File-based routing -- a route's URL comes from the file's own path in the
tree, not anything textually inside it. Two conventions supported
independently:

- **App Router** (`app/**/route.{js,ts}`): named exports `GET`/`POST`/
  `PUT`/`PATCH`/`DELETE`/`HEAD`/`OPTIONS`, each becomes its own separate
  `Route` (two exports in one file → two routes). Dynamic segments: `[id]`
  → `:id`, `[...slug]`/`[[...slug]]` (catch-all/optional catch-all) →
  `:slug`, `(group)` route groups are stripped entirely (they don't appear
  in the URL).
- **Pages Router** (`pages/api/**/*.{js,ts}`, `.jsx`/`.tsx` not matched):
  one default-export handler; methods are sniffed from `req.method ===
  'GET'`-style comparisons in the body, same technique as Go's net/http
  analyzer. If no explicit branching is found, defaults to all five common
  methods (`GET/POST/PUT/PATCH/DELETE`) rather than under-reporting. An
  `index.js`/`.ts` file's `"index"` stem is dropped from the path.
- **Auth**: no decorators exist in JS, so `auth_decorators` comes from a
  plain substring check (`"name("` in the handler body) against
  `KNOWN_AUTH_INDICATORS = {getServerSession, getToken, auth, currentUser,
  requireAuth, verifySession}`.
- **Global auth**: an exported `middleware` function in
  `middleware.ts`/`.js` (or under `src/`), body-text-checked against
  `redirect`/`Unauthorized`/`401`/known indicators -- Next.js's equivalent
  of Flask's `before_request`/Express's `app.use()`.
- **extra_param_names**: `core/bodyscan.py`, including App Router's
  `searchParams.get(...)`.
- **No CONFIG checks implemented at all** for Next.js (despite the
  in-source TODO naming a CORS-via-`next.config.js`-`headers()` check as a
  candidate -- not built yet).

## What still needs a human

- **Ownership checks** -- IDOR-001 flags that an id-like parameter exists, never whether
  the handler checks ownership.
- **What authentication actually proves** -- the engine sees that a middleware denies
  unauthenticated requests, not whether it checks the right credential, role or tenant.
- **Unknown routes** -- every REVIEW finding is a pointer, not a verdict.
- **No SQL injection check** for JS -- raw SQL built by template-literal interpolation is
  not detected; trace it by hand.
- **Fastify, Koa, NestJS** are detected but not analyzed. **Next.js** has no CORS check
  and no engine-grade auth resolution (substring-based, see above).
- **No framework-version detection** -- an outdated `express`/`next`/`hono` is not flagged.
