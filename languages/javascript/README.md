# JavaScript/TypeScript: express, hono, nextjs, fastify, koa, nestjs, node

## Engine

Every framework runs on one TypeScript-compiler engine. A Node helper
(`tools/ts-ir`, `typescript` pinned to 5.6.3) lowers every JS/TS file into an
intermediate representation (IR v1, schema in `tools/ts-ir/SCHEMA.md`); the Python
engine in `checks/jsengine/` resolves imports and bindings, router mounts, middleware
order and authentication on that IR. The project model (`checks/jsengine/project.py`)
reads the root and workspace `package.json` files and `tsconfig*.json`, skips
generated/minified/oversized files (each skip is counted in a scan note) and is built
once per scan; all analyzers share it.

### Helper setup

Node 18+ must be on PATH, for Next.js as for every other framework. The helper dependencies are installed on first use
(`npm ci --omit=dev` in `tools/ts-ir`; needs npm). If Node or the install is missing the
scan exits with code 2 and prints the steps.

If the helper runs out of memory on a very large project, the scan also exits with code 2 and writes no
report. Give it more with `NODE_OPTIONS=--max-old-space-size=8192`, scan a part, or use `--allow-degraded`.

### Degraded mode (`--allow-degraded`)

With `--allow-degraded` the scan continues without the helper: every file is lowered by
the tree-sitter frontend (no type information), `ScanResult.degraded` is set, a
`DEGRADED:` line is printed and **every finding is `confidence="REVIEW"`**. A single
file the helper cannot parse or check (syntax error, over budget) is lowered by
tree-sitter on its own, its findings are REVIEW and a scan note names it; other files
keep their full IR.

## Routes that may be missing from the list

Where the scan sees that routes may exist but cannot list them, the report has an **analysis gap** with file and
line, and counts the gaps at the top: a router or Fastify instance on which no route was found, a plugin that cannot
be read, a NestJS route added outside a controller, and a method picked at run time (`app[method](path, handler)`). Test files come last; one the app
cannot load is only in the notes.

## Routes from test code

A route that only test code makes is marked "from test code", counted apart and listed after the app's own: one written in a
test file, or an app's route on a test's own instance when the real app has it too. In doubt a route is the app's own. Test files
named as such (`.test.`, `.spec.`, `__tests__`, `__mocks__`) are left out when nothing can load them.

## A file that several tsconfigs include

When they give an alias to different files, the import stands for each of them: a login check counts only when all of them are
checks. Not seen: a file that one tsconfig includes and another only reaches through an import. The alias of the first one counts.

## Detection

`detector.detect_frameworks` reads every `package.json`:
`express`; `hono` or any `@hono/*`; `next` or a `next.config.*`; `fastify`;
`koa`/`@koa/router`/`koa-router`; `@nestjs/core`. Without any manifest signal it falls
back to scanning sources for imports of these packages. `node` is a server the engine does not
model: a dependency on such a package (`@hapi/hapi`, `restify`, `polka`, ...), or a
`createServer(..)` in a source file that is not given a framework app made in the same file. The
text search can find a server that the engine then does not confirm; that gives a result with no
routes and no JS-NODE-001.

A framework whose routes the engine finds runs too, also when no manifest names it (a NestJS app with
its own `express()`). With a forced `--framework` only that one reports; a scan note counts the routes
of the others.

A registration on an object that was not traced to an app (a registrar `module.exports = (app) => ...`,
or any `client.get('/users', callback)`) does not run a framework that no manifest or import names.
It is listed once, or else a scan note gives its file and line. When nothing names a framework and
nothing is traced, each such line is listed once. This does not start a scan of a project in which
no framework is detected at all.

## What every framework shares

- **Three states per route:** `protected`, `unprotected` or `unknown`. `protected` needs proof that
  a denying check runs before the handler on every way of reaching it. `unknown` is a REVIEW
  finding with the reasons. A route is never dropped because something did not resolve.
- **One route, one analyzer:** NestJS on Express or Fastify, a custom Next.js server,
  `createServer(app)`, `OpenAPIHono` and documentation pages are each listed once.
- **Documentation and GraphQL endpoints** (`swagger-ui-express`, `@hono/swagger-ui`,
  `koa2-swagger-ui`, the Nest and Fastify Swagger setups, Apollo and other GraphQL servers) are
  listed as routes of their own and judged like any route.
- **Test files:** route registrations in test files that the app does not load are not listed; a
  scan note counts them.
- **A crash never looks safe:** a discovery that crashes leaves a note that the framework's routes
  were not checked; a route whose authentication check crashes is REVIEW. Either one also gives
  a `SCAN-FAIL-001` finding and exit code 3; the rest of the scan is kept.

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
- **Routers in classes:** `this.router = express.Router()` in a constructor, and the routes, mounts
  and guards added through it, are read.
- **Routers that are not followed:** routes are not listed on a router taken from an array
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
- **Express error handlers**: a check is `unknown` when a 4-parameter function stands between it and
  the route and may let a refused request go on: it calls `next` with anything but its own error or a
  `new` error (`next()`, `next('route')`), hands `next` on, names a handler of the app, or uses the
  request or the response in a way the scanner cannot prove harmless. Reading them, calling what
  Express defines on them, giving them to `console` (the request also to a logger of a package) and
  giving them to functions of the project that pass the same test is harmless; an alias, an object or
  a list, `new`, `apply`, `req.next`, a package or a call that cannot be read is not. A function that
  is given the response must also end it (`res.json(..)`, `res.render(..)`, `res.end()`). A handler of
  the app is what is registered for a path and what a route's handler gives the response to, unless it
  does that only in a `catch`. This also holds when the check in fact answers by itself and raises no
  error. While a route's handler comes from a list or a table that cannot be read, every function of
  the project kept in a list or a table object counts as a handler.
- **Where such a handler is added**: every function of the project that Express would run as an error
  handler and that may go on has to be added in sight: each mention of it is an argument of `use`, a
  mount or a route on a router that is surely that one, a direct call, or an import or export. Otherwise
  every guarded route is `unknown`, and the reason names the handler's line. A function of 4 parameters
  is not taken as an error handler when it is given to `router.param`, an array method or a package that is not
  Express, or when it can never go on. A package does count as a way to the app when it is a helper that hands
  things on (lodash, async, a container such as typedi), was given the app, or is given a function that adds to it. A function of fewer parameters that a package turns into what
  `use` is given counts as a handler unless it reads a request. Code of the project that is not read
  and may reach the app counts in the same way.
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
- **Conditional denies:** a deny proves authentication only when it is unconditional on its path,
  or its condition is a negative login test. A request may be passed on before it only under a
  positive login test. Middleware that denies only for some requests (some methods or paths, an
  optional token, an environment switch) is `unknown`.
- **Project-wide findings** (JS-AUTHZ-002, JS-CFG-001, the injection and
  address rules, the output and log rules, JS-NODE-001) are reported
  once, by the first JavaScript analyzer that runs in the scan (also under a forced
  `--framework`). Route findings
  (JS-AUTHZ-001, IDOR-001) go to the analyzer owning the route.

## Next.js: routes and auth model

- **Read:** App Router `route.*` files, `pages/api`, pages of both routers, server actions
  (`'use server'`), `middleware.*` / `proxy.ts` with its `matcher`, and what `next.config.*` says
  about `basePath`, `pageExtensions`, i18n and rewrites. A route's URL comes from the file path;
  `(group)` folders are left out and `[id]` is `:id`.
- **Protected when:** the handler itself, or a wrapper that is read (Auth0, the Sentry and
  next-axiom wrappers around a guarded handler), denies before any work; or the middleware that
  Next.js really runs for every URL of the route is known to deny. Session getters count only in
  the call forms the engine knows. A static page that shows everybody the same is declared public.
- **Always REVIEW:** a `matcher` that cannot be read or does not surely cover the route (a matcher
  that skips paths with a dot does not cover `/api/users/:id`), a wrapper from an unread library,
  and server actions that are not guarded in their own body (middleware never covers them). Layouts,
  client components and the check of the page around an action never count.
- **Middleware bypasses:** a route that only middleware covers is `protected` only on a fixed
  version, read from the lock file: 14.2.25, 15.5.18 or 16.2.11 and later in their majors. Releases
  from 17.0.0 have no known bypass as of 2026-12-28. 12.x and 13.x never count as fixed, and a version
  that cannot be read, or a config plugin that may turn on i18n on 14.x, is REVIEW. A scan note
  counts these routes. Newer advisories may exist.
- **Not listed** (with a scan note): files that were not read, `metadata` files (sitemap, robots,
  icons), slot defaults, what `pageExtensions` names that is not source, and rewrites. A handler that
  passes `res.end` a named function, or redeclares `res`, may get a shorter list of methods.

## Fastify: routes and auth model

- **Read:** `fastify`, `fastify-plugin` and `@fastify/autoload`, plugin contexts as Fastify
  encapsulates them, hooks and decorators, `fastify start` scripts.
- **Protected when:** every way through an `onRequest`, `preParsing`, `preValidation` or
  `preHandler` hook of the route, of its context, or of an outer context (added before the inner
  one was registered) either refuses or is proven. A hook refuses by throwing, `done(err)`, or a
  reply that is returned or awaited. `request.jwtVerify()` proves when `@fastify/jwt` is registered
  around the route with an accepted secret. `@fastify/auth`, `@fastify/bearer-auth` and
  `@fastify/basic-auth` are read from their registrations.
- **Always REVIEW:** `reply.code(401)` alone, a hook added inside a condition, and routes in a
  context that got an unknown plugin or handed the instance to code that cannot be read.
- **Scan note:** an exported plugin that nothing registers is read as the start of the app, which is
  not proven; when it registers another plugin, a note counts its routes with one place to look.
- **Not listed** (with a note): routes of plugins that cannot be read, methods picked by a computed
  key, static files of `@fastify/static`. Lists of route objects and `{ plugin, prefix }` lists are
  only noted.

## Koa: routes and auth model

- **Read:** `koa`, `@koa/router`, `koa-router`, `koa-mount`, `koa-compose`, router options
  (`sensitive`, `exclusive`, `host`) and the copy of a router's layers that `parent.use(child.routes())`
  makes.
- **Protected when:** middleware that runs before the route on every mount denies (`koa-jwt`,
  `koa-basic-auth`, passport, or a function whose body is proven). `allowedMethods()` is not
  authentication.
- **Always REVIEW:** a route added to a router after it was copied into its parent, a prefix set
  after that copy, more than one `prefix()`, and custom token extractors.
- **Not listed** (with a note): routes of `koa-route` and `router.redirect()`.

## NestJS: routes and auth model

- **Read:** controllers, resolvers and gateways reached through modules from `NestFactory.create`,
  global prefix and versioning, `@UseGuards`, `APP_GUARD`, `useGlobalGuards`, `app.use` and
  `consumer.apply` middleware, passport strategies and `@nestjs/jwt`.
- **Protected when:** a guard of the method, its class, `APP_GUARD` or `useGlobalGuards` (before
  `listen`) is proven to refuse: an `AuthGuard(..)` with a trusted strategy, or a first-party
  `canActivate` that is read. `app.use` middleware counts like Express middleware, for HTTP only.
  A route that a guard skips because of its metadata (`@Public()`) is judged without that guard and
  counts as declared public when nothing else covers it. A name alone proves nothing.
- **Always REVIEW:** guards from other packages, `consumer.apply` middleware that may
  authenticate, a global guard that may not run before the app listens or may not cover resolvers
  or gateways, and a decorator above `@UseGuards` that may replace the method.
- **Not listed** (with a note): routes from `@Crud`, lazy modules, controllers assigned after the
  object literal, message and event pattern handlers, classes with route decorators that no module
  uses.

## Plain Node servers

- **Read:** `createServer(handler)` of `http`, `https` and `http2`, listed as `*` plus each path the
  handler compares the URL with. Always `unknown`: what such a handler checks is not read.
- **JS-NODE-001** (info, REVIEW): a package that is of no framework the scanner reads and makes a
  server, or depends on an unmodelled server framework. Its routes were not fully extracted.
- **Not listed:** `new http.Server(handler)` and `Bun.serve`, with no note.

## What a route's proof may rest on

Two assumptions are off by default, in `checks/jsengine/assumptions.py`. A result that depends on
one is `unknown` and says why. There is no command-line option for them yet.

- **`TRUST_SERVER_STATE`** (off): trust login state the server is expected to set (`req.user`,
  `req.session.userId`, `c.get('user')`, `ensureLoggedIn()` and the like).
- **`ASSUME_ENV_SECRETS`** (off): assume a verifier key read from `process.env.X` is set. This
  includes express-jwt's `secret`: it throws at startup when unset, but an app can swallow that error
  or write the variable itself. A secret read from `ConfigService` of `@nestjs/config` is the
  environment variable of that name and follows this switch.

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

## Known gaps

Read the first list before trusting a `protected` result. It holds with both switches off.

### Known gaps with both switches off

(a) A route may wrongly be reported `protected` when:

- the first of several `use` arguments is a path that a package builds or keeps, by a name not
  listed under "Middleware or path" (`app.use(require('my-settings').prefix, auth)`,
  `app.use(paths.build('admin'), auth)`): it is read as middleware, and what follows it as covering
  every path;
- a function assigns its own parameter and then uses it as the router or the path
  (`function f(r) { r = other; r.use(auth) }`): the engine reads what the function was called with;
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
- a Fastify hook is added with `||=` (`done ||= app.addHook('onRequest', check)`) or after a `break` out of
  a labelled block, so that it may not be added at all;
- a member is changed through an `export import` alias;
- code run from a string (`eval`, `new Function`) changes something a proof rests on;
- an error handler that goes on is made by a package, or added by a package that is given the app;
- an Express error handler sends the data of a route through a function that routes call only in a
  `catch`, or sends it itself without naming a handler (`res.json(await Secret.find())`);
- a handler is run from the default value of a parameter (`(err, req, res, next, x = list(req, res)) => ..`):
  default values are not read;
- an Express error handler is left `unknown` although it is harmless: a function it gives the response
  to only sets headers or logs, or is also what routes send their answers with (`send(res, 200, data)`),
  or it calls a member of the request that Express does not define (`req.flash(..)`, `req.t(..)`);
- an error handler goes on by a function kept on the request and run indirectly
  (`(req.goOn || noop)()`, `req.hooks.forEach((f) => f())`, `_.defer(req.goOn)`), by a `next` kept outside
  the request (`AsyncLocalStorage`, a `Map`, a variable of the module, an event), or after a labelled
  block that it leaves by `break`;
- an Express error handler is left `unknown` although it is harmless: a function of 4 parameters that
  nothing is seen to call, such as an unused helper, or that is passed on where it cannot be followed;
- an error handler that goes on is given to a package that keeps it, and comes back from it other than by `get`, `resolve`
  and the like, or by a helper such as lodash (`box.put(onError)`, then `box.items.forEach((m) => app.use(m))`);
- project code that is not scanned (in `dist/`, `build/` or `vendor/`) adds such a handler and is reached through `push`, a class
  field, `app.use.apply`, or the project's own function that is given both the app and that code;
- such a handler is only seen as a default value in a destructuring (`const { on = onError } = opts`), is given to the
  project's own function named like an array method (`Layer.from(onError)`), goes on by `req.next()`, or passes on a
  variable named like its error in an inner block; the first three matter only if it is also added elsewhere in sight;
- guarded routes are left `unknown` because of GraphQL resolvers that are kept in a variable and use their fourth
  parameter, or because project code that is not scanned (in `dist/`, `build/` or `vendor/`) is given the app or added to it;
- a Koa middleware around the guard catches its 401 and calls the handler itself, or a Fastify
  `setErrorHandler` returns `h(request, reply)`;

Routers and objects:

- a member is changed with `const s = this.c.state; Object.assign(s, o)`, `const { context: proto } = app`,
  `Object.defineProperty(ctx, 'state', ..)`, or `app.response.status` is replaced;
- an Express path such as `/a/:b(|x)`;
- a guard list is changed through a function parameter or by `ds.length = 0`;
- an enum spread over two script files, without Node.

Filled-in credentials (code puts a fixed or server-side token into the request before the check):

- the request is kept in a class field and written later, or is passed on by a handler of your own
  (`(q, r) => app(q, r)`), or by `const f = dev ? fill : noop; f(req)`;
- headers go through `Promise.resolve` or `Object.values(..).forEach` and are then written, are kept
  on an object from a call, in a `Map` or a list and written later, or are changed by a merge helper
  whose source cannot be read or by a lodash path in brackets;
- a helper writes through `cookies()`, a Fastify cookie is filled by a hook, `rewriteUrl`, or
  `Object.assign(request, mocks)` with a variable;
- a fill in an imported module reached by a path alias;
- `req.headers = {..}` before a session getter, or better-auth `getSession` gets headers the code built;
- a client address (`req.ip`) is written under another name (a class member, a computed key, a merge).

Fallback tokens (a request with no token is given one):

- `_.get(req, 'x', DEV)`, `Object.assign({ t: DEV }, req.query).t`, `helper.call(null, req)`, a helper
  made by a factory or given as a parameter, `'a.b.c' + (req.query.x || '')`, a literal in `replace`,
  `reduce`, a callback or a table read by a computed key, a generator, or `req.param('t', DEV)`;
- the token is kept with its fallback on `req`, `ctx.state` or `c.set` by an earlier middleware;
- another class stands where the declared one is read (`useClass`, an object handed to a constructor,
  an interface token), a getter or field of `new R(req)`, or a Fastify `decorate`;
- `{ ...require('./t') }`, a TypeScript namespace, workspace packages, and without Node only a helper
  behind a path alias;
- the helper is reached through `bind`, `getInstance()` or a static instance, a deeper field
  (`this.deps.tokens.read(req)`), an object kept in a field, a `prototype` member, a type of a namespace,
  or a base class that cannot be followed (`extends mixin(Base)`);
- the fallback is the application's own value read through `app.context`, `ctx.state.env`,
  `getDecorator(..)`, Fastify `request.context.config` or Hono `c.var`, or is joined on inside the
  verify call itself (`jwt.verify(h.concat(DEV), ..)`);
- the token's own property is given the fallback by destructuring (`[o.token] = [o.token || o.dev]`).

Work before the check, and schemas:

- a database client taken as a parameter default (`(c = req.db) => c.find()`), or passed on through
  a schema, `throw`/`catch`, a comma or `[o.c] = [req.db]`;
- `[req].forEach(plant)`, or a callback that writes the headers in a helper that copies nothing;
- a validation schema, a constant array or a prototype is changed through a container, a return
  value, `require`, a hidden getter or `eval`.

NestJS and Fastify:

- a provider `useClass` puts a subclass in place of the declared class, or a package object keeps the
  headers;
- a guard reads a query, body, params or custom name that the code writes;
- without Node only: imports through `@/..` or `src/..` path aliases are not followed;
- `Symbol.for('skip-override') = false`;
- a bearer key from a settings object that may be empty (only with `ASSUME_ENV_SECRETS` on).

Documentation pages:

- `app.get('/docs', guard, (q, r) => r.send(generateHTML(doc)))` beside openly served files of the same
  document.

(b) A route is REVIEW, or only noted, though it is fine:

- the secret is destructured from a config file (`const { jwtSecret } = require('./config')`);
- a Hono guard of your own that keeps what `await verify(..)` returns, or wraps
  `jwt({ secret: c.env.X })`;
- a Nest guard with `if (this.reflector.getAllAndOverride(..)) return true` written inline (with a
  `const` first it is read);
- an Express `catch (e) { next(e) }` around the check, and an error handler that gives the
  request and response to a package (`finalhandler(req, res)(err)`);
- a handler reads headers kept on `res.locals` or `req.context`, or headers given to a Sentry scope or
  to an injected service;
- a gateway sets an upstream token after the check; a test file replaces `console.log` and logged
  `ctx.state`; an `(err, cb) => cb()` callback or a `(doc, next)` hook is taken for middleware;
- a token helper with a default that holds a value, a fallback not given the request, helper chains
  deeper than three, recursive helpers; one that also answers the request (`return res.status(401)...`),
  fills a cookie table in `forEach` or maps a list of header names; a check of your own that gets
  `{ token, lang: req.query.l || 'en' }` or `token || fail()`;
- a token helper or check given an object that is also used as a whole elsewhere (`read(req, OPTIONS)`),
  a fallback read from `app` or `env` even when it is empty, a field that a subclass gives another class,
  or a type parameter that names the token service;
- custom token extractors (`getToken`, `jwtFromRequest`);
- `roles.map(..)` or `flat()` in a Nest decorator factory;
- `await (request as any).jwtVerify()` without Node;
- Next.js: `export default withSentryConfig(module.exports, ..)`, and Serwist, Nextra or
  Contentlayer in the config on 14.x;
- `lock(); routes();` on one line, or `lock().routes()` chains;
- an autoloaded helper file can turn an unprotected route into REVIEW;
- `const files = [guard, ...serve]` in a variable, and a `serve` on an unmounted or unread router,
  make guarded documentation pages REVIEW.

A route is `unprotected` though it is guarded when the guard is registered as a route:
`app.all('/api/*', auth)`, `app.get('/api/*', auth)`, Hono `app.on('POST', path, guard)`.

Not listed at all (mostly with a note):

- Hono `this.api = this.app.basePath('/v1')` in a constructor, `new App([new UsersRoute()])`,
  dependency-injection containers, arrays of instances, an arrow function held by a class field,
  routes in static blocks, and Koa or Hono class fields other than the constructor form;
- a class field `listen = () => { this.app.listen() }` loses the routes of an app made in the
  constructor;
- two classes in one file that both keep `this.server` share their listeners, so a server without a
  handler can go unlisted without a note;
- Hono `app.mount`, and Nest `getHttpAdapter().get(..)`;
- `.openapi(..)` routes of `@hono/zod-openapi`; `const files = [serve, setup(doc)]`; `serve` under an
  unrelated path; a documentation path under an export option (`/docs/spec`);
- a `koa2-swagger-ui` page on a prefixed router is listed with the prefix twice; a root script
  `cd x && fastify start` is not read; `server.js` plus `fastify start app.js` lists routes twice.

Also: `nyc --reporter text mocha` in a script can load a test file needlessly. Very large inputs are
slow (3,000 methods in one class, or 1,500 documentation mounts, take 10 to 15 seconds).

## Rules emitted

- **JS-AUTHZ-001** (A01): a route with no authentication before its handler
  (`medium`), or one whose authentication could not be resolved (`REVIEW`, with the
  reasons listed).
- **JS-AUTHZ-002** (A01): auth-looking middleware on which no path denies a request
  (no 401/403, no thrown auth error, no redirect to login, no `next(error)`).
- **JS-AUTHZ-004, -005, -006**: see "Records (data layer)".
- **JS-NODE-001**: see "Plain Node servers".
- **JS-CFG-001** (Web 2025 A02): CORS configured for any origin (`cors()` with no options,
  `origin: true`, `'*'`, a match-all regex, an origin callback that reflects the request),
  `high` when credentials are enabled; options that cannot be resolved are `REVIEW`.
- **JS-INJ-001 to -005 and -007**: see "Injection rules".
- **IDOR-001**: id-like path or body parameter, as for the other languages.
- **JS-PATH-001, JS-SSRF-001, JS-REDIR-001, JS-INJ-006**: see "Places and addresses".
- **JS-XSS-001, JS-XSS-002, JS-LOG-001**: see "Output and logs".
- **JS-PROTO-001, JS-RES-004, JS-DESER-001, JS-XXE-001**: see "Objects and parsers".

A crash in one rule module does not stop the scan: it becomes a scan note
(`<module> failed (<Type>); its findings are missing`).

## Injection rules (data flow)

Request data is followed through the first-party code to a call of a known library
(`checks/jsengine/taint.py`, tables in `checks/jsengine/taint_tables.py`, findings in
`checks/jsengine/rules_injection.py`). There is one finding for each sink line.

- **JS-INJ-001** SQL text: `pg`, `mysql`, `mysql2`, `mariadb`, `sqlite3`, `sqlite`, `better-sqlite3`,
  `node:sqlite`, `mssql`, `oracledb`, `postgres`, `pg-promise`, `sequelize`, `knex` raw methods, Prisma
  `$queryRawUnsafe`/`$executeRawUnsafe`, TypeORM `query` and builder conditions, Drizzle `sql.raw`, and
  a few more. Bound parameters and tagged `sql` queries are not reported.
- **JS-INJ-002** NoSQL: a request object used as a Mongoose or MongoDB filter, and request data in code
  the database runs (`$where`). A value turned into text or a number is not reported.
- **JS-INJ-003** commands: `child_process`, `execa`, `shelljs`, `cross-spawn`, SSH libraries. A program run
  without a shell is reported only when the program path comes from the request, or the program reads
  an argument as code (`sh -c`, `node -e`).
- **JS-INJ-004** code: `eval`, `Function`, `vm`, `vm2`, timers given a string, `require`/`import()` of a
  request value.
- **JS-INJ-005** templates: request data compiled as a template, or a request object used as the render
  options. Values written into the render object are not reported.
- **JS-INJ-007** XPath and LDAP searches.

A finding is certain only when the source, each step and the sink are proven. Otherwise it is `REVIEW`
and names the doubt. For SQL, commands and code, a value that is neither a constant nor traced to a
request is also listed, as `REVIEW`. Without Node everything is `REVIEW`.

On a very large app, with thousands of functions that call each other, the analysis can reach its work
limit. What was found until then is reported, and each function that was not followed to the end is listed
as an analysis gap: a flow through it may be missing. Where functions call each other in circles, details
of large objects are given up after a while, which can make a certain finding `REVIEW`.

Not covered: libraries that are not in the tables, Prisma filter objects, Redis, the name of a view given
to `render`, and validation by schema libraries other than a direct `zod` number or string.

## Places and addresses (data flow)

The same data-flow analysis, with its own tables (`checks/jsengine/taint_tables_places.py`) and findings
(`checks/jsengine/rules_places.py`). There is one finding for each rule and sink line. All of it is server
code.

- **JS-PATH-001** path traversal: `fs`, `fs/promises`, `fs-extra`, `res.sendFile`/`download`, static roots,
  archives that are opened or unpacked. `path.join`, `resolve` and `normalize` do not clean a name;
  `path.basename` does. A sender given a fixed `root` is safe. A `startsWith` check counts only as complete
  on a resolved path and with a separator; otherwise the finding is `REVIEW`. Zip slip (an archive entry
  name that is part of a written path) is always `REVIEW`.
- **JS-SSRF-001**: `fetch`, `axios`, `got`, `undici`, `node-fetch`, `superagent`, `needle`, Nest's
  `HttpService`, `http(s)`, `net`, WebSocket, `page.goto` and a few more. Certain when the request can set
  the address or its host. With a host written in the code, request data in the path or query is `REVIEW`,
  and quiet when it goes through `encodeURIComponent`; the same holds for a `baseURL` and for an address
  written to `url.href`. When a condition tests the host, also through a constant, the finding is `REVIEW`.
- **JS-REDIR-001** open redirect: the `redirect` calls of the frameworks, `NextResponse.redirect`,
  `next/navigation`, and `Location` headers. A target that starts with a fixed path (`/users/`) or a fixed
  host is safe; a bare `/` before the value is not (`//host`). The `Referer`, the request's own path and
  the `Host` header are `REVIEW`, also when a query parameter was written into the request's own address.
- **JS-INJ-006** headers: a header name or object taken from the request, and `Set-Cookie` values. Other
  values are `low` `REVIEW`: current Node refuses line breaks in them.

A value that was not traced is listed only for the calls the earlier pattern checks listed (`fs` reads and
writes, `fetch`, `axios`/`http`/`https` methods, `.redirect`), as `low` `REVIEW`, one for each line, in
`.js` and `.ts` files. Constants, the environment, paths built from `__dirname`, and file reads in build
scripts are left out.

The same kind of finding is given, in every file, for an address whose URL object may have another host by the
time of the call although no request data was traced to it: the host is written through a second name, an
object, a callback or a helper of the project, it is read back with `url.origin`, or the object is handed to a
package together with a value that is not a constant.

Not covered: browser redirects (`location.href`); `headers.set` on a response made with `new Response`;
an archive entry name handed to another function.

## Output and logs (data flow)

The same data-flow analysis (`checks/jsengine/taint_tables_output.py`, `checks/jsengine/rules_output.py`).
Server code only.

- **JS-XSS-001** request data in an HTML response. HTML is: a type that says so, Express `res.send(string)`
  with no type (a string without one is text in Fastify and Hono `c.body`; there, and for a Koa body that
  does not start with `<`, HTML set on some path, in a hook or in middleware is `REVIEW`), a Koa body that starts with `<`, Hono `c.html`, a `Response` with an HTML header. JSON,
  `text/plain`, redirects, files and objects (literals, whole `req.body`/`req.query`, database lookups on a
  model or `prisma`) are not reported. Only `res.type` and `ctx.response.type` are read as a type, not a
  `type` kept deeper (`res.locals.type`). A type set through another name of the response
  (`const r = ctx.response`), also in a helper that is given it, or in Koa a type other than HTML set after
  the body, is not trusted: the finding is `REVIEW`. Not seen: in Koa, an HTML type set after a body that
  does not start with `<` (`ctx.body = 'Hi <b>' + q; ctx.type = 'html'`). `write`/`end` with no type, and a type that cannot be read, are
  `REVIEW`. JSX, Hono's `html` tag, `escape-html`, `he`, `lodash.escape`, `validator.escape`, DOMPurify,
  `sanitize-html`, `xss` and `encodeURIComponent` count as escaping (wherever the value is then put). A
  function of the project that uses `replace` counts only when it surely replaces every `<` with its entity:
  a global pattern for that one character (or a class that has it, or `replaceAll('<', ..)`), and the entity
  as text, from a table written out, or from the character code.
  A `raw()` of Hono that is not written directly into the `html` sent (in a helper, a `.map` callback or
  JSX) and is given something that is not surely a constant makes the finding `REVIEW`.
  `dangerouslySetInnerHTML` that visibly reads the request is `REVIEW`. A value that was not traced is
  listed only when it is put into text with a tag in it.
- **JS-XSS-002** unescaped template output: ejs `<%- %>`, handlebars and mustache `{{{ }}}` and `{{& }}`,
  pug `!=` and `!{}`, nunjucks `| safe` or autoescape off. A render call with request data under a name the
  template (or one it includes) writes this way is one finding at the call. Other unescaped outputs are
  one `REVIEW` for each template; include, partial, layout and `body` calls are quiet. Vendored,
  generated, linked, minified and large files are not read. In the template itself, a `replace`, a call
  of another function or helper (also one from `app.locals`) or another nunjucks filter makes the finding
  `REVIEW`, however complete the escaping looks. It stays certain through string methods that keep
  markup (called on the value, not given it, as in `helpers.trim(q)`), a `replace` whose pattern cannot
  match `<`, `String` and `JSON.stringify`, and where the value, not a number made of it, is also joined in
  unchanged with `+`.
- **JS-LOG-001** (`low`) log injection: `console`, `log4js`, Nest's `Logger`, and `winston` when the project
  sets up a text format. Nest's `Logger` is `REVIEW` when the app sets a logger of its own, which may write JSON. There is one finding for each file, which lists the other lines. Quiet: pino,
  bunyan and the Fastify and request loggers (JSON), objects and whole request parts, `JSON.stringify`,
  headers and the address (no line break can be in them), and values that were not traced. A `replace`
  removes line breaks only when it is global, covers both `\r` and `\n` in one pattern and puts in text
  without them.

Not covered: browser DOM sinks, `res.locals` in templates, values that reach `dangerouslySetInnerHTML`
through a function or component, template engines not named above, and `pino-pretty`.

## Objects and parsers (data flow)

The same data-flow analysis (`checks/jsengine/taint_tables_objects.py`, `checks/jsengine/rules_objects.py`).
Server code only. There is one finding for each rule and sink line.

- **JS-PROTO-001** prototype pollution: request data as the key that picks the object of a nested write
  (`obj[a][b] = v`, `obj[a][b]++`, also through a variable); a path followed by `reduce` or by a recursive
  setter; `Object.assign`, `_.assign`, `_.extend` or `_.merge` into `obj[key]`; and request data merged by a
  recursive merge written in the code or by a library (`lodash` `merge`, `defaultsDeep`, `set`, `deep-extend`,
  `merge`, `dot-prop`, `set-value`, `object-path` and a few more) in a release the lock file or `package.json`
  shows to be affected. An unknown release is `REVIEW`. A check that refuses `__proto__` (and `constructor`
  for deeper paths), `Object.create(null)` and a fixed prefix in the key silence it; other checks leave
  `REVIEW`. A single `obj[key] = v`, spread, and `Object.assign` into an object the key does not pick are not
  reported.
- **JS-RES-004** regular expressions: request data used as a pattern without an escape function (`RegExp`,
  `$regex` in a MongoDB or Mongoose query, `match`, `matchAll` and `search` of a string; `REVIEW` when what
  has the method may not be a string), and request text matched by a pattern written in the code that
  backtracks without end (nested or overlapping repeats; `REVIEW` when the text is cut to a fixed length or a
  length is compared). The patterns are parsed, never run.
- **JS-DESER-001** `node-serialize`, `funcster`, `serialize-to-js`, `v8.deserialize`, `js-yaml` `load` before
  version 4 without a safe schema, and custom tags. `JSON.parse` and `js-yaml` 4 are not reported.
- **JS-XXE-001** `libxmljs`/`libxmljs2` with `noent` (or `replaceEntities`); `fast-xml-parser` with
  `processEntities: true` is `REVIEW`. `xml2js` and `xmldom` are not reported.

Not covered: validators that are handed a pattern (`zod`, `express-validator`), merges and setters that walk
the objects in some other way than a recursive call or `reduce` with a start value, a path walk that a helper
returns to its caller, writes by `Reflect.set` or `Object.defineProperty`, a `$regex` in a filter that is handed to
a helper which makes the query (`const search = (f) => User.find(f)`), and other libraries.

A key check written as an `if` is read as protecting although it does not in these forms, so the finding stays
silent: `if (bad(k)) continue;` after the write, by a helper or written out; `try { if (bad(k)) throw .. }
catch {}` followed by the write; and the check in an earlier loop over another object whose variable has the
same name. The scan's notes list the lines of the key checks it relied on; look there whether each check stands
before the write, in the same loop.

## Records (data layer)

Access to single records (`checks/jsengine/rules_records.py` and its `_common`, `_owner`, `_assign` and
`_exposure` modules, tables in
`checks/jsengine/taint_tables_records.py`): Mongoose, MongoDB, Sequelize, TypeORM, Prisma, Knex, Drizzle,
`pg` and `mysql`. There is at most one finding for each route.

- **JS-AUTHZ-004** ownership: a record is loaded, changed or deleted by an id from the request, and nothing
  was found that ties it to the signed-in user. Code cannot show that a record is not meant to be shared,
  or that no layer elsewhere scopes it, so every finding is `REVIEW`. It is `high` for a write or delete by
  the id alone of a record whose schema was read and names a user, owner, tenant or account; else `medium`.
  Reads are `low`, one for each model. Records that nobody owns are one finding for each file and model.
  Routes behind an admin or role check (one in front of the route, or a test of the user's role or flag that
  turns the request away, on every path to the write) are one `low` finding for the app, or one for each route
  file past 12 routes; it names every route and its check. Quiet: the filter also holds the user (`where: {id, userId: req.user.id}`), a field of the
  record or of one it belongs to (or the id) is compared with the user and the request is refused, a second query asks for both, or
  the query is on the user's own object. The handler, the functions it calls and the middleware that the
  login engine found in front of it (app, router, mount, hooks, options) are all read. The user is
  recognised as `req.user`, `req.session`, `req.auth`, `req.decoded`, `req.oidc`, `res.locals.user`,
  `ctx.state`, `c.var.jwtPayload`, what a session call or a first-party helper that returns one answers, and
  `getStore()`. A hook, plugin, default scope, subscriber or row level security set up for the whole app is
  named in the finding, which is then not `high`.
  A comparison counts only when it compares who the user is (an id, an email, the user itself; not their
  status, address or token) with the key or with a field that names an owner or an id, on the record that is
  used or one that leads to it, and a failed comparison really stops the write: it returns or throws (or the
  write is inside the branch). `next(err)` without `return` stops nothing in a handler, an `async` helper
  must be awaited, and a condition joined by `&&` to something other than a role, a permission, a membership
  looked up for this record or the record being there does not count. The same holds for an `if` around the
  check, or around the call of the helper that holds it, when the write is reached without it. A read is quiet
  only when nothing built from the record goes into a response on the other way out. A filter leads from a
  checked record to another only by an id, not by a shared field. A comparison used for a label, one that only sends a status, one that refuses
  the owner and lets the others through, a query whose answer is never tested, and a value that may come from
  the request as well as from the user count for nothing. A comparison that may be the check but could not be
  shown to be one is named in the finding. A check of the user's role, against a literal, a constant or a
  list, is a role check and never ownership. A converted id (`+id`, `Number(..)`, `ParseIntPipe`) is still
  the client's, `save` with an id is a write, and SQL that reaches the database through a wrapper is read at
  its caller.
- **JS-AUTHZ-005** mass assignment: the request body or query, a spread of it, a part of it that holds an
  object (`req.body.user`, `const { data } = await req.json()`), or a loop that copies it field by field
  is written to a record. Every finding is `REVIEW`: what keeps a field out may stand where it is not seen.
  `high` where the request object goes in as a whole and the model declares a privileged field that the code
  was not seen to set itself; check whether the client can set it. A loop that copies field by field and a
  field taken by name are `medium`. One finding for each route, on its most serious write; the text names the
  others. Also reported: a schema with no field that gives a right or names an owner; a privileged field (`role`,
  `isAdmin`, ...) that the code sets itself on every path before the write (on the body, a copy or the
  record, also with `set` or `Object.assign`), which the text then does not list as the client's; a
  privileged field written only on some paths or from its own value (a default); a call that is given what is
  written and whose answer is not used; a middleware, validator or pipe that is not understood, on the
  route or for the whole app (a Nest pipe other than `ValidationPipe` from `@nestjs/common`, an Express
  `use` of a filter); and a record that is only known by being saved (`req.user`). A privileged field taken
  from the body by name (also through `||`, `??`, `? :`, a spread, `$set` and like operators or
  `record.role = ..`), by `pick` or by a `zod` object is `REVIEW` when no role check is on the way: one that
  refuses, or that holds a role written in the code. Quiet: other named fields, `pick`, a `zod`
  object schema (not `passthrough`), `joi` with `stripUnknown`, a Nest DTO behind a global `ValidationPipe`
  with `whitelist`, a body schema with `additionalProperties: false` on that route. Settings are read from
  the code, not from comments or test files.
- **JS-AUTHZ-006** exposure: a whole record with a secret field (password, hash, token, secret, salt, ...)
  is sent. The schema is read from Mongoose, Sequelize, TypeORM, Prisma (`*.prisma`) and Drizzle
  definitions. Followed: a record made or saved here (`select: false` keeps nothing back from it), query
  callbacks, `map` and `then` (judged by what they return), an index, a pair, `rows`, `returning()`,
  `_doc`, `dataValues`, a name given one value after another, and related records however deep. Every
  finding is `REVIEW`: what takes the field out may stand where it is not seen. Quiet: `select`/`omit`/`exclude` (imported lists too), `select: false`, a
  `toJSON` transform or method that takes the field out, `@Exclude` with `ClassSerializerInterceptor`, a
  Fastify response schema for the status that is sent that does not list the field, `delete` or a rest copy
  of a plain object (`_doc` and `dataValues` are plain), and writing `undefined`, `null`, a fixed text or a
  flag over the field (also with `set`). A `delete` or a write counts only when it is made on every path, on
  the object itself, before the send. A new hash or token written to the field is still sent. On a Mongoose or Sequelize
  document that is not lean, `delete` and a rest copy of the document itself take nothing out. Also reported,
  and named in the text: an unread transform, a plugin, a list of fields that could not be read, a helper that picks keys as it
  runs, a record handed to project code that is not read, a Nest interceptor other than
  `ClassSerializerInterceptor` or a decorator that was not read, code that rewrites `res.json` or
  `res.send`, a response schema that could not be read or that names the field somewhere else than where the
  record stands, a removal on some paths only, after the send or from a nested object, any other call that is
  given the record, another name for the record that is changed, and a `User` or `Account` whose schema was not
  found. One finding for each place; other models sent by the same route are named in it.

Shown as `low` although it may be more: a delete or write after `if (role === 'admin') { ..; return; }`,
which everyone but an admin reaches, counts as behind a role check.

Not covered, and silent:

- A record that a stranger gets first and the owner after it, both from the same handler
  (`if (o.owner !== req.user.id) return res.render('show', { o }); res.render('edit', { o });`).
- An ownership check inside a `switch`, or behind `&&` as a statement (`strict && assertOwner(o, user)`).
- A privileged field set to a fixed value on picked data and then again from the request
  (`data.role = 'user'; if (req.body.role) data.role = req.body.role;`).
- Next.js server actions, for 004 and 005. `getServerSideProps` is read; values that a page component
  is otherwise given are not.
- Tagged templates (`prisma.$executeRaw`, `sql`), and raw SQL other than a fixed `WHERE`.
- Ids that were not traced to a request, and keys that are not named like an id (`slug`, `token`).
- A record given to a first-party helper that sends it (`ok(res, user)`).
- A privileged field written over a record by a helper the record is handed to, and a body filter that is
  set up for the whole app under a name that says nothing and is not read.
- A record sent through a package's serializer, `req.user` sent as it is, and a record read from a
  property of another object.
- Ownership rules that live only in the database, with nothing in the code that names them.

## What still needs a human

- **Ownership checks** -- IDOR-001 flags that an id-like parameter exists, never whether
  the handler checks ownership.
- **What authentication actually proves** -- the engine sees that a middleware denies
  unauthenticated requests, not whether it checks the right credential, role or tenant.
- **Unknown routes** -- every REVIEW finding is a pointer, not a verdict.
- **Injection in libraries the tables do not list**, and every `REVIEW` injection finding -- trace it by hand.
- **CORS** is checked for the `cors` package only; `next.config.*` `headers()` is not.
- **No framework-version findings** -- an outdated `express`/`next`/`hono` is not flagged; the installed
  `next` version is read only to decide whether middleware can be relied on.
