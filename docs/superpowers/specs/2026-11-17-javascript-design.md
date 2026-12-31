# JavaScript/TypeScript: full OWASP coverage on a TypeScript-compiler engine

## Intent

The `javascript` family today is three tree-sitter analyzers (Express, Hono,
Next.js) and seven rules: AUTH-001, IDOR-001, CONFIG-002, CMD-001, PATH-001,
SSRF-001, REDIRECT-001. Every sink rule is "a dangerous API called with a
non-literal argument"; there is no taint, no SQL injection check, no
dependency check, and route discovery misses common shapes (`const r =
express.Router()`, Hono handlers passed by reference, `.on(...)`). Fastify,
Koa and NestJS are not detected at all. The README coverage table shows
Web 2025 A01 A02 A05 and API1 API5 API7 API8 only.

The goal is a report on a JS/TS codebase that is as complete and as
trustworthy as the C# engine's: every OWASP Web 2025 category (A01-A10) and
API 2023 category (API1-API10) reachable for JS/TS and enforced by a test,
every rule tagged Web 2025 + Web 2021 + API 2023, and real data-flow instead
of presence-only sink matching.

This is one of the per-language gap-filling projects (ASP.NET Core, Ruby, Go,
JavaScript, Java, Python, SQL), designed in parallel with the others; shared
files (`core/owasp_web.py`, `tests/owasp_inventory.py`, `README.md`) are
reconciled when each lands.

## Goals

- A bundled Node helper built on the TypeScript compiler API parses JS and TS
  (`allowJs`) with resolved symbols, imports and types, and emits an IR that a
  Python taint solver and rule modules consume. Same shape as the Roslyn
  helper for C#.
- Routes and effective auth for six server frameworks: Express, Hono, Next.js
  (App Router and Pages Router, plus server actions), Fastify, Koa, NestJS.
  Handler bodies resolved for every style so the report shows code.
- A generic fallback: a Node HTTP server whose framework is not recognised
  still gets every non-route rule, with a REVIEW note that routes were not
  extracted.
- A `browser` analyzer for client-side code (React, Vue, Angular, Svelte,
  plain DOM): DOM-source to DOM-sink taint and client configuration rules.
- Offline SCA from `package-lock.json` (v1-v3), `yarn.lock` (classic and
  berry), `pnpm-lock.yaml` and `package.json`, against a bundled curated
  advisory file, plus data-free supply-chain rules. `--sca` (osv-scanner)
  stays available on top for full CVE coverage.
- Interprocedural taint across the whole repo, including npm/yarn/pnpm
  workspace packages and `tsconfig` path aliases as first-party code.
  `node_modules` is never analyzed; third-party behaviour comes from tables.
- Degraded mode without Node: a tree-sitter frontend emits the same IR, every
  rule still runs, every finding is REVIEW, the report carries a banner.
- Every Web 2025 and API 2023 category reachable from the `javascript` family,
  enforced by a test; the README coverage row shows no gaps.
- Runs on Linux and Windows.

## Non-goals

- Analyzing `node_modules` code or bundled third-party JS for data flow.
- Hapi, Remix, SvelteKit, Nuxt server routes, Astro, Electron main-process
  code, React Native, serverless-framework handler wiring (AWS Lambda JS
  handlers stay with `checks/aws_lambda.py`). Their code still gets the
  non-route rules through the generic fallback.
- Live vulnerability lookups in the default scan (that is `--sca`).
- Full module-resolution fidelity for exotic bundler configs (webpack
  aliases, Vite plugins); `tsconfig` `paths`/`baseUrl` and workspace
  `package.json` names are followed, the rest is REVIEW.
- Proving exploitability. Findings remain pointers for a human reviewer.

## Anti-goals (a failure even if it "works")

- **A false "safe".** A route reported as authenticated when it is not, a sink
  silently skipped because an import did not resolve, a file silently dropped
  because the helper failed on it. Unknown is reported as REVIEW, never as
  clean. Noise is secondary.
- Two route or auth models for the same code that can disagree in one report
  (the old tree-sitter analyzers and the new engine must not both run on the
  same target).
- A scan that needs network access by default, or that runs project code
  (no `npm install` in the target, no executing its config files).
- Anything in the repo naming a client, engagement, target app, local path or
  person. All fixtures are synthetic.

## Constraints

- Public repo: generic fixtures, tests, docs and commit messages only.
- Real targets are read-only; scan outputs stay outside the repo.
- Node is a soft dependency: the helper needs Node 18+ and a one-time
  `npm ci` in its own folder (pinned `package.json` and lockfile, like the
  Roslyn helper's pinned NuGet restore). Python-only machines still work, in
  degraded mode.
- Rule ids are quoted literals (the OWASP inventory reads source).
- Existing test suite stays green.
- Do not touch `checks/dnl/` or `languages/dotnet*`.

## Approaches

1. **TypeScript-compiler helper plus Python solver (chosen).** A small bundled
   Node program uses the TypeScript checker (which reads plain JS too) to emit
   an IR with resolved symbols and types; tree-sitter remains as the degraded
   frontend. Gives cross-module taint, aliased-import resolution, decorators
   and DTO types for NestJS. Cost: a Node soft dependency and a helper to pin,
   vendor and test.
2. Tree-sitter only, extending today's analyzers. No new dependency, but
   cross-module taint needs a hand-built import graph and types are guessed,
   so far more results end up REVIEW, and NestJS guards/DTOs are weak.

The user picked option 1. Within it the user also chose: all six frameworks
plus a generic REVIEW fallback; client-side code as its own analyzer with
taint; built-in offline lockfile SCA with a bundled advisory file (osv-scanner
stays as an extra); whole-repo taint including workspaces with
`node_modules` modelled by tables; degraded mode with real rules on a
tree-sitter IR, every finding REVIEW.

## Architecture

```
languages/javascript/          analyzers (one per framework, plus browser,
                               node fallback, deps); thin, all share one model
checks/jsengine/               the engine (mirrors checks/dnl/ layout)
  project.py                   package.json, workspaces, tsconfig, lockfiles
  helper.py                    find/launch the Node helper, request/response
  frontend_ts.py               tree-sitter frontend -> same IR (degraded)
  ir.py                        IR dataclasses
  taint_tables.py              sources, sinks, sanitizers, library models
  taint_solver.py              interprocedural solver over the IR
  routes_<framework>.py        route discovery per framework
  auth.py                      three-state effective-auth resolver
  rules_*.py                   rule modules (see catalog)
  sca.py, data/js_advisories.json
  findings.py                  js_finding(): one constructor, sets confidence
tools/ts-ir/                   the Node helper (TypeScript), pinned deps
tools/refresh_js_advisories.py dated advisory refresh script (manual run)
```

### Model sharing

One `ProjectModel` per scan, built once and cached (the
`languages/dotnet_legacy/analyzers.py` pattern). Each registered analyzer
(`express`, `hono`, `nextjs`, `fastify`, `koa`, `nestjs`, `browser`, `node`,
`deps`) asks the model for its routes and findings. Project-wide findings
(config, SCA, sinks outside any route) are attributed to exactly one analyzer
so they are not duplicated across framework results. The old
`express_analyzer.py`, `hono_analyzer.py`, `nextjs_analyzer.py` and
`dangerous_sinks.py` are retired once the new analyzers cover their tests.

### Detection (`detector.py`)

- Per package (root and each workspace): merged `dependencies` and
  `devDependencies` names: `express`, `hono`/`@hono/*`, `next`, `fastify`,
  `koa`/`@koa/router`/`koa-router`, `@nestjs/core`; `react`, `vue`,
  `@angular/core`, `svelte` for `browser`. Source fallback (import/require of
  the framework) as today, extended to all six.
- `node`: a package that depends on `http`/`https` servers, or has a server
  entry point (`main`/`start` script pointing at a file that calls
  `createServer`/`listen`), but matches none of the six.
- `browser`: a UI framework dependency, or `.jsx/.tsx/.vue/.svelte` files, or
  DOM API use (`document.`, `window.`) in files not reachable from a server
  entry. Next.js files with `"use client"` are browser code; other Next.js
  components are server code.
- `deps`: any `package.json` or lockfile.

### Project model (`project.py`)

- Workspaces from `package.json` `workspaces` (array or object form),
  `pnpm-workspace.yaml`, `lerna.json`. Each workspace package is first-party;
  an import of its name resolves to its source (via `exports`/`main`/`types`,
  falling back to `src/index.*`).
- `tsconfig.json` (with `extends`, `references`, `paths`, `baseUrl`,
  `include`/`exclude`); `jsconfig.json` likewise. No tsconfig: a synthetic
  program over every first-party file with `allowJs`.
- File set: `.js .cjs .mjs .jsx .ts .cts .mts .tsx`, plus `<script>` blocks of
  `.vue`/`.svelte` (extracted to virtual files with a line map). Excluded:
  `node_modules`, `dist`, `build`, `out`, `.next`, `coverage`, `*.min.js`,
  files over a size cap or detected as bundled output (one-line, very long);
  each exclusion class is counted in a scan note, never silent.
- Environment files: `.env*` read for secrets rules and for `NEXT_PUBLIC_*`/
  `VITE_*` exposure; never evaluated.

### Node helper (`tools/ts-ir/`)

- TypeScript (pinned 5.x) and nothing else at runtime. Written in TS, shipped
  compiled (`dist/` committed, so `npm ci --omit=dev` is enough) or built at
  setup; builder's call, recorded in the helper README.
- Protocol: JSON request on stdin (root, program configs, file list, virtual
  files, budgets), JSON IR on stdout, one process per scan, like
  `tools/roslyn-ir`.
- Emits per function: parameters, locals, statements lowered to a small set
  (assign, call, return, branch, await, throw, try/catch/finally), call sites
  with the resolved callee symbol (declaration file and name) or `unresolved`
  with the callee text, member accesses with the receiver's declared type
  name, string-literal and template-literal parts, decorators with arguments,
  class members and heritage, exports/imports. Types are emitted as names
  (`Request`, `FastifyRequest`, `Repository<User>`), not full type graphs.
- Per-file parse or check failures are reported, and that file is sent
  through the tree-sitter frontend instead, with a scan note naming it.
- Budgets (files, wall time) are request parameters; when hit, the helper
  stops, returns what it has, and lists the files not done. Those files go
  through the tree-sitter frontend and their findings are REVIEW.

### Degraded frontend (`frontend_ts.py`)

Tree-sitter (existing grammars) lowering to the same IR without resolved
symbols: callees by text, imports resolved by relative path only, no types.
Every finding produced from degraded IR is `confidence="REVIEW"`, and the
report shows a banner: degraded mode, why (no Node / helper not installed /
helper failed), and what it costs (single-file taint, auth that needs types
is unknown).

## Routes (`routes_<framework>.py`)

All frameworks share: path joining via `core/paths.py`, handler body resolved
to file and range, path params, request-field names for `extra_param_names`,
and `Route.meta["api_surface"]`.

- **Express:** any value whose type or origin is `express()` or
  `express.Router()` (followed through variables, exports and imports), not
  just names `app`/`router`. Verbs plus `all`, `route(path).get(...)` chains,
  `use(prefix, ...mw, router)` mounts (including routers built in functions
  and returned), array paths, regex paths (shown as the regex, REVIEW for
  matching). `api_surface`: handler sends only `res.json`/`res.send(object)`/
  `res.status().json`, never `res.render`.
- **Hono:** `new Hono()` values, verbs, `on(method(s), path, ...)`,
  `route(prefix, sub)`, `basePath()`, handlers by reference resolved.
  Framework stays in `API_FRAMEWORKS`.
- **Next.js:** App Router `route.ts` exports (as today), Pages Router
  `pages/api` (as today, now with `.jsx/.tsx`), `src/` variants, server
  actions (`"use server"` functions and files: each exported action is a
  POST route named after the action), `middleware.ts` matcher config parsed
  (`config.matcher` strings and regexes) so global auth is scoped to the
  paths it actually covers. Page routes (`page.tsx`) are listed with auth
  only, as server components that may read params.
- **Fastify:** `fastify()` instances, verbs and `route({method, url,
  handler, preHandler, onRequest, schema})`, `register(plugin, {prefix})`
  followed into the plugin function, `fastify-plugin` encapsulation
  (wrapped plugins share hooks with the parent, unwrapped do not).
  `schema.body`/`querystring`/`params` recorded for validation rules.
  `api_surface` true unless the reply uses a view engine.
- **Koa:** `@koa/router`/`koa-router` instances, verbs, `prefix`,
  `router.use(path, other.routes())` nesting, `app.use(router.routes())`.
  Middleware order on `app.use` is the auth model.
- **NestJS:** `@Controller(prefix)` classes and `@Get/@Post/...(path)`
  methods, global prefix (`app.setGlobalPrefix`), versioning
  (`enableVersioning`, `@Version`), `RouterModule` paths. Parameters with
  `@Body/@Query/@Param/@Headers/@Req` are request input; DTO classes and
  their class-validator decorators recorded. `@Render` marks a non-API route;
  otherwise `api_surface` true. GraphQL resolvers (`@Resolver` with
  `@Query/@Mutation`) and WebSocket gateways (`@SubscribeMessage`) are listed
  as routes with auth.
- **Node fallback:** `http.createServer(handler)` / `https.createServer`:
  one route `*` whose handler is resolved; `req.url` branching is sniffed
  for paths like the Pages Router method sniff; otherwise REVIEW.
- **Also listed for inventory:** Swagger/OpenAPI UI mounts
  (`swagger-ui-express`, `@fastify/swagger-ui`, `SwaggerModule.setup`),
  GraphQL endpoints (Apollo, `graphql-http`, Mercurius, `express-graphql`)
  with introspection and playground settings, health/metrics endpoints.

## Auth (`auth.py`)

Per route the resolver returns one of **protected** (with its source),
**unprotected**, or **unknown** (with what could not be resolved), in the
framework's own order:

- **Express/Koa:** route-level middleware, router-level `use` before the
  route (order matters: middleware registered after a route does not cover
  it), app-level `use` with a path prefix that matches the route, inherited
  through mounts. Express `router.use(path, mw)` prefix matching uses
  Express's path semantics (prefix on segment boundary).
- **Hono:** `use(path, mw)` with Hono's pattern semantics (`*`, `/api/*`,
  params), route-level middleware, `basePath` and `route` inheritance.
- **Fastify:** `onRequest`/`preHandler`/`preValidation` hooks at instance and
  route level, `@fastify/auth`, `fastify.authenticate` decorators, with
  plugin encapsulation respected.
- **Next.js:** `middleware.ts` with its `matcher`, auth calls inside the
  handler or server action before any data access (`auth()`,
  `getServerSession`, `getToken`, `currentUser`, `clerk`/`next-auth`/
  `lucia`/`supabase` helpers from the library table), layout-level checks do
  not count for route handlers or server actions (they do not run for them).
- **NestJS:** `@UseGuards` on method, class, `APP_GUARD` providers and
  `app.useGlobalGuards`; `@Public()`-style metadata recognised when a global
  guard reads it via `Reflector` and returns true for it (the guard body is
  checked); `@Roles` and similar metadata recorded.

**What counts as an auth mechanism.** A middleware/guard/hook is protective
when it is a known library entry (passport `authenticate`, `express-jwt`,
`hono/jwt`, `@fastify/jwt`, NestJS `AuthGuard`, and so on, from a table) or a
first-party function that, on some path, ends the request with 401/403 /
throws an `Unauthorized`/`Forbidden` error / redirects to a login path, and
otherwise calls `next()`/returns. A first-party guard or middleware that
never denies (always calls `next()`, always returns true, or catches its own
error and continues) is reported (fail-open). An identifier that resolves to
nothing the engine can read (an unresolved import, a factory whose body is
in `node_modules` and not in the table) makes the route **unknown**.

**Unknown is never protected.** An unknown route gets the missing-auth
finding at `confidence="REVIEW"`, with a note naming the unresolved piece.
`--allow-path` suppresses the JS missing-auth rule like AUTH-001 (add its id
to `core/allowlist.MISSING_AUTH_IDS`).

## Taint

### Sources

- Server: Express/Koa `req.query/body/params/headers/cookies/signedCookies/
  path/originalUrl/url/hostname/ip` and `ctx.request.*`/`ctx.query/params/
  headers/cookies.get`; Hono `c.req.query/queries/param/header/json/
  parseBody/formData/text`; Fastify `request.query/body/params/headers/raw`;
  Next.js `request.nextUrl.searchParams`, `request.json/formData/text`,
  `params`, `searchParams` props, `cookies()`/`headers()`, server-action
  arguments; NestJS decorated parameters (whole DTO tainted in every
  property); uploaded file names and contents (`multer`, `formidable`,
  `busboy`, `@fastify/multipart`); WebSocket and GraphQL resolver arguments.
- Outbound responses (for API10): bodies from `fetch`, `axios`, `got`,
  `undici`, `node-fetch`, `http.request` are a separate taint kind,
  "external", reported only by the API-consumption rules.
- Browser: `location.*`, `document.URL/documentURI/referrer/cookie`,
  `window.name`, `URLSearchParams(location.search)`, `message` event `data`,
  router params (`useParams`, `useSearchParams`, `this.$route`,
  `ActivatedRoute`), `localStorage/sessionStorage.getItem`.

### Propagation

Interprocedural, whole repo: function summaries (parameter -> return,
parameter -> sink, parameter -> field) computed bottom-up over the call
graph from the IR, with fixed-point iteration for recursion. Object fields,
array elements, destructuring, spread, template literals, string methods,
`await`/promise `.then`, `Object.assign`, JSON parse/stringify. Calls into
`node_modules` follow `taint_tables.py` library models; a third-party call
with no model **propagates** taint from its arguments to its result (errs
towards a finding, never towards "clean"). Dynamic calls (`obj[key]()`,
`require(variable)`, `eval`, `Function`) end the trace with a REVIEW note at
that point rather than a silent stop.

### Sanitizers and validation

Type coercion to number/boolean (`Number()`, `parseInt` with a check,
`+x`), schema validation that constrains the value (`zod`/`joi`/`yup`/
`ajv`/`class-validator`/`valibot` when the validated output is what reaches
the sink, Fastify JSON schema on the route, NestJS `ValidationPipe` with a
DTO whose field has a format/enum/int constraint), escaping functions per
sink kind (`escape-html`, `validator.escape`, `DOMPurify.sanitize`,
`sqlstring.escape`, `shell-quote`), path normalisation plus a prefix check
for path traversal, URL allow-list checks for SSRF and redirect. A schema
that only says "string" does not sanitize anything.

### Sinks (by rule family)

- SQL: `pg`/`mysql`/`mysql2`/`sqlite3`/`better-sqlite3`/`mssql`/`oracledb`
  `query/execute` with a built string (parameterised calls are safe),
  `sequelize.query`, `knex.raw/whereRaw/orderByRaw`, Prisma
  `$queryRawUnsafe/$executeRawUnsafe` (tagged `$queryRaw` is safe), TypeORM
  `query`, `createQueryBuilder().where(string)` built from taint, Drizzle
  `sql.raw`, Mongoose `$where`.
- NoSQL operator injection: a tainted object (not a coerced scalar) passed as
  a filter to Mongo/Mongoose `find*/update*/delete*`, `$where`/`$function`/
  `mapReduce` with taint.
- Command: `child_process.exec/execSync`, `spawn/execFile` with `shell: true`
  or a tainted command, `execa` with `shell`, `shelljs.exec`.
- Code: `eval`, `new Function`, `vm.run*`, `setTimeout/setInterval` with a
  string, `require`/`import()` of a tainted specifier.
- Template injection: compiling a tainted template (`ejs.render`,
  `pug.compile`, `handlebars.compile`, `nunjucks.renderString`,
  `lodash.template`), and tainted render options objects (`res.render(view,
  req.query)`, the ejs `settings`/options pollution shape).
- XSS (server): tainted data written as HTML (`res.send` of a string with a
  `text/html` content type or no type set, `c.html`, `reply.type('text/
  html').send`), unescaped template output (`<%- %>`, `{{{ }}}`, pug `!=`,
  nunjucks `| safe`), React SSR `dangerouslySetInnerHTML`.
- XSS (browser): `innerHTML/outerHTML/insertAdjacentHTML/document.write`,
  `dangerouslySetInnerHTML`, Vue `v-html`, Svelte `{@html}`, Angular
  `bypassSecurityTrust*` and `[innerHTML]` bindings, jQuery `html()/
  append()/$(taint)`, `href`/`src` set to a tainted URL (`javascript:`).
- Path: `fs` read/write/delete/stream/stat/`readdir`, `res.sendFile/
  download`, `express.static` root from taint, archive extraction without
  entry-path checks (`adm-zip`, `tar`, `unzipper`: zip slip).
- SSRF: `fetch`, `axios` (call and method forms), `got`, `undici`,
  `node-fetch`, `superagent`, `needle`, `http(s).request/get`, `net.connect`,
  `new WebSocket(url)`, headless-browser `page.goto`.
- Redirect: `res.redirect`, `ctx.redirect`, `c.redirect`, `reply.redirect`,
  `NextResponse.redirect`, `redirect()` from `next/navigation`,
  `Location` header writes; browser `location.href/assign/replace` and
  `window.open`.
- Header injection: tainted values in `res.setHeader/set/header` (CRLF on
  old Node versions, and for `Set-Cookie`/`Location` always).
- Log: tainted values in `console.*`, `winston`, `pino`, `bunyan`, `log4js`
  calls (log injection, and the sensitive-data rule below).
- Prototype pollution: a tainted key in a computed member write
  (`obj[k1][k2] = v`), recursive merge/set helpers (`lodash.merge/set/
  defaultsDeep`, `merge`, `deep-extend`, `dot-prop.set`, first-party
  recursive merges) with tainted input.
- Regular expressions: `new RegExp(taint)` (ReDoS and regex injection).
- Deserialization: `node-serialize.unserialize`, `funcster`, `serialize-to-js`
  `deserialize`, `js-yaml.load` on versions below 4 (unsafe schema),
  `yaml` with custom tags, `v8.deserialize` of external data.
- XML: `libxmljs`/`libxmljs2` `parseXml` with `noent: true`, `xml2js`/
  `fast-xml-parser` with entity expansion enabled, `xpath` with taint.

## Rule catalog (minimum set; builder may add)

All new ids are `JS-<FAMILY>-NNN`, quoted literals, created through
`checks/jsengine/findings.js_finding`. Category pairs mirror the DNL rows for
the same risk so one risk reads the same in every language. "API" is the API
2023 code; "always" means the tag is emitted without an API surface.

| Id | Rule | 2025 | 2021 | API |
|---|---|---|---|---|
| JS-AUTHZ-001 | Route unprotected (or unknown, at REVIEW) | A01 | A01 | API5 |
| JS-AUTHZ-002 | Guard/middleware/hook never denies (fail-open by construction) | A01 | A01 | API5 |
| JS-AUTHZ-003 | Role/admin check reads client-controlled input (`req.body.role`, header, query) | A01 | A01 | API5 |
| JS-AUTHZ-004 | Object loaded by request id with no ownership/tenant check on the path | A01 | A01 | API1 |
| JS-AUTHZ-005 | Mass assignment: request object spread/passed into ORM create/update | A06 | A04 | API3 |
| JS-AUTHZ-006 | Excessive exposure: ORM entity/document with sensitive fields returned whole | A06 | A04 | API3 |
| JS-CSRF-001 | Cookie-session state-changing routes with no CSRF defence (token lib, SameSite Strict/Lax, origin check) | A01 | A01 | - |
| JS-PATH-001 | Path traversal / zip slip | A01 | A01 | - |
| JS-REDIR-001 | Open redirect (server and browser) | A01 | A01 | - |
| JS-SSRF-001 | SSRF | A01 | A10 | API7 always |
| JS-CFG-001 | CORS: any origin / reflected origin, worse with credentials | A02 | A05 | API8 |
| JS-CFG-002 | Security headers missing (no helmet or equivalent, Next.js `headers()` without CSP/HSTS/frame) | A02 | A05 | API8 |
| JS-CFG-003 | `x-powered-by` left on, `trust proxy` set to `true`, Express `strict routing`/`case sensitive` mismatched with auth prefixes | A02 | A05 | API8 |
| JS-CFG-004 | Production source maps or dev mode shipped (`productionBrowserSourceMaps`, `NODE_ENV` forced to development, webpack devtool in prod) | A02 | A05 | API8 |
| JS-CFG-005 | Next.js `images.remotePatterns` wildcard / `dangerouslyAllowSVG`, permissive `serverActions.allowedOrigins` | A02 | A05 | API8 |
| JS-XXE-001 | XML parser with entity expansion | A02 | A05 | API8 |
| JS-INV-001 | Swagger/OpenAPI UI, GraphQL introspection or playground enabled without an environment guard | A02 | A05 | API9 always |
| JS-INV-002 | Older API version still mounted beside a newer one; debug/test routes registered unconditionally | A02 | A05 | API9 always |
| JS-SCA-001 | Dependency with a known advisory (bundled data) | A03 | A06 | - |
| JS-SCA-002 | End-of-life framework or Node version (`engines`, `.nvmrc`, `.node-version`, Dockerfile `FROM node:`) | A03 | A06 | API9 always |
| JS-SCA-003 | No lockfile for a package with dependencies | A03 | A08 | - |
| JS-SCA-004 | Unpinned specs: git/URL/tarball/`*`/`latest`/`x` | A03 | A08 | - |
| JS-SCA-005 | Direct dependency with an install script (`preinstall`/`install`/`postinstall`) | A03 | A08 | - |
| JS-SCA-006 | Lockfile `resolved` off the configured registry or `integrity` missing | A03 | A08 | - |
| JS-SCA-007 | Typosquat-shaped dependency name (edit distance to a popular package) | A03 | A08 | - |
| JS-CRY-001 | Weak hash (MD5/SHA-1) for passwords or tokens; fast hash for passwords | A04 | A02 | - |
| JS-CRY-002 | Weak cipher, ECB, `createCipher` (no IV), short keys | A04 | A02 | - |
| JS-CRY-003 | Static/hardcoded IV, salt or key material | A04 | A02 | - |
| JS-CRY-004 | `Math.random` for tokens, ids, passwords, OTPs | A04 | A02 | - |
| JS-CRY-005 | Low work factor (bcrypt cost < 10, PBKDF2 iterations below current guidance, scrypt N small) | A04 | A02 | - |
| JS-CRY-006 | TLS validation off (`rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, custom `checkServerIdentity` returning undefined) | A08 | A08 | API10 always |
| JS-CRY-007 | Plain HTTP for outbound calls carrying credentials or tokens | A04 | A02 | - |
| JS-INJ-001 | SQL injection | A05 | A03 | API8 |
| JS-INJ-002 | NoSQL operator/`$where` injection | A05 | A03 | API8 |
| JS-INJ-003 | Command injection | A05 | A03 | API8 |
| JS-INJ-004 | Code injection (`eval`, `Function`, `vm`, dynamic `require`) | A05 | A03 | API8 |
| JS-INJ-005 | Server-side template injection / render-options injection | A05 | A03 | API8 |
| JS-INJ-006 | Header injection (`Location`, `Set-Cookie`, CRLF) | A05 | A03 | API8 |
| JS-INJ-007 | XPath / LDAP injection | A05 | A03 | API8 |
| JS-XSS-001 | Reflected/stored XSS from server responses | A05 | A03 | - |
| JS-XSS-002 | Unescaped template output | A05 | A03 | - |
| JS-XSS-003 | DOM XSS (browser taint) | A05 | A03 | - |
| JS-XSS-004 | Framework escape hatch with non-literal input (`dangerouslySetInnerHTML`, `v-html`, `{@html}`, `bypassSecurityTrust*`) at REVIEW when not tainted | A05 | A03 | - |
| JS-VALID-001 | Route input reaches a sink or ORM with no schema validation on a framework that offers it (Fastify schema, NestJS ValidationPipe, zod etc.) | A05 | A03 | API8 |
| JS-DES-001 | Sensitive business flow (login, signup, password reset, OTP, checkout, invite, coupon) with no rate limit, captcha or lockout | A06 | A04 | API6 always |
| JS-RES-001 | No or very large body-size limit (`express.json({limit})`, `bodyLimit`, multer without `limits`) | A06 | A04 | API4 |
| JS-RES-002 | No rate limiting anywhere while auth endpoints exist (`express-rate-limit`, `@fastify/rate-limit`, `@nestjs/throttler`, `hono-rate-limiter`) | A06 | A04 | API4 |
| JS-RES-003 | Unbounded pagination (`limit`/`take`/`pageSize` from request with no cap); GraphQL without depth/complexity limits | A06 | A04 | API4 |
| JS-RES-004 | ReDoS: catastrophic regex literal on request input, or `new RegExp(taint)` | A06 | A04 | API4 |
| JS-RES-005 | Outbound call with no timeout in a request path | A06 | A04 | API4 |
| JS-SESS-001 | Cookie flags: missing `secure`/`httpOnly`, `sameSite: 'none'` without need | A07 | A07 | API2 |
| JS-SESS-002 | `express-session`/`cookie-session` with default/weak secret, `MemoryStore` in production, no `regenerate` on login (fixation) | A07 | A07 | API2 |
| JS-SESS-003 | JWT misuse: `decode` used for auth, `verify` without `algorithms`, `none` allowed, `ignoreExpiration`, weak HS secret | A07 | A07 | API2 |
| JS-SESS-004 | Passport/strategy `verify` callback that always succeeds; password compared with `==`/`===` or not constant-time | A07 | A07 | API2 |
| JS-SESS-005 | Auth token stored in `localStorage`/`sessionStorage` (browser) | A07 | A07 | - |
| JS-SEC-001 | Hardcoded secret/credential in code or committed `.env` | A07 | A07 | API2 |
| JS-SEC-002 | Secret exposed to the client bundle (`NEXT_PUBLIC_*`/`VITE_*`/`REACT_APP_*` holding a secret-shaped value, server env read in a `"use client"` file) | A07 | A07 | - |
| JS-DESER-001 | Unsafe deserialization | A08 | A08 | - |
| JS-PROTO-001 | Prototype pollution | A08 | A08 | - |
| JS-INT-001 | CDN `<script>`/`<link>` without SRI (HTML, JSX, Next.js `Script`) | A08 | A08 | - |
| JS-INT-002 | `message` listener with no origin check; `postMessage(data, '*')` with sensitive data | A08 | A08 | - |
| JS-CONSUME-001 | External API response (taint kind "external") reaches a sink or is stored/returned without validation | A08 | A08 | API10 always |
| JS-CONSUME-002 | Outbound client follows redirects to arbitrary hosts or trusts response URL/headers for decisions | A08 | A08 | API10 always |
| JS-LOG-001 | Log injection (tainted value in a log call) | A09 | A09 | - |
| JS-LOG-002 | Sensitive data logged (passwords, tokens, `authorization` header, whole `req.body`/`req.headers`) | A09 | A09 | - |
| JS-LOG-003 | Auth failure path (401/403/login failure) with no log call | A09 | A09 | - |
| JS-LOG-004 | No structured logging library and no request logging in a server package | A09 | A09 | - |
| JS-ERR-001 | Swallowed error (empty `catch`, `.catch(() => {})`, ignored callback `err`) | A10 | A04 | - |
| JS-ERR-002 | Error details returned to the client (`err.stack`/`err.message`/whole error object in a response; Express default handler in production) | A10 | A05 | API8 |
| JS-ERR-003 | Async handler on Express 4 (or Koa without error middleware) with no error wrapper: unhandled rejection hangs or crashes | A10 | A04 | - |
| JS-ERR-004 | Fail-open: an error inside an auth/permission check leads to `next()`/allow | A10 | A04 | - |
| JS-ERR-005 | No `process.on('unhandledRejection'/'uncaughtException')` and no framework error handler in a server package (low) | A10 | A04 | - |
| JS-NODE-001 | Framework not recognised: routes not extracted (REVIEW note finding, one per package) | A01 | A01 | API9 always |

Coverage check (each category has at least one rule): A01-A10 and API1-API10
are all present above. API9 is reached by JS-INV-001/002, JS-SCA-002 and
JS-NODE-001; API6 only by JS-DES-001; API10 by JS-CRY-006 and JS-CONSUME-*.

Severity and confidence: taint-confirmed findings are `high`/`medium` with
`confidence` unset (confirmed); presence-only and unknown-auth findings are
REVIEW; degraded mode makes every finding REVIEW.

## Browser analyzer

- Scope: files classified as browser code (see Detection). Runs the same
  solver with the browser source and sink tables.
- Vue, Svelte and Angular templates are not compiled: `v-html`, `{@html}`,
  `[innerHTML]` bindings are found by a template scan and linked to the
  component's script symbols by name; unresolved bindings are REVIEW.
- Findings carry no API tag (no route); they appear in the report under the
  `browser` framework result.

## SCA (`checks/jsengine/sca.py`)

- Lockfile parsers for npm v1/v2/v3, yarn classic and berry, pnpm (v6-v9
  formats). Every resolved package and version, direct or transitive, with
  the path from a direct dependency for the report. No lockfile: direct
  ranges from `package.json`, matched by the lowest version a range allows,
  REVIEW.
- `data/js_advisories.json`: curated, high-impact packages (frameworks,
  auth/JWT/session libraries, template engines, parsers, serializers,
  HTTP clients, common prototype-pollution victims), each entry with id,
  affected ranges (semver), fixed version, severity, summary, and a
  `data_date`. `tools/refresh_js_advisories.py` rebuilds it from public
  OSV data for the curated package list when run by hand (network only in
  that tool). The report states the data date and "known advisories for a
  curated package set only; run --sca for full coverage".
- EOL table (Node majors, Next.js/Express/Angular majors) dated in the same
  data file.
- Bundled third-party JS files that were excluded from analysis
  (`public/js/jquery-1.x.min.js`) get a version-banner check against the same
  data, like the C# engine's banner scan.

## OWASP mapping and tests

- New rows in `core/owasp_web.py` for every `JS-*` id, in a JavaScript block.
- `checks/jsengine/` is reached only from `languages/javascript/`, so the
  existing inventory rules attribute its ids to the `javascript` family with
  no inventory change (verify; add an `EXCLUDED_EDGES` entry if any other
  language imports a helper from it).
- New `tests/test_js_owasp_coverage.py`: the rule ids the inventory assigns
  to `javascript` map to every A01-A10, every 2021 category and every
  API1-API10 (API "api_surface" rules count because `javascript` is in
  `API_CAPABLE`); plus a mutation test proving a dropped category is named.
- Fixture end-to-end test: every A01-A10 and API1-API10 tag appears on
  findings from the synthetic fixture apps.
- README coverage table regenerated; `languages/javascript/README.md`
  rewritten for the new engine (frameworks, auth model, degraded mode,
  helper setup, what still needs a human).
- `core/allowlist.MISSING_AUTH_IDS` gains `JS-AUTHZ-001`.
- Shared ids (`AUTH-001`, `IDOR-001`, `CONFIG-002`, `CMD-001`, `PATH-001`,
  `SSRF-001`, `REDIRECT-001`) stop being emitted for JS once the
  replacements land; they stay defined for the other languages.

## Report

- Same tabs. Every route shows its handler body and an auth line naming the
  source (`app.use(passport.authenticate) at server.ts:40`,
  `APP_GUARD JwtAuthGuard`, `middleware.ts matcher /api/:path*`) or the
  unknown reason.
- Scan notes: helper version and mode, degraded banner, budget hits, files
  sent to the fallback frontend, excluded-file counts, advisory data date.

## Testing

- Synthetic fixture apps under `tests/fixtures/js/` with generic names: one
  per framework, a pnpm monorepo where the route and the query live in
  different workspace packages, a Next.js app with client and server
  components and server actions, a React/Vue browser app, an unrecognised
  `http.createServer` app, and lockfiles in each format.
- Unit tests per rule: positive, negative and REVIEW case, each seen failing
  before the rule exists.
- Helper tests skip cleanly when Node is absent (marker); a CI-style job
  with Node runs them. Degraded tests force the fallback by monkeypatching
  the helper finder, as the C# tests do.
- Regression: the behaviours pinned by today's Express/Hono/Next.js/sink
  tests (supertest guard, mount prefixes, method sniffing, the
  `app.get`-is-not-SSRF case) are carried over as tests against the new
  analyzers before the old ones are deleted.
- Linux run at the end of each plan.
- Acceptance: scans of public open-source JS/TS apps cloned into the session
  scratchpad only, never committed or named in the repo.

## Suggested plan split

1. Foundation: helper (protocol, IR, budgets, failure fallback), project
   model (workspaces, tsconfig, file set), degraded frontend, IR, findings
   constructor, Express and Hono routes plus auth, retire the old Express/
   Hono analyzers.
2. Remaining frameworks: Next.js (incl. server actions and matcher), Fastify,
   Koa, NestJS, node fallback, inventory routes; retire the old Next.js
   analyzer.
3. Taint: solver, tables, library models, all injection/XSS/path/SSRF/
   redirect/header/log/proto/regex/deser/XML rules; retire
   `dangerous_sinks.py`; IDOR, mass assignment, exposure.
4. Configuration, crypto, session/JWT, secrets, errors, logging, resources,
   business flows, inventory, API consumption.
5. Browser analyzer.
6. SCA (parsers, advisory data, refresh tool, EOL, banner scan), coverage
   test, README, end-to-end fixtures, acceptance.

## Decisions settled after the builder check

1. **Missing helper (user's decision).** Same as the C# engine: when JS/TS
   code is detected and the helper is unavailable (no Node, `npm ci` not run,
   probe fails), the scan exits 2 with install steps unless
   `--allow-degraded` is passed. The flag is shared by both engines and its
   help text becomes engine-neutral; `checks/jsengine/helper.py` gets a
   `preflight` like `checks/dnl/helper.py`. With the flag, the degraded mode
   above applies (REVIEW everywhere, banner, stderr `DEGRADED:` line).
2. **Overlap with generic checks (author's call).** The `javascript` family
   imports none of `checks/secrets.py`, `checks/crypto.py` or
   `checks/sca.py` today, so there is nothing to suppress: JS-SEC-*, JS-CRY-*
   and JS-SCA-* are the only secret/crypto/dependency rules on JS code. When
   `--sca` also runs, a JS-SCA-001 finding for the same package and version
   as an SCA-001 finding is dropped (osv-scanner is the more complete
   source); the data-free JS-SCA-002..007 always stay.
3. **Detection and `--framework` (author's call).** `detector.py` reads the
   root and every workspace `package.json` and returns any of `express`,
   `hono`, `nextjs`, `fastify`, `koa`, `nestjs`, `browser`, `node`, `deps`.
   `--framework <name>` forces that one analyzer and skips the others, as
   today; the old three names keep working.
4. **Shared files (author's call).** The plans assume other languages' rows
   may already be in `core/owasp_web.py`, the inventory and the README table
   when this lands; JS changes only add rows and regenerate the table, never
   rewrite others' rows. The `checks/jsengine` import check is a test
   (no module outside `languages/javascript` and `checks/jsengine` imports
   it), not a one-off look.
5. **Helper tests and CI (author's call).** Helper-dependent tests carry a
   `requires_node` pytest marker and skip when Node or the installed helper
   is missing. "Linux run at the end of each plan" means a Linux run with
   Node installed and the helper set up, so those tests actually run; a
   second run without Node covers the preflight and degraded paths.
6. **Allowlist matching (author's call).** `JS-AUTHZ-001` matches
   `--allow-path` case-insensitively, like DNL ids, because Express, Koa and
   Fastify route matching is case-insensitive by default; when the app sets
   case-sensitive routing the match is still case-insensitive (suppression
   errs towards the user's stated intent).
7. **Acceptance targets (author's call).** At least one deliberately
   vulnerable public Node app (to check findings are found) and two popular
   public apps on different frameworks (to check noise and false "safe" on
   auth), cloned into the session scratchpad, never named in the repo. Done
   means: every known-vulnerable route or flow in the vulnerable app is
   either found or REVIEW, and no route that is actually unauthenticated is
   reported protected in the other two (checked by hand on a sample).
8. **Fixtures (author's call).** One fixture app per framework covering that
   framework's route and auth rules; the end-to-end tag-coverage test asserts
   over the union of all fixtures, not per fixture.
9. **Vue/Svelte line mapping (author's call).** Findings and the report's
   code view point at the original `.vue`/`.svelte` file and line; virtual
   files never appear in output. The helper receives the line offset with
   each virtual file and the IR carries original positions.

## Left to the builder

- IR field names and the exact lowering; keep it close to `checks/dnl/ir.py`
  where the concepts match, but do not import from `checks/dnl/`.
- Whether `tools/ts-ir/dist/` is committed or built at setup.
- Budget defaults, size caps and the bundled-file heuristic.
- The curated advisory package list and the typosquat popular-package list.
- Severities per rule.
- Exact library-model and auth-library tables (start from the names in this
  document).
