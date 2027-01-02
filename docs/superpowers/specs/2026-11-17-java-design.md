# Java: full OWASP coverage on a tree-sitter Java engine

## Intent

The `java` family today is one analyzer, `languages/java/spring_analyzer.py`,
built on `javalang`. It is the deepest analyzer outside the C# engine (Spring
routes, method security, a regex `SecurityFilterChain` matcher walk, actuator,
CSRF, validation wiring, AOP self-invocation, entry points), but it has three
structural problems:

- **It silently drops modern Java.** `javalang` 0.13 parses Java 8 syntax only.
  Records, text blocks, switch expressions and `instanceof` patterns all raise
  `JavaSyntaxError` (verified), and `find_routes()` skips any file that fails
  to parse. Spring Boot 3 requires Java 17 and record DTOs are common, so whole
  controllers can vanish from a report with no warning: a false "safe".
- **No data flow.** Every sink rule (CMD-001, PATH-001, SSRF-001,
  REDIRECT-001, SQLI-001) is "a dangerous API called with a non-literal
  argument". Nothing traces request input to a sink.
- **Spring only.** JAX-RS (Jersey, RESTEasy, Quarkus, Dropwizard, Helidon,
  Open Liberty), plain servlets, WebFlux functional routing and
  interface-declared controllers produce no routes.

The README coverage table shows Java covering Web 2025 A01 A02 A03 A05 A06 A07
A08 and API1 API2 API3 API5 API7 API8 API9, with gaps A04 A09 A10 and API4
API6 API10.

The goal is a report on a Java codebase that is as complete and as
trustworthy as the C# engine's: every OWASP Web 2025 category (A01-A10) and
API 2023 category (API1-API10) reachable for Java and enforced by a test,
every rule tagged Web 2025 + Web 2021 + API 2023, real cross-file data flow,
and nothing silently skipped.

This is one of the per-language gap-filling projects (ASP.NET Core, Ruby, Go,
JavaScript, Java, Python, SQL), designed in parallel with the others; shared
files (`core/owasp_web.py`, `tests/owasp_inventory.py`, `README.md`,
`core/allowlist.py`, `requirements.txt`) are reconciled when each lands.

## Goals

- A Python engine (`checks/javaengine/`) that parses Java with
  `tree-sitter-java`, lowers it into an IR, and runs an interprocedural taint
  solver and rule modules over it. Modern Java syntax (through Java 21) parses;
  a syntax error costs only the region it sits in, and that cost is reported.
- Routes and effective auth for: Spring MVC / Boot (including
  interface-declared mappings and meta-annotations), Spring WebFlux (annotated
  and functional `RouterFunction`), Spring Security (servlet and reactive
  filter chains, method security), JAX-RS (which covers Jersey, RESTEasy,
  Quarkus REST, Dropwizard, Helidon, Open Liberty), and Servlet API servlets and
  filters (`@WebServlet`, `@WebFilter`, `web.xml` including
  `security-constraint`). Handler bodies resolved so the report shows code.
- A generic fallback: a Java codebase whose framework is not recognised still
  gets every non-route rule, with a REVIEW note that routes were not extracted.
- Offline SCA from `pom.xml` (parent POMs in the repo, properties,
  `dependencyManagement`, Spring Boot BOM-managed versions), Gradle
  (`build.gradle(.kts)`, `libs.versions.toml`, `gradle.lockfile`) and jars in
  the tree, against a bundled curated advisory file, plus data-free
  supply-chain rules. `--sca` (osv-scanner) stays available on top.
- Every existing Spring check is carried over (ported tests first) and the
  old `javalang` analyzer is retired: one route and auth model per scan.
- Every Web 2025 and API 2023 category reachable from the `java` family,
  enforced by a test; the README coverage row for `java` shows no gaps.
- Runs on Linux and Windows with no JDK and no network.

## Non-goals

- Kotlin, Groovy, Scala and Clojure source. `tree-sitter-java` does not read
  them. Their files are counted and named in a scan note ("N Kotlin files not
  analyzed"), never silently ignored.
- Micronaut, Struts 1/2, JSF, Vaadin, Play, Vert.x, Spark Java, Javalin, Jakarta
  EE EJB remote interfaces, gRPC service internals. Their code still gets the
  non-route rules through the generic fallback.
- Analyzing third-party jars or decompiling bytecode. Library behaviour comes
  from tables.
- Live vulnerability lookups in the default scan (that is `--sca`).
- Full Maven/Gradle evaluation: no executing build scripts, no resolving
  remote parent POMs or BOMs beyond the bundled Spring Boot table, no Gradle
  plugin logic. Unresolved versions are REVIEW.
- Expanding the JCA crypto scanner. `checks/crypto.py`,
  `checks/java_crypto_ast.py` and the `JC-*` rules stay as they are (tags
  only). The new A04 rules below are Spring Security / configuration checks,
  not JCA call checks, and never duplicate a `JC-*` rule.
- Proving exploitability. Findings remain pointers for a human reviewer.

## Anti-goals (a failure even if it "works")

- **A false "safe".** A route reported as authenticated when it is not, a sink
  silently skipped because a call did not resolve, a file or method silently
  dropped because it did not parse. Unknown is reported as REVIEW, never as
  clean. Noise is secondary.
- Two route or auth models for the same code that can disagree in one report
  (the old `spring_analyzer.py` and the new engine never both run).
- A scan that needs a JDK, network access, or runs project code (no `mvn`, no
  `gradle`, no executing build scripts).
- Touching `checks/dnl/`, `languages/dotnet*`, or the JC crypto scanner.
- Anything in the repo naming a client, engagement, target app, local path or
  person. All fixtures are synthetic.

## Constraints

- Public repo: generic fixtures, tests, docs and commit messages only. Prose
  uses `--`, never em-dashes.
- Real targets are read-only; scan outputs stay outside the repo.
- New runtime dependency: `tree-sitter-java` pinned in `requirements.txt`
  (prebuilt wheels, same pattern as the other tree-sitter grammars; the
  `tree-sitter` core is already pinned). If it cannot be imported, the Java
  analyzers emit one high-severity scan-error finding saying Java was not
  analyzed, never an empty result.
- `javalang` stays in `requirements.txt` because the crypto scanner still uses
  it; nothing new depends on it.
- Rule ids are quoted literals (the OWASP inventory reads source).
- `languages/java/` must not import `checks/crypto.py` or
  `checks/java_crypto_ast.py` (that would make every `JC-*` rule count for
  `java` in the inventory).
- Existing test suite stays green.

## Approaches

1. **tree-sitter-java frontend plus a Python IR and solver (chosen).** No JDK,
   same dependency pattern as the JS/Go/C#/Ruby parsers, parses current Java,
   error-tolerant (a broken region yields an `ERROR` node, the rest of the file
   is still a tree). No resolved types: calls resolve by imports, package and
   class names, declared field/local/parameter types and constructor-injected
   beans; whatever cannot be resolved is REVIEW. Cost: we write name
   resolution ourselves.
2. JVM helper (JavaParser with its symbol solver), like the Roslyn helper for
   C#. Resolved types, but needs a JDK on the scanning box, and type resolution
   is only reliable with the project's dependency jars, which a source-only
   review rarely has. It would still need option 1 as its fallback, so two
   frontends to maintain.
3. Keep `javalang` and fall back to tree-sitter for files it cannot parse. Two
   models of the same code that can disagree in one report.

The user picked option 1. Within it the user also chose: Spring (MVC, WebFlux,
Security) plus JAX-RS plus Servlets plus a generic REVIEW fallback (not
Micronaut/Struts/JSF, not Spring-only); a built-in offline SCA with a bundled
advisory file (osv-scanner stays as an extra); and new A04 rules in the Java
family for password storage, transport and signing-secret configuration
rather than counting the crypto family toward Java.

## Architecture

```
languages/java/                analyzers (spring, webflux, jaxrs, servlet,
                               java fallback, deps); thin, all share one model
checks/javaengine/             the engine (mirrors checks/dnl/ and the JS engine)
  project.py                   modules, source roots, build files, config files
  frontend.py                  tree-sitter-java -> IR, parse-error accounting
  ir.py                        IR dataclasses
  names.py                     import / package / type / bean name resolution
  taint_tables.py              sources, sinks, sanitizers, library models
  taint_solver.py              interprocedural solver over the IR
  routes_spring.py             Spring MVC + WebFlux annotated + functional
  routes_jaxrs.py
  routes_servlet.py            @WebServlet / @WebFilter / web.xml / registration beans
  security_spring.py           SecurityFilterChain / SecurityWebFilterChain model
  auth.py                      three-state effective-auth resolver
  config.py                    application*.properties|yml, Quarkus config, web.xml
  templates.py                 Thymeleaf / JSP / FreeMarker / Velocity scan
  entry_points.py              non-route entry points
  rules_*.py                   rule modules (see catalog)
  sca.py, data/java_advisories.json
  findings.py                  java_finding(): one constructor, sets confidence
tools/refresh_java_advisories.py   dated advisory refresh script (manual run)
```

### Model sharing

One `ProjectModel` per scan, built once and cached (the
`languages/dotnet_legacy/analyzers.py` pattern). Each registered analyzer
(`spring`, `webflux`, `jaxrs`, `servlet`, `java`, `deps`) asks the model for
its routes and findings. Project-wide findings (config, SCA, sinks outside any
route) are attributed to exactly one analyzer so they are not duplicated
across framework results: config and code findings to the first detected web
framework in the order spring, webflux, jaxrs, servlet, java; SCA and
supply-chain findings to `deps`.

### Detection (`languages/java/detector.py`)

- `detect_language`: unchanged (`pom.xml`/`build.gradle(.kts)` or any `.java`).
- `detect_frameworks` returns every match, from merged build-file dependencies
  across all modules, with source fallback (imports/annotations):
  - `spring`: `spring-webmvc`, `spring-boot-starter-web`, or
    `org.springframework.web.bind.annotation` imports.
  - `webflux`: `spring-webflux`, `spring-boot-starter-webflux`, or
    `RouterFunction`/`org.springframework.web.reactive` imports.
  - `jaxrs`: `javax.ws.rs`/`jakarta.ws.rs` APIs, Jersey, RESTEasy, `quarkus-rest`
    / `quarkus-resteasy*`, Dropwizard, Helidon, or `@Path` imports from those
    packages.
  - `servlet`: `javax.servlet`/`jakarta.servlet` imports of `HttpServlet`,
    `@WebServlet`, `Filter`, or a `web.xml`.
  - `java`: any Java codebase that matched none of the above (generic
    fallback).
  - `deps`: any `pom.xml`, Gradle build, or jar in the tree.
- Spring apps also hit `servlet` when they use raw servlets or filters; that
  is intended (servlet routes and filters are then part of the same model,
  reported under `servlet`).

### Project model (`project.py`)

- Modules: Maven `<modules>` recursively and Gradle `settings.gradle(.kts)`
  `include`, each with its source roots (`src/main/java`, plus
  `sourceSets`/`<sourceDirectory>` overrides when literal). Loose `.java` files
  outside any module form one implicit module.
- Test sources (`src/test/**`, `src/it/**`, `*Test.java` under a test root)
  are excluded from routes and taint findings; their count is a scan note.
  Build output (`target/`, `build/`, `out/`, `.gradle/`, `bin/`) is excluded.
  Generated sources that are committed under a source root are analyzed like
  any other code (OpenAPI-generated controller interfaces matter for routes).
- Configuration: `application.properties`/`.yml`/`.yaml` and
  `application-<profile>.*` and `bootstrap.*` per module (YAML via the existing
  YAML loader, multi-document `---` with `spring.config.activate.on-profile`
  understood), Quarkus `application.properties` with `%prod.`/`%dev.` prefixes,
  `web.xml`, `META-INF/microprofile-config.properties`.
- **Profiles.** When the active profile cannot be determined (the usual case),
  rules assume production: base config merged with any `prod`/`production`
  profile file, and dev/test/local profile files ignored except for secrets
  that look real (one severity lower). Each config fact keeps its source file
  and profile so a finding can say where it came from.

### IR and frontend (`ir.py`, `frontend.py`)

- IR shape follows `checks/dnl/ir.py` ideas but is its own module (no import
  from `checks/dnl/`): types (class, interface, enum, record, annotation type)
  with annotations, supertypes, fields, record components, methods,
  constructors, lambdas and anonymous classes as synthetic methods; statements
  and expressions as small dicts with `k` and `line`.
- Lowering covers modern Java: records (components become fields plus
  accessors), text blocks, switch expressions and pattern `case`s,
  `instanceof` patterns (binding variables carry the taint of the tested
  value), `var`, enhanced for, try-with-resources, lambdas and method
  references (taint flows through `map`/`forEach`/`Optional` by table),
  string concatenation, `String.format`/`formatted`/`StringBuilder`.
- **Parse errors.** Every `ERROR`/`MISSING` node is recorded with its file and
  line range. Methods whose body overlaps an error region are kept as far as
  they lowered, marked `partial`, and any finding inside them is REVIEW. A
  route whose handler or annotations overlap an error region is still listed,
  with auth unknown. The scan notes list every file with errors and the
  methods affected. A file that yields no tree at all is a REVIEW finding of
  its own, never skipped.

### Name resolution (`names.py`)

- Per file: package, single and on-demand imports, static imports, nested
  types. Per method: locals and parameters with declared types (`var` takes
  the initializer's resolvable type).
- A call `x.m(args)` resolves through, in order: the declared type of `x`
  (local, parameter, field, record component); for a field typed as an
  interface or abstract class, every in-repo implementation (Spring beans are
  usually injected by interface); `this`/`super` and the supertype chain;
  static calls by imported class; same-class calls.
- Spring Data repository interfaces (`extends JpaRepository`/`CrudRepository`/
  ...) have no body: derived query methods and `@Query` methods are modelled
  as sinks or safe calls by table, never as "unresolved = clean".
- Unresolved calls to project code pass taint from arguments and receiver to
  the result (conservative), and the finding that depends on them gets
  `confidence="REVIEW"` with the unresolved call named.

## Routes

All frameworks share: path joining through `core/paths.py`, handler body
resolved to file and range, path params, request-field names for
`extra_param_names`, and `Route.meta["api_surface"]`.

- **Spring MVC** (`routes_spring.py`):
  - Controllers: classes carrying `@RestController`/`@Controller`, directly or
    through an in-repo meta-annotation (an annotation type annotated with
    either, followed transitively).
  - Mappings on the method, or inherited from an in-repo interface or
    superclass method it overrides (OpenAPI-generated contracts).
  - Every path in an array-valued mapping becomes its own route (today only
    the first is kept). `value`/`path` aliases, `method` arrays, a bare
    `@RequestMapping` matching every verb (kept from today), `produces`/
    `consumes`, `params`/`headers` conditions recorded.
  - Prefixes: class-level `@RequestMapping`, `server.servlet.context-path`,
    `spring.mvc.servlet.path`, and `PathMatchConfigurer.addPathPrefix` when
    literal.
  - `api_surface`: true for `@RestController`, or a `@ResponseBody` method
    or class, or a `ResponseEntity`/`HttpEntity` return; false for a view
    return.
  - Spring Data REST: when `spring-boot-starter-data-rest` is present, every
    repository interface is an exported route set (`/{plural}`,
    `/{plural}/{id}`, CRUD verbs) unless `@RepositoryRestResource(exported =
    false)` or `RepositoryDetectionStrategy` says otherwise; `api_surface`
    true.
- **WebFlux**: annotated controllers as above. Functional routes:
  `RouterFunctions.route(...)`, `route().GET(...)...build()`, `nest`, `path`,
  `andRoute`, `RequestPredicates.GET/POST/...`, with the handler method
  reference or lambda resolved to its body. `api_surface` true.
- **JAX-RS** (`routes_jaxrs.py`): `@Path` on classes and methods, verb
  annotations (`@GET` ... `@PATCH`, `@HttpMethod` meta-annotations),
  `@ApplicationPath` prefix (and `quarkus.resteasy.path`/
  `quarkus.rest.path`), annotations inherited from in-repo interfaces,
  sub-resource locators (a `@Path` method with no verb: its return type's
  methods become routes under it). `api_surface` true unless `@Produces`
  is only `text/html`.
- **Servlets** (`routes_servlet.py`): `@WebServlet(urlPatterns/value)`,
  `web.xml` `servlet`/`servlet-mapping`, Spring `ServletRegistrationBean`,
  with `doGet`/`doPost`/`doPut`/`doDelete`/`service` as the handlers (one route
  per implemented verb; `service` overridden means every verb). Filters
  (`@WebFilter`, `web.xml` `filter-mapping`, `FilterRegistrationBean`, Spring
  `OncePerRequestFilter` beans) are not routes but are recorded with their URL
  patterns for the auth resolver and the Entry Points tab. `api_surface` false.
- **Generic fallback** (`java` analyzer): no routes; one `JAVA-FW-001` REVIEW
  finding per module that has a `main` method or a web-server dependency the
  scanner does not model.

### Entry points (`entry_points.py`)

Everything `_find_entry_points()` finds today (`@Scheduled`, Kafka/Rabbit/JMS
listeners, `@EventListener`, `@MessageMapping`, Spring for GraphQL mappings,
Spring Integration, custom Actuator `@Endpoint` operations), plus the ones its
README lists as manual: servlet filters and `HandlerInterceptor`s, Spring Cloud
Stream functional beans (`Function`/`Consumer`/`Supplier` `@Bean`s named in
`spring.cloud.function.definition` or bound in config), Quartz `Job`
implementations, raw `WebSocketHandler`s registered in a
`WebSocketConfigurer`, `CommandLineRunner`/`ApplicationRunner`, JMX
`@ManagedOperation`. Message-listener and GraphQL parameters are taint
sources (kind `message`), so sinks inside them are real findings, and sink
correlation uses the call graph instead of today's same-file line range.

## Auth (`auth.py`, `security_spring.py`)

Per route the resolver returns **protected** (with its source), **public**
(explicitly permitted, with its source), **unprotected**, or **unknown** (with
the reason). Unknown is never shown as protected: the missing-auth finding is
emitted at `confidence="REVIEW"` naming what could not be resolved. The
report's auth line names the source, for example
`SecurityFilterChain apiChain (SecurityConfig.java:42): /api/** authenticated`.

### Spring Security (servlet and reactive)

- Filter chains are parsed from the tree, not regex: `SecurityFilterChain`
  and `SecurityWebFilterChain` `@Bean` methods (lambda DSL and the older
  chained DSL with `.and()`), and the legacy `WebSecurityConfigurerAdapter.
  configure(HttpSecurity)`. Matchers built from local constants and
  `static final` fields resolve; anything else (loops, method calls) makes
  that chain unknown for the routes it might match.
- Multiple chains: `securityMatcher(...)`/`securityMatchers`/
  `requestMatcher(...)` and `@Order` decide which chain owns a request, in
  Spring's order; no `securityMatcher` means "any request".
- Rules within a chain: `requestMatchers`/`antMatchers`/`mvcMatchers`/
  `regexMatchers`/`pathMatchers` (with `HttpMethod`), `anyRequest()`, first
  match wins; `permitAll`, `denyAll`, `authenticated`, `fullyAuthenticated`,
  `hasRole`/`hasAnyRole`/`hasAuthority`/`hasAnyAuthority`, `access(...)`
  (SpEL or `AuthorizationManager`: protected unless it is `permitAll`/`true`;
  custom managers go through the never-denies check), `anonymous()` (public).
  Ant patterns as today (`**`, `*`, `{var}`), plus `PathPatternParser`
  semantics for WebFlux and Spring 6.
- `WebSecurityCustomizer` `web.ignoring()` and `@Bean` `WebSecurity` ignore
  rules: matching routes are **unprotected with no filters at all** (worse than
  `permitAll`), reported as such.
- Spring Boot default: when `spring-boot-starter-security` (or
  `spring-security-config` with `@EnableWebSecurity`) is present and no chain
  bean exists anywhere in the repo, every route is protected by the default
  chain (form login, authenticated), source "Spring Boot default security".
  When a chain exists only in a dependency (an unresolved
  `@Import`/auto-configuration), routes are unknown.
- Method security: `@PreAuthorize`/`@PostAuthorize`/`@Secured`/
  `@RolesAllowed` count only when enabled (`@EnableMethodSecurity` default
  pre/post on; `@EnableGlobalMethodSecurity(prePostEnabled/securedEnabled/
  jsr250Enabled)` per flag; `@EnableReactiveMethodSecurity`). Annotation
  present but not enabled is the AUTH-002 shape (`JAVA-AUTHZ-003`).
  `@PreAuthorize("permitAll()")`/`("true")` is public. Class-level and
  meta-annotations apply. Same-class self-invocation of a secured method
  bypasses the proxy (`JAVA-AUTHZ-005`, today's PROXY-001).
- A route is protected if either the URL rules or effective method security
  protect it; a URL-level `permitAll` with method security is protected by the
  method annotation.
- `HandlerInterceptor`s and custom `OncePerRequestFilter`s that inspect
  auth are unknown unless the never-denies check proves they always pass
  (`preHandle` returning `true` on every path, filter always calling
  `chain.doFilter`), which is reported as `JAVA-AUTHZ-002`.

### JAX-RS

- `@RolesAllowed`/`@PermitAll`/`@DenyAll` (class and method, method wins).
  They are enforced only when the runtime enforces them: Quarkus, Jakarta EE
  servers, Dropwizard with `RolesAllowedDynamicFeature`, Jersey with
  `RolesAllowedDynamicFeature` registered. Jersey/RESTEasy standalone with no
  registration found: unknown, with the reason.
- Quarkus: `@Authenticated`, `quarkus.http.auth.permission.<name>.paths/
  policy/methods`, `quarkus.http.auth.policy.<name>.roles-allowed`,
  `quarkus.security.jaxrs.deny-unannotated-endpoints`.
- `ContainerRequestFilter` `@Provider`s, global or `@NameBinding`-bound: unknown
  unless the never-denies check proves they always pass, or they call
  `abortWith` on a missing principal (protected, source named).

### Servlets and `web.xml`

- `security-constraint` / `web-resource-collection` `url-pattern` and
  `http-method`/`http-method-omission`, `auth-constraint` (empty = deny all,
  absent = public), `@ServletSecurity`/`@HttpMethodConstraint`,
  `login-config`. A constraint that lists `http-method`s protects only those
  verbs; the others are unprotected (verb tampering, `JAVA-AUTHZ-007`).
- Filters mapped onto the route's URL that perform auth are treated like JAX-RS
  filters above.

## Taint (`taint_tables.py`, `taint_solver.py`)

Interprocedural, summary-based, across all modules. Taint kinds: `request`
(HTTP input), `message` (listener and GraphQL payloads), `external` (responses
from outbound HTTP clients, for API10). Summaries per method (which parameters
reach the return value, fields and sinks), fixed-point over the call graph with
a depth and time budget; budget hits are scan notes and the findings they cut
short are REVIEW.

### Sources

- Spring: every handler parameter bound from the request, annotated or not
  (`@RequestParam`, `@PathVariable`, `@RequestBody`, `@RequestHeader`,
  `@CookieValue`, `@ModelAttribute`, `@RequestPart`, `@MatrixVariable`, and
  unannotated simple or complex parameters, which Spring binds too); complex
  types tainted in every field. Excluded: `Principal`/`Authentication`/
  `@AuthenticationPrincipal`, `Model`, `HttpServletResponse`, `Locale`,
  `BindingResult`, `Pageable` (tracked separately for paging rules).
  `MultipartFile.getOriginalFilename/getInputStream/getBytes`.
- Servlet API: `HttpServletRequest.getParameter*/getHeader*/getCookies/
  getQueryString/getRequestURI/getRequestURL/getPathInfo/getInputStream/
  getReader/getPart*`, `Cookie.getValue`.
- WebFlux: `ServerRequest.pathVariable/queryParam/bodyToMono/bodyToFlux/
  formData/headers/cookies`, `ServerHttpRequest`, `ServerWebExchange`.
- JAX-RS: `@QueryParam`, `@PathParam`, `@FormParam`, `@HeaderParam`,
  `@CookieParam`, `@MatrixParam`, `@BeanParam`, the entity parameter,
  `UriInfo`, `HttpHeaders`, `ContainerRequestContext`.
- Entry points: listener payloads and headers, GraphQL `@Argument`s
  (kind `message`).
- External: return values of `RestTemplate`, `WebClient`, Feign clients,
  `java.net.http.HttpClient`, Apache HttpClient, OkHttp, JAX-RS client
  (kind `external`).
- Second-order (stored) taint is not modelled; values read from the database
  are clean. Stated in the README as manual.

### Sinks and sanitizers

- **SQL**: JDBC `Statement.execute*/addBatch`, `Connection.prepareStatement/
  prepareCall/nativeSQL` with a tainted string; `JdbcTemplate`/
  `NamedParameterJdbcTemplate`/`JdbcClient` query/update/execute methods;
  `EntityManager.createQuery/createNativeQuery`; Hibernate `Session.
  createQuery/createNativeQuery/createSQLQuery`; jOOQ `DSL.sql/field/
  condition(String)` and `fetch(String)`; MyBatis `${...}` in mapper XML and in
  `@Select`/`@Update`/... annotations (the mapper method's parameters are the
  taint entry); Spring Data `@Query(nativeQuery = true)` with SpEL
  concatenation. Bound parameters (`?`, `:name`, `#{}`), Criteria API and
  derived queries are safe. `ORDER BY` from request input (`Sort.by(taint)`
  in a native query, `Pageable` sort into native SQL) is a separate,
  lower-severity rule.
- **Command**: `Runtime.exec`, `ProcessBuilder` (constructor and `command`),
  commons-exec `CommandLine.parse`. A tainted single string through a shell
  (`sh -c`, `cmd /c`) is high; a tainted argument in an array is medium.
- **Expression and code**: SpEL `ExpressionParser.parseExpression` (high with
  `StandardEvaluationContext` or no context, medium with
  `SimpleEvaluationContext`), OGNL, MVEL, JEXL, Jakarta EL
  (`ELProcessor.eval`, `ExpressionFactory.createValueExpression`),
  `ScriptEngine.eval`, `GroovyShell.evaluate`.
- **Template injection**: a template built from tainted input
  (`new Template(...)` in FreeMarker, `Velocity.evaluate`,
  `TemplateEngine.process` on a string template); a Spring MVC handler
  returning a view name built from request input (Thymeleaf `__${...}__`
  preprocessing), including `"redirect:" + taint` handled under redirects.
- **JNDI**: `InitialContext.lookup`/`DirContext.lookup` and
  `JndiTemplate.lookup` with taint.
- **LDAP**: `DirContext.search` filter, `LdapTemplate.search/searchForObject`
  with a string filter; `LdapEncoder.filterEncode`, `LdapQueryBuilder`,
  `EqualsFilter` cleanse.
- **XPath**: `XPath.evaluate/compile`, dom4j `selectNodes`.
- **Path**: `new File`, `Paths.get`, `Path.of`, `Path.resolve`,
  `FileInputStream/FileOutputStream/FileReader/FileWriter/RandomAccessFile`,
  `Files.*` on a path built from taint, `ResourceLoader.getResource`,
  `FileSystemResource`, `ServletContext.getResource*`,
  `MultipartFile.transferTo`, zip slip (`ZipEntry.getName`/`JarEntry` into a
  path). `FilenameUtils.getName`, `Path.getFileName`, and `normalize()` plus a
  `startsWith(base)` check on the same value cleanse.
- **Redirect**: `sendRedirect`, `"redirect:" + taint`, `RedirectView`,
  `ResponseEntity`/`ServerResponse` `Location` header, JAX-RS
  `Response.seeOther/temporaryRedirect/location`. A host allowlist or a
  relative-only check (`startsWith("/") && !startsWith("//")`) cleanses.
- **SSRF**: `RestTemplate`, `WebClient` (`uri(...)`, `baseUrl`), `URL.
  openConnection/openStream`, `java.net.http.HttpRequest.newBuilder(URI)`,
  Apache `HttpGet/HttpPost/...`, OkHttp `Request.Builder.url`, JAX-RS client
  `target`, Feign with a `URI` parameter. A host allowlist on the parsed URI
  cleanses; a scheme-only check does not.
- **Header and response splitting**: `setHeader/addHeader/addCookie` and
  `ResponseEntity.header` with taint (low; most containers reject CRLF).
- **XSS**: `HttpServletResponse.getWriter().print/write` and
  `getOutputStream` with taint where the content type is HTML or unset; a
  `@ResponseBody`/JAX-RS method returning a tainted `String` with an HTML
  `produces`; template output (below). `HtmlUtils.htmlEscape`, OWASP Java
  Encoder `Encode.forHtml*`, commons-text `StringEscapeUtils.escapeHtml4`
  cleanse for HTML contexts.
- **Logs**: SLF4J, Log4j 2, Logback, JUL, commons-logging calls (see A09).
- **Deserialization**: `ObjectInputStream.readObject/readUnshared` (high when
  the stream comes from taint, medium otherwise; an `ObjectInputFilter` or
  `ValidatingObjectInputStream` with an accept list on the same stream
  mitigates), `XMLDecoder`, XStream `fromXML` without an allow list or with
  `allowTypesByWildcard("**")`, SnakeYAML `new Yaml()`/`new Constructor(...)`
  `load*` before 2.0 or without `SafeConstructor`, Kryo with
  `setRegistrationRequired(false)`, Hessian/Burlap, Spring `HttpInvoker`/RMI
  exporters, Jackson default typing and `@JsonTypeInfo(use = CLASS/
  MINIMAL_CLASS)` (today's DESER-001) and `ObjectMapper.readValue` into
  `Object`/`Serializable` with default typing on.
- **XXE**: `DocumentBuilderFactory`, `SAXParserFactory`, `XMLInputFactory`,
  `TransformerFactory`, `SchemaFactory`, `XMLReader`, dom4j `SAXReader`, JDOM
  `SAXBuilder`, JAXB `Unmarshaller` over an unsafe source. Hardening is
  tracked on the factory variable through the method and through in-repo
  helper methods that receive it (`disallow-doctype-decl`,
  `external-general-entities`, `setExpandEntityReferences(false)`,
  `ACCESS_EXTERNAL_DTD`/`ACCESS_EXTERNAL_SCHEMA` = "",
  `XMLConstants.FEATURE_SECURE_PROCESSING` for Transformer/Schema,
  `SUPPORT_DTD=false`). A factory handed to an unresolved configurator is
  REVIEW. High when the parsed input is tainted, medium otherwise. Today's
  XML-001 media-type flag becomes a note on the route, not a finding.

### Templates (`templates.py`)

Thymeleaf (`templates/**/*.html`: `th:utext`, `[(${...})]`, `th:attr`/`th:href`
with `javascript:` risk), JSP (`<%= %>`, EL `${}` outside `<c:out>`,
`<c:out escapeXml="false">`, `fn:escapeXml` absence), FreeMarker (`?no_esc`,
`<#noautoesc>`, auto-escaping off in config), Velocity (`$var` with no escape
tool). Template variables link to the model attributes the handler sets
(`model.addAttribute("x", v)`, `ModelAndView.addObject`, `@ModelAttribute`
methods, request attributes) by name and view name; a linked tainted value is
a confirmed finding, an unescaped output whose value cannot be linked is
REVIEW.

## Object-level and property-level (API1, API3, API6)

- **IDOR** (`JAVA-AUTHZ-004`): a route parameter or bound id reaching a
  repository or DAO load (`findById`, `getById`, `getReferenceById`,
  `findOne`, `EntityManager.find`, a `JdbcTemplate` query keyed on it) with no
  ownership check on the path: no comparison against the current principal
  (`Principal`, `Authentication`, `@AuthenticationPrincipal`,
  `SecurityContextHolder`), no `@PreAuthorize`/`@PostAuthorize`/
  `@PostFilter` expression referencing the id or `returnObject`, no derived
  query that also takes the owner (`findByIdAndOwner...`), no
  `PermissionEvaluator`/ACL call. Unresolvable service layers are REVIEW.
- **Mass assignment** (`JAVA-AUTHZ-009`): a JPA `@Entity` (or
  a type mapped as a MongoDB `@Document`) bound directly as `@RequestBody`,
  `@ModelAttribute` or an unannotated complex parameter, or a request DTO
  copied onto an entity with `BeanUtils.copyProperties`/ModelMapper/MapStruct
  with no ignore list; `@InitBinder` `setDisallowedFields` (deny list) is
  REVIEW, `setAllowedFields` is fine; Jackson `@JsonIgnoreProperties`/
  `@JsonProperty(access = READ_ONLY)` on the sensitive fields is fine.
- **Excessive exposure**: an entity with sensitive-looking fields
  (`password*`, `*hash`, `*token`, `*secret`, `isAdmin`, `role*`, `ssn`) and no
  `@JsonIgnore`/`WRITE_ONLY` returned from an API route, or exported through
  Spring Data REST.
- **Client-controlled authorization**: a role or admin decision read from
  request input (`request.getParameter("role")`, an `X-User-Role` header, a
  body field) compared in a branch that leads to a privileged call.

## Configuration rules (`config.py` plus Spring Security model)

- **CORS**: bare `@CrossOrigin`/`origins = "*"`; `allowedOriginPatterns("*")`
  or a reflected origin with `allowCredentials(true)`;
  `CorsConfiguration.setAllowedOrigins(List.of("*"))`;
  `quarkus.http.cors.origins=*` (Quarkus 3 `/.*/`).
- **CSRF**: `csrf().disable()`/`csrf(c -> c.disable())`/
  `csrf(AbstractHttpConfigurer::disable)` on a chain that also has session or
  cookie auth (form login, `oauth2Login`, remember-me, session policy not
  `STATELESS`); `ignoringRequestMatchers("/**")`-style broad exemptions;
  servlet or Spring MVC form apps with a session and no CSRF mechanism
  (REVIEW). Today's same-method downgrade logic becomes a per-chain check.
- **Security headers**: `headers().disable()`, `frameOptions().disable()`
  on a chain serving HTML, no CSP on HTML apps (low).
- **Actuator and management**: sensitive endpoints exposed (today's AUTH-004
  list), actuator base path resolving to public or ignored (today's
  AUTH-005), `management.endpoint.env.show-values=ALWAYS`,
  `management.endpoint.health.show-details=always` (low), Jolokia, management
  port shared with the app and no auth.
- **Dev features in production**: `spring.h2.console.enabled=true` (high with
  `web-allow-others`), `spring-boot-devtools` as a runtime dependency,
  `debug=true`/`trace=true`, Quarkus dev UI flags in the prod profile.
- **Inventory (API9)**: springdoc/springfox/Swagger UI present with no
  production disable (`springdoc.swagger-ui.enabled`/`springdoc.api-docs.
  enabled` default on when the dependency is present), GraphiQL enabled,
  GraphQL introspection on (default true) on a public endpoint, an older API
  version (`/v1/`) still mapped beside a newer one, test or debug controllers
  (`@Profile("dev")` absent on a class named `*Debug*`/`*Test*Controller`).
- **Errors**: `server.error.include-stacktrace=always`,
  `include-message=always`, `include-exception=true`,
  `include-binding-errors=always`; Quarkus `quarkus.http.unhandled-error-
  content-type`-style dev error pages in prod.
- **Session and cookies**: `server.servlet.session.cookie.secure=false`,
  `http-only=false`, `same-site=none` without `secure`; cookies created in code
  without `Secure`/`HttpOnly` (today's AUTH-006, now on the cookie variable
  through helpers); `sessionFixation().none()`; remember-me with a literal
  key; session timeout above 24 hours (low).
- **JWT and tokens**: JJWT `parse()`/`parseClaimsJwt`/`parseUnsecuredClaims`/
  `unsecured()` used for authentication, a parser with no verification key;
  auth0 java-jwt `JWT.decode(...)` used for auth instead of a `JWTVerifier`,
  `Algorithm.none()`; Nimbus `NimbusJwtDecoder.withSecretKey` with a key
  shorter than 256 bits or a literal; a custom `JwtDecoder` that builds a `Jwt`
  without verifying; validators replaced so issuer or expiry is not checked
  (low).
- **Authentication code**: an `AuthenticationProvider.authenticate` or
  `UserDetailsService`-based check that returns an authenticated token on
  every path; passwords compared with `equals` (low); LDAP anonymous or
  unauthenticated bind used for login.
- **A04 (web and Spring Security crypto configuration, not JCA)**: password
  storage with `NoOpPasswordEncoder`, `{noop}`/`{plain}` prefixes,
  `User.withDefaultPasswordEncoder()`, `StandardPasswordEncoder`,
  `MessageDigestPasswordEncoder`, `LdapShaPasswordEncoder`,
  `Md4PasswordEncoder`, `BCryptPasswordEncoder` strength below 10,
  `Pbkdf2PasswordEncoder` with low iterations; HSTS disabled
  (`httpStrictTransportSecurity().disable()`/`hsts(h -> h.disable())`);
  `server.ssl.enabled=false` or `requiresChannel` absent while basic or form
  auth is configured and no proxy TLS signal is found (low, REVIEW);
  outbound `http://` URLs that carry credentials, tokens or basic auth;
  session/JWT HMAC secrets under 256 bits read from config.
- **Secrets**: literal `spring.datasource.password`, `*.secret`,
  `*.api-key`, `jwt.*`, `*.client-secret` in `application*` files (values
  that are `${...}` placeholders, vault/config-server references or empty are
  fine); literal defaults in `@Value("${x:literal}")`; literal passwords in
  `InMemoryUserDetailsManager`/`User.withUsername(...).password(...)`;
  hardcoded credentials in code reuse the detection patterns of
  `checks/secrets.py` where they fit (imported for its patterns only; ids
  emitted are `JAVA-SEC-*`). Check that this import does not make
  `SECRET-*` count for `java` in the inventory; if it does, copy the
  patterns or add an `EXCLUDED_EDGES` entry.

## Resource consumption (API4) and business flows (API6)

- Unbounded body or upload limits: `spring.servlet.multipart.max-file-size`/
  `max-request-size=-1`, `server.tomcat.max-swallow-size=-1`,
  `max-http-form-post-size=-1`, `spring.codec.max-in-memory-size` very large or
  `-1`, Quarkus `quarkus.http.limits.max-body-size` very large.
- No rate limiting anywhere (Bucket4j, Resilience4j `RateLimiter`, Spring Cloud
  Gateway `RequestRateLimiter`, a servlet filter or interceptor whose name or
  body indicates throttling) while login, token, password-reset or OTP
  endpoints exist.
- Unbounded paging: `spring.data.web.pageable.max-page-size` raised very high,
  `@PageableDefault(size = ...)` very high, `PageRequest.of(page, size)` with a
  request-tainted `size` and no cap, `findAll()` returning a whole table from
  an API route (REVIEW); GraphQL without depth or complexity instrumentation.
- ReDoS: `Pattern.compile`/`String.matches`/`replaceAll` with a tainted
  pattern; nested-quantifier literals applied to request input.
- Outbound calls in a request path with no timeout: `RestTemplate` on the
  default request factory, `WebClient` with no `responseTimeout`,
  `HttpURLConnection` without `setConnectTimeout`/`setReadTimeout`,
  `java.net.http.HttpClient` without `connectTimeout` and requests without
  `timeout`, Feign with no options.
- Archive or decompression of request input with no size cap (zip bomb,
  REVIEW).
- **Sensitive business flows (API6)**: login, signup, password reset, OTP
  verification, checkout, coupon or invite endpoints (by path, handler name
  and the auth APIs they call) with no rate limit, CAPTCHA verification or
  lockout (`AuthenticationFailureBadCredentialsEvent` listeners counting
  failures, a lockout field on the user).

## API consumption (API10)

- A value of kind `external` reaching a sink (SQL, command, path, redirect,
  template, deserialization) or returned to the client without validation.
- Outbound clients configured to follow redirects to any host
  (`HttpClient.Redirect.ALWAYS`, Apache `LaxRedirectStrategy`) when the
  response drives a decision or is returned.
- TLS validation off stays with the crypto family's `JC-011`, not duplicated.

## Logging (A09) and error handling (A10)

- **Log injection**: tainted input in a logging call. Parameterized messages
  (`log.info("x {}", v)`) are safe for structure but still carry CRLF, so they
  are flagged at lower severity unless the logging config escapes it (Logback
  `%replace`/`%enc`-style patterns, Log4j 2 `%encode{}{CRLF}`, a JSON encoder).
- **Sensitive data in logs**: passwords, tokens, `Authorization` headers,
  whole request bodies or `HttpServletRequest`/headers maps, and entities with
  sensitive fields passed to a log call (by name and declared type). Keys and
  key material stay with `JC-016`.
- **Auth events not logged**: an `AuthenticationFailureHandler`,
  `AccessDeniedHandler`, `AuthenticationEntryPoint` or a handler returning
  401/403 with no log call on the path; no listener for
  `AbstractAuthenticationFailureEvent`/`AuthorizationDeniedEvent` and no
  failure handler at all while login exists (low).
- **Logging framework risk**: Log4j 2 with lookups enabled
  (`log4j2.formatMsgNoLookups` absent on vulnerable versions is an SCA
  finding; `${jndi:` or `${ctx:` patterns in `log4j2.xml` layouts with request
  data are flagged here).
- **Swallowed exceptions**: empty `catch`, a `catch` that only calls
  `printStackTrace`, or `catch (Exception|Throwable)` that neither rethrows,
  logs nor returns an error, inside request handling or security code.
- **Error details to the client**: `e.getMessage()`/`e.toString()`/stack trace
  written to the response or returned from an `@ExceptionHandler`/
  `ExceptionMapper`, `printStackTrace(response.getWriter())`, and the
  `server.error.*` settings above.
- **Fail-open**: a `catch` inside an auth or permission check (filter,
  interceptor, voter, `AuthorizationManager`, `@PreAuthorize` bean method) that
  continues the chain or returns `true`/`GRANTED`.
- **No global handler**: an API with no `@ControllerAdvice`/
  `@RestControllerAdvice`, no JAX-RS `ExceptionMapper`, and no
  `server.error`/`error-page` configuration (low).

## SCA and supply chain (`sca.py`)

- **Resolution.** Maven: in-repo parent chains, `<properties>` (including
  `${project.version}` and properties inherited from the parent),
  `dependencyManagement` and imported BOMs. Spring Boot's
  `spring-boot-dependencies` BOM (parent or `import`) and the Gradle
  `io.spring.dependency-management`/`platform(...)` equivalents resolve
  through a bundled table: for each supported Boot minor line, the managed
  versions of the curated packages. Gradle: string and map notation,
  `libs.versions.toml` aliases and `version.ref`, `ext` properties,
  `gradle.properties`, `gradle.lockfile` for transitive versions. Jars in the
  tree: Maven coordinates from `META-INF/maven/**/pom.properties` inside the
  jar, else `MANIFEST.MF` `Implementation-*`, else the file name. A dependency
  whose version cannot be resolved is a REVIEW finding naming it, not dropped.
- **Advisories** (`data/java_advisories.json`): a curated set of high-impact
  Maven coordinates (Log4j 2, Spring Framework/Boot/Security, Jackson
  databind, commons-collections, commons-text, XStream, SnakeYAML, Struts,
  Tomcat embed, Netty, Hibernate Validator, Shiro, Fastjson, H2, Logback,
  Bouncy Castle only where the crypto family does not already inventory it,
  ...), each entry with id, affected ranges in Maven version ordering
  (`ComparableVersion` semantics implemented in Python), fixed version,
  severity, summary, and a `data_date`. `tools/refresh_java_advisories.py`
  rebuilds it from public OSV data for the curated list when run by hand
  (network only in that tool). The report states the data date and "known
  advisories for a curated package set only; run --sca for full coverage".
- **End of life**: Spring Boot and Spring Framework lines (replaces today's
  CONFIG-003 bucketing with a dated table), Java versions from
  `maven.compiler.release/source`, `java.version`, Gradle
  `sourceCompatibility`/toolchains, `.java-version`, `.sdkmanrc`, Dockerfile
  `FROM` JDK/JRE images, Jakarta EE / `javax` servlet API levels.
- **Data-free supply-chain rules**: dynamic versions (`LATEST`, `RELEASE`,
  `1.+`, `latest.release`, open ranges `[1.0,)`), `SNAPSHOT` dependencies in a
  non-SNAPSHOT build, repositories or plugin repositories over `http://`
  (including Gradle `allowInsecureProtocol = true`), `mavenLocal()` in a
  build (low), Gradle wrapper `distributionUrl` over http or with no
  `distributionSha256Sum`, Maven wrapper with no `distributionSha256Sum`,
  `system`-scoped dependencies and unidentified jars committed to the repo
  (REVIEW), no `gradle/verification-metadata.xml` and no Maven checksum
  policy (info).

## Rule catalog (minimum set; builder may add)

All new ids are `JAVA-<FAMILY>-NNN`, quoted literals, created through
`checks/javaengine/findings.java_finding`. Category pairs mirror the DNL and
JS rows for the same risk so one risk reads the same in every language. "API"
is the API 2023 code; "always" means the tag is emitted without an API
surface.

| Id | Rule | 2025 | 2021 | API |
|---|---|---|---|---|
| JAVA-AUTHZ-001 | Route unprotected (or unknown, at REVIEW) | A01 | A01 | API5 |
| JAVA-AUTHZ-002 | Filter, interceptor, provider, voter or `AuthorizationManager` never denies | A01 | A01 | API5 |
| JAVA-AUTHZ-003 | Method-security annotations used but not enabled (was AUTH-002) | A01 | A01 | API5 |
| JAVA-AUTHZ-004 | Object loaded by request id with no ownership check (IDOR) | A01 | A01 | API1 |
| JAVA-AUTHZ-005 | Same-class call bypasses the security or transaction proxy (was PROXY-001) | A01 | A01 | API5 |
| JAVA-AUTHZ-006 | Role or admin decision read from client-controlled input | A01 | A01 | API5 |
| JAVA-AUTHZ-007 | `web.xml` constraint covers only some HTTP methods (verb tampering) | A01 | A01 | API5 |
| JAVA-AUTHZ-008 | Route excluded from security entirely (`web.ignoring()`) | A01 | A01 | API5 |
| JAVA-AUTHZ-009 | Mass assignment: entity bound from the request or copied without an ignore list | A06 | A04 | API3 |
| JAVA-AUTHZ-010 | Excessive exposure: entity with sensitive fields returned or exported by Spring Data REST | A06 | A04 | API3 |
| JAVA-CSRF-001 | CSRF disabled or absent on a session/cookie-authenticated chain (was AUTH-003) | A01 | A01 | - |
| JAVA-PATH-001 | Path traversal / zip slip | A01 | A01 | - |
| JAVA-REDIR-001 | Open redirect | A01 | A01 | - |
| JAVA-SSRF-001 | SSRF | A01 | A10 | API7 always |
| JAVA-CFG-001 | CORS: any origin, reflected origin, worse with credentials (was CONFIG-002) | A02 | A05 | API8 |
| JAVA-CFG-002 | Security headers disabled (all headers, frame options, no CSP on HTML) | A02 | A05 | API8 |
| JAVA-CFG-003 | Sensitive actuator endpoints exposed or public (was AUTH-004/005) | A02 | A05 | API8 |
| JAVA-CFG-004 | Dev features in production (H2 console, devtools, `debug`, dev UI) | A02 | A05 | API8 |
| JAVA-VALID-001 | Validation not wired (`@Validated`/`@Valid` missing, was VALID-001/002) | A05 | A03 | - |
| JAVA-XXE-001 | XML parser without external-entity hardening | A02 | A05 | API8 |
| JAVA-INV-001 | Swagger/OpenAPI UI, GraphiQL or GraphQL introspection enabled in production | A02 | A05 | API9 always |
| JAVA-INV-002 | Older API version still mapped; debug/test controllers unguarded | A02 | A05 | API9 always |
| JAVA-SCA-001 | Dependency with a known advisory (bundled data) | A03 | A06 | - |
| JAVA-SCA-002 | End-of-life Spring Boot/Framework, Java or servlet API level | A03 | A06 | API9 always |
| JAVA-SCA-003 | Dependency version not resolvable in the repo (REVIEW) | A03 | A06 | - |
| JAVA-SCA-004 | Dynamic or SNAPSHOT versions | A03 | A08 | - |
| JAVA-SCA-005 | Repository or wrapper download over http / without checksum | A03 | A08 | - |
| JAVA-SCA-006 | Unidentified or system-scoped jars committed to the repo | A03 | A08 | - |
| JAVA-CRY-001 | Weak or plaintext password storage (`NoOpPasswordEncoder`, `{noop}`, low BCrypt strength, ...) | A04 | A02 | - |
| JAVA-CRY-002 | HSTS disabled or TLS off while credentials are in use | A04 | A02 | - |
| JAVA-CRY-003 | Credentials or tokens sent over outbound plain HTTP | A04 | A02 | - |
| JAVA-CRY-004 | Short or literal HMAC signing secret for sessions or JWTs | A04 | A02 | - |
| JAVA-INJ-001 | SQL / JPQL / HQL / MyBatis `${}` injection | A05 | A03 | API8 |
| JAVA-INJ-002 | `ORDER BY` or sort column from request input into native SQL (was SORT-001) | A05 | A03 | API8 |
| JAVA-INJ-003 | Command injection | A05 | A03 | API8 |
| JAVA-INJ-004 | Expression / code injection (SpEL, OGNL, MVEL, JEXL, EL, ScriptEngine, Groovy) | A05 | A03 | API8 |
| JAVA-INJ-005 | Server-side template injection, including view-name injection | A05 | A03 | API8 |
| JAVA-INJ-006 | LDAP / XPath injection | A05 | A03 | API8 |
| JAVA-INJ-007 | JNDI injection | A05 | A03 | API8 |
| JAVA-INJ-008 | Header injection / response splitting | A05 | A03 | API8 |
| JAVA-XSS-001 | Reflected XSS from a servlet or handler response | A05 | A03 | - |
| JAVA-XSS-002 | Unescaped template output (Thymeleaf, JSP, FreeMarker, Velocity) | A05 | A03 | - |
| JAVA-DES-001 | Sensitive business flow with no rate limit, CAPTCHA or lockout | A06 | A04 | API6 always |
| JAVA-RES-001 | Unbounded body, upload or codec size | A06 | A04 | API4 |
| JAVA-RES-002 | No rate limiting while auth endpoints exist | A06 | A04 | API4 |
| JAVA-RES-003 | Unbounded pagination or GraphQL depth | A06 | A04 | API4 |
| JAVA-RES-004 | ReDoS | A06 | A04 | API4 |
| JAVA-RES-005 | Outbound call with no timeout in a request path | A06 | A04 | API4 |
| JAVA-RES-006 | Decompression of request input with no size cap (REVIEW) | A06 | A04 | API4 |
| JAVA-SESS-001 | Cookie or session cookie without `Secure`/`HttpOnly`, `SameSite=None` (was AUTH-006) | A07 | A07 | API2 |
| JAVA-SESS-002 | Session fixation protection off; literal remember-me key; very long session | A07 | A07 | API2 |
| JAVA-SESS-003 | JWT accepted without signature verification, `none` algorithm, custom decoder that does not verify | A07 | A07 | API2 |
| JAVA-SESS-004 | Authentication provider that always succeeds; non-constant-time password compare; anonymous LDAP bind | A07 | A07 | API2 |
| JAVA-SEC-001 | Hardcoded secret or credential in code or `application*` config | A07 | A07 | API2 |
| JAVA-DESER-001 | Unsafe deserialization (Java serialization, XMLDecoder, XStream, SnakeYAML, Kryo, Jackson default typing) | A08 | A08 | - |
| JAVA-INT-001 | CDN `<script>`/`<link>` without SRI in templates | A08 | A08 | - |
| JAVA-CONSUME-001 | External API response reaches a sink or is returned without validation | A08 | A08 | API10 always |
| JAVA-CONSUME-002 | Outbound client follows redirects to any host | A08 | A08 | API10 always |
| JAVA-LOG-001 | Log injection | A09 | A09 | - |
| JAVA-LOG-002 | Sensitive data logged | A09 | A09 | - |
| JAVA-LOG-003 | Authentication or authorization failure not logged | A09 | A09 | - |
| JAVA-LOG-004 | Log4j 2 lookups reachable from request data in layout or message config | A09 | A09 | - |
| JAVA-ERR-001 | Swallowed exception in request or security code | A10 | A04 | - |
| JAVA-ERR-002 | Exception details or stack trace returned to the client (code or `server.error.*`) | A10 | A05 | API8 |
| JAVA-ERR-003 | Fail-open: exception inside an auth check allows the request | A10 | A04 | - |
| JAVA-ERR-004 | No global exception handler for an API (low) | A10 | A04 | - |
| JAVA-FW-001 | Framework not recognised: routes not extracted (REVIEW note) | A01 | A01 | API9 always |
| JAVA-PARSE-001 | File could not be parsed at all, or a route/handler sits in an error region (REVIEW) | A02 | A05 | - |

Coverage check (each category has at least one rule): A01 (AUTHZ, CSRF, PATH,
REDIR, SSRF), A02 (CFG, XXE, INV), A03 (SCA), A04 (CRY), A05 (INJ, XSS,
VALID), A06 (DES, RES, AUTHZ-009/010), A07 (SESS, SEC), A08 (DESER, INT,
CONSUME), A09 (LOG), A10 (ERR). API1 AUTHZ-004; API2 SESS/SEC; API3
AUTHZ-009/010; API4 RES; API5 AUTHZ; API6 DES-001; API7 SSRF-001; API8 INJ,
CFG, XXE, ERR-002; API9 INV, SCA-002, FW-001; API10 CONSUME.

Severity and confidence: taint-confirmed findings are `high`/`medium` with
`confidence` unset; presence-only, unknown-auth and partial-parse findings are
REVIEW.

## OWASP mapping, inventory and tests

- New rows in `core/owasp_web.py` for every `JAVA-*` id, in a Java block.
- `checks/javaengine/` is reached only from `languages/java/`, so the
  existing inventory rules attribute its ids to `java` with no inventory
  change (verify; add an `EXCLUDED_EDGES` entry if another family imports a
  helper from it, and confirm no new import makes `JC-*` or `SECRET-*` count
  for `java`).
- New `tests/test_java_owasp_coverage.py`: the rule ids the inventory assigns
  to `java` map to every A01-A10, every 2021 category and every API1-API10
  (`java` is in `API_CAPABLE`); plus a mutation test proving a dropped
  category is named in the failure.
- Fixture end-to-end test: every A01-A10 and API1-API10 tag appears on
  findings from the synthetic fixture apps.
- The README coverage table regenerates; the `java` row shows no gaps.
- `core/allowlist.MISSING_AUTH_IDS` gains `JAVA-AUTHZ-001`.
- Shared ids (`AUTH-001`...`006`, `IDOR-001`, `VALID-001/002`, `XML-001`,
  `DESER-001`, `CMD-001`, `PATH-001`, `SSRF-001`, `REDIRECT-001`, `MASS-001`,
  `SORT-001`, `SQLI-001`, `PROXY-001`, `CONFIG-002`, `CONFIG-003`) stop being
  emitted for Java once the replacements land; they stay defined for the other
  languages that still emit them. Ids only Java emitted (AUTH-002..006,
  VALID-*, XML-001, DESER-001, MASS-001, SORT-001, SQLI-001, PROXY-001) and
  their `checks/` functions are removed with the old analyzer if nothing else
  calls them, and their `RULES` rows go with them.
- `tests/test_spring_analyzer.py`, `tests/test_spring_vuln_checks.py` and
  `tests/test_entry_points.py` (about 1770 lines) are ported first: every
  behaviour they pin (path aliases, array mappings, unrestricted
  `@RequestMapping` verbs, class-level auth merge, `@PermitAll`/`@DenyAll`,
  matcher-chain verdicts, actuator base path, CSRF downgrade, validation
  wiring, entity binding, self-invocation, version detection, every entry
  point kind) becomes a test against the new analyzers, with ids updated,
  before `spring_analyzer.py` is deleted. The `demo/sample-app` report is
  regenerated.

## Report

- Same tabs. Every route shows its handler body and an auth line naming the
  source (chain and matcher, method annotation, `web.xml` constraint, Quarkus
  permission, filter) or the unknown reason.
- Entry Points tab: the new kinds, with sink findings correlated by call graph.
- Scan notes: parse-error files and affected methods, Kotlin/Groovy/JSP counts
  not analyzed (JSP is scanned as a template only), excluded test-source
  count, budget hits, unresolved-call counts, advisory data date, assumed
  profile.

## Testing

- Synthetic fixture apps under `tests/fixtures/java/` with generic names:
  Spring MVC (Boot 3, records, multiple filter chains, method security,
  Thymeleaf), WebFlux (functional and annotated, reactive security), JAX-RS
  (Jersey with and without `RolesAllowedDynamicFeature`, and a Quarkus config
  variant), a servlet app with `web.xml` constraints and JSP, a Maven
  multi-module build where the route and the query live in different modules,
  a Gradle build with a version catalog and lockfile, a deliberately broken
  file, and an unrecognised framework.
- Unit tests per rule: positive, negative and REVIEW case, each seen failing
  before the rule exists.
- Frontend tests: every modern construct listed under the IR parses and
  lowers; a syntax error marks only its region and produces the scan note.
- Regression: the ported Spring tests above.
- A test that the analyzers report a scan error (not an empty result) when
  `tree-sitter-java` cannot be imported (monkeypatched).
- Linux run at the end of each plan, as for the other engines.
- Acceptance: scans of public open-source Spring, Quarkus and servlet apps
  cloned into the session scratchpad only, never committed or named in the
  repo; the builder compares route counts against the old analyzer on the
  Java-8-syntax ones (the new engine must not find fewer).

## Suggested plan split

1. Foundation: `tree-sitter-java` dependency, the inventory change for engine
   packages (decision 1 below), IR and frontend with parse-error accounting,
   project model (modules, source roots, config and profiles), name
   resolution, Spring MVC and WebFlux routes, Spring Security model and auth
   resolver, entry points, new `spring`/`webflux` analyzers (not yet
   registered, decision 8), ported Spring tests written against them,
   `JAVA-AUTHZ-001/003/005/008`.
2. JAX-RS, servlets and `web.xml`, Quarkus config, generic fallback, their
   auth, `JAVA-AUTHZ-002/007`, `JAVA-FW-001`, `JAVA-PARSE-001`.
3. Taint solver and the injection, XSS, path, redirect, SSRF, deserialization,
   XXE and template rules.
4. Object and property level, configuration rules (CORS, CSRF, headers,
   actuator, dev features, inventory, sessions, JWT, auth code, A04, secrets),
   resource, business-flow and consumption rules, logging and errors. Ends
   with the switch-over: new analyzers registered, `spring_analyzer.py` and
   the Java-only `checks/` functions and `RULES` rows retired.
5. SCA and supply chain with the advisory data and refresh tool, coverage
   test, end-to-end fixture test, README (root table and
   `languages/java/README.md` rewritten), acceptance.

## Decisions settled after the builder check (author's calls)

1. **Inventory attribution for engine packages.** `tests/owasp_inventory.py`
   today keys a `checks/` module by its file stem and records
   `from checks.javaengine.x import ...` as the module `javaengine`, so ids in
   `checks/javaengine/rules_x.py` would resolve to no family (the DNL
   packages avoid this only by being excluded). Fix in plan 1: a file under
   `checks/<pkg>/` is treated as module `<pkg>` (imports inside the package
   are ignored), so every `JAVA-*` id counts for the families that import
   `checks.javaengine`, which is only `java`. A test pins that a `JAVA-*` id
   resolves to `{"java"}`. The JavaScript engine (`checks/jsengine/`) has the
   same need; whichever project lands first makes the change and the other
   reuses it.
2. **API tags on route-less findings.** `api_surface_for()` only sees a route
   or an API-only framework, so project-wide config, XXE, error and SCA
   findings on a Spring or JAX-RS app would never carry their API tag. Add an
   optional `ScanResult.api_surface: bool | None` (default `None` = today's
   behaviour); `api_surface_for()` uses it for findings with no route. Each
   Java analyzer sets it to true when any of its routes is an API surface.
   This is the only shared-core change besides the inventory and allowlist.
3. **Analyzer results.** One `ScanResult` per detected framework (`spring`,
   `webflux`, `jaxrs`, `servlet`, `java`, `deps`), as `dotnet_legacy` does.
   Each route appears in exactly one result: servlet routes in a Spring app
   are in the `servlet` result, Spring routes in `spring`. Project-wide code
   and config findings go to the first detected of spring, webflux, jaxrs,
   servlet, java; SCA and supply-chain findings to `deps` (its own framework
   label, no routes, same tabs as today).
4. **No reuse of the old `checks/` modules.** The engine imports nothing from
   `checks/` outside `checks/javaengine/` (no `auth`, `idor`, `injection`,
   `crypto`, ...). What it needs from them is small and is reimplemented on the
   IR. The one exception: the hardcoded-secret token patterns of
   `checks/secrets.py` are imported, not copied, and an excluded edge in
   `tests/owasp_inventory.py` keeps `SECRET-*` out of the `java` row (`JC-*`
   stays out too). Shared `core/` helpers (`core/paths.py`, models, fsutil,
   rulescan helpers) are fine.
5. **Ported tests.** Ported tests assert the new ids and the same
   behaviour (route paths and verbs, auth verdicts, which code is flagged);
   report output compatibility with the old ids is not required. The
   `demo/sample-app` report is regenerated and its diff reviewed: no route or
   finding may disappear without a stated reason.
6. **Dependency pin.** `tree-sitter-java==0.23.5` (current on PyPI, same
   0.23 grammar generation as the pinned C# and TypeScript grammars that work
   with `tree-sitter==0.26.0`). If the wheel fails to load, the scan-error
   path in Constraints applies.
7. **Advisory data.** Plan 5 runs `tools/refresh_java_advisories.py` once with
   network access to build the initial file, and commits the result. OSV
   records from GitHub Security Advisories are CC-BY 4.0: the data file
   carries a `source`/`license` header with attribution and the README
   repeats it.
8. **No regression between plans.** The new analyzers are built and tested
   unregistered (tests call them directly) while `spring_analyzer.py` stays
   the live Java analyzer. The switch-over happens once, at the end of plan 4,
   when the new analyzers cover everything the old one reported; so "never
   both run" holds on every commit and no Java finding disappears mid-way.

## Left to the builder

- Exact module boundaries and names inside `checks/javaengine/`.
- Severity per rule, following existing DNL and JS conventions.
- Solver budget values (depth, time) and how summaries are cached.
- Rule numbering within families beyond the minimum set.
- Which library models go in tables first, driven by the fixtures and the
  acceptance scans.
