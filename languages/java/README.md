# Java: spring

By far the deepest analyzer in this tool -- everything below was built
specifically for Spring (Boot/MVC), and most of it doesn't exist yet for
the other five languages (check each one's own README for what they
actually have). Route extraction uses `javalang`, a pure-Python Java
parser -- no JDK required to run this.

## Detection

`languages/java/detector.py`: any `pom.xml`/`build.gradle`/`build.gradle.kts`
containing `"spring-boot"`/`"springframework"`, or any `.java` file
containing `"org.springframework"`/`"@SpringBootApplication"`.

## Route extraction

- **Mapping annotations**: `@GetMapping`/`@PostMapping`/`@PutMapping`/
  `@PatchMapping`/`@DeleteMapping`, and `@RequestMapping` (which needs its
  own `method` attribute resolved separately -- see below).
- **Path**: `value`/`path` attributes are treated as aliases (Spring's own
  `path=` alias is commonly used instead of the positional `value` as soon
  as another named attribute like `produces` is also set -- missing this
  used to silently truncate the whole sub-path down to the class-level
  base path). Array-valued mappings (`@GetMapping({"/a", "/b"})`) use the
  first entry as representative rather than dropping the route entirely.
  Path segments support the regex-constrained syntax (`{orderId:[0-9]+}`)
  and hyphenated names (`{order-id}`, requiring an explicit
  `@PathVariable("order-id") Long orderId` binding since Java identifiers
  can't contain hyphens) -- both are handled by the shared
  `core/paths.py:extract_path_param_names()` regex, not Spring-specific
  code.
- **Method(s)**: a bare `@RequestMapping` with no `method=` matches **every**
  HTTP verb in real Spring (GET/POST/PUT/DELETE/PATCH -- not just GET,
  which this tool used to silently assume). `method = {RequestMethod.GET,
  RequestMethod.POST}` (an array) keeps every listed entry, not just the
  first. This matters beyond labeling: AUTH-001's severity is scored off
  which methods a route accepts, so under-reporting methods under-scored
  routes that are actually reachable via a sensitive verb.
- **`Route.path_variable_binding_names`**: the actual Java identifier for
  every `@PathVariable`, tracked separately from the URL-side placeholder
  name specifically so the HTML report's code-view highlighting can find
  where the value is *used* in the handler body -- the URL-side name (e.g.
  `order-id`) never appears there as a bare identifier, only inside the
  annotation's own string literal.

## Auth

`KNOWN_AUTH_INDICATORS = {PreAuthorize, Secured, RolesAllowed,
PostAuthorize}`. A class-level annotation applies to every method in the
controller (merged into each route's `auth_decorators`, same mechanism as
class-level `@Validated` below). `KNOWN_EXPLICIT_ACCESS_INDICATORS =
{PermitAll, DenyAll}` -- an explicit, deliberate access declaration is
tracked *separately* from `auth_decorators` and suppresses AUTH-001
entirely (a developer documenting "yes, intentionally public" shouldn't get
flagged for exactly that documentation).

- **AUTH-001** -- no recognized auth control on a route. Severity `medium`
  for POST/PUT/PATCH/DELETE, `low` for GET-only. Gets rewritten by the
  matcher-chain resolution below when a `SecurityFilterChain` verdict is
  available.
- **AUTH-002** -- `@PreAuthorize`/etc. is used somewhere in the codebase,
  but `@EnableMethodSecurity` (or the legacy `@EnableGlobalMethodSecurity`)
  was found nowhere. Without one of these, every method-security annotation
  in the app is pure decoration -- Spring never evaluates it. Project-wide,
  severity `high`.
- **AUTH-003** -- `.csrf(...).disable()`/`.csrf().disable()` found.
  Downgraded from `medium` to `info` when the *same enclosing method* also
  configures `.oauth2ResourceServer(...)` + `SessionCreationPolicy.STATELESS`
  with no `.oauth2Login(...)`/`.formLogin(...)` -- the standard, correct
  combination for a pure bearer-token API where CSRF genuinely doesn't
  apply. Still flagged (never silently dropped) even then, since this is a
  same-method-only check: a session established by a *different*
  `SecurityFilterChain`, or a token that ends up riding in on a cookie
  instead of a header, are both invisible to it.
- **AUTH-004/005** -- Actuator hygiene. AUTH-004 fires when
  `management.endpoints.web.exposure.include` names a sensitive endpoint
  (`env`, `heapdump`, `beans`, `configprops`, `shutdown`, `mappings`,
  `threaddump`, `httptrace`, `loggers`, or `*`). AUTH-005 fires when the
  parsed `SecurityFilterChain` matcher rules resolve the Actuator's *actual*
  base path (read from `management.endpoints.web.base-path`, defaulting to
  `/actuator` -- a relocated base path is a real, common hardening move, and
  the check uses the real one, not always the default) to `permitAll()`.
- **AUTH-006** -- `Cookie`/`ResponseCookie` creation whose enclosing method
  body doesn't also set `Secure`/`HttpOnly`. Method-body-scoped text check,
  not real per-variable data-flow tracing -- a flag set via a shared helper
  method elsewhere would be missed.

### The matcher-chain engine

The single most load-bearing (and most heavily hedged) piece of Spring
support here: a regex-based, best-effort parse of a `SecurityFilterChain`
bean's `.requestMatchers(...)`/`.antMatchers(...)`/`.anyRequest()` chain
into an ordered list of `(pattern, rule)` pairs, walked the same way Spring
itself does (first matching pattern wins), using a hand-rolled Ant-style
path matcher (`**`, `*`, `{name}` all supported). This is what lets
AUTH-001 go from "no annotation found, go check the config yourself" to an
actual resolved verdict per route:

- Resolves to `permitAll()` → downgraded to `info`, worded as "explicitly
  public per SecurityFilterChain."
- Resolves to `hasRole(...)`/`authenticated()`/etc. → downgraded to `low`,
  worded as "covered by SecurityFilterChain."
- No rule matches → stays as the original, unresolved AUTH-001.

**Known limitation, stated plainly**: this is regex over raw source text,
not a real parse of the fluent builder chain -- it works for the common,
readable formatting real Spring Security config is almost always written
in, but won't resolve a matcher pattern built from a variable or a loop
rather than a literal string, and doesn't distinguish two independent
`authorizeHttpRequests` blocks in the same file. Verify a resolved verdict
against the actual chain before fully trusting it, same as every other
heuristic in this tool -- this one just gets you much closer than "go read
the file yourself."

## Validation -- two genuinely separate mechanisms

This tripped up manual review during development, so it's worth being
explicit: Spring has **two independent** validation-wiring gates, and
neither substitutes for the other.

- **VALID-001** -- a constraint annotation (`@NotBlank`, `@Digits`,
  `@Pattern`, `@Min`/`@Max`, ...) sitting *directly on* a `@PathVariable`,
  `@RequestParam`, **or a `@RequestBody` parameter itself** (e.g.
  `@RequestBody @NotNull List<String> items` -- checking the list reference
  isn't null, not anything about the DTO's own fields) is only evaluated
  when the class carries `@Validated`. Without it, the constraint is pure
  decoration.
- **VALID-002** -- a `@RequestBody` parameter's own *type* having
  field-level constraints (an `OrderDto` whose `email` field carries
  `@Email`) is only cascaded into when the parameter itself is annotated
  `@Valid` (or `@Validated`) -- completely independent of class-level
  `@Validated`, which never reaches into a parameter's own type regardless.
  Always fires when `@Valid` is absent, since this tool can't resolve
  whether the referenced type actually has field constraints to cascade
  into (no cross-file type resolution) -- deliberately errs toward noise
  over silently dropping a real gap.

A single parameter can have one of these enforced and the other not, at the
same time -- the report's `validation:` note line shows both facts side by
side for exactly this reason.

## Other checks

- **XML-001** -- `produces`/`consumes` declares an XML media type (a
  literal string containing "xml", or a Spring `MediaType.*_XML_VALUE`-style
  constant -- these conveniently all embed "XML" in the constant name
  itself, so no hardcoded constant list is needed). Flags the route for an
  XXE review; can't verify whether the actual XML parser has external
  entity resolution disabled. Won't catch a codebase's own custom
  media-type constants class (needs real type resolution).
- **DESER-001** -- Jackson `.activateDefaultTyping(...)`/
  `.enableDefaultTyping(...)`, or `@JsonTypeInfo(use =
  Id.CLASS/MINIMAL_CLASS)` -- the actual RCE-class Java deserialization
  gadget-chain risk, distinct from and more severe than the validation gaps
  above.
- **CMD-001/PATH-001/SSRF-001/REDIRECT-001** (`checks/injection.py`) --
  `Runtime.exec`/`new ProcessBuilder`; `new File(...)`/`Paths.get(...)`
  called with a non-literal argument (scoped to the actual string→path
  construction moment, not `Files.*` methods that take an already-built
  `Path`); RestTemplate's request methods/`new URL`/`URI.create` with a
  non-literal URL; `sendRedirect(...)`/a `Location` header built from a
  non-literal value. All presence-only: flags that a dangerous API was
  called with something that isn't a fixed literal, never that request
  input actually reaches it.
- **MASS-001** (`checks/binding.py`) -- a `@RequestBody` parameter whose
  type is itself annotated `@Entity` elsewhere in the scan, rather than a
  dedicated DTO (mass assignment / over-posting: a client can set any field
  the entity has).
- **SORT-001** -- a route accepts `Pageable`/`Sort`, both of which let a
  client control an `ORDER BY` column directly via a query parameter --
  the client controlling query *structure*, not just a value. Always
  `info`, a nudge to verify sortable fields are allowlisted.
- **SQLI-001** (`checks/sqli.py`) -- SQL/JPQL built via `+` string
  concatenation passed directly into `EntityManager.createQuery`/
  `createNativeQuery`, `JdbcTemplate`'s query methods, or
  `Connection.prepareStatement`. Deliberately narrower than the other
  sink checks: a plain variable holding a fixed `:namedParam` template
  (the safe pattern) is not flagged -- only concatenation happening
  directly in the call's own argument is caught; concatenation done in an
  earlier statement and passed in via a variable isn't traced.
- **PROXY-001** (`checks/aop.py`) -- a same-class call (bare `method()` or
  `this.method()`) to a `@PreAuthorize`/`@Secured`/`@Transactional`-etc.
  method, which bypasses Spring's AOP proxy entirely and silently never
  evaluates the annotation. The same "annotation present, enforcement
  mechanism never triggered" shape as AUTH-002, just at the call-site level.
  Severity `high` if an auth annotation is involved, `medium` for
  `@Transactional`-only.
- **CONFIG-002 (CORS)** -- a bare `@CrossOrigin` or explicit `origins="*"`.
- **CONFIG-003 (framework version)** -- Spring Boot/Framework version read
  from `pom.xml`/`build.gradle(.kts)` (parent POM, an explicit
  `spring-boot.version`/`spring.version` property, the Gradle plugin
  version, or a Gradle version-catalog entry), root-first in a multi-module
  Maven repo. **Not a CVE feed** -- a coarse, major-version-bucketed
  staleness check against Spring's own published support timeline (1.x
  Boot / ≤4.x Framework = end of life, `high`; 2.x Boot / 5.x Framework =
  tail of support, `medium`; current-looking = `info` nudge to verify the
  exact minor/patch line and check for known CVEs yourself).

## Entry points (non-route)

Every check above assumes the way to reach a piece of code is through a
route -- but Spring apps have several other ways external or untrusted
data gets in that never appear in any route, so a route-by-route trace
structurally can't reach them: "I walked every route and none of them call
this" says nothing about whether one of these does. `_find_entry_points()`
in `spring_analyzer.py` scans every method carrying one of:

- `@Scheduled` -- a cron/fixed-rate/fixed-delay job. The trigger isn't
  request input at all, but the job often reads from a DB/queue/file that
  *was* written by request input earlier, with no direct call chain a
  route-only trace would ever find.
- `@KafkaListener` / `@RabbitListener` / `@JmsListener` -- a message off a
  topic/queue, whose payload is exactly as untrusted as an HTTP request
  body.
- `@EventListener` -- an in-process application event, which can itself
  ultimately be triggered by request input published earlier in the same
  request.
- `@MessageMapping` -- a WebSocket/STOMP destination, the WebSocket
  equivalent of a route.
- `@QueryMapping` / `@MutationMapping` / `@SubscriptionMapping` /
  `@SchemaMapping` (Spring for GraphQL) -- a resolver method is exactly as
  much an entry point as a controller method, just addressed by a GraphQL
  field name instead of an HTTP path.
- `@ServiceActivator` / `@InboundChannelAdapter` (Spring Integration) -- a
  message-driven entry point off an integration channel, same shape as
  `@KafkaListener`/`@RabbitListener` but for Spring Integration pipelines.
- `@ReadOperation` / `@WriteOperation` / `@DeleteOperation` on a custom
  `@Endpoint` -- a hand-written Actuator operation, distinct from
  `AUTH-004`/`AUTH-005` below (those only check whether *built-in*
  actuator endpoints are exposed; this is real code that runs on a
  request).

Each detected entry point is resolved to its detail (the cron expression,
topic/queue/destination/GraphQL-field/channel name, best-effort from the
annotation's own attributes -- empty for the bare `@Read/Write/
DeleteOperation` annotations, which carry no attributes of their own) and
its full method source range (via the same brace-counting
`_method_end_line()` used for route handlers). The HTML report's **Entry
Points** tab renders one card per entry point, correlated with any
dangerous-sink finding (`CMD-001`/`PATH-001`/`SSRF-001`/etc) whose line
falls inside that entry point's own method body
(`_findings_within_entry_point()` in `core/html_report.py`) -- a same-file,
line-range check, not a call-graph trace, so a sink reached only via a
helper method defined elsewhere won't be correlated even though it's still
genuinely inside that entry point's reach.

This is presence-only, same as everything else here: it finds the
annotation, not whether the handler is reachable with attacker-controlled
data, or whether a sink inside it is actually fed by that data. It's also
not exhaustive of every non-route entry mechanism Spring supports --
everything above is annotation-based (a method-level `@grep`, essentially),
which is cheap to detect and covers the large majority of real codebases,
but deliberately excludes mechanisms that would need a different kind of
detection (class-level `implements`/`extends` scanning, or correlating
against a `application.yml`/`.properties` config file this tool doesn't
read anywhere). Worth checking by hand:

- **Servlet `Filter`s / `HandlerInterceptor`s** -- run on *every* request
  before any controller, and often read headers/params directly (custom
  auth filters, logging filters). Worth a pass regardless of a route's own
  auth annotations, since a filter runs even for routes with airtight
  `@PreAuthorize` coverage.
- **Spring Cloud Stream functional bindings** -- a `Function<Message<T>,
  ...>`/`Consumer<...>` `@Bean` bound to a broker via config rather than an
  annotation on the method; the modern alternative to `@KafkaListener` in a
  lot of shops, and structurally invisible to an annotation-based scan
  since there's no annotation on the method at all.
- **Quartz jobs** (`implements org.quartz.Job`) -- the non-`@Scheduled` way
  to run cron-like jobs.
- **Raw `WebSocketHandler`** implementations registered via
  `WebSocketConfigurer` -- the STOMP/`@MessageMapping` path above is
  covered, a raw handler isn't.
- Lower-frequency but worth a `grep`: JMX (`@ManagedOperation`), Redis
  pub/sub (`RedisMessageListenerContainer`), `CommandLineRunner`/
  `ApplicationRunner` beans, a custom `TaskExecutor`-submitted `Runnable`.

## Injection rules (the tree-sitter engine)

**These engine analyzers are not registered yet, so scans do not use them; the
switch-over is a later plan.** Scans still run `spring_analyzer.py`, described
above. Nothing in this section changes what a report contains today.

`checks/javaengine/` follows request input from method to method, across the
project, to four rules: SQL injection (`JAVA-INJ-001`), command injection
(`JAVA-INJ-003`), path traversal (`JAVA-PATH-001`, including zip slip) and SSRF
(`JAVA-SSRF-001`). A finding is certain only when the whole flow was followed.
Every run adds a scan note naming what can be missed.

### What is followed

- **Sources**: handler parameters the request fills (Spring MVC, WebFlux,
  JAX-RS, including annotated fields and setters), getters of the servlet,
  WebFlux and JAX-RS request objects, multipart file names and contents, and
  archive entry names (`ZipEntry`, `JarEntry`, commons-compress). Numbers,
  booleans, UUIDs, enums, the principal and values the framework fills itself
  are not seeded.
- **Flow**: locals, fields, project methods, constructors, records, Lombok
  setters and getters, lambdas, and string and URL building. A library call the
  tables do not list passes taint from its receiver and arguments to its
  result. A collection, map or array is one value: one tainted element taints
  the whole of it.
- **Cleaned by**: parsing to a number, boolean or UUID, and enum `valueOf`.

| Family | Sinks | Silent when |
|---|---|---|
| SQL | JDBC, `JdbcTemplate` and its named forms, `JdbcClient`, JPA, Hibernate, jOOQ string forms, MyBatis `${...}` (annotations and mapper XML, also through `SqlSession` ids) | the value is bound (`?`, `:name`, `#{}`). Spring Data `@Query` is treated as bound, including `?#{...}` and `:#{...}` |
| Command | `Runtime.exec`, `ProcessBuilder`, commons-exec | only constants are chosen. A tainted element of an argument array without a shell is still reported, at medium; a command string, a shell script or a tainted program name is high |
| Path | `java.io` and `Files` access, commons-io `FileUtils`, Spring resources, servlet context resources, upload `transferTo` and `write` | the name is reduced by `getFileName()`, `File.getName()` or `FilenameUtils.getName`, or a normalized path is checked with `startsWith(base)` (or `getCanonicalPath().startsWith`) on a base that is neither request input nor a root. A later decode or `replace` that can bring back `/` or `..` removes this |
| SSRF | `RestTemplate`, `WebClient`, `RestClient`, `java.net.URL`, `java.net.http`, Apache HttpClient, OkHttp, JAX-RS client | no request value reaches the URL, or a local `URI`/`URL` passes `ALLOWED.contains(u.getHost())` on a constant collection, or `u.getHost().equals("literal")` |

Building a path or a URL is not a sink; using it is.

### What gives REVIEW

- The flow passes through a project call the scan cannot resolve (for example an
  interface with no implementation in the repository), or through reflection.
- The type of a source or sink receiver cannot be told.
- The request fills only the path or query of a URL whose host is fixed or
  comes from configuration (`@Value`, a field no request value writes,
  `Environment.getProperty`, `@ConfigurationProperties`).
- SQL that could not be read in full: a `SqlSession` statement named by a bare
  or unknown id, or a static OGNL call in a mapper.
- The analysis was cut short (a budget below, recursion, a parse error). Sinks
  in the part that was never reached are not found; the scan note says so.

### What can be missed

- Second-order (stored) data: values read back from a database are clean.
- Message payloads and responses from other services are not sources yet.
- Feign clients with a `URI` parameter.
- Sort input in a `Sort` or `Pageable` object. `ORDER BY` has no rule of its own
  (`JAVA-INJ-002` is not built); a request string concatenated into one is
  reported as SQL injection.
- A Lombok `@Builder` object handed to a thread.
- Exception messages (from library calls or helpers) are not followed into
  sinks: `Integer.parseInt(q)` then `e.getMessage()` in SQL is missed.
- A statically imported container (`LIST.add(q)`).
- A bound request getter used as a `Supplier` (`request::getQueryString`).
- A builder alias: `c = b; c.host(q)`, then `b` is used.
- `list.toArray(arr)` does not taint `arr`.
- Code nested more than 100 levels deep is read as opaque text: a sink or
  request read written there gives REVIEW at the line where the reading
  stopped, but a sink reached only through a helper called there is missed.
- `Files` existence and metadata reads (`exists`, `size`, `isDirectory`,
  `readAttributes`, `probeContentType` and the like) are not sinks.
- Reflection gives REVIEW only when its result is used.
- A MyBatis `${@Type@CONSTANT}` is taken as a constant.
- Frameworks, libraries and sink APIs not listed above, Kotlin, and the other
  injection classes (XSS, redirect, expression languages, deserialization, XXE,
  templates, logs).

### Where it reports more than it should

- SSRF stays certain when a fixed or configured host is put together through a
  `StringBuilder` or `+=`, passed into a helper as an argument, read straight
  from `System.getenv`, or set as a `RestTemplate` root URI elsewhere.
- A guard inside a `void` helper does not clean the caller's value, a guarded
  `URI` loses the guard after `+` or an unlisted call, and a path guard whose
  base is a helper's parameter does not clean.
- A call such as `get` or `execute` on a receiver of unknown type can give a
  REVIEW finding of another family.
- A field or branch with one followed and one unfollowed writer can read as
  REVIEW.
- `Optional.map(Integer::parseInt)` keeps the taint.

In the other direction, severity only: a shell name held in a local that is
reassigned, or an argument array changed through an alias, is rated medium where
high may be right.

### Budgets

200,000 syntax nodes per method, 64 passes over a loop, 24 rounds for a
recursive group, 120 seconds for the project, 20 steps kept per trace and 32
inputs tracked per value. Mapper XML is read up to 5 MB, 64 levels and 20,000
elements per statement. Running out gives REVIEW or a scan note. An entry method
not finished at the time budget still has its own body walked (for up to a tenth
more time, at least 5 seconds, over all such methods): sinks that walk reaches
are REVIEW, sinks behind calls not yet analysed are not reported, and the note
counts the unfinished methods.

## What's not covered at all

Real gaps, not built this session, worth knowing about explicitly rather
than assuming silence means "clean":

- **Custom authorization checks (the tree-sitter engine)** -- a route that
  rests on a custom `AuthorizationManager` (`access(...)`), an
  `AccessDecisionVoter`, a bean check (`@PreAuthorize("@bean.check(#id)")`)
  or a `PermissionEvaluator` (`hasPermission`) reads as unknown, never
  protected, because the trust switch for them is off (a user decision), and
  the scan adds a note saying so. A check that can never
  deny is still reported (`JAVA-AUTHZ-002`). Custom filters and interceptors
  never make a route protected either: where Spring Security decides nothing,
  or a URL rule or annotation reads public, a filter or interceptor on the
  path that may deny or cannot be judged makes the route unknown.
  Whether a check can deny is judged from a short list: a role or authority
  test, an anonymous rejection, a servlet principal, or an ownership comparison.
  A negated test counts only when it guards a denial. In the ownership
  comparison, an ownership check against a request parameter or path value
  counts; it is only real if the handler acts on that same value. Headers,
  cookies, session and request attributes, and caller objects (`Jwt`,
  `Principal`, `@AuthenticationPrincipal` and the like) do not count.
  Known gaps in that judgement:
  - a role call on a receiver from outside the repository is trusted by its
    name, when the repository declares no method of that name;
  - a parameter that holds the caller but is not typed or annotated as one (a
    domain `User`, an `Object principal`) is read as a request value;
  - a caller, header or session value handed back through a lambda or a
    getter of the repository can pass for a request value;
  - voters, bean checks and lambda managers have less test coverage than
    authorization manager classes.
- **Apache Camel consumers (the tree-sitter engine)** -- Camel routes are not
  listed. They are reported (`JAVA-FW-001`) from an HTTP component dependency,
  the REST DSL, or an HTTP consumer URI written literally in `from(...)`,
  `<from uri="...">` or YAML. A URI held in a constant or property, another
  component, or a route in Kotlin or Groovy is not detected that way.
- **`ServletContainerInitializer` (the tree-sitter engine)** -- one registered
  only through `META-INF/services` is not followed: the routes it may
  register or change read unknown, and ones it adds are not listed.
- **Trailing slash (the tree-sitter engine)** -- unless the build shows Spring
  Boot 3 or Framework 6, an exact ant or regex matcher is also judged against
  the path with a trailing slash, which Spring MVC 5 serves. It is judged on
  Spring 6 too where a source or XML file turns trailing-slash matching back on.
- **Suffix patterns (the tree-sitter engine)** -- a Spring MVC mapping is also
  judged as `{path}.*` where suffix pattern matching may be on: without Boot
  unless the build shows Framework 5.3 or later, with Boot unless it shows Boot
  2.0 or later (before 2.4, also where MVC is set up by hand, as with
  `@EnableWebMvc`), and wherever a source, XML or application setting turns it
  on. The suffixes tried are `.json`, one nothing names and those the URL rules
  name; content-negotiation file extensions configured elsewhere are not read,
  nor are settings made outside the repository or in Kotlin or Groovy.
- **`@PostAuthorize` (the tree-sitter engine)** -- it runs after the action,
  so on a route that is not only GET, HEAD or OPTIONS (or whose method cannot
  be told), with nothing that is checked first (`@PreAuthorize`, `@Secured`,
  `@RolesAllowed`, a URL rule), the route reads unknown.
- **Custom anonymous authorities (the tree-sitter engine)** -- where the
  security configuration gives anonymous callers authorities of its own
  (`anonymous(a -> a.authorities(...))`, an `AnonymousAuthenticationFilter`
  or `AnonymousAuthenticationProvider` bean, XML
  `<anonymous granted-authority>`, or a top-level
  `@Bean Customizer<AnonymousConfigurer<...>>`), a role or authority test for one of them
  is no evidence of identity and reads unknown, in URL rules and in method
  annotations. Where they cannot be read as literals, every test but
  `denyAll` reads unknown. With a role hierarchy, role prefix or authority
  mapper in the module, every role test does.
- **Customizer beans (the tree-sitter engine)** -- Spring Security 7 applies a
  `Customizer<...>` bean, or a component that is one, to every `HttpSecurity`
  before the chain's own calls. Unless the build files show Boot 2 or 3 (or
  Security 5 or 6) and nothing later or unreadable, every route that a filter
  chain or Boot default security judges then reads unknown; method annotations
  still protect. Only headers, CORS and CSRF customizers are ignored. Not seen:
  beans from libraries outside the scan, a version raised by an imported BOM or
  a convention plugin outside `buildSrc` and `build-logic`, and a headers, CORS
  or CSRF customizer that reaches `HttpSecurity` from a method reference.
- **Method security (the tree-sitter engine)** -- annotations read as
  enforced only in a proven form: a Spring Boot app (`@SpringBootApplication`,
  or `@SpringBootConfiguration` with `@EnableAutoConfiguration`, on a main class
  in the repository) with `@EnableMethodSecurity` or
  `@EnableGlobalMethodSecurity` on that class, on a class it names in a literal
  `@Import`, or -- only when the class carries `@SpringBootApplication`, since
  the two-annotation form has no default component scan -- on a `@Configuration`
  class in its package or below. A concrete subclass of an annotated class is a
  main class too, an abstract class is not, and where the module launches a
  `SpringApplication` the class must be named by a launch in `main` (when no `main` launches, by a war's `configure`); with no
  `@Profile`, `@Conditional*` or unknown annotation on either, no exclude or
  narrowed scan that could drop the class, and no `@ComponentScan` filters.
  Known gap: classic non-Boot Spring apps and XML method security (also
  web.xml, `@ImportResource`, reactive method security, composed enabler
  annotations) read unknown for method annotations. Under
  `@EnableMethodSecurity` every enabled annotation kind applies; under legacy
  `@EnableGlobalMethodSecurity` only the first kind present does (pre/post, then `@Secured`, then JSR-250). Where it
  cannot be told which applies (both, or another enabler that may apply,
  unread configuration) and the two would differ, the route is unknown. So is a
  custom `MethodSecurityExpressionHandler` (subclass or implementation that
  changes evaluation), for `@PreAuthorize`/`@PostAuthorize`, and a custom
  metadata source, access decision manager or `protect-pointcut`.
- **JAX-RS class-level security (the tree-sitter engine)** -- a role annotation
  on a base resource class reads unknown for inherited methods unless the
  subclass repeats it. Runtimes disagree on whether the declaring class or the
  resource class applies, so the scan does not call such a route protected.
  A class-level `@DenyAll` reads unknown too: Jersey's role filter applies
  `@DenyAll` only on methods.
- **JAX-RS sub-resource locators (the tree-sitter engine)** -- where the scan
  cannot follow a locator (a type outside the repository, `Object`, a `Class`
  or a type variable, or a class with no resource methods), and where the
  located type is an interface or abstract class with no concrete class in the
  repository, the route reads unknown. A role annotation on the locator or its
  class never makes a sub-resource route certain, because runtimes differ on
  whether it is applied.
- **Gradle packaging (the tree-sitter engine, `checks/javaengine/`)** --
  these can still read as protected when they drop Spring Security from the
  artifact: a helper method of a custom task class (declared in `buildSrc` or
  a plugin) that the build hands the task inside an otherwise harmless value,
  and a `rename` with a plain word pattern (`rename 'core', 'web'`) that, with
  `duplicatesStrategy = 'exclude'`, makes one security jar overwrite another.
  The other way round, some ordinary builds read as unknown: a Kotlin fat jar
  written with `if (it.isDirectory) it else zipTree(it)`, a `from` of a
  variable that holds the dependencies, a task looked up by a computed name
  and then configured (`tasks.named("compile${x}Java") { }`), a helper called
  with arguments inside a packaging block (also when the helper is declared
  in another module's build file), and any mention of a packaging task in a
  form the scanner does not read (the scan note gives the file and line).
- **Interface-based controllers** -- `@GetMapping` declared on an interface
  (common with OpenAPI-generated contracts), implemented by a class that
  just carries `@RestController` with no repeated mapping annotations on
  its own methods. This tool finds **zero routes** for a controller built
  this way.
- **WebFlux functional routing** (`RouterFunctions.route(GET("/x"),
  handler)`) -- a completely different, code-based routing paradigm with no
  annotations at all. Untouched entirely.
- **Custom composed/meta-annotations** -- a codebase's own
  `@MyRestController` that itself carries `@RestController` (a real Spring
  feature) isn't recognized; javalang doesn't resolve annotation
  composition.
- **Twin routes on the same path differentiated by `produces`/`consumes`**
  -- e.g. one method serving JSON with `@PreAuthorize`, another serving XML
  on the identical path with a different (or missing) auth annotation.
  Each route is evaluated independently with no cross-referencing, so a
  weaker twin with *zero* annotations is still caught by AUTH-001 on its
  own merits, but two twins that both have *some* annotation with different
  actual role requirements won't be flagged as inconsistent.
- **SpEL/LDAP/XPath injection** -- same shape of problem as SQL injection
  (structure vs. data) but none of these have a dedicated check.
- **Custom/hand-rolled JWT validation** (`Jwts.parser()`, a bespoke
  `JwtDecoder`) -- algorithm-confusion and signature-bypass bugs live here;
  verifying correctness needs real semantic understanding, not a pattern
  scan.
- **Hardcoded secrets / weak crypto** (`MD5`, `DES`, ECB mode, a literal
  API key) -- a different, well-trodden category most dedicated secrets
  scanners already cover; not duplicated here.
- **ReDoS** -- determining whether a regex is catastrophically backtracking
  needs real complexity analysis, not pattern matching.
- **XSS in server-rendered views** (Thymeleaf's `th:utext` vs `th:text`,
  JSP) -- only relevant if the codebase uses `@Controller` + templates
  rather than `@RestController` + JSON; would need template-engine-specific
  parsing, a different domain from everything else here.

## Manual work, by check family

| Check(s) | Automated | Still manual |
|---|---|---|
| `AUTH-001` | Annotation presence + matcher-chain resolution | Whether a resolved matcher verdict *really* covers the exact path (best-effort regex, not a real parse); anything enforced outside this repo (gateway, BFF) |
| `AUTH-002` | `@EnableMethodSecurity` presence, codebase-wide | Confirm it's a true negative, not a scan-scope gap (wrong module scanned, an unusual location) |
| `AUTH-003` | Same-method CSRF+resource-server signal correlation | Whether a session exists via a *different* config bean, or the token rides in on a cookie instead of a header |
| `AUTH-004/005` | Exposure config + matcher-chain resolution | Whether the exposed endpoints are actually needed by monitoring |
| `AUTH-006` | Method-body-scoped Secure/HttpOnly text check | A flag set via a shared cookie-builder helper elsewhere in the codebase |
| `VALID-001/002` | `@Validated`/`@Valid` wiring | Whether the referenced DTO type actually has field constraints to cascade into; whether validation happens some other way |
| `IDOR-001` | Id-like param detection | The actual ownership check -- always in the service layer, which this tool never opens |
| `XML-001` | XML media-type presence | The actual parser config -- is external entity resolution disabled |
| `DESER-001` | Dangerous Jackson config presence | Whether a gadget chain actually exists on the classpath |
| `CMD-001`/`PATH-001`/`SSRF-001`/`REDIRECT-001`/`SQLI-001` | Sink presence + literal-vs-dynamic (or concatenation) argument check | **Full taint trace** from the sink back to request input -- the largest remaining manual burden across this whole tool |
| `MASS-001` | Entity-bound `@RequestBody` detection | Whether the exposed fields are actually sensitive, or already guarded (`@JsonIgnore`, a serializer view) |
| `PROXY-001` | Same-class call-site detection | None really -- this one's close to a hard fact once found, just confirm the call site |
| `CONFIG-002` (CORS) | Wildcard presence | Whether it's actually intended |
| `CONFIG-003` (version) | Version detection + coarse EOL bucketing | Cross-checking against real CVE databases -- explicitly not what this does |
| Entry points | Annotation detection (Scheduled/Kafka/Rabbit/Jms/Event/MessageMapping/GraphQL/Integration/Actuator) + same-file/line-range correlation with sink findings | Reachability with real attacker-controlled data; sinks reached only via a helper method elsewhere (correlation is line-range, not call-graph); non-annotation mechanisms not covered (Filters/Interceptors, Cloud Stream functional bindings, Quartz `Job`, raw `WebSocketHandler`) |
