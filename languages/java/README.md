# Java

Routes and login checks come from the tree-sitter engine (`checks/javaengine/`,
no JDK needed), for Spring MVC and Spring Data REST, WebFlux, JAX-RS and
servlets. SQL, command, path and SSRF findings follow request input through the
project with the same engine. Spring projects also get the older `javalang`
checks (`spring_analyzer.py`): IDOR, validation, mass assignment, injection
sinks and configuration.

## Detection

`languages/java/detector.py` runs one analyzer per kind of route the engine
finds or framework it detects: `spring`, `webflux`, `jaxrs`, `servlet`. A Java
project with none of them gets `java`, the fallback. `spring` also runs for any
project that names Spring (`spring-boot`/`springframework` in the root build
file, or `org.springframework`/`@SpringBootApplication` in a source), so the
older checks run without a web layer too. Each route is listed by one analyzer.

## What runs

- **Every Java project**: routes, a login state per route
  (`protected`, `public`, `unprotected` or `unknown`), entry points, and the
  engine's findings: `JAVA-AUTHZ-001/002/003/005/007/008` (access control),
  `JAVA-INJ-001..008`, `JAVA-PATH-001`, `JAVA-SSRF-001`, `JAVA-REDIR-001`,
  `JAVA-XSS-001` (injection, see below), `JAVA-XXE-001`, `JAVA-DESER-001`,
  `JAVA-XSS-002`, `JAVA-VALID-001`, `JAVA-INT-001` (see "Parsers, templates,
  validation and page tags"), `JAVA-FW-001` (routes not extracted) and `JAVA-PARSE-001` (parse
  problems). Also the session, secret, dependency, object, configuration,
  resource, logging and error handling rules, each in its own section below.
- **New with the engine**: JAX-RS and servlet applications, WebFlux, and
  Quarkus and Camel projects (through JAX-RS or the fallback) get analysis where
  they got none before. Camel routes themselves are reported, not listed.
- **Spring only**: IDOR-001, VALID-001/002, MASS-001, SORT-001, XML-001,
  PROXY-001, DESER-001, CMD-001, PATH-001, SSRF-001, SQLI-001, REDIRECT-001,
  CONFIG (CORS and framework version) and AUTH-003..006 (CSRF, actuator, cookie
  flags). Non-Spring code gets none of these older checks, though the `JAVA-*`
  rules cover many of the same flaws there; the scan says so in a note, or in
  a `JAVA-FW-001` finding when there is nothing else to show.
- **Replaced**: AUTH-001 by `JAVA-AUTHZ-001` and AUTH-002 by `JAVA-AUTHZ-003`.
  CMD-001, PATH-001, SSRF-001 and SQLI-001 only where the engine reports the
  same kind of flaw on the same line. REDIRECT-001, DESER-001 and VALID-001/002
  only where the engine finding on that line is also as certain and severe
  (VALID: and names every parameter the older one names).
- **Unreadable files**: the older parser does not know newer syntax (`switch`
  expressions, text blocks and so on). Each such file gets one
  `JAVA-PARSE-002` REVIEW finding naming the checks that did not run on it. If
  the older analyzer fails as a whole (a very deeply nested expression does
  this), one `JAVA-PARSE-002` finding names every check that did not run, the
  result is marked degraded, and the engine's routes and findings stay.
- A finding of the older checks on a route is shown on the engine route with the
  same method and path. With no such route (a servlet path is one reason), it
  has no route and says so. A context path alone does not break the link.
- `--allow-path` patterns match the full path, the context path included.

## Route extraction of the older checks

The routes listed in the report are the engine's. The older analyzer still reads
its own, only to run its route checks:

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
  first.
- **`Route.path_variable_binding_names`**: the actual Java identifier for
  every `@PathVariable`, tracked separately from the URL-side placeholder
  name specifically so the HTML report's code-view highlighting can find
  where the value is *used* in the handler body -- the URL-side name (e.g.
  `order-id`) never appears there as a bare identifier, only inside the
  annotation's own string literal.

## Auth

The engine resolves each route's login state from method annotations and the
security configuration; "What's not covered at all" below lists where it
answers `unknown`. Its access control findings:

| Id | Reports |
|---|---|
| `JAVA-AUTHZ-001` | A route with no login requirement; REVIEW where the state cannot be told |
| `JAVA-AUTHZ-002` | A filter, interceptor, voter, permission evaluator or authorization manager that never denies |
| `JAVA-AUTHZ-003` | Method security annotations in a project that does not enable them |
| `JAVA-AUTHZ-005` | A same-class call to a method whose security or transaction annotation needs the Spring proxy |
| `JAVA-AUTHZ-007` | A `web.xml` or annotation security constraint that leaves HTTP methods uncovered |
| `JAVA-AUTHZ-008` | A route excluded from Spring Security altogether (`web.ignoring()`) |

The older rules that remain:

- **AUTH-003** -- `.csrf(...).disable()`/`.csrf().disable()` found.
  Downgraded from `medium` to `info` when the *same enclosing method* also
  configures `.oauth2ResourceServer(...)` + `SessionCreationPolicy.STATELESS`
  with no `.oauth2Login(...)`/`.formLogin(...)` -- the standard, correct
  combination for a pure bearer-token API where CSRF genuinely doesn't
  apply. Still flagged (never silently dropped) even then, since this is a
  same-method-only check: a session established by a *different*
  `SecurityFilterChain`, or a token that ends up riding in on a cookie
  instead of a header, are both invisible to it. It is REVIEW, with the
  reason in its text, where the code that turns CSRF off is not used in
  production.
- **AUTH-004/005** -- Actuator hygiene. AUTH-004 fires when
  `management.endpoints.web.exposure.include` names a sensitive endpoint
  (`env`, `heapdump`, `beans`, `configprops`, `shutdown`, `mappings`,
  `threaddump`, `httptrace`, `loggers`, or `*`). AUTH-004 is REVIEW where the
  engine read the same setting and every such endpoint needs a login, is
  switched off or excluded, or the management port is off. It stays certain where a
  placeholder decides one of these, or a path mapping is set. AUTH-005 fires when a
  regex reading of the `SecurityFilterChain` matcher rules resolves the
  Actuator's *actual* base path (`management.endpoints.web.base-path`,
  defaulting to `/actuator`) to `permitAll()`.
- **AUTH-006** -- `Cookie`/`ResponseCookie` creation whose enclosing method
  body doesn't also set `Secure`/`HttpOnly`. Method-body-scoped text check,
  not real per-variable data-flow tracing -- a flag set via a shared helper
  method elsewhere would be missed.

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
  mechanism never triggered" shape as `JAVA-AUTHZ-003`, just at the call-site level.
  The engine reports it too, as `JAVA-AUTHZ-005`.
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

Code can also be reached without a route, so a route-by-route trace does not see
it. The engine (`checks/javaengine/entry_points.py`) lists:

- `@Scheduled`, `@KafkaListener`, `@RabbitListener`, `@JmsListener`,
  `@EventListener`, `@MessageMapping`, the Spring for GraphQL mappings,
  `@ServiceActivator`, `@InboundChannelAdapter`, Actuator
  `@Read/Write/DeleteOperation` and JMX `@ManagedOperation`;
- filters, `ContainerRequestFilter`s, `HandlerInterceptor`s, Quartz jobs, raw
  `WebSocketHandler`s, `CommandLineRunner`/`ApplicationRunner`s and Spring Cloud
  Stream functional bindings.

The HTML report's **Entry Points** tab shows one card per entry point with any
finding whose line falls inside its method body. That is a line range, not a
call graph. Not listed: Redis pub/sub listeners and tasks submitted to an
executor.

## Injection rules (the tree-sitter engine)

These rules run on every Java project. In Spring projects the older
`CMD-001`, `PATH-001`, `SSRF-001` and `SQLI-001` run too: they only see that a
dangerous call exists. An older finding is dropped where an engine finding of
the same kind is on the same line; every other one stays, so nothing the older
checks saw disappears.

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
| SSRF | `RestTemplate`, `WebClient`, `RestClient`, `java.net.URL`, `java.net.http`, Apache HttpClient (fluent and commons-httpclient 3 included), OkHttp, JAX-RS client, jsoup, hutool, and `ImageIO.read` or commons-io `IOUtils` on a `URL` or `URI` | no request value reaches the URL, or a local `URI`/`URL` passes `ALLOWED.contains(u.getHost())` on a constant collection, or `u.getHost().equals("literal")` |

Building a path or a URL is not a sink; using it is.

### What gives REVIEW

- The flow passes through a project call the scan cannot resolve (for example an
  interface with no implementation in the repository), or through reflection.
- The type of a source or sink receiver cannot be told.
- The request fills only the path or query of a URL whose host is fixed, comes
  from configuration (`@Value`, a field no request value writes,
  `Environment.getProperty`, `System.getenv`, `@ConfigurationProperties`), or is
  another value the scan does not see the request reach. A helper that puts the
  URL together is judged by what each caller passes for the host. A relative URL
  given to a `RestTemplate` or a client goes to the host the client was built
  with, unless the request value follows its first `/` directly.
- A request value reached the host in a way the scan does not follow: through an
  anonymous class, a `Formatter`, a Spring `DataBinder`, or a second name for a
  `StringBuilder` that starts with a fixed host.
- SQL that could not be read in full: a `SqlSession` statement named by a bare
  or unknown id, or a static OGNL call in a mapper.
- The analysis was cut short (a budget below, recursion, a parse error). Sinks
  in the part that was never reached are not found; the scan note says so.

### What can be missed

- Second-order (stored) data: values read back from a database are clean.
- Message payloads and responses from other services are not sources yet.
- Feign clients with a `URI` parameter.
- Sort input in a `Sort` or `Pageable` object that reaches SQL another way than a
  `@Query(nativeQuery = true)` method called on the repository type itself (a
  request string concatenated into `ORDER BY` is reported as SQL injection).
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
- Messages received by a WebSocket endpoint are not read as request input.
- `getContent()` on a value of unknown type (it is mostly a page or a response,
  not a `URL`).
- Reflection gives REVIEW only when its result is used.
- A MyBatis `${@Type@CONSTANT}` is taken as a constant.
- Frameworks, libraries and sink APIs not listed above, Kotlin and log
  injection.

### Where it reports more than it should

- SSRF stays certain when a helper puts its host argument into the URL with
  `String.format`, `concat` or a `StringBuilder`, or when a fixed host is
  extended with `+=` or `append` inside a branch or loop.
- The project's own filters are recognised only in part, and never trusted: the
  finding stays, as REVIEW, and names the helper. Two shapes count, both for a
  `String` parameter only. One is a yes-or-no helper that looks at the text
  (`contains`, `matches`, `startsWith`, an address test) before it gives the
  answer the caller's `if` goes on with. The other is a helper that hands its
  argument back only after a check that refuses other texts with a `throw`,
  `null` or an empty text, or only stripped of attack characters. A helper that
  picks between two values, falls back to a default, adds a prefix, tests for
  null, a length or `http://`, or can skip its own check changes nothing.
- These filters still leave the finding certain: a `void` helper that throws, a
  check written out in the method itself, one that compares with `equals` or
  character by character, one stored in a `boolean` first or used in a ternary,
  one on an expression (`ok(dto.getName())`) or on another variable than the one
  used, a text decoded after the check, a helper with a `switch` or a label in
  it, and a runtime hook that blocks internal addresses.
- An aspect that rewrites the arguments of the methods it wraps gives REVIEW
  when it is bound with `@annotation(...)` and changes the argument in the
  aspect class itself. With any other pointcut, or a value stored in a field
  first, the finding stays certain.
- A guard inside a `void` helper does not clean the caller's value, a guarded
  `URI` loses the guard after `+` or an unlisted call, and a path guard whose
  base is a helper's parameter does not clean.
- A call such as `execute` or `load` on a receiver of unknown type can give a
  REVIEW finding of another family. SSRF is only added where the file imports
  the HTTP client or `java.net.URL`, or when no other family matches.
- A field or branch with one followed and one unfollowed writer can read as
  REVIEW.
- `Optional.map(Integer::parseInt)` keeps the taint.

In the other direction, severity only: a shell name held in a local that is
reassigned, or an argument array changed through an alias, is rated medium where
high may be right.

### The other injection rules

| Rule | Reports | REVIEW when | Can be missed |
|---|---|---|---|
| `JAVA-REDIR-001` | `sendRedirect`, `redirect:` view names, `RedirectView`, `Location` headers, `ResponseEntity.status(3xx).location`, JAX-RS `seeOther` | a configured base comes first; the flow is partly unread; see "Certain only when unchecked" below | a target that starts with constant text naming a host, or a path that starts with `/` and has more after it (`/x...`, `/?q=`), or a relative one (`items/`, `page.jsp?`), is taken as safe, also when the constant sits in a helper's caller |
| `JAVA-INJ-002` | `JpaSort.unsafe`, PageHelper and MyBatis-Plus order calls, a `Sort`/`Pageable` handed to a native query | the sort object comes from a caller other than the handler | column names passed to other query builders |
| `JAVA-INJ-004` | SpEL, OGNL, MVEL, JEXL, EL, `ScriptEngine`, Groovy | `SimpleEvaluationContext` is the only context in the method (else in the imports) | expression libraries not listed |
| `JAVA-INJ-005` | templates built from input (FreeMarker, Velocity, Handlebars, Pebble) and view names from input | `TemplateEngine.process` (name or template); no Thymeleaf in the module; a helper builds the name | a view name returned by a method outside the controller |
| `JAVA-INJ-006`, `JAVA-INJ-007` | LDAP base and filter, XPath text, JNDI names | see "Certain only when unchecked" below | a JNDI name after a constant `java:` or host prefix is taken as safe |
| `JAVA-INJ-008` | request input in a CORS, cookie or content type header, or in a header name that is not constant (low) | always: containers reject CR and LF | other headers, `Content-Disposition` among them |
| `JAVA-XSS-001` | input written to a response writer or returned as text | the content type is not set to HTML or cannot be read | a writer passed into a helper; the app's own encoder gives REVIEW |

**Certain only when unchecked.** These rules, and deserialization, are certain
only where the request value surely reaches the sink as it was sent. The finding
is REVIEW when, on the way, the value (or what it was made from) is used in any
condition (even a null check), is handed to a method of the project or an unknown
one, or goes through a call that may change or test it. Trimming, joining,
decoding and building text or a URL do not count. Still missed: a check made by
a filter, an aspect or an annotation, or on a copy kept in a field. A check
made inside a helper goes with the value the helper returns. The four
older rules (SQL, command, path, SSRF) do not use this.

`ALLOWED.contains(value)` on a constant collection settles redirects, view
names, templates and JNDI names.

A URI builder is safe for a redirect only as one unbroken chain: from
`fromPath("/...")`, a constant `fromUriString` or `fromHttpUrl` with a host or a
path, or `ServletUriComponentsBuilder.fromCurrent...`, through calls that add
query parameters, a fragment or a path, to `toUriString`, `toUri` or
`toString`. A variable path (`path`, `pathSegment`) counts only behind a named
host, the current host, or a constant path of `/` and at least one more
character; behind an empty start, `/` alone or a start with no leading slash it
is REVIEW. Behind a start of exactly `/`, a chain is also safe when it adds only
query parameters, a fragment and constant path text that does not begin with `/`,
a backslash or a blank and has no `{variable}`. Anything else, such as a builder
kept in a variable or a call that takes the printed URL apart, is reported.

A redirect address made with a URL builder is never certain: what is reported is
REVIEW. The builder is recognised by name, so a variable or getter whose name ends
like one (`targetHttpUrl`, `myUriBuilder`) is REVIEW too, and so is
`value + "?back=" + <builder text>`. Missed: a method of the project that returns
builder text with no request value in it, which a value is then joined to, can
still be certain.

Not reported: an address that starts with constant text (`/?u=`, `/cb?u=`) and is
then cut by a method of the project (`"redirect:" + cut(address)` with
`return s.substring(4)`), although the value can then name the host. For
`sendRedirect` the older `REDIRECT-001` still reports it.

Two cases are silent in the Java rules: a builder kept in a variable whose path
is replaced afterwards (`b.replacePath(value)`; `sendRedirect` still has the
older redirect finding), and a method of the project that cuts the printed URL
it is handed or reads from a field.

Not checked: cookie values handed to `addCookie`, `ResponseEntity` headers other than `Location`, and a
returned `ResponseEntity<?>` or `ResponseEntity<Object>` body (XSS).

## Parsers, templates, validation and page tags

- **`JAVA-XXE-001`**: a `DocumentBuilderFactory`, `SAXParserFactory`,
  `XMLInputFactory`, `SAXReader`, `SAXBuilder`, `TransformerFactory` or
  `SchemaFactory` with nothing that stops external entities (high when request
  input reaches it). REVIEW: settings that are only partial, a resolver or a
  helper that cannot be read, a factory handed out. A parse of a bundled
  classpath file is not reported unless request input reaches it. Missed: `XMLReaderFactory` parsers configured
  in another class, JAXB over an input stream, libraries that build their own.
- **`JAVA-DESER-001`**: Java serialization, `XMLDecoder`, Hessian, SnakeYAML
  before 2.0, XStream before 1.4.18 or open to all types, Kryo without
  registration, Jackson default typing and `@JsonTypeInfo` class names, Spring
  remoting exporters. REVIEW: the input is not followed to request data or is
  a local file, a
  filter is set, the library version cannot be read. Missed: deserializers
  inside other libraries (caches, queues, remoting).
- **`JAVA-XSS-002`**: unescaped output in Thymeleaf, JSP, FreeMarker and
  Velocity templates. Certain where the template reads the request itself or a
  handler that renders it puts request input under that name; values that are
  constants or message keys are not reported; the rest is one REVIEW per file.
  Missed: names built at run time, fragments given another view's model,
  Velocity templates no handler names, `th:attr` or `th:href` with
  `javascript:`, plain `${...}` in FreeMarker when auto-escaping is off (the
  `.ftl` default unless configured). A JSP tag library attribute is REVIEW at
  most; commented-out parts are not read.
- **`JAVA-VALID-001`**: a request body whose class declares constraints, without
  `@Valid`; before Spring 6.1, constraints on simple parameters without
  `@Validated`. REVIEW: no validation library in the build, or the Spring
  version is unknown. Missed: constraints only on nested types.
- **`JAVA-INT-001`**: a `<script>` or stylesheet from another host without
  `integrity` (one finding per file). Hosts that change their files (Google
  Fonts and APIs, payment scripts) are left out.

### Budgets

200,000 syntax nodes per method, 64 passes over a loop, 24 rounds for a
recursive group, 120 seconds for the project, 20 steps kept per trace and 32
inputs tracked per value. Mapper XML is read up to 5 MB, 64 levels and 20,000
elements per statement. Running out gives REVIEW or a scan note. An entry method
not finished at the time budget still has its own body walked (for up to a tenth
more time, at least 5 seconds, over all such methods): sinks that walk reaches
are REVIEW, sinks behind calls not yet analysed are not reported, and the note
counts the unfinished methods.

## Cookie, session, token and login rules

These run on every Java project, on production code and configuration. A class or method kept to a
development or test `@Profile` (`dev`, `develop`, `development`, `local`, `test`, `testing`, `!prod`) is
REVIEW, also an anonymous class created by one. Any other profile name may be production's, so the finding
stays certain.

| Id | Reported | REVIEW when |
|---|---|---|
| `JAVA-SESS-001` | A servlet `Cookie`, `ResponseCookie` or `NewCookie` sent without `Secure` or `HttpOnly`; `session.cookie.secure` or `http-only` false in configuration, `web.xml` or code | The cookie leaves the code before the flags are known; a flag comes from a value that cannot be read; the name looks like a display preference; `SameSite=None` in configuration without `secure=true` |
| `JAVA-SESS-002` | Session fixation protection off; a constant remember-me key; an idle timeout over 24 hours or none (low) | The receiver of `setMaxInactiveInterval` is not proven to be a session |
| `JAVA-SESS-003` | A JWT read without verification whose claims decide who the user is; `Algorithm.none()` used to verify; a custom `JwtDecoder` that builds a `Jwt` unchecked | Every JWT read without verification, also when its claims decide who the user is: another method may have verified the token, so check that. It is medium instead of high when the claims only go back to the caller, a read is only used as a format check, another method of the class, or a caller, verifies, a call that was not read receives the token, a call that takes the request (or is made on the object that gave the token) is tested in a condition or named like a check, or `parse()` has a signing key. Also REVIEW: `unsecured()`; jose4j with the signature check off; replaced validators |
| `JAVA-SESS-004` | An `authenticate` method that returns an authenticated token on every path and never checks the credentials; an empty `additionalAuthenticationChecks` | It refuses some requests or passes request data on; it serves another token type; `retrieveUser` looks at the request; a password compared with `equals()`; an LDAP bind with authentication `none` |
| `JAVA-CRY-001` | An encoder for new passwords that is `NoOpPasswordEncoder` or weak, `{noop}` or `{plain}`, a weak default id, BCrypt below 10, few PBKDF2 iterations; a project `PasswordEncoder` that returns the password or a one-call fast digest, as hex or Base64 (hex or Base64 text of a digest hashed again by BCrypt or another encoder is fine) | The encoder only matches old hashes; a Shiro, Commons or Spring one-call hash of a value named like a password; a bare digest passed on as raw bytes, which BCrypt can cut off at a zero byte |

Login cookies deleted with max age 0 are left alone, and so is a CSRF cookie without `HttpOnly`.
An older `AUTH-006` finding is dropped only where `JAVA-SESS-001` on the same line says at least as
much, at least as strongly.

What can be missed:

- A flag set inside an `if`, or after the cookie was added, counts as set. A response filter or
  container setting that adds flags to every cookie is not seen.
- `Set-Cookie` headers written as text, Shiro `SimpleCookie` and framework cookie builders are not read.
- Session settings in Spring XML (`session-fixation-protection`), and a session cookie flag that is
  simply absent, are not findings.
- A token decoded by hand (split and Base64), and a verification or password comparison whose result
  is ignored.
- A decoded token handed back through a lambda, or a parser held in another class or behind another name.
- A lambda `AuthenticationManager` (or other lambda provider) is not read.
- An `additionalAuthenticationChecks` that only checks that a password is present.
- A custom `PasswordEncoder` whose `encode` is more than one return (`MessageDigest` use is left to the
  crypto checks), and `{noop}` held in a constant.
- A `UserDetailsService` or filter that skips the password check, and an empty password on a simple
  LDAP bind.
- `{noop}` in XML, SQL data or `@Value` defaults. Plain `MessageDigest` use is reported by the crypto checks.
- Short or written-in signing keys belong to the secrets checks.

## Dependencies (`JAVA-SCA-*`)

Read from the build files, `gradle/libs.versions.toml`, wrapper properties,
Dockerfiles and the jar files in the tree. Nothing is run or downloaded.
What could not be read (a dependency notation, a module, a jar or a part of one,
a damaged data table) is named in a `JAVA-SCA-003` or `JAVA-SCA-006` finding.
So is a Gradle plugin that is applied but not read (any id outside a fixed list of
public plugins and the repository's own script plugins, also from an included
build): what it adds or changes is not checked, and the module's versions are
REVIEW. Java sources with no build file get one `JAVA-SCA-003` for the project.
So do sources (outside test folders) that lie under no folder of a build file:
it names those folders. A POM that lists modules and a Gradle build whose
settings include projects count only for their own `src/` folder, their listed
Gradle projects and a `<sourceDirectory>`; other source folders that such a build
adds in some other way are named too.
What this misses: sources in the `src/` folder of such a listing build that no
listed module covers (`src/legacy` next to a listed `src/core`) are not named, so
nothing says that their dependencies were not checked. The same holds for every
folder below a root build that lists no modules: it counts as covered, also a
`legacy/src/main/java` beside the root's `src/main/java`. The other way round, a
folder outside the project that a build adds (`srcDirs = ['../common']`, a
`<sourceDirectory>` with `..` or a backslash) may be named although it is built.

| Id | What it reports | REVIEW when |
|---|---|---|
| JAVA-SCA-001 | A version with a known advisory in the bundled data (also a committed jar that names its Maven coordinates) | the version may not be the one used: a profile, a Gradle platform or constraint, `dependencyManagement` only, a Boot version that a property or another BOM may change; a `provided` or `system` scope; a profile gives the version property another value; an applied script, convention plugin or force rule may change it; other dependencies of the module were not read; a Gradle build beside the POM; a jar that bundles several libraries or is not named after the one it names |
| JAVA-SCA-002 | Spring Boot, Spring Framework or Java past its end of support (`data/java_eol.json`) | a Java compile level or tool setting; only a Dockerfile's final `FROM` is certain |
| JAVA-SCA-003 | Versions that could not be checked, one per module (also ranges and dynamic versions); and one per scan that names what was not compared: everything while there is no advisory data, else packages the data does not cover, test dependencies and parent POMs from outside | always |
| JAVA-SCA-004 | Dynamic versions (`1.+`, `LATEST`, version ranges) and outside `SNAPSHOT`s | the build is itself a `SNAPSHOT`, a lockfile exists, or the declaration may not apply |
| JAVA-SCA-005 | A repository, applied script or wrapper download over `http://` (not localhost) | the address comes from `gradle.properties`; `allowInsecureProtocol` with an address that is not read; `mavenLocal()`; a wrapper with no `distributionSha256Sum` (at most one) |
| JAVA-SCA-006 | `system`-scoped dependencies and jars with no Maven coordinates, one per folder. In a scan where no Java analyzer ran, one line for all committed jars | always |

**Bundled data.** Two extracts, for a selected set of packages only. Every
package, version or project outside them is named as not checked, and the scan
note gives the date of the data. Run `--sca` (osv-scanner) for full coverage.

| File | Data of | From | Licence | Changed |
|---|---|---|---|---|
| `data/java_advisories.json` | 2026-12-31 | [GitHub Advisory Database](https://github.com/advisories) (GHSA records of the OSV Maven export), credited by a link to each record | [CC-BY 4.0](https://creativecommons.org/licenses/by/4.0/) | selected packages and fields only; ranges rewritten; summaries shortened |
| `data/java_boot_versions.json` | 2026-12-30 | `spring-boot-dependencies` POMs of [Spring Boot](https://repo1.maven.org/maven2/org/springframework/boot/spring-boot-dependencies/), releases 2.0.0 to 4.2.1 | [Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0) | versions of selected packages only, as a table |

Boot 1.x is not in the table. Neither is a Jackson version where Boot takes it
from a `jackson-bom` with a fourth number part (that BOM's number names no
library version), nor any library Boot manages through another BOM than those of
Spring Framework, Spring Security, Log4j, Netty and Jackson.

To rebuild the extracts from files you downloaded yourself:

    python -I tools/refresh_java_advisories.py path/to/all.zip     # OSV Maven export
    python -I tools/refresh_java_boot_versions.py path/to/poms     # spring-boot-dependencies POMs, <version>.pom

What can be missed:

- Test-scope dependencies, build plugins and transitive dependencies are not
  checked (`gradle.lockfile` is only used to mark dynamic versions REVIEW).
- A POM or build file that is not part of a module found from the root, and the
  Gradle build of a directory that also has a POM, are not read for versions.
  With no `pom.xml` or `build.gradle` at the root and no `.java` file, Java is
  not detected and no build file is read at all.
- A repository address built from anything but a literal, a variable of the
  build or a property of `gradle.properties` or the POMs is not seen.
- Properties that override a version Spring Boot manages are not applied.
- Servlet and Jakarta EE API levels are not judged for end of life. The dates are
  those of [endoflife.date](https://endoflife.date/) on 2026-12-30 (open-source
  support for Spring); for an old line "before or in" is all the table claims.
- Jars under build output, test folders and `node_modules` are neither counted
  nor opened. Jars larger than 100 MB and archives inside a jar are named, not
  opened, as are jars under `vendor` and `dist`. The wrapper jars are not counted
  or verified. Where no Java analyzer ran, only the names of the jars are read.
  With `--language` set to another language nothing is said.
- Version rules of external (published) Gradle plugins, Maven `settings.xml` and
  command-line properties are not seen. A repository address that is not read and
  a Java level written as an unresolved property are not reported. Gradle
  verification metadata and Maven checksum policy are not checked.

## Object and property rules (the tree-sitter engine)

All four are always REVIEW: the code cannot show what a field means to the
business (`Todo.status`, `Product.active`, `Doc.hash`). 004, 006 and 009 are
shown as low: most of them need a person to judge. Where one takes the place of
an older `IDOR-001` or `MASS-001` of a higher severity, it keeps that one.

- **`JAVA-AUTHZ-004`** -- an object is loaded, changed or deleted by an id from
  the request and no proof of an ownership check was found.
- **`JAVA-AUTHZ-006`** -- a role or admin decision read from client input.
- **`JAVA-AUTHZ-009`** -- request data bound to, or copied onto, a persistent or
  saved object.
- **`JAVA-AUTHZ-010`** -- a password, secret or token field in an API response.

Several findings of 004 or 009 with the same cause in one class are one finding,
placed at the first handler; its text names every handler with its route. The
older Spring checks still report their own `IDOR-001` or `MASS-001` where no
finding of these rules names the handler.

### What 004 accepts as proof

Only these. Anything else is reported.

1. A comparison of this object with the current user (from the principal, not the
   request) that surely refuses: `if (!mine) throw ...` (or a `return` that
   gives nothing out), or the change inside `if (mine)`. It must hold on every
   path before the change or the return: not inside another condition, switch
   case, lambda or `try` with a `catch`, and not joined with something that can
   skip it (`!force && !mine`). A `finally` block is judged as if the check had
   not run. The current user is the servlet principal, `SecurityContextHolder`,
   a principal parameter, followed only by plain getters; a local variable set
   once from that; a lookup by it (`findByUsername(principal.getName())`); or
   what a method of the project returns when it has one return that gives just
   that and reads nothing of the request. A second assignment, a ternary,
   `orElse` or a converted value (`Long.valueOf(..)`) is not the current user.
   The checked object and the id it was loaded by must also come from one
   place: assigned once, and not one of two that a helper may return (by two
   returns, a switch, or a ternary whose arms may give different objects, also
   through a local). A user id
   sent by the client (also a field of the same request object) says nothing
   about another field. A refusing `return` must be a refusal as a whole, so
   `.orElse(notFound())` and `o == null ? notFound() : ok(o)` are no check.
   One lambda counts: `map`, `flatMap` or
   `ifPresent` directly on the lookup, checking before it gives anything out. A helper counts when it throws on every path, or
   returns exactly that comparison. A comparison that only sets a value (a flag,
   a count, `anyMatch`) is no proof.
2. A lookup or delete that carries the current user
   (`findByIdAndUserId(id, me.getId())`).
3. `@PreAuthorize` or `@PostAuthorize` (reads only) that as a whole ties the
   owner to the principal (`returnObject.owner == authentication.name`, joined
   only with `and`), with method security on.
4. A role annotation or URL rule that lets only full administrators in (`ADMIN`,
   `ROOT`, `SUPERUSER`, `SUPER_ADMIN`; not `TENANT_ADMIN`). A method annotation
   replaces the class one, also a project annotation that carries a security
   rule (whose own rule is then not read, so it grants nothing).

So these common safe shapes are reported: an owner-or-admin test or a test of two
possible owners (`a || b`), `Optional.filter(mine).orElseThrow()`, a permission or public data
with no owner at all, a check in a custom bean, voter or aspect.

### 009 and 010: what is not reported

- 009: a field is left out when the code sets it, to a value that is not the
  request's, on every path before every save, or when no MyBatis statement that
  receives the object names it and the object goes to no unread code (named in a
  scan note). `@Transient` and `insertable=false, updatable=false` fields are
  not assignable.
- 010: a field is left out when the one object returned surely has it set to a
  constant before the return, or is made with `new` there and never set, and
  nothing but that object and constants goes out with it. After the blanking the
  object may only be read or set to constants, and it may have no second name.
  In a loop or `forEach` body the blanking counts only when no `continue`,
  `break`, `return` or `throw` stands before it in that body, at any depth.
  Missed: a jump after the blanking that ends the loop early
  (`u.setPassword(null); if (..) { break; }`). The later items keep the
  password, and nothing is reported.
  Blanking one field says nothing about an object it holds, also not one of the
  same class.
- 009: a constant counts only when no later call takes the request object, apart
  from the save itself.

### What can be missed

- 009: copies are followed through `BeanUtils.copyProperties`, `map`,
  `convertValue`, `updateValue` and MapStruct methods onto a declared class.
  Builders, constructors, one-field setters such as `setEnabled(dto.isEnabled())`
  and a `Map` patched onto an object are not reported.
- 004: ids inside a request body are seen through getters, record components and
  `map.get("name")` with a literal name. An object held by a body class counts
  when the field's class is one of the project. A key that is a constant or a variable,
  ids taken with a method reference (`map(Item::getId)`) and
  `map.values()` are not seen.
- 004: a check still counts when request data was copied onto the checked object
  before it (`copyProperties(req, order)`); 009 may report the copy.
- A check is matched by shape, not meaning: a comparison of the wrong field with
  the current user still counts.

## Secrets (JAVA-SEC-001, JAVA-CRY-003, JAVA-CRY-004)

No finding shows more than the first two characters of a value, and the HTML report quotes no code for these ids
(a route card can still show the handler that holds one).

**JAVA-SEC-001** reports a literal credential in `application*` / `bootstrap*` config, in a secret-named field,
local, setter, login or connection call, or annotation attribute, a password inside a URL or connection string, and a
value in the format of a provider key or platform token, wherever that literal stands. PEM private key text counts only
when key material follows the header. Every secret found on a line is named in that line's finding (a key that the
crypto review reports there is left to it). It is certain only
when the value looks like a credential. It is REVIEW when the value looks like a key, code, path, page or template
(`jdbc.pwd`, `AUTH_NEEDED`, `account/pwd`, `acme-prod-db`, `confirmPwd`, a leading `/`), looks like a sample, default or placeholder
(`changeme`, `admin`, `your-token-here`), is a password hash, sits under a name that describes a credential
(`resetPassword`, `wrongPassword`, `cachePassword`), is the default behind `${X:...}` / `getOrDefault` / `orElse` or
one arm of a `?:`, belongs to a profile that is not production and not made active by the base config, is replaced by
the production profile, is the initial value of a field that a constructor, a setter binding or `@Value` can replace,
or is only linked by name (`map.put("password", ...)`, `Map.of`, `setProperty`, a comparison, `return "..."` in
`getPassword()`). The crypto review's `SECRET-*` finding on the same line is left out only where it is the same value
and this finding is at least as strong.

**Not reported under a secret name:** an empty value or a mask (`******`); a reference (`${...}`, `#{...}`, `vault:`, `ENC(...)` and the
like, or a key file such as `certs/key.pem`); an `http://` or `jdbc:` URL (a password inside it is reported by itself);
a header or flag word (`Authorization`, `Bearer`, `true`, `null`); a sentence of three or more words (a message); a
constant that holds its own name (`PASSWORD = "password"`); and a `token` value with no digit.

**JAVA-CRY-003** reports a fixed `http://` URL to a non-local host together with credentials: `user:password@`, an
`Authorization` header, basic or bearer auth, a password or token form field. It is always REVIEW, never certain:
two requests in one method, or a URL set on a body object, can look like one request over plain HTTP. Check that the
`http://` URL is where the request with the credentials goes. It is REVIEW (low) for one-word and `.local` /
`.internal` host names. Of several such URLs on one line one is reported, a public host before an inside one. XML namespaces, query and form values, `localhost` and loopback addresses are not reported.

**JAVA-CRY-004** reports an HMAC signing key written in the source (auth0, JJWT, Nimbus), and a key from config that
is shorter than the algorithm needs (JJWT reads a `String` key as base64). A short `jwt` key in config with no use
found is REVIEW; if the value is also a real-looking secret, the certain JAVA-SEC-001 is reported instead and names the
length. A long key in config is JAVA-SEC-001; a key from the environment is not reported. Literal keys given to
`SecretKeySpec`, `PBEKeySpec` and `KeyStore` calls belong to the crypto review (`JC-*`).

**Can be missed:** config outside the standard Spring / Quarkus / MicroProfile files (server XML, `.env`, custom
property files, test resources); values computed, encoded or joined at run time; keys reached through
`@ConfigurationProperties` getters (judged only by their config name); URLs taken from config; a credential whose name
does not end in a word such as `password`, `secret`, `token` or `apiKey` and whose value has no known key format
(for example a client call such as `auth("...")`); Kotlin files.

## Resource, business flow and consumption rules

Request values are followed inside one method and one call away from a route handler.

| Id | Reports | REVIEW when |
|---|---|---|
| JAVA-RES-001 | A production body or upload size of -1 or over 1 GB in the config. Framework defaults are bounded and not reported. | The value is the default of a placeholder. |
| JAVA-RES-002 | Login, token, password reset or one-time code endpoints and no rate limit, CAPTCHA or lockout anywhere. One per module. | Always. |
| JAVA-DES-001 | Signup, checkout, payment, coupon or invite endpoints and no rate limit or CAPTCHA. One per module. A lockout does not count for these. Logins are reported once, by RES-002. | Always. |
| JAVA-RES-003 | A PageRequest size from the request with no upper bound; a huge page-size setting or default; findAll() returned by an API route (at most 3 per module); GraphQL with no depth or complexity limit. | Always. |
| JAVA-RES-004 | A request value used as a pattern, or a pattern such as (a+)+ applied to a request value. | The value is checked or wrapped first, comes through another method, or the pattern shape is not proven exponential. |
| JAVA-RES-006 | A zip or gzip from the request unpacked with no count of bytes or entries. | Always. |
| JAVA-CONSUME-001 | A RestTemplate, HttpClient, WebClient or RestClient response body that reaches SQL text, a command, a file path or an HTML response in the same method. | Always. |
| JAVA-CONSUME-002 | Redirect.ALWAYS, LaxRedirectStrategy, or redirect following switched on explicitly. | The setting is a plain true, or the type is not proven. |

What can be missed or suppressed:

- Limits at a proxy, gateway outside the project or WAF cannot be seen. A name silences RES-002 and DES-001
  (for the whole project) only when its words say rate limit, throttle, CAPTCHA, login attempts or
  lockout, or it is a Bucket4j type, and it is in use: an annotation; a login or flow handler or one call away from it; a filter,
  interceptor, aspect or authentication handler; web.xml; a gateway or bucket4j filter setting. Whether it
  covers the endpoint is not checked. Other such names are listed in the finding. A limiter reached only
  through two or more calls is listed, not trusted.
- Login through web.xml form login or HTTP Basic alone is not counted as a login endpoint.
- A login counter kept with Redis in a class or method whose name does not say login or auth, and a
  lockout written in an ApplicationListener for failed logins, are not recognised: RES-002 is still reported.
- A page size counts as capped only when an upper bound is seen (an if, a loop, Math.min, @Max, a project
  method that does one of these) or a method that cannot be read is named clamp, cap, limit or restrict.
  Any other wrapper is REVIEW.
- A page size changed by another method, or a value passed through two or more methods, is not followed.
- Paging helpers other than PageRequest (PageHelper and similar), and URL reads through library calls
  such as ImageIO.read(url), are not checked.
- RES-006 follows an upload copied or written to a file inside one method only. A file written by one
  method and opened by another is not followed.
- RES-004 does not report a value whose type is a number, id or enum. A restricted or unknown type is REVIEW.
  split, replaceAll and matches on a receiver of unknown type (other than a lambda parameter) are not checked.
- CONSUME-001 follows a StringBuilder that took the value, not other containers.
- Any comparison of a count or size silences RES-006, without proof that it stops the read. Counted entries
  under a name that does not say so still give REVIEW.
- Exponential patterns built from overlapping alternatives, such as (a|aa)+, are not detected.
- Body limits set in Java code are not checked, and neither are unresolved placeholders.
- A response returned to the client as JSON, or passed to another method first, is not followed.

## Logging and error handling

These rules run on every Java project. Most look inside one method only.

| Rule | Reports | REVIEW when | Can be missed |
|---|---|---|---|
| `JAVA-LOG-001` | a `String` request parameter or `getParameter`/`getHeader` value logged uncleaned, once per method | always (low) | values passed to another method, fields of a request object. Not reported where every message pattern of the logback or log4j2 file escapes line breaks or writes JSON (a scan note says so) |
| `JAVA-LOG-002` | a password, secret, token, API key or `Authorization` header logged or printed; a whole request body, header map or object that prints its secret field | the name is a bare `token`, the holder or type is not clear, the whole body or object is logged, or it is in `main` | secrets under other names, values passed to another method first. Named constants are not reported (hardcoded secrets are another rule's job), nor masks and a few system settings (`user.dir`, `user.home`, `user.name`, `java.*`, `os.*`, the separators, `PWD`, `HOME`, `PATH`). Key material is left to `JC-016` |
| `JAVA-LOG-003` | a failure handler, 401/403 answer or login with no log call, and no failure event listener; once per module | always | logging by a called service is only seen as far as the class itself |
| `JAVA-LOG-004` | `${ctx:...}` or `${jndi:...}` in a log4j2 file | always | layouts built in code; the Log4j version is not checked here |
| `JAVA-ERR-001` | a `catch` that is empty or only calls `printStackTrace()`, in a handler, filter, interceptor or security class | it is not empty, has a comment, catches a narrow type, or the class is only guessed to matter | a `catch` that does other work but never logs; helper classes. `InterruptedException`, `NumberFormatException` and `close()` (also behind `if`) are skipped |
| `JAVA-ERR-002` | exception text or stack trace put in the response or returned by a handler; `server.error.include-*` in production | the exception type is narrow, the text goes through a project method or into a page model, or the setting is `on-param`, or the method is under a dev-only `@Profile` or tests the profile or a dev/debug flag, or the text is set on a field or through a getter of a local object | text returned by a helper or service; messages of the project's own and validation exceptions are by design and skipped, and so is what `contains`, `equals`, `length` and the like say about a message; an object filled through another local or a helper |
| `JAVA-ERR-003` | a `catch` in an access check that grants access (`return true`, granted, authenticated token). Certain only in a bean method a security expression calls, a voter, provider, permission or authorization manager, or an interceptor that can also refuse | the request only goes on after the `catch` or from it (filters), the interceptor shows only half of the proof or refuses only in a `catch`, the method is only a check by its name, or an anonymous token is returned | checks split over several methods, reactive chains. An interceptor that never refuses (in a `catch` or outside) and checks no credential, and a filter that sets the authentication and carries on, are not reported. Under `!@bean.method()` a `return false` from a `catch` is not seen |
| `JAVA-ERR-004` | an API with no `@ControllerAdvice`, `ExceptionMapper`, error page or `server.error` setting; once per module | always (low) | a handler added by a library |

## Configuration rules

`checks/javaengine/rules_config.py`, for every Java project. Settings are read
per module as production would see them. A profile expression (`!`, `&`, `|`,
brackets) is left out only when it cannot be true in production: dev, develop,
test, local, it, ci, e2e and mock names (whole or as a word, `local-dev`) are
off, prod, production, prd and live are on, every other name may be either. A
name holding not, non, no or a production word counts as unknown. A finding is
certain only when it holds for a plain `prod` whatever else is active; one that
needs prd, live, another name (cloud, not-dev) or such a name to be off is
REVIEW. The same goes for `@Profile` in code and `<beans profile>` in XML.
A profile that the base settings switch on (`spring.profiles.include`) is still
treated as unknown: what only its settings show is REVIEW, and a scan note says so.
Two endpoint lists that only partly overlap (`env,beans` in the base settings and
`env,mappings` under `!docker`) are REVIEW as well, even though `env` is open both
ways, and the older certain `AUTH-004` on that line gives way; a scan note says so.

| Rule | Reports | REVIEW when | Can be missed |
|---|---|---|---|
| `JAVA-CFG-001` CORS | any origin (or `null`) with credentials, or a reflected `Origin` header with credentials; `@CrossOrigin`, registry and `CorsConfiguration` code, response headers, actuator, gateway, Quarkus and XML settings | any origin without credentials, `"*"` origins with credentials (Spring 5.3+ rejects it), origins or credentials that cannot be read, a weak origin check, a call that takes the `Origin`, or takes the request before the header is written, and could not be read (it may be the allow-list; logging and header reads do not count), an allow-list on a variable other than the one written, a condition, an application whose chains are all token-only. A null or empty test is not a check | `web.xml` CORS filters, an allow-list check that does not guard the write, origins from `@ConfigurationProperties` without credentials in the same place, settings split across methods |
| `JAVA-CFG-002` headers | all headers or frame options turned off (Java and XML) | no HTML found, a condition, another framing rule that could not be read, HTML pages with no Content-Security-Policy (once per module) | Nothing is reported where the same method sets another frame rule (`frame-ancestors`, an `X-Frame-Options` writer). Headers removed by a filter; a missing CSP without Spring Security |
| `JAVA-CFG-003` actuator | sensitive endpoints exposed and reachable without login, health details shown to all | login cannot be told, placeholder values, own management port, no actuator dependency found, `show-values=always` behind a login, only `heapdump` with no setting for it (closed by default from Spring Boot 3.5). Endpoints turned off by `enabled` or `access` settings are not reported | `EndpointRequest` matchers give REVIEW; settings made in code; Quarkus management endpoints. The older `AUTH-005` check does not read the settings that turn an endpoint off |
| `JAVA-CFG-004` dev features | H2 console, `debug`/`trace`, an H2 server open to others | devtools as a runtime dependency, remote devtools or Quarkus remote development, H2 not found in the build, `debug` with no Spring Boot in the build | other dev tools |
| `JAVA-CSRF-001` | CSRF off (or `/**` exempted) on a chain with form, OAuth2, SAML or remember-me login | the login cannot be told, HTTP Basic, client certificates, a filter that reads cookies, a condition (on turning CSRF off or the login on), a session login with no CSRF defence at all. A STATELESS or bearer-token chain is not reported | custom `requireCsrfProtectionMatcher`, narrower exemptions, a matcher object of the project's own, a token filter that reads a cookie through another class |
| `JAVA-INV-001` | API description, GraphiQL or introspection on in production (certain only when a setting turns it on and no login guards it) | on by default, or login unknown | UIs added by hand, springdoc or springfox declared only in a parent build (a child's `enabled=true` is not read: REVIEW), Quarkus `/q/openapi` |
| `JAVA-INV-002` | the same route mapped under an older version; debug and test controllers (always REVIEW) | always | versions in headers or parameters |
| `JAVA-CRY-002` | HSTS turned off, requests forced to HTTP | no login found, a condition, plain HTTP required for some paths only; form or Basic login with no TLS setting or redirect (once per application) | TLS set up in `web.xml`, the container or a proxy (the reason it is REVIEW) |

`AUTH-003..005` and `CONFIG-002` are dropped only where one of these findings
sits on the same line.

## What's not covered at all

Real gaps, worth knowing about explicitly rather than assuming silence means
"clean":

- **Timeouts** -- network calls without a timeout are not checked.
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
- **Token and key checks** -- the session and secret rules see the shapes
  listed in their sections. Whether a hand-written token check is sound (claims,
  expiry, key choice) is not judged. Weak algorithms and key handling belong to
  the crypto review (`JC-*`), not to this one.
- **Kotlin and Groovy sources** are not analyzed.

## Manual work, by check family

| Check(s) | Automated | Still manual |
|---|---|---|
| `JAVA-AUTHZ-*` | Login state per route from annotations and security configuration | Every `unknown` route; anything enforced outside this repo (gateway, BFF) |
| `AUTH-003` | Same-method CSRF+resource-server signal correlation | Whether a session exists via a *different* config bean, or the token rides in on a cookie instead of a header |
| `AUTH-004/005` | Exposure config + matcher-chain resolution | Whether the exposed endpoints are actually needed by monitoring |
| `AUTH-006` | Method-body-scoped Secure/HttpOnly text check | A flag set via a shared cookie-builder helper elsewhere in the codebase |
| `VALID-001/002` | `@Validated`/`@Valid` wiring | Whether the referenced DTO type actually has field constraints to cascade into; whether validation happens some other way |
| `IDOR-001` | Id-like param detection | The actual ownership check -- always in the service layer, which this tool never opens |
| `XML-001` | XML media-type presence | Which parser reads it; `JAVA-XXE-001` judges only the parsers written in the project |
| `DESER-001` | Dangerous Jackson config presence | Whether a gadget chain actually exists on the classpath |
| `JAVA-INJ-001`/`JAVA-INJ-003`/`JAVA-PATH-001`/`JAVA-SSRF-001` | Request input followed to the sink, with the path | REVIEW findings: the part of the flow the finding names as not followed |
| `CMD-001`/`PATH-001`/`SSRF-001`/`REDIRECT-001`/`SQLI-001` | Sink presence + literal-vs-dynamic (or concatenation) argument check | **Full taint trace** from the sink back to request input. For the first three and `SQLI-001`, the engine found no request input reaching that line |
| `MASS-001` | Entity-bound `@RequestBody` detection | Whether the exposed fields are actually sensitive, or already guarded (`@JsonIgnore`, a serializer view) |
| `PROXY-001` | Same-class call-site detection | None really -- this one's close to a hard fact once found, just confirm the call site |
| `CONFIG-002` (CORS) | Wildcard presence | Whether it's actually intended |
| `CONFIG-003` (version) | Version detection + coarse EOL bucketing | Cross-checking against real CVE databases -- explicitly not what this does |
| Entry points | Annotation and class-based detection + same-file/line-range correlation with sink findings | Reachability with real attacker-controlled data; sinks reached only via a helper method elsewhere (correlation is line-range, not call-graph); Redis pub/sub and executor tasks are not listed |
