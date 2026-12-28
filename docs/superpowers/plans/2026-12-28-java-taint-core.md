# Java Taint Core (Plan 3, smaller scope) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Follow HTTP request input through Java code, across methods, and report SQL injection (JAVA-INJ-001), command injection (JAVA-INJ-003), path traversal (JAVA-PATH-001) and SSRF (JAVA-SSRF-001), saying REVIEW wherever the flow could not be followed to the end.

**Architecture:** A per-method, statement-order walk over the existing tree IR (`checks/javaengine/ir.py`) computes taint values with a small expression typer for sink matching. Method summaries (parameters to return, fields and sinks) are computed with symbolic parameter origins and solved to a fixpoint over the call graph from `names.Index.resolve_call`, iteratively (no Python recursion proportional to call depth), within a time budget. Rule modules turn sink hits into findings through the Plan 2 analyzers (still unregistered).

**Tech Stack:** Python 3, tree-sitter-java (already a dependency), pytest. No new package. Run tests with the repo `.venv` python, single process.

**Spec:** `docs/superpowers/specs/2026-11-17-java-design.md`, section "Taint (`taint_tables.py`, `taint_solver.py`)" (sources; the SQL, Command, Path and SSRF sink bullets), the rules table rows JAVA-INJ-001, JAVA-INJ-003, JAVA-PATH-001, JAVA-SSRF-001, and "Suggested plan split" item 3.

## Global Constraints

- Approved scope only: the solver, request-kind sources, and the four rule families above. Not in this plan: kinds `message`/`external`, JAVA-INJ-002 (ORDER BY), INJ-004..008, XSS, redirect, deserialization, XXE, templates, logs (Plan 3b, not approved).
- Cost gate: projected total for this plan must stay at or under $250 at standard prices; the controller stops and reports before going over.
- A false "safe" is the worst outcome. Whitelists of proven forms (sanitizers, guards, safe returns); anything off the list keeps the taint. A noise filter may downgrade to REVIEW, never drop.
- Every flow the engine cannot follow to the end (unresolved in-repo call on a tainted value, budget cut, parse error in a method on the path, RecursionError) gives REVIEW and a scan note, never silence.
- Do not edit `checks/crypto.py`, `checks/java_crypto_ast.py`, `languages/java/spring_analyzer.py`, `languages/java/__init__.py`, `languages/java/detector.py`, `checks/dnl/`, `languages/dotnet*`. No `@register` (switch-over is Plan 4).
- Public repo: no client, engagement, app, person or local path; fixtures use `com.example`; prose uses `--`, never em-dashes.
- Second-order (stored) taint is not modelled: values read from a database are clean (README states it).
- Budgets (pinned): `METHOD_STEPS = 200_000` IR nodes per method walk, `LOOP_PASSES = 4`, `SCC_ROUNDS = 24`, `SOLVE_SECONDS = 120.0`, `MAX_HOPS = 20` hops kept per trace, `MAX_ORIGINS = 32` origins per value (beyond it keep the first 32 and set `truncated=True`, which still counts as tainted).
- Reference engines to read before designing a module (do not import them): `checks/dnl/taint.py`, `checks/dnl/taint_solver.py`, `checks/dnl/taint_tables.py`, `checks/py/summaries.py` (iterative Tarjan, cut-off notes), `languages/go/flows.py` (review causes, path text).

## Review Focus

1. A tainted value passed through a library call the tables do not know (e.g. `Optional.map`, `String.join`, a builder) -- expect taint to pass through (union of receiver and arguments into the result), never be dropped. Test in Task 3.
2. A sanitizer applied on one branch only, or to a different variable than the one reaching the sink -- expect taint to stay. Test in Task 3 (merge) and Task 7 (guards).
3. Deep or recursive call chains (A->B->A, 300-deep helper chain) -- expect termination inside the budget, findings intact or REVIEW with a note, never a RecursionError loss. Test in Task 4.
4. Request DTO fields reached through getters and records (`form.getName()`, `dto.name()`), Lombok-style classes with no getter source -- expect tainted. Test in Task 5.
5. Bound parameters next to concatenation in the same statement (`prepareStatement("... ?")` then `setString(1, taint)`, vs `prepareStatement("..." + taint)`) -- expect only the concatenation reported. Test in Task 6.

---

### Task 0: Independent sample corpus (written by a separate agent, before Task 1)

**Files:**
- Create: `tests/fixtures/java/taint_corpus/<family>/<case>/...` (family in `sql`, `cmd`, `path`, `ssrf`, `core`), each case a tiny Maven app (`pom.xml` with Boot web, `src/main/java/com/example/*.java`).
- Create: `tests/fixtures/java/taint_corpus/expected.json` -- `{case_id: {"rule": "JAVA-INJ-001" | ... | null, "verdict": "certain" | "review" | "none", "line": int | null, "why": str}}`.
- Create: `tests/test_java_taint_corpus.py` -- parametrized over `expected.json`; marked `xfail(strict=False)` per family until that family's task flips its marker to strict.

- [ ] **Step 1:** The corpus agent (not the implementer; it reads only the spec section and this task) writes at least 12 cases per family: 6+ unsafe (certain), 2+ that must be REVIEW (unresolved helper, budget, unknown sanitizer), 4+ correct code that must be silent (bound parameters, argument arrays without a shell where the spec says medium is still reported -- note the severity, allowlisted host, `getFileName()`, `Integer.parseInt`). `core` holds flow-only shapes (fields, getters, lambdas, streams, StringBuilder, ternary, switch, try/finally, inheritance, interface dispatch).
- [ ] **Step 2:** The test runs each case through `JavaEngineAnalyzer`-family analyzers (as `tests/test_java_plan2_e2e.py` does) and compares rule, verdict (`certain` = confidence None, `review` = "REVIEW", `none` = no finding of the family) and line.
- [ ] **Step 3:** Commit: `Java engine: independent taint sample corpus`.

### Task 1: Rule rows and taint tables

**Files:**
- Create: `checks/javaengine/taint_tables.py`
- Modify: `core/owasp_web.py` (Java engine block), `tests/owasp_inventory.py` only if a count test requires it, README counts if `tests/test_owasp_readme.py` requires it
- Test: `tests/test_java_taint_tables.py`

**Interfaces:**
- Produces (all frozen dataclasses):
  - `Source(type: str, method: str, kind: str = "request")` -- return value of `type.method(...)` is tainted.
  - `Sink(cls: str, type: str, method: str, args: tuple[int, ...] | None, rule: str, severity: str, ctor: bool = False, detail: str = "")` -- `cls` in `{"sql","cmd","path","ssrf"}`; `args=None` means every argument; `ctor=True` means `new type(...)`.
  - `Sanitizer(type: str, method: str, cleans: frozenset[str], on: str = "ret")` -- the result is clean for `cleans` (use `ALL = frozenset({"sql","cmd","path","ssrf"})` for numeric parses).
  - `Propagator(type: str, method: str, src: str, dst: str)` -- `src` in `{"recv","args","argN"}`, `dst` in `{"ret","recv"}` (e.g. `StringBuilder.append`: args->recv and recv->ret).
  - `SOURCES, SINKS, SANITIZERS, PROPAGATORS: tuple[...]`; `lookup_sinks(type_q: str, method: str, supers: Iterable[str], ctor: bool) -> list[Sink]` and the same `lookup_source/lookup_sanitizer/lookup_propagators`, matching by qualified type or any supertype.
- Rows: copy the spec's Sources bullets for Spring/servlet/WebFlux/JAX-RS that are method calls (servlet `getParameter*`, `getHeader*`, `getCookies`, `getQueryString`, `getRequestURI`, `getRequestURL`, `getPathInfo`, `getInputStream`, `getReader`, `getPart*`; `Cookie.getValue`; `MultipartFile.getOriginalFilename/getInputStream/getBytes`; WebFlux `ServerRequest.*`; JAX-RS `UriInfo`, `HttpHeaders`, `ContainerRequestContext` getters), and the spec's SQL, Command, Path and SSRF sink bullets. Severities: SQL high; command high (single string, or any `sh -c`/`cmd /c` form) and medium (tainted element of an argument array); path high; SSRF high.
- `core/owasp_web.py`: `_add(["JAVA-INJ-001", "JAVA-INJ-003"], "A05", "A03", "API8")`, `_add(["JAVA-PATH-001"], "A01", "A01", None)`, `_add(["JAVA-SSRF-001"], "A01", "A10", "API7", "always")` -- check the exact `_add` signature and the spec table before writing.

- [ ] **Step 1: Write failing tests**: `test_sink_lookup_by_supertype` (`lookup_sinks("org.springframework.jdbc.core.JdbcTemplate", "query", [], False)` non-empty; a subclass with JdbcTemplate in supers also matches), `test_prepared_statement_setters_are_not_sinks`, `test_ids_are_mapped` (all four ids in `RULES`, families from `owasp_for`).
- [ ] **Step 2: Run** `python -m pytest -q -p no:cacheprovider tests/test_java_taint_tables.py` -- FAIL (module missing).
- [ ] **Step 3: Implement** the tables and lookups (dict index by `(type, method)` built once).
- [ ] **Step 4: Run** the test file plus `tests/test_owasp_all_rules.py tests/test_owasp_readme.py tests/test_owasp_inventory_packages.py` -- PASS.
- [ ] **Step 5: Commit** `Java engine: taint tables and rule rows for SQL, command, path and SSRF`.

### Task 2: Expression typer

**Files:**
- Create: `checks/javaengine/jtypes.py`
- Test: `tests/test_java_jtypes.py`

**Interfaces:**
- Consumes: `names.Index` (`resolve_type`, `resolve_call`, `supertypes`), `ir` types.
- Produces: `class TypeEnv: __init__(self, index, f: FileIR, t: TypeDecl, m: Method)`, `declare(self, name: str, type_text: str) -> None`, `type_of(self, expr: dict) -> str | None` (qualified name when import-resolvable, else the simple name, `None` when unknown), `supers(self, type_q: str) -> list[str]` (in-repo supertypes plus `LIB_SUPERS`).
- `LIB_RETURNS: dict[tuple[str, str], str]` -- return types of library methods the sink/source tables need for chains (`HttpServletRequest.getSession`, `ServletRequest.getParts`, `Paths.get -> java.nio.file.Path`, `Path.resolve -> Path`, `URI.create -> java.net.URI`, `RestTemplate` none needed, `WebClient.create/builder`, `HttpClient.newHttpClient`, `HttpRequest.newBuilder -> HttpRequest.Builder`, `Request.Builder` (OkHttp) fluent returns, `ProcessBuilder.command -> ProcessBuilder`, `Runtime.getRuntime -> Runtime`, `DataSource.getConnection -> Connection`, `Connection.createStatement -> Statement`, `EntityManager` etc.). Fluent builders return their own type.
- Qualification (pinned after Task 1): `type_of` qualifies `java.lang` simple names (`String`, `Integer`, `Long`, `Boolean`, `Runtime`, `ProcessBuilder`, `StringBuilder`, ...) implicitly, then single-type imports, then same-package in-repo types; a wildcard import gives a qualified name only when the name is an in-repo type or a `LIB_RETURNS`/table type in that package. Sanitizer lookups need a qualified name, so this decides whether `Integer.parseInt` cleans.
- `LIB_SUPERS: dict[str, list[str]]` -- e.g. `PreparedStatement -> [Statement]`, `NamedParameterJdbcTemplate -> []`, `HttpServletRequest -> [ServletRequest]`.

- [ ] **Step 1: Failing tests**: `test_local_param_and_field_types` (a param `HttpServletRequest req`, a field `private JdbcTemplate jdbc`, a local `var s = new StringBuilder()` -> qualified names via imports), `test_chain_return_types` (`Runtime.getRuntime().exec(x)` receiver types to `java.lang.Runtime`; `Paths.get(a).resolve(b)` -> `java.nio.file.Path`), `test_in_repo_call_return_type` (a helper returning `Connection`), `test_unknown_is_none`.
- [ ] **Step 2: Run** -- FAIL. **Step 3: Implement** (scoped declarations: a block-scoped stack; generics stripped; `var` takes the initializer's type). **Step 4: Run** -- PASS. **Step 5: Commit** `Java engine: expression typer for taint sinks`.

### Task 3: Method walk (intra-procedural taint)

**Files:**
- Create: `checks/javaengine/taint.py`
- Test: `tests/test_java_taint_walk.py`

**Interfaces:**
- Consumes: Task 1 lookups, Task 2 `TypeEnv`.
- Produces:
  - `Origin(kind: str, label: str, file: str, line: int)` -- `kind` `"request"` or `"param"` (symbolic, `label` = parameter index as text) or `"field"` (symbolic, `label` = `"Type#field"`).
  - `Hop(file: str, line: int, text: str)`.
  - `Taint(origins: frozenset[Origin], cleansed: frozenset[str] = frozenset(), via_unknown: bool = False, truncated: bool = False, hops: tuple[Hop, ...] = ())` with `Taint.merge(a: Taint | None, b: Taint | None) -> Taint | None` (union origins, INTERSECT cleansed, OR flags, keep the shorter hops) and `Taint.clean_for(self, cls: str) -> bool`.
  - `SinkHit(sink: Sink, taint: Taint, file: str, line: int, method_key: str)`.
  - `CallOutcome(ret: Taint | None, recv: Taint | None, sink_hits: list[SinkHit], resolved: bool)`.
  - `MethodFacts(ret: Taint | None, sink_hits: list[SinkHit], field_writes: dict[str, Taint], cut: str = "")` -- `cut` is a reason when the walk stopped early (steps, RecursionError, partial method).
  - `analyze_method(env: TypeEnv, f: FileIR, t: TypeDecl, m: Method, seeds: dict[str, Taint], fields: Callable[[str], Taint | None], on_call: Callable[[dict, Taint | None, list[Taint | None]], CallOutcome]) -> MethodFacts` -- `on_call` is how Task 4 plugs in summaries; for a call it does not resolve, the default (in this task) is: library call in `PROPAGATORS`/`SANITIZERS`/`SOURCES`/`SINKS` per table, any other library call returns `merge(recv, *args)` (pass-through, `via_unknown=False` -- a library is modelled as pass-through), an unresolved in-repo-looking call (receiver type is an in-repo type or unknown) returns `merge(recv, *args)` with `via_unknown=True`.
- Semantics: statement order; `if`/`cond`/`switch` merge branch states; loops `while/for/foreach` run up to `LOOP_PASSES` and merge; `try` body, each catch and finally merged conservatively; `return` merges into `ret`; string `+`, `String.format/valueOf/concat/join`, `StringBuilder/StringBuffer` (`append`, `insert`, `toString`) propagate; `Integer/Long.parseLong/valueOf`, `UUID.fromString`, `Boolean.parseBoolean`, enum `valueOf` clean for ALL; lambdas and method references walked in place (the synthetic `lambda$` methods are skipped, per `ir.py`); assignment to `this.f`/`obj.f` records `field_writes["Type#f"]`; arrays and collections are whole-value (writing a tainted element taints the container). Sink check at every call/`new` matching `lookup_sinks` on the typed receiver: a hit when the sink argument's taint is not `clean_for(sink.cls)`; record a `Hop` at the source, each assignment and each call boundary (cap `MAX_HOPS`).
- Reflection (pinned after Task 0): the result of `java.lang.reflect.Method.invoke`, `Constructor.newInstance` and `MethodHandle.invoke/invokeExact/invokeWithArguments` is `merge(recv, *args)` with `via_unknown=True` (REVIEW), not plain library pass-through.
- Sink argument markers (pinned after the Task 1 review): `Sink.detail == "strings"` (`batchUpdate`) checks only arguments typed `String` or unknown; `detail == "paths"` (`Files.copy/move`) skips arguments typed `InputStream`/`OutputStream`, unknown types are still checked. Receiver sinks use `RECV = -1` in `args`; constructors use method `"<init>"`.
- No Python recursion proportional to statement nesting beyond the IR depth: wrap the walk in `try/except RecursionError` and return `MethodFacts(cut="recursion")` with taint kept on everything seen so far; count IR nodes and stop at `METHOD_STEPS` with `cut="steps"`.

- [ ] **Step 1: Failing tests** (each builds a one-file project with `tests/javaengine_util.write_tree` and calls `analyze_method` with `seeds={"q": Taint({Origin("request","q","A.java",3)})}` and the default `on_call`): `test_concat_reaches_statement_execute`, `test_string_builder_and_format`, `test_branch_sanitizer_does_not_clean` (clean on one branch only -> still a hit), `test_parse_int_cleans`, `test_unknown_library_call_passes_taint` (Review Focus 1), `test_reassigned_variable_is_clean` (`q = "x"` before the sink -> no hit), `test_loop_carries_taint`, `test_field_write_recorded`, `test_lambda_body_sink` (`list.forEach(x -> st.execute(q))`), `test_steps_cut_reports_reason` (patch `METHOD_STEPS` to 5).
- [ ] **Step 2: Run** -- FAIL. **Step 3: Implement.** **Step 4: Run** -- PASS. **Step 5: Commit** `Java engine: per-method taint walk`.

### Task 4: Summaries and the interprocedural solver (PAUSE POINT after this task)

**Files:**
- Create: `checks/javaengine/taint_solver.py`
- Test: `tests/test_java_taint_solver.py`

**Interfaces:**
- Consumes: Task 3 `analyze_method`, `names.Index.resolve_call(f, t, m, call) -> list[(TypeDecl, Method)]`, `project.model` index.
- Produces:
  - `Seed(file: str, type_q: str, method: Method, params: dict[int, Taint], route: Route | None)`.
  - `Summary(ret: Taint | None, sinks: list[SinkHit], fields: dict[str, Taint], cut: str, params_after: dict[int, Taint] = {})` -- built by walking the method with symbolic `Origin("param", str(i), ...)` seeds; at a call site the solver substitutes each symbolic origin by the actual argument taint (`cleansed` of the summary path intersected with the argument's) and drops symbolic origins whose argument is clean.
  - Argument effects (pinned after the Task 3 review): `params_after[i]` is the taint parameter i's object carries at method exit (symbolic, like `ret`), for mutable parameter types (StringBuilder/StringBuffer, Collection/Map, arrays). At a call site the solver substitutes it and returns it in `CallOutcome.args_after`, so `appendWhere(sb, q)` taints `sb`. Test: `test_helper_fills_builder_argument`.
  - `SolveResult(hits: list[SinkHit], notes: list[str], cut_methods: dict[str, str])`.
  - `solve(model, seeds: list[Seed]) -> SolveResult`.
- Algorithm: build the call graph lazily from the seeds outward; iterative Tarjan SCCs (explicit stack); summaries bottom-up; inside an SCC iterate until no summary changes, at most `SCC_ROUNDS` (then mark every member `cut="no fixpoint"`, keep the last summaries, note it); multiple targets from `resolve_call` (interface dispatch) merge; fields are project-wide per `"Type#field"` and a field write re-queues readers once per change; overall `SOLVE_SECONDS` budget checked between methods (on expiry: stop, keep found hits, every unfinished seed's hits are REVIEW via `cut_methods`, note "taint analysis stopped at the time budget: N entry methods not finished"). After summaries, each seed is walked with its real `params` taint and the summary-based `on_call` to produce hits; hits whose path crossed a `cut` method or a `via_unknown` value are marked for REVIEW by Task 5.
- Notes are plain sentences: "taint analysis could not finish <Type.method> (<reason>): findings through it are REVIEW".

- [ ] **Step 1: Failing tests**: `test_helper_param_to_sink` (handler -> `dao.find(q)` -> `st.executeQuery("..." + q)` -> one hit with hops through both methods), `test_helper_return_flows_back`, `test_interface_dispatch_merges_implementations`, `test_clean_argument_drops_symbolic_origin` (`dao.find("const")` -> no hit), `test_mutual_recursion_terminates` (A->B->A, Review Focus 3), `test_deep_chain_300` (300 helpers, finishes under 10 s, one hit), `test_field_written_then_read_in_other_method`, `test_time_budget_note` (patch `SOLVE_SECONDS` to 0 -> note present, no exception), `test_unresolved_in_repo_call_marks_via_unknown`, `test_helper_fills_builder_argument`.
- [ ] **Step 2: Run** -- FAIL. **Step 3: Implement.** **Step 4: Run** -- PASS, plus `tests/test_java_taint_walk.py`. **Step 5: Commit** `Java engine: taint summaries and solver`.
- [ ] **Step 6 (controller):** pause point -- report real cost and hours so far and the projected total; continue unless the user says otherwise or the projection passes $250.

### Task 5: Request sources, findings and analyzer wiring

**Files:**
- Create: `checks/javaengine/taint_sources.py`, `checks/javaengine/rules_taint.py`
- Modify: `languages/java/engine_analyzers.py` (one `_guarded(model, "rules_taint", ...)` step after `rules_auth`)
- Test: `tests/test_java_taint_sources.py`, `tests/test_java_rules_taint.py`

**Interfaces:**
- Consumes: routes from `_discover` (each `Route` has `meta["kind"]`, handler file and line; find the IR method the way `rules_auth.py` does), Task 4 `solve`.
- Produces: `taint_sources.seeds(model, routes: list[Route]) -> list[Seed]` -- request-bound handler parameters per the spec's Sources list (Spring annotated and unannotated simple/complex params; exclusions `Principal`, `Authentication`, `@AuthenticationPrincipal`, `Model`, `ModelMap`, `HttpServletResponse`, `Locale`, `BindingResult`, `Pageable`, `Sort`, `HttpSession`, `Errors`, `RedirectAttributes`, `UriComponentsBuilder`; `HttpServletRequest`/`ServerWebExchange`/`ServerRequest`/`UriInfo`/`HttpHeaders` params are NOT seeded themselves -- their getters are `SOURCES`; JAX-RS `@QueryParam/@PathParam/@FormParam/@HeaderParam/@CookieParam/@MatrixParam/@BeanParam` and the entity param; servlet `doGet/doPost/...` seed nothing directly). Complex types are tainted in every field: a getter call (`getX()`, `isX()`, record accessor `x()`) or field read on a tainted value returns the same taint (Review Focus 4 -- implement as a pass-through on the walk's in-repo getter case: an in-repo method with no parameters on a tainted receiver returns the receiver taint merged with its summary).
- `rules_taint.check(model, routes: list[Route]) -> list[Finding]`: one finding per `(rule, file, line)` of the sink; `confidence=None` (certain) when every contributing origin has `kind` in `{"request", "archive"}` (`archive` is added by Task 7), the path has no `via_unknown`, no `truncated` and crosses no `cut` method; else `confidence="REVIEW"`. `route=` the seed's route when the flow starts at a handler parameter. Description: what reaches what, then "Path:" with up to `MAX_HOPS` hops as `file:line text`, then the review cause when REVIEW ("passes through <call>, which the scan could not resolve", "analysis was cut short in <method>: <reason>"). Notes from `SolveResult.notes` go to the result notes.
- Sources outside handlers (a `getParameter` call in a filter or helper) are found by the walk itself (`SOURCES` table), so `seeds` also includes every method containing a `SOURCES` call (seed params empty).

- [ ] **Step 1: Failing tests**: `test_spring_params_seeded_and_exclusions`, `test_jaxrs_params_seeded`, `test_dto_getter_and_record_accessor_tainted` (Review Focus 4, including a Lombok `@Data` class with no getter source -> getter call on a tainted DTO still tainted via the unresolved in-repo pass-through), `test_servlet_getparameter_source`, `test_certain_vs_review` (direct flow certain; through an unresolvable helper REVIEW), `test_one_finding_per_sink_line`, `test_step_crash_is_contained` (monkeypatch `taint_solver.solve` to raise -> other findings kept, a note says taint analysis failed and no injection finding was checked).
- [ ] **Step 2: Run** -- FAIL. **Step 3: Implement.** **Step 4: Run** -- PASS plus the whole `tests/test_java_*.py` set. **Step 5: Commit** `Java engine: request taint sources and findings`.

### Task 6: SQL injection (JAVA-INJ-001) (PAUSE POINT)

**Files:**
- Modify: `checks/javaengine/taint_tables.py` (rows), `checks/javaengine/rules_taint.py` (titles), `tests/test_java_taint_corpus.py` (make `sql` strict)
- Create: `checks/javaengine/mybatis.py` (MyBatis `${...}`: annotations `@Select/@Insert/@Update/@Delete` on mapper interface methods and mapper XML under resources, linking `<select id=...>` to `namespace` interface methods; a `${name}` whose parameter is tainted at a call site is a sink; `#{}` is safe)
- Test: `tests/test_java_rule_sql.py`

- Rows per the spec SQL bullet: JDBC `Statement.execute/executeQuery/executeUpdate/executeLargeUpdate/addBatch` (arg 0), `Connection.prepareStatement/prepareCall/nativeSQL` (arg 0); `JdbcTemplate` and `NamedParameterJdbcTemplate` `query/queryForObject/queryForList/queryForMap/queryForRowSet/queryForStream/update/batchUpdate/execute` (arg 0 only); `JdbcClient.sql` (arg 0); `EntityManager.createQuery/createNativeQuery` (arg 0); Hibernate `Session.createQuery/createNativeQuery/createSQLQuery` (arg 0); jOOQ `DSL.sql/field/condition/query` and `DSLContext.fetch/execute/resultQuery` with a `String` arg 0; Spring Data `@Query(nativeQuery = true)` whose value contains SpEL `?#{...}`/`:#{...}` concatenation -> a sink on the repository method's parameters. `PreparedStatement.set*` and Criteria API are not sinks.
- Tests: `test_jdbc_concat`, `test_jdbctemplate_query_concat_but_args_bound` (`jdbc.query("... ?", mapper, taint)` silent; `jdbc.query("..." + taint, mapper)` hit), `test_bound_and_concat_same_statement` (Review Focus 5), `test_jpa_native_query`, `test_mybatis_dollar_annotation_and_xml`, `test_mybatis_hash_is_safe`, then the `sql` corpus strict.
- Commit `Java engine: SQL injection rule`. Controller pause point: real cost and hours, projected total.

### Task 7: Command injection (JAVA-INJ-003) and Path traversal (JAVA-PATH-001) (PAUSE POINT)

**Files:**
- Modify: `taint_tables.py`, `rules_taint.py`, `taint.py` (guard sanitizers), corpus markers for `cmd` and `path`
- Test: `tests/test_java_rule_cmd.py`, `tests/test_java_rule_path.py`

- Command rows: `Runtime.exec` (String form: high; `String[]` form: medium unless element 0 is `sh`/`bash`/`cmd`/`cmd.exe`/`powershell` with `-c`/`/c`, then high), `new ProcessBuilder(...)` and `ProcessBuilder.command(...)` (same split), commons-exec `CommandLine.parse` (high) and `CommandLine.addArgument` (medium).
- Path rows per the spec Path bullet (`new File`, `Paths.get`, `Path.of`, `Path.resolve/resolveSibling`, `FileInputStream/FileOutputStream/FileReader/FileWriter/RandomAccessFile` ctors, `Files.*` read/write/copy/move/delete/newInputStream/newOutputStream/newBufferedReader/newBufferedWriter/lines/list/walk, `ResourceLoader.getResource`, `new FileSystemResource`, `ServletContext.getResource/getResourceAsStream/getRealPath`, `MultipartFile.transferTo`); zip slip: `ZipEntry.getName`/`JarEntry.getName`/`TarArchiveEntry.getName` are `Source(kind="request")` rows only when the archive stream is built from request input -- simpler pinned rule: they are sources of kind `"archive"` that count as certain (zip slip is reported whenever an entry name reaches a path sink without the guard).
- Pinned after Task 0: path *construction* calls (`Paths.get`, `Path.of`, `Path.resolve/resolveSibling`, `new File`, `File.toPath`) propagate taint and are not sinks themselves; the sinks are the *access* calls (`Files.*`, stream/reader/writer ctors, `RandomAccessFile`, `transferTo`, `getResource*`, `getRealPath`, `new FileSystemResource`) and `File` access methods on a tainted receiver (`delete`, `deleteOnExit`, `renameTo`, `mkdir`, `mkdirs`, `createNewFile`, `list`, `listFiles`, `setReadable/setWritable/setExecutable`). This keeps the normalize + startsWith guard and `getFileName()` silent.
- Sanitizers: `FilenameUtils.getName`, `Path.getFileName()` (clean for path); guard form (whitelist): `p = base.resolve(x).normalize(); if (!p.startsWith(base)) throw/return;` -- `p` is clean for path after the guard, and inside `if (p.startsWith(base)) {...}`. The guard must be on the same variable that reaches the sink, with `normalize()` (or `toRealPath()`/`getCanonicalPath()`/`getCanonicalFile()`) on its definition; any other shape keeps the taint (Review Focus 2).
- Tests: `test_runtime_exec_string_high`, `test_array_without_shell_medium`, `test_sh_c_array_high`, `test_paths_get_and_files_read`, `test_get_file_name_cleans`, `test_normalize_startswith_guard_cleans`, `test_startswith_without_normalize_does_not_clean`, `test_guard_on_other_variable_does_not_clean`, `test_zip_slip`, corpora strict.
- Commit `Java engine: command injection and path traversal rules`. Pause point.

### Task 8: SSRF (JAVA-SSRF-001) (PAUSE POINT)

**Files:**
- Modify: `taint_tables.py`, `rules_taint.py`, `taint.py` (host guard), corpus marker for `ssrf`
- Test: `tests/test_java_rule_ssrf.py`

- Rows per the spec SSRF bullet: `RestTemplate.getForObject/getForEntity/postForObject/postForEntity/exchange/execute/put/delete/patchForObject/headForHeaders/optionsForAllow` (arg 0), `WebClient.create(arg)`, `WebClient.Builder.baseUrl`, `WebClient.RequestHeadersUriSpec.uri` (arg 0), `new URL(arg).openConnection/openStream` (sink on the `URL` ctor when the value is then opened -- pinned: report at the `openConnection/openStream` call when the receiver's taint comes from a tainted ctor arg), `HttpRequest.newBuilder(URI)` and `HttpRequest.Builder.uri`, Apache `new HttpGet/HttpPost/HttpPut/HttpDelete/HttpPatch/HttpHead(...)` and `ClassicRequestBuilder.get/post(...)`, OkHttp `Request.Builder.url`, JAX-RS `Client.target`. `URI.create/new URI` propagate.
- Host allowlist guard (whitelist): `URI u = URI.create(x); if (!ALLOWED.contains(u.getHost())) throw/return;` or the positive `if (ALLOWED.contains(u.getHost())) { ... }`, where `ALLOWED` is a `Set`/`List`/`Map` field or local of constants, also `u.getHost().equals("literal")`/`"literal".equals(u.getHost())`; cleans `u` and values derived from `u` for ssrf. A scheme-only check (`getScheme()`) does not clean. Any other shape keeps the taint.
- Tests: `test_resttemplate_concat_url`, `test_webclient_uri`, `test_url_open_connection`, `test_host_allowlist_cleans`, `test_scheme_check_does_not_clean`, `test_fixed_base_with_tainted_path_is_review` (`"https://api.example.com/" + taint` -> REVIEW, not certain: the host is fixed), corpus strict.
- Commit `Java engine: SSRF rule`. Pause point.

### Task 9: End-to-end apps, README and final check

**Files:**
- Create: `tests/fixtures/java/taint_app/` and `tests/fixtures/java/taint_app_fixed/` (one Boot app with one flow per family through a service and a DAO; the fixed twin uses bound parameters, an arg array, `getFileName()`, a host allowlist), `tests/test_java_taint_e2e.py`
- Modify: `languages/java/README.md` (what is followed, what is REVIEW, limits: `Files` existence/metadata reads are not sinks, Feign clients with a `URI` parameter are not followed, second-order taint, reflection, collections whole-value, frameworks not listed, budgets)

- Tests: `test_taint_app_reports_each_family_once` (rule, line, certain, route attached), `test_fixed_app_is_silent_for_all_four`, `test_all_corpus_families_strict`, `test_still_unregistered` (as in `tests/test_java_plan2_e2e.py`), `test_scan_time_under_budget` (both apps under 20 s).
- Commit `Java engine: taint end-to-end apps and README`.

Final whole-branch review (Opus, the taint code decides "safe"), one fix wave, full suite in 3 parts per the shared `full-suite-how-to.md`, final report with real cost.

## Cost line

~10 tasks (Task 0 corpus agent + 9) with a Sonnet implementer and a Sonnet or Haiku review each, at most 2 fix rounds where needed, plus one Opus final review and fix wave: estimated $150-250 and 12-18 hours. Stop and report before the projected total passes $250.
