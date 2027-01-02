# appsec code review scaffold

Point it at a codebase; it detects language(s) and framework(s), then runs a
framework-specific "deep dive" that extracts routes and runs baseline
appsec heuristics (auth coverage, input validation, injection sinks, and
more depending on the framework -- see per-language READMEs below) to point
a human auditor at what to look at first. **Nothing here proves a
vulnerability -- every finding is a heuristic pointer, not a verdict.** It
can't trace whether user input actually reaches a flagged sink, whether a
manual check elsewhere already covers a gap, or whether something's
enforced entirely outside the scanned repo (a gateway, a separate frontend).
That trace is always yours.

## Testing

```
pip install -e ".[dev]"
pytest
```

`tests/` has pure-logic unit tests for the framework-agnostic pieces
(`checks/idor.py`, `checks/auth.py`, `core/paths.py`, `core/bodyscan.py`,
`core/allowlist.py`) plus one integration test file per implemented analyzer
that writes small fixture files into `tmp_path` and runs the real
`find_routes()`/`run_baseline_checks()` pipeline -- these are what would
have caught several of the bugs found and fixed along the way (the
class-level `@RequestMapping` double-count, the `unittest.mock.patch`
collision, the project-wide-vs-per-file supertest resolution bug, the
regex-truncated `produces`/`consumes` array) as actual regressions instead
of one-off manual fixtures. `pyproject.toml` also makes this pip-installable
(`appsec-review` console script via `main:main`).

## Usage

```
pip install -r requirements.txt
python main.py <target_path>
python main.py <target_path> --json report.json
python main.py <target_path> --html report.html
python main.py <target_path> --sarif report.sarif
python main.py <target_path> --language python --framework flask   # skip detection
python main.py <target_path> --allow-path "/health" --allow-path "/api/public/*"
python main.py <target_path> --fail-on medium   # exit 1 if any medium+ finding exists (CI use)
python main.py <target_path> --allow-degraded   # continue without the Roslyn (.NET) or Node/TypeScript (JS/TS) helper, findings REVIEW
python main.py <target_path> --sca              # + known-vulnerable dependencies via osv-scanner (on PATH)
```

The HTML report hides the secrets it can tell (a long value keeps its first four characters), in code, texts and the
downloaded SARIF; the file, line and name stay, and findings never change.
The `--json`, `--sarif` and console outputs do not quote the code around a finding. In a route's `raw_snippet` (JSON)
secrets are hidden, and so is the login part of the addresses named by GL-INC-001, GL-IMG-001 and DNL-SCA-005.

**An HTML report can still contain readable secrets. Check it before you share it.** Not every secret can be told. These can stay readable:

- one in a route path or a message topic (the other outputs show it too)
- a plain word where no name, call or rule marks it: `client.auth("...")`, a password handed to a project's own method, a key
  compared with a header that was read into a variable with another name
- a header key compared through a helper (`Objects.equals(...)`, `hmac.compare_digest(...)`) or looked up by a constant
  (`getHeader(Constants.API_KEY)`)
- a password in a C# dictionary whose key is a constant (`{ Keys.Password, "..." }`) or in Java's `Map.of("password", "...")`

C# / .NET targets (ASP.NET Core and .NET Framework) need the Roslyn helper in `tools/roslyn-ir`. It
is built automatically on first use if the .NET 8 SDK is installed (Windows:
`winget install Microsoft.DotNet.SDK.8`; Linux: `apt install dotnet-sdk-8.0`,
`dnf install dotnet-sdk-8.0` or `./dotnet-install.sh --channel 8.0`). Without
the SDK, copy a prebuilt binary to `tools/roslyn-ir/bin/` or set
`CODE_REVIEW_ROSLYN_IR`. If the helper is unavailable the scan exits 2 with
install steps; `--allow-degraded` parses C# with tree-sitter (no semantic symbols) and scans VB with
patterns (REVIEW only) instead.

JavaScript and TypeScript targets (Next.js included) need Node 18+ on PATH and the helper in `tools/ts-ir`
(`npm ci` in that directory; it is installed automatically on first use when
`npm` is available). Without Node or the install the scan exits 2 with steps;
`--allow-degraded` analyses with tree-sitter instead and marks every JS finding
REVIEW. Details: `languages/javascript/README.md`.

A symlink or junction in the target that leads to a network host (`\\host\share`, a mapped drive) stops the
scan with exit 2 before any file is read, since opening one can send your Windows login to that host. The message
names the link; remove it and scan again. On Windows a link that starts with a single backslash is refused too, as it
cannot be told from a device name. Links to local folders are followed as before. git is never run in the
target: tracked files are read from `.git/index`.

`--sca` runs osv-scanner over the target's lockfiles/manifests and adds an
SCA-001 finding per vulnerable package. It queries api.osv.dev with package
names/versions; `--sca-offline` downloads the databases and matches locally.
It treats the target as untrusted: `osv-scanner.toml` and `.gitignore` files in it are not applied, call analysis is
off, and indirect dependencies of `pom.xml` / `requirements.txt` are not looked up. An osv-scanner too old for these
options is not used, and the report says nothing was checked.

`--allow-path` (repeatable, glob-style) suppresses AUTH-001 on routes you've
already confirmed are intentionally public -- health checks, login itself,
public webhooks -- so they don't get reflagged every run. It only suppresses
AUTH-001; an allowlisted route's other findings still show up, since "safe
to be unauthenticated" doesn't mean "safe to have no ownership check" or
"not a config problem." See `core/allowlist.py`.

`--fail-on {high,medium,low,info}` exits 1 if any finding at or above that
severity exists anywhere in the scan -- for wiring this into CI so a build
actually fails on new findings instead of just printing them.

Exit codes:

- `0` -- the scan finished, and `--fail-on` (if given) was not met.
- `1` -- `--fail-on` was met, or the target path does not exist.
- `2` -- the scan could not start (a helper is missing, the target holds a link to a network host, or a bad
  command line).
- `3` -- the scan is incomplete: part of it failed. This wins over `1`, with or without `--fail-on`.

Exit `3` also covers a report that could not be written: the other reports are still written, and stderr has a
`REPORT FAILED:` line that names the one that is missing or incomplete.

Runs that get a different exit code now:

- A part of the scan that crashes: `1` to `3`.
- An unknown `--language`: `1` to `2`.
- An unknown `--framework` (with `--language`, one that language does not have; without it, one that no
  language has): `0` to `2` (`1` to `2` where
  `--fail-on` was met).
- `--sca` without osv-scanner installed: `0` to `3`.
- A Python rule or a Python merge step that fails: `0` to `3`.
- A report that cannot be written: `1` to `3`.

Where `--fail-on` was met, a run listed above with `0` before was `1`:
it is now `2` for an unknown `--framework` and `3` for the others.

In an incomplete scan the reports are still written and keep what the other parts found. Each failed part has its
own result with a high `SCAN-FAIL-001` finding that names the step, the kind of error and what was not checked;
other results of the same language can be missing findings too. SARIF says `executionSuccessful: false`, the last
line on stderr starts with `SCAN INCOMPLETE:`, and the traceback is on stderr. Running out of memory or time
still ends a scan with no report.

A source file that cannot be opened, or that is UTF-16 or UTF-32 text where the reader of its language does not
decode that, gets one `SCAN-READ-001` finding (medium, `REVIEW`): it was not checked by that language's rules. A
folder that cannot be listed gets one too, unless every reader skips it. The exit code is as for any finding. Not
reported: configuration files read only for context (such as `.toml`, `.cfg` or a DynamoDB table in `.yml`), and PHP
files under `bin`, `build`, `dist` or `target`. Terraform that cannot be loaded for another language's rules (Lambda
triggers and roles, route paths, GitLab role trust) is a `SCAN-FAIL-001` failed part, or a line in the failed
Terraform step.

A language that is present but uses no framework this scanner knows gets no
framework rules. Every report then carries one `LANG-COV-001` finding for that
language (medium, `REVIEW`), so a scan that analysed nothing does not look
clean, and `--fail-on medium` or stricter fails on it. A few stray scripts or
static `.js` files beside a covered application are enough to raise it. Go is the exception: every Go project
gets the project-wide `go / config` analyzer, so Go raises no `LANG-COV-001` (its taint and route rules still
need a known web framework). PHP always raises it for now: it has credential, crypto, dangerous-use and plain-page output and login rules, and lists the routes of Laravel and Symfony and the entry points of WordPress plugins and themes, but no routes or login of other frameworks, no Blade or Twig template checks, and no
ownership, mass-assignment, settings or Composer checks.

### `--sarif`: for GitHub Code Scanning / VS Code's SARIF Viewer

Writes every finding across the whole scan (route-tied and project-wide
alike) as a SARIF 2.1.0 document (`core/sarif_report.py`), grouped by
`check_id` into SARIF "rules" -- every SARIF-aware viewer groups/filters by
rule automatically, which is what gives a "work through one category at a
time" triage experience without this tool needing to build that UI itself.
Upload it via `github/codeql-action/upload-sarif` for PR annotations and
Security-tab alerts, or open it in VS Code's SARIF Viewer extension.

### `--html`: the interactive report

Writes a single self-contained HTML file (no external assets, so it opens
fine offline), split into five tabs:

- **Routes** -- one collapsible card per route, syntax-highlighted.
  Expanding a card shows the full handler source with line numbers, an
  `input:` line calling out every attacker-controlled value flowing in
  (path/query/body params, regardless of whether it looks like an object
  id), a `validation:` line where the framework supports it, and the
  associated input/validation findings (IDOR, framework-specific validation
  checks). Every occurrence of a path/query parameter name inside the
  handler body is also underlined -- purely a visual pointer to where
  user-controlled input enters the function
  (`core/paths.py:extract_path_param_names()` +
  `core/html_report.py:_highlight_params()`), not a traced dataflow to any
  sink. Routes are sorted worst-severity-first by default; the sidebar has
  severity/method/language filters plus a text search box.
- **Entry Points** -- non-HTTP ways external/untrusted data can enter the
  application: `@Scheduled` jobs, `@KafkaListener`/`@RabbitListener`/
  `@JmsListener` message handlers, `@EventListener`s, `@MessageMapping`
  WebSocket destinations, GraphQL resolvers, Spring Integration endpoints,
  and custom Actuator operations. None of these appear in any route, so a
  route-by-route trace structurally can't reach them -- "I walked every
  route and none of them call this" says nothing about whether the entry
  point itself does. Each card is correlated with any dangerous-sink
  finding (CMD-001/PATH-001/SSRF-001/etc) that falls inside its own method
  body, the same collapsible-card/reviewed-checkbox UI as Routes.
- **Authentication** -- every auth-related finding gathered in one place:
  project-wide auth-infrastructure findings (is the enforcement mechanism
  even wired up at all -- see "Auth coverage vs. auth infrastructure"
  below) plus a per-route table showing each route's resolved auth status.
  Kept separate from the Routes tab so a route card's severity/sort
  reflects only input/validation coverage, not a mix of two concerns.
- **Findings** -- every other project-wide finding that doesn't attach to
  a single route and isn't specifically about authentication (dangerous-
  sink checks, deserialization, AOP bypass, general config findings, every
  PL/SQL finding). Each card shows the flagged line with 2 lines of
  context either side, plus a "review" badge when the check itself marks
  the finding as needing manual verification (`Finding.confidence`).
- **Infrastructure** -- infrastructure-as-code and crypto findings
  (`infra/*` and `crypto/*` results: Terraform, GitLab CI, IAM/resource
  policy JSON, shell scripts, sensitive committed files, Java/Bouncy Castle
  FIPS, PHP key generation), one section per artifact type. Headed by an
  **OWASP Top 10 Infrastructure Security Risks (2024)** coverage table
  (ISR01-ISR10 x severity, counting every categorised finding in the scan
  including Lambda); click a row to filter the tab to that category. A
  category with no hits says "manual" rather than implying a pass. Each
  finding carries an ISR badge (`core/owasp_isr.py`), also exported as a
  SARIF rule tag and as `category` in JSON. See `languages/infra/README.md`
  and `languages/crypto/README.md`.
- **Download SARIF** button (topbar) -- exports the Findings and
  Infrastructure tabs' contents (route-tied findings already have a richer view on their own
  card, and `AUTH-*` project-wide findings already have their own reviewed
  checkboxes in the Authentication tab, so including either here would just
  be re-triaging the same finding twice in two views). Uses a native
  "Save As" picker where the browser supports it (`showSaveFilePicker` --
  Chrome/Edge; Firefox/Safari fall back to a normal browser download).

Every route card and every standalone finding has a checkbox to mark it
reviewed as you triage -- reviewed items dim and get a strikethrough, "Hide
reviewed" in the topbar filters them out entirely, and each
finding-listing section shows its own "X / Y reviewed" count. This persists
in the browser's local storage keyed to the target path, so it survives
closing and reopening the same report file (but not a fresh `--html` run
somewhere else, or a different browser). "Reset reviewed" clears it.

## Layout

```
main.py                  CLI entry point
enumerator.py             detects language(s)/framework(s), dispatches to analyzers
core/
  models.py                Route / EntryPoint / Finding / ScanResult dataclasses
  base.py                   BaseFrameworkAnalyzer -- every analyzer subclasses this
  registry.py                @register("language", "framework") decorator + lookup
  fsutil.py                   file-walking helpers shared by detectors/analyzers
  report.py                    console + JSON output, --fail-on severity comparison
  html_report.py                self-contained interactive HTML report (4 tabs)
  sarif_report.py                SARIF 2.1.0 export, shared by --sarif and the HTML report's download button
  paths.py                     path-param extraction + mount-prefix resolution (shared)
  bodyscan.py                  regex scan for request.X/req.X field reads (shared)
  allowlist.py                 --allow-path glob suppression of AUTH-001
  rulescan.py                  line-regex rule engine + comment masking for the file-oriented (no-route) analyzers
  owasp_isr.py                 check id -> OWASP Top 10 Infrastructure Security Risks (2024) category
  coverage.py                  LANG-COV-001 -- a language that is present but that no analyzer covers
  failures.py                  SCAN-FAIL-001 -- a part of the scan failed; the rest still runs and is reported
  unread.py                    SCAN-READ-001 -- a file that could not be read; Terraform that could not be loaded
  owasp_web.py                 check id -> OWASP Web 2025 / Web 2021 / API 2023 categories + the central tag_results() fill
checks/                    heuristics that build Finding objects from Route data
  idor.py                    IDOR-001 -- id-like path or query/body params (all languages)
  auth.py                    AUTH-001..006 -- auth coverage + infrastructure (AUTH-001 all languages, 002-006 Spring only so far)
  config.py                  CONFIG-001..003 -- debug mode / CORS wildcard / outdated framework version
  validation.py               VALID-001/002 -- Bean Validation wiring (Spring only)
  xml.py                       XML-001 -- XXE-adjacent produces/consumes detection (Spring only)
  deserialization.py            DESER-001 -- unsafe Jackson polymorphic typing (Spring only)
  injection.py                   CMD-001/PATH-001/SSRF-001/REDIRECT-001 -- dangerous-sink checks (Java; JS/TS except CMD-001; Go has its own taint rules)
  binding.py                      MASS-001/SORT-001 -- request-binding shape checks (Spring only)
  sqli.py                          SQLI-001 -- SQL/JPQL built via string concatenation (Spring only)
  aop.py                            PROXY-001 -- AOP proxy self-invocation bypass (Spring only)
  sqlcode/                           SQL engine package: dialect profiles, per-file dialect classification, SQL-COV-001 coverage, Oracle PL/SQL and T-SQL rules (see languages/sql/README.md)
  hcl.py                             dependency-free, line-accurate HCL block parser + jsonencode()/heredoc policy loader
  terraform.py                       TF-* -- AWS Terraform misconfigurations, supply chain, state, inline policies, GitLab OIDC trust
  tf_resolve.py                      substitutes var./local./module inputs (tfvars > caller > default) before TF rules run
  tf_graph.py                        cached project model: role permissions, policy-file links, Lambda -> role, GitLab trust
  iam_policy.py                      POL-* -- IAM/resource/trust policy rules (shared by .json files and Terraform)
  gitlab_ci.py                       GL-* -- GitLab CI pipelines (debug trace, includes, images, apply gates, MR plans with creds)
  gitlab_merge.py                    merges extends:/anchors/!reference/default:/local includes into each job's effective config
  sca.py                             SCA-001 -- optional osv-scanner wrapper (--sca)
  shell.py                           SH-* -- shell/wrapper scripts (also applied to CI script lines)
  repo_files.py                      REPO-* -- state files, keys, plans, .env in the tree
  secrets.py                         SECRET-* -- hardcoded credentials / default passwords (shared)
  crypto.py                          JC-*/JC-FIPS-*/PHP-* -- Java JCA + Bouncy Castle FIPS, PHP OpenSSL/key generation
  php/                               PHP parser, value engine, dangerous-use, output, plain-page login, Laravel and Symfony route and WordPress entry point rules (see languages/php/README.md)
  java_crypto_ast.py                 javalang pass for JC-* -- resolves constants, fields, locals, call-site args to each crypto sink
  aws_lambda.py                      LMB-* -- Python Lambda handlers: event taint -> sinks, config checks
languages/<lang>/
  README.md                 what this language's analyzer(s) check, and what's still manual -- READ THIS FIRST when reviewing a codebase in this language
  detector.py               detect_language() / detect_frameworks() for that language
  <framework>_analyzer.py    route extraction + baseline checks for one framework
tests/                     pytest suite -- pure-logic unit tests + one integration
                             test file per implemented analyzer (tmp_path fixtures)
```

Currently implemented (route extraction + baseline checks):
- **python**: flask, fastapi, django, aws_lambda (handlers as entry points,
  event-taint into sinks); object, property and function level authorization, configuration,
  session, crypto, error, logging and resource rules (see `languages/python/README.md`).
  Dependencies (PY-SCA-001) are matched against a dated, partial bundled advisory table, so no finding
  is not proof of safety (run `--sca` or another dependency scanner); PY-SCA-002..006 check pinning, package
  indexes, dependency references, lockfiles and hashes, and install-time code in `setup.py`; CONFIG-003 flags
  end-of-life Python, Django, Flask and Werkzeug lines from a dated bundled table (FastAPI and Starlette have
  no rows: neither project states which lines are unsupported)
- **java**: spring, webflux, jaxrs, servlet and java (the fallback for every other Java project, Quarkus and
  Camel included), all with taint rules for SQL, command, path and SSRF; the IDOR, validation, redirect and configuration checks run for Spring projects only (see
  `languages/java/README.md`)
- **javascript**: express, hono, nextjs, fastify, koa, nestjs, node (plain and unmodelled servers); see `languages/javascript/README.md`
- **go**: gin, echo, fiber, chi, gorilla_mux, net_http, grpc (facts from the `go-ir` helper when Go is installed, a degraded tree-sitter front end with `--allow-degraded`; see `languages/go/README.md`). Five supply chain rules (GO-SCA-001..005) read `go.mod`, `go.sum`, `go.work`, `vendor/modules.txt` and the build files against a dated, partial bundled table, with no Go toolchain, so no finding there is not proof of safety (run `--sca` or `govulncheck`)
- **dotnet**: controllers, razorpages, minimalapi, config, deps (ASP.NET Core on modern .NET, on the
  shared C# engine; SDK projects, loose Core files and the modern build of multi-targeted projects;
  PROTECTED / ANONYMOUS / UNPROTECTED / UNKNOWN authorization per route, fail-closed;
  request-to-sink taint (injection, redirect, path, SSRF, logging, XSS in Razor views and pages),
  IDOR / over-posting / excessive exposure; configuration rules over the Program.cs / Startup
  pipeline and `appsettings*.json` (error pages, HTTPS / HSTS, CORS, antiforgery, cookies, JWT
  validation, Identity options, secrets, request limits, rate limiting, Swagger exposure); offline
  SCA for SDK projects; and the carried-over crypto / deserialization / XXE / integrity / error /
  session / logging / flow / resource families; needs the Roslyn helper, `--allow-degraded`
  applies) -- see `languages/dotnet/README.md`
- **dotnet_legacy**: mvc, webapi, webforms, wcf, config, deps (.NET Framework MVC 5 and the
  net4x build of multi-targeted projects,
  Web API 2, WebForms, WCF services and Web.config, C# and VB, via the Roslyn
  helper in `tools/roslyn-ir`; cross-file taint analysis for injection / XSS /
  path / redirect / SSRF / deserialization / XXE, object-level authz, WCF
  binding and behavior rules, crypto and hardcoded-secret rules, SRI and
  ViewState integrity, session heuristics, error / logging / business-flow /
  resource / inventory / API-consumption rules, offline NuGet and bundled-JS
  composition analysis; `--allow-degraded` runs without the helper; OWASP
  2025/2021/API tags) -- see
  `languages/dotnet_legacy/README.md`.
- **ruby**: rails, sinatra, grape (Ruby engine on tree-sitter: routes resolved to controller actions and handler code, effective auth per route, rules over settings and secrets, rate limit and exposure hints over the route list, code rules that need no request flow, dependency rules with a short built-in advisory list, non-HTTP entry points, analysis gaps) -- see `languages/ruby/README.md`.
- **php**: code (the pages of plain PHP with their login; the routes of Laravel and Symfony and the entry points of WordPress plugins and themes, for review; no routes of other frameworks yet; hardcoded credentials in PHP and `.env` files; request data followed across
  functions and files to injection, file, upload, deserialization, outbound request, redirect and other calls; cross-site scripting in plain PHP and HTML output; plus the PHP crypto rules below; every scan with PHP raises `LANG-COV-001`, which lists what was not checked) -- see `languages/php/README.md`
- **sql**: plsql (Oracle), tsql (SQL Server), ords (Oracle REST Data
  Services). plsql and tsql have no routes: every finding is project-wide and
  goes in the Findings tab. Each file is classified by its own markers; MySQL
  and PL/pgSQL scripts are detected but have no analyzer and are listed as
  SQL-COV-001. ords reads install scripts (`ORDS.DEFINE_*`, `ORDS.ENABLE_*`):
  every handler becomes a route (an API surface, so API 2023 tags apply), its
  `p_source` is scanned with the PL/SQL rules under that route, and five
  `ORDS-*` rules cover unprotected handlers, AutoREST without authentication,
  exposed tables, unpaged collections and unchecked path binds -- see
  `languages/sql/README.md`.
- **infra** (no routes, Infrastructure tab): terraform, gitlab_ci,
  iam_policy, shell, repo_files -- see `languages/infra/README.md`.
- **crypto** (no routes, Infrastructure tab): java (JCA + Bouncy Castle
  FIPS), php -- see `languages/crypto/README.md`.

**Every `languages/<lang>/README.md` is the fast reference for that
language** -- exactly which checks run, exactly what triggers each one, and
a checklist of what still needs a human look, so you're not duplicating
effort the tool already covers or missing a gap it doesn't. Start there
before reviewing a codebase in that language. Java/Spring's is by far the
most detailed, since that's where most of this tool's check coverage lives
today -- the other five languages currently share a much smaller baseline
(mainly IDOR-001 + AUTH-001, plus one or two framework-specific extras).

`detect_frameworks()` returns a *list* -- a codebase can trip more than one
framework in the same language (e.g. a Flask app that's grown FastAPI
services alongside it mid-migration, or a Go service using gin for its main
API plus a raw net/http health-check endpoint), and each gets its own
deep-dive and its own section in the report, rather than one silently
winning detection and the other's routes going unscanned.

## OWASP tagging

Every finding the scanner can emit carries OWASP tags, in all languages: the
**OWASP Top 10 Web 2025**, **Web 2021** and **API Security Top 10 2023**
categories. They show in the HTML report's OWASP tab (and as a badge on each
finding), as `owasp` in JSON, and as `owasp-*` rule tags plus a `properties`
entry in SARIF. Infrastructure and crypto rules additionally keep their
**OWASP Top 10 Infrastructure Security Risks (2024)** ISR label in
`category`, exactly as before.

- `core/owasp_web.py` holds the id -> category mapping (`RULES`); the
  dotnet_legacy rules tag themselves (`checks/dnl/findings.py`), and
  `tag_results()` fills every other finding once, after the analyzers run
  (`enumerator.py`, and `main.py` for the `--sca` results). It never
  overwrites a tag that is already set. A rule id with no mapping fails
  `tests/test_owasp_all_rules.py`, so new rules cannot ship untagged.
- The API 2023 tag is emitted only when it is meaningful: rules marked
  "always" (SSRF, TLS validation off, API Gateway / function-URL resources,
  end-of-support frameworks) always carry it; the others carry it only when
  the finding sits on an **API surface**. A finding is on an API surface
  when its route says so (`Route.meta["api_surface"]`: Spring
  `@RestController`, ASP.NET Core `[ApiController]` or a minimal-API route,
  dotnet_legacy Web API/WCF/ASMX, ORDS handlers, Express routes per handler: JSON responses
  versus rendered pages), otherwise when the scan's framework only
  serves APIs (`fastapi`, `gin`, `hono`), otherwise not. Rails routes are
  stamped only when the controller action decides it (`ActionController::API`,
  a JSON-only render, a JSON format constraint, or an HTML template) and Grape
  routes are always API surfaces. Flask, Sinatra, Django, net/http and
  Spring `@Controller` mix pages and JSON, so they are not guessed from the name.
- Where a DNL rule and a shared rule describe the same risk they map to the
  same categories (hardcoded credentials A07/A07, weak crypto A04/A02, TLS
  validation off A08/A08, ...); the 2025 semantics (SSRF merged into A01,
  A02 Security Misconfiguration, A03 Software Supply Chain Failures, A10
  Mishandling of Exceptional Conditions) are those of `TITLES` in
  `core/owasp_web.py`.

### Per-language coverage

Which Web 2025 and API 2023 categories at least one rule of the language
family can emit, and which have none (the gaps -- "none" in the gaps column
means full coverage). Membership is derived from the source: a rule belongs
to the families whose analyzer packages emit it (an id literal under
`languages/<lang>/`, or in a shared `checks/` module reached from that
package -- only the languages that call the specific check function count;
for `dotnet`, the `DNL-` ids in `checks/dnl` modules reachable by imports from
`languages/dotnet`, never those only `dotnet_legacy` reaches),
and the shared secret scanner counts for python (Lambda), php, infra and crypto.
`sca` is the `--sca` osv-scanner path in `main.py`. An API 2023 category
counts only if the tag can actually be emitted for that family (an "always"
rule, or a family with an API-surface signal: python/fastapi, java,
javascript/express (per handler), javascript/hono, go (gin, echo, fiber, grpc), dotnet). dotnet_legacy has its own table in
`languages/dotnet_legacy/README.md` (every category covered).
`tests/test_owasp_readme.py` fails if this table drifts from `RULES`.

<!-- owasp-coverage:start -->
| Family | Rules | Web 2025 covered | Web 2025 gaps | API 2023 covered | API 2023 gaps |
|---|---|---|---|---|---|
| python | 97 | A01 A02 A03 A04 A05 A06 A07 A08 A09 A10 | none | API1 API2 API3 API4 API5 API6 API7 API8 API9 API10 | none |
| java | 87 | A01 A02 A03 A04 A05 A06 A07 A08 A09 A10 | none | API1 API2 API3 API4 API5 API6 API7 API8 API9 API10 | none |
| javascript | 25 | A01 A02 A05 A06 A08 A09 | A03 A04 A07 A10 | API1 API3 API4 API5 API7 API8 API9 | API2 API6 API10 |
| go | 62 | A01 A02 A03 A04 A05 A06 A07 A08 A09 A10 | none | API1 API2 API3 API4 API5 API6 API7 API8 API9 API10 | none |
| ruby | 64 | A01 A02 A03 A04 A05 A06 A07 A08 A09 A10 | none | API1 API2 API3 API4 API5 API6 API7 API8 API9 API10 | none |
| php | 30 | A01 A02 A04 A05 A06 A07 A08 A09 | A03 A10 | API7 API10 | API1 API2 API3 API4 API5 API6 API8 API9 |
| dotnet | 82 | A01 A02 A03 A04 A05 A06 A07 A08 A09 A10 | none | API1 API2 API3 API4 API5 API6 API7 API8 API9 API10 | none |
| sql | 106 | A01 A02 A03 A04 A05 A06 A07 A08 A09 A10 | none | API1 API2 API3 API4 API5 API7 API8 API9 API10 | none |
| infra | 155 | A01 A02 A03 A04 A05 A06 A07 A08 A09 A10 | none | API5 API8 | API1 API2 API3 API4 API6 API7 API9 API10 |
| crypto | 47 | A01 A03 A04 A07 A08 A09 | A02 A05 A06 A10 | API10 | API1 API2 API3 API4 API5 API6 API7 API8 API9 |
| sca | 1 | A03 | A01 A02 A04 A05 A06 A07 A08 A09 A10 | none | API1 API2 API3 API4 API5 API6 API7 API8 API9 API10 |
<!-- owasp-coverage:end -->

#### Not applicable

Categories a family cannot meaningfully reach are listed in
`core/owasp_web.py` (`NOT_APPLICABLE`) with the reason, and drop out of the
gaps columns above. Families in `FULL_COVERAGE_FAMILIES`
(`tests/owasp_inventory.py`) must cover every other category;
`tests/test_owasp_family_coverage.py` enforces it.

<!-- owasp-na:start -->
| Family | List | Category | Why not applicable |
|---|---|---|---|
| sql | API 2023 | API6 Unrestricted Access to Sensitive Business Flows | Abuse of a business flow (scripted purchasing, booking, sign-up) is controlled at the application or edge; neither stored code nor an ORDS handler definition carries a signal a static rule could use without guessing which procedures are sensitive flows. |
<!-- owasp-na:end -->

## Adding a new framework to an existing language

1. Create `languages/<lang>/<framework>_analyzer.py`, subclassing
   `BaseFrameworkAnalyzer` and implementing `find_routes()` +
   `run_baseline_checks()`. Decorate the class with
   `@register("<lang>", "<framework>")`.
2. Teach `languages/<lang>/detector.py`'s `detect_frameworks()` to recognize it.
3. Import the new module in `languages/<lang>/__init__.py`.
4. Update `languages/<lang>/README.md` with what it checks and what it doesn't.

## Adding a new language

1. Create `languages/<newlang>/` with `detector.py` (`detect_language()` +
   `detect_frameworks()`), one `<framework>_analyzer.py` per framework, and
   a `README.md` (see any existing one for the expected shape).
2. Add an `__init__.py` that imports the detector and every analyzer module
   (this is what triggers registration).
3. Import the new package in `languages/__init__.py` and add it to
   `LANGUAGE_MODULES` in `enumerator.py`.

## How route extraction works per language

Every implemented analyzer parses a real AST instead of pattern-matching
text -- this is what lets them tell "the class-level `@RequestMapping`" from
"a route", or find an auth decorator regardless of which line it's on
relative to the route decorator.

- **python**: stdlib `ast` module, no dependency. Shared decorator/call-parsing
  helpers live in `languages/python/_ast_utils.py`.
- **java**: `tree-sitter-java` for routes and login checks
  (`checks/javaengine/`); the `javalang` package, a pure-Python Java parser,
  for the older Spring checks and the crypto rules. No JDK is required.
- **javascript**: every framework runs on the TypeScript compiler via the Node
  helper in `tools/ts-ir` (Node 18+, see below); the tree-sitter
  fallback uses the `tree-sitter-javascript`/`tree-sitter-typescript` grammars.
- **go**: the `go-ir` helper (`tools/go-ir`, built on `go/packages`) produces the fact model
  and needs Go 1.26+ on PATH. `tree-sitter-go` only drives the degraded front end,
  used when Go is missing or too old and the scan was started with `--allow-degraded`
  (its findings are marked REVIEW). See `languages/go/README.md`.
- **dotnet** / **dotnet_legacy**: the Roslyn helper (`tools/roslyn-ir`); `tree-sitter-c-sharp`
  only for the `--allow-degraded` fallback.
- **ruby**: `tree-sitter-ruby`.

The tree-sitter grammars are prebuilt wheels (no JDK/Node/Ruby
toolchain needed on the machine actually running this tool; Go needs its
toolchain only for the full-fidelity `go-ir` helper) -- every
`languages/<lang>/_ts_utils.py` (ruby) is the same trivial node-text/walk-helper
pattern duplicated per language rather than shared, matching this repo's
existing convention (`_ast_utils.py` is the one deliberately shared module,
for Python specifically).

## Auth coverage vs. auth infrastructure

`checks/auth.py`'s **AUTH-001** only checks *per-route* auth decorators/
middleware. That's necessary but not sufficient -- a route can carry a
perfectly good `@PreAuthorize`/`@login_required`/etc. and still be
completely unenforced if the framework-level mechanism that's supposed to
evaluate it was never wired up (Spring's `@EnableMethodSecurity` missing
entirely is the clearest example -- see `languages/java/README.md`), or a
route can carry *no* decorator at all and still be fully covered by a
global mechanism (a Flask `@before_request`, FastAPI's app-level
`dependencies=[Depends(...)]`, Django REST Framework's
`DEFAULT_PERMISSION_CLASSES`, a Spring `SecurityFilterChain` bean, an
Express `app.use(authMiddleware)`, which the JS engine resolves per route). Without detecting the global case, an
app that does auth entirely through one of these would get every single
route flagged; without detecting the infrastructure case, a route that
*looks* protected gets treated as done when it isn't.

Global-mechanism detection (where implemented -- see each language's
README for which frameworks have it) is deliberately **presence-only, not
per-route**: it tells you *some* global mechanism exists somewhere in the
project, not which specific routes it actually covers. Determining that
precisely means simulating each framework's real path-matching/
registration-order semantics -- Spring's Ant-style matcher chain is the one
framework here that goes further and actually resolves this per-route (see
`languages/java/README.md`); every other framework just attaches a caveat
to each AUTH-001 finding pointing at where the global mechanism lives, for
you to verify by hand. The JavaScript frameworks also resolve it per
route, in three states (protected, unprotected, unknown): `app.use` order
and mount prefixes are followed, and a route whose coverage cannot be proven
is unknown (REVIEW), never protected.

## Notes on the current heuristics

- `checks/auth.py` only knows about auth indicators listed per-analyzer
  (`KNOWN_AUTH_INDICATORS`) -- tune those to match a specific codebase's
  actual auth decorator/middleware names, or you'll get noisy false
  positives on intentionally-public routes.
- `checks/idor.py` flags the presence of an id-like path *or* query/body
  param -- it doesn't inspect the handler body for an actual ownership
  check (`if resource.owner_id != current_user.id`). It's whole-word-aware
  (`_is_id_like()`), not substring matching -- `valid`/`width`/`hidden`/
  `provider`/`guide` all *contain* "id"/"uuid" as a substring without being
  object identifiers, so a naive substring check would drown real findings
  in noise. Also splits on hyphens (`order-id`) and camelCase boundaries,
  not just underscores.
- Every dangerous-sink-style check across this tool (command/path/SSRF/
  open-redirect for Java and JS/TS -- see `languages/java/README.md`,
  `languages/javascript/README.md`; Go reports these through flow rules, see `languages/go/README.md`; SQL
  injection is Spring-only) is **presence-only**: it flags that a
  dangerous API was called with a non-literal (or, for SQL specifically,
  concatenated) argument, not that user input actually reaches it. That
  trace is always manual.

## Credits

The offline dependency checks use bundled data taken from public advisory databases and support pages, selected and
changed. Sources and licences: [CREDITS.md](CREDITS.md).
