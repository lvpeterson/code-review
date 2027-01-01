# PHP: OWASP coverage for plain PHP, Laravel and Symfony

Status: reviewed once by a fresh agent (6 critical and 9 important points, all
fixed below); waiting for the user's approval. No plan and no code exist yet.

## Intent

The user asked for PHP next to the other languages. Today the scanner has only
a small PHP crypto check, and its silence is misleading:

- A Laravel app with SQL built from `$_GET`, `system($_GET[...])` and
  `unserialize($_COOKIE[...])` prints "No supported language/framework
  detected" and has no findings.
- If any file in that app uses a crypto function, the scan prints a
  `crypto / php` section with small findings and still says nothing about the
  code it did not analyse. `core/coverage.py` (LANG-COV-001) does not list PHP.

That is the false "safe" this project exists to remove. The goal is a review
of a PHP app that is as trustworthy as the Python and Go ones: routes, who can
reach them, request data followed to dangerous calls, configuration and
dependencies, each finding tagged OWASP Web 2025, Web 2021 and API 2023.

### What already works for PHP (not built again)

| Piece | Today | In this design |
|---|---|---|
| `checks/crypto.py` PHP-001..015, analyzer `crypto / php` | weak random, RSA size, ciphers, IVs, md5/sha1 passwords, key export, TLS off, hash comparison. Line patterns over `.php`, `.phtml`, `.inc`. Runs only when a file uses a listed crypto function, so `md5($password)`, `uniqid()` tokens or cURL with TLS checks off can go unreported | rules kept; the analyzer now runs for every PHP project; the PHP engine emits no second rule for the same thing |
| `checks/secrets.py` SECRET-001..006 | reaches PHP only through that crypto analyzer | runs on every PHP project |
| `checks/sca.py` (`--sca`) | osv-scanner reads `composer.lock` | stays the full, opt-in vulnerability check |
| `core/owasp_web.py`, `core/owasp_isr.py` | rows for PHP-001..015 | new rows added; one prefix narrowed (see Rule ids) |
| `core/fsutil.py` | skips `vendor/`, `node_modules/`, and also `bin`, `build`, `dist`, `target` | same skips, with a note when PHP files sit in the last four |
| `iam_policy.py` skipping `composer.json` | avoids a false match | unchanged |

## Goals

- Plain PHP, Laravel and Symfony in the first version. A generic PHP project
  with no framework gets every rule that needs no route.
- Every route with a login state of protected, unprotected or unknown, and the
  reason for it.
- Request data followed through the project's own functions and classes to a
  set depth. Past the limit the scanner says REVIEW.
- Blade, Twig and mixed HTML/PHP files checked for unescaped output.
- Every category A01-A10 and API1-API10 reachable by at least one PHP rule,
  shown by sample apps and not only by a table.
- One new package, the official `tree-sitter-php` grammar. No PHP install, no
  running of scanned code, no network. Windows and Linux, Python 3.10+.

## Non-goals (first version)

- WordPress plugins and themes. Designed as a later part (see WordPress), and
  reported as not covered until then.
- Routes and login for Drupal, Slim, Yii, CakePHP, CodeIgniter, Laminas and
  others. Their code gets the framework-neutral rules, plus LANG-COV-001
  naming the framework.
- Remote-callable methods of Livewire, Filament and Nova, GraphQL resolvers,
  and API Platform's generated routes. Reported in a scan note.
- Smarty, Latte and other template languages (noted when present).
- Queue jobs, console commands and event listeners as sources of request data.
- Code in `vendor/`. Dependencies are judged by version only.
- PHP 5 semantics beyond syntax that still parses.

## Anti-goals

- **A false "protected" or "safe".** Unknown is always better.
- A silent skip. Anything not read is counted in the scan note.
- A flood of REVIEW items on correct code. This is measured (see Testing), and
  the answer to noise is never to accept something unproven.
- Growing the short lists shape by shape. Python, JavaScript and Java each
  spent many fix rounds that way. An unusual form is `unknown`, and stays so.
- Two pieces of code that answer the same question. There is one login judge
  and one "is this value safe here" judge for every framework.

## Constraints

- Public repo: synthetic samples only; no client, target, app or person names,
  no local paths.
- Rule ids are quoted literals in Python source; each has a row in
  `core/owasp_web.py`. `tests/test_owasp_all_rules.py`,
  `tests/test_owasp_readme.py` and the full suite stay green.
- No other language's folder changes, except the PHP half of
  `languages/crypto`. Shared files get additions only, except the prefix change
  under Rule ids and the wording of LANG-COV-001 for PHP, which must say which
  checks did run.
- Folder walking goes through `core/fsutil.py` (link-safe), never `os.walk`.

## Approaches

### Reading PHP

1. **tree-sitter with the official PHP grammar (chosen).** Same core and style
   as five other grammars here. One extra package (about 175 KB on Windows,
   about 260 KB on Linux, no dependencies of its own). Handles mixed HTML and PHP, `<?`, `<?=`,
   attributes, property hooks (8.4), the pipe operator (8.5) and partial
   function application (8.6). A broken file still gives a partial tree.
2. nikic/php-parser through a helper. The best PHP parser, but it needs PHP
   installed on the scanning machine.
3. Line patterns only. No package, but no calls, no scopes and no login
   checks, which are the main content of this project.

There is one sensible choice, so this was not put to the user as a question.
The package itself still needs the user's yes, because it is a new download.

### First version

The user chose **Laravel, Symfony and plain PHP**, with WordPress as a separate
later part, over Laravel and plain only, WordPress before Symfony, and all four.

### Depth of following input

The user chose **across files, with a limit**, over one function at a time
(cheaper by $150-250, but every bug crossing a function becomes REVIEW).

### Engine

1. **A PHP engine in `checks/php/`, small, with one shared judge per question
   (chosen).** Same place and pattern as `checks/py/`.
2. Extend the Python engine. It is built on Python's `ast`; every rule would
   have to be rewritten under it.
3. Port PHP to a shared tree-sitter engine with Ruby and JavaScript. Attractive
   later, but those engines are on unfinished branches of other sessions.

## Design

### Packaging

- `languages/php/`: `detector.py`, `analyzers.py`, `README.md`.
- `checks/php/`:
  - `project.py`: files, trees, namespaces, classes, functions, unread parts.
    Built once per scan and shared by every PHP analyzer.
  - `flow.py`: following values. `tables.py`: sources, sinks, safe forms.
  - `login.py`: the one login judge. `laravel.py`, `symfony.py`, `pages.py`:
    routes and the facts the judge needs.
  - `blade.py`, `twig.py`: template readers. `yaml_min.py`: small YAML reader.
  - `rules_*.py`, `composer.py`, `notes.py`, `catalog.py`,
    `data/php_advisories.json`, `data/php_eol.json`.
- `pyproject.toml` (packages, package data, the grammar), `requirements.txt`,
  `enumerator.LANGUAGE_MODULES`, `languages/__init__.py`.
- `tests/owasp_inventory.py`: `php` in `FAMILIES` and `API_CAPABLE`, and
  `checks/php/catalog.py` skipped as `checks/py/catalog.py` is.

**Analyzers.** `php / code` always runs when PHP is present. It owns
everything not tied to a framework route: plain pages, project settings,
dependencies, unread files, dangerous calls outside any route. `php / laravel`
and `php / symfony` add their routes and the findings tied to them. A finding
appears once, under the first route that reaches it, and lists the others.

**Duplicate secrets.** In a normal scan `php / code` reports SECRET-* and the
enumerator drops the same SECRET-* finding (id, file, line) from
`crypto / php`. With `--language crypto` alone nothing is dropped.

**Rule ids.** Shared ids are reused where they already name the risk. New ones
are `PHP-<GROUP>-NNN`. `core/owasp_isr.py` maps the whole `PHP-` prefix to
infrastructure crypto (ISR05), which would mislabel every new rule. The prefix
becomes `PHP-0`, which still matches PHP-001..015, with a test for both sides.

### Files read

- `.php`, `.phtml`, `.inc`, `.php3`-`.php8`, any case, and extensionless files
  whose first line runs `php`. `.blade.php` and `.html.twig`/`.twig` go to the
  template readers. `composer.json`, `composer.lock`, `.env*`, `.htaccess`,
  `.user.ini`, `php.ini`, Laravel `config/*.php`, Symfony `config/**`.
- Test folders are read so names resolve, but get only SECRET-* findings.
- Skipped but counted in the note: PHP under `bin`, `build`, `dist`, `target`;
  PHP outside `vendor/` that is larger than the size limit; other template
  languages; compiled templates (`storage/framework/views`, `var/cache`).

### Parsing and unread code

- The mixed HTML grammar reads whole files. A syntax error marks the smallest
  enclosing function (or the file's top level) as unread. An unread function
  can never prove a login, a safe value or an ownership check.
- An unread part gets a few line patterns for the main dangerous calls, at
  REVIEW, under the real rule ids.
- The rest of the file is analysed normally. The note gives the count and the
  first 20 places.
- Budgets for one function, one file and the whole scan. When one is spent,
  what is left becomes unread; finished results are kept. Recursion is bounded,
  since hostile input must not crash or stall the scan.
- The first build task is a check of the grammar itself: heredoc with a false
  end marker, `?>` inside strings and comments, `#[...]` against `#` comments,
  nested templates, PHP 8.4-8.6 syntax. If a construct is misread without an
  error node, it is detected separately and marked unread.

### Names and calls

- Namespaces, `use`, `use function`, group `use`, aliases, `self`, `static`,
  `parent`, inheritance, interfaces and traits. PHP function, class and method
  names ignore case; variables do not.
- A method call resolves when the object's class is known from `new X`,
  `$this`, a typed parameter, a typed or promoted property, or a literal
  `app(X::class)`. An interface resolves when the project has exactly one
  implementation and no container binding says otherwise.
- `f(?, 1)` and `f(...)` make a closure and do not call `f`.
- Two definitions of one name, `__call`, `__get`, variable functions and
  classes, and a class name not found in the project or the tables: unresolved.

### Following values

Each value is **tainted** (from the request), **plain** (proven constant or
harmless) or **unknown**. One function, `safe_for(value, use)`, answers whether
a value is harmless for one kind of use. No rule decides this on its own.

- tainted into a dangerous use: a finding.
- unknown: the same rule at REVIEW, lower severity, when it is part of a built
  string; and also when it is the whole value, for commands, code, `include`,
  `unserialize` and template source, or when following stopped at the depth
  limit or at an unresolved call that could have read the request.
- unknown whole values in the remaining uses (for example a query text built
  elsewhere) are counted in the note.
- added after the Task 5 review: a path from a database record or from
  `date()` is counted in the note, not listed; so are log messages and `phar://`
  paths that could not be followed.
- plain: nothing.

**Sources.** Superglobals `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`,
`$_FILES`, client-controlled `$_SERVER` keys (`HTTP_*`, `REQUEST_URI`,
`QUERY_STRING`, `PATH_INFO`, `PHP_SELF`), `php://input`, `getallheaders()`,
`filter_input`. Laravel: `$request` and `request()` readers, dynamic
properties, `Request`/`Input` facades, form request data, untyped route
parameters. Symfony: `$request->query`, `request`, `attributes`, `headers`,
`cookies`, `files`, `getContent()`, `toArray()`, `getPayload()`, route
arguments, `#[MapQueryParameter]`, `#[MapQueryString]`,
`#[MapRequestPayload]`, form data. Replies from outbound HTTP calls are a second
kind, for PHP-CONSUME-001.

**How they travel.** Assignment, strings, interpolation, heredoc, arrays
(whole array), `list`, `foreach`, `match`, ternary, `??`, `|>`, closures and
`use`, references, properties of one object, return values, `compact`,
`global`, and variables shared by a literal `include`. Branches join to the
worse value; loops run until nothing changes, with a cap.

**Across functions.** One summary per function: which inputs reach the return
value, a property or a dangerous use. Calls are followed five levels deep by
default (environment variable to change). Past that, or for an unresolved
call: a tainted argument stays tainted in the result, anything else is unknown.

**Proven safe forms** (the complete list; anything else changes nothing):

| Use | Safe |
|---|---|
| any text use | `(int)`, `(float)`, `(bool)`, `intval`, `floatval`; typed `int`/`float`/`bool` parameters; Symfony `getInt`, `getBoolean`; Laravel `integer`, `float`, `boolean`; `filter_input`/`filter_var` with `FILTER_VALIDATE_INT` and no `default` option other than a constant; backed enum `from`; a value chosen by a constant array lookup or by `match` with constant results; `in_array($x, [constants], true)` whose false branch leaves |
| SQL | bound parameters; inside quotes only: `mysqli_real_escape_string`, `PDO::quote` (adds its own quotes) |
| command | `escapeshellarg` on one argument; `proc_open` or Symfony `Process` with an array and a constant program from a short list in `tables.py` of programs that cannot start others or write where an argument says (compared by base name, without folder or `.exe`). Any other constant program: REVIEW, and a finding when it is a shell or interpreter with a code option (`-c`, `-r`, `/c`) |
| HTML text | `htmlspecialchars`, `htmlentities`, `e()`, Twig and Blade escaping |
| HTML attribute | the same, inside quotes, and only for `title`, `alt`, `value`, `class`, `id`, `name`, `placeholder`, `content` (except in `<meta http-equiv>`), `label`, `aria-*`. Any other attribute is PHP-XSS-002: not only URL attributes (`href`, `src`, `action`, `formaction`, `data`, `poster`, `xlink:href`, `srcset`), `srcdoc`, `style` and `on*`, but also `data-*`, `x-*`, `v-*`, `:x` and `@x`, which scripts may run (these last ones REVIEW). Single-quoted attributes need `ENT_QUOTES`, which is the default only since PHP 8.1 |
| path | reading only: constant folder, then `basename()`, then a constant extension. Writing under a client-chosen name is never safe |
| URL, redirect | constant scheme and host, then a constant `/`, `?` or `#`, before the value (without it, `.evil.com` or `@evil.com` changes the host); `route()` or `url()` with constant arguments as the whole value; as a prefix they need the same `/`, `?` or `#` after them |
| regex | `preg_quote` with the delimiter |
| redirect | added after the Task 5 review: a constant start of one `/` followed by a character that is not `/`, `\`, a space or a control character; or a constant relative file name with an extension, then `?` |
| redirect | added after the Task 5 review: Laravel `route()` with a constant name and at most one more argument; `url()` of a path that starts as in the row above with `/` |
| URL | added after the Task 5 review: a relative path that begins with a constant segment followed by `/`, `?` or `#`, given to a Guzzle client with a constant or configured `base_uri`, or after `Http::baseUrl()` of one |
| URL attribute | added after Part 2 was built: `urlencode`, `rawurlencode` or `http_build_query` after a constant scheme and host, or a constant path |
| script, outside a string | added after Part 2 was built: `json_encode` with `JSON_HEX_TAG`, or without `JSON_UNESCAPED_SLASHES` |
| log message | added after Part 2 was built: `json_encode` |
| HTML text, attribute | added after Part 2 was built: `trim`, `nl2br`, the case changes, `substr` and the like leave escaped text escaped |
| path, upload name | added after Part 2 was built: a name the program makes up (`uniqid`, `random_bytes`, `md5`, `time`, `Str::uuid`) |

`addslashes`, `strip_tags`, `filter_var(FILTER_VALIDATE_URL)`, `trim`,
`escapeshellcmd`, `realpath` alone, custom `clean()` helpers and `preg_replace`
filters are not on the list. A project function that only returns a listed form
is handled by its summary, so it needs no entry of its own.

`extension()`, `guessExtension()` and `hashName()` of an uploaded file are not
on the list: the extension is guessed from the content and can be `php`. A file
stored under it is REVIEW until the extension is checked strictly.

**Plain without being a constant** (set by the operator or the database key,
not by the client): `config()`, `env()`, `$_ENV`, `getenv()`, Symfony
parameters, `__DIR__`, `auth()->id()`, `$request->user()->id`,
`Auth::id()`, `$this->getUser()->getId()` and the primary key of a loaded
record. Other fields of a record are unknown: `{!! $post->body !!}` is a REVIEW
item. Exceptions: `env()`/`getenv()`/`$_ENV` with a key that is not constant is
unknown, and with a request key (`HTTP_*`, `REQUEST_URI`, `QUERY_STRING`,
`PATH_INFO`, ...) it is a source; a default argument (`config('a', $x)`,
`env('A', $x)`) is joined to the result; a primary key is plain only when it is
an integer or generated (UUID, ULID), otherwise unknown. Whether a visitor could have stored the value is not followed, and the
scan note says so.

**Dangerous uses**

| Rule | Uses |
|---|---|
| SQLI-001 | `mysqli_*`, `pg_query`, `PDO::query/exec/prepare`; Laravel `DB::raw/select/statement/unprepared/...` and every `*Raw` builder method; Doctrine `createQuery`, `createNativeQuery`, string expressions in `where/andWhere/having/join/...`, DBAL first argument |
| SORT-001 | column or direction picked by the client: Laravel `orderBy`, `where($request->input('f'), ...)`, `where($request->all())` (array keys choose columns; versions 8-10 are read more strictly), Doctrine `orderBy` |
| CMD-001 | `exec`, `system`, `passthru`, `shell_exec`, backticks, `popen`, `proc_open` string, `Process::fromShellCommandline`, Laravel `Process::run` string, `mail()` fifth argument |
| PHP-INJ-001 | `eval`, `assert` string (PHP 7), `create_function`, `/e` patterns, `$f()`, `new $c`, `call_user_func*`, callbacks picked by the client |
| PHP-INJ-002 | `include`/`require` with a value from the client |
| PHP-INJ-003 | LDAP filters, XPath, MongoDB filters built from request arrays |
| PHP-INJ-004 | `extract`, one-argument `parse_str`, `$$name` on request data |
| PHP-INJ-005 | template source from the client: `Blade::render`, Twig `createTemplate`, `template_from_string` |
| PATH-001 | file functions, `Storage`, downloads, zip and tar extraction (including `extractTo` of uploads) |
| PHP-UPL-001 | `move_uploaded_file`, `storeAs`, `move` using the client's name or extension, or type checked only by `$_FILES[..]['type']`; a public target raises severity |
| DESER-001 | `unserialize` (also with `allowed_classes`, at lower severity unless `false`), `Phar::getMetadata`, `phar://` or client-chosen paths in file functions when PHP 7 is allowed by `composer.json` or the version is unknown |
| SSRF-001 | cURL URL options, `file_get_contents`/`fopen` with URLs, `Http::`, Guzzle, Symfony HttpClient |
| XML-001 | `LIBXML_NOENT`, `DTDLOAD`, `DTDATTR`, `DTDVALID` in `DOMDocument`, SimpleXML, `XMLReader`; `libxml_disable_entity_loader(false)`. Default options on libxml 2.9+ are not flagged |
| REDIRECT-001 | `header("Location: ...")`, `redirect()`, `redirect()->away`, `RedirectResponse` |
| MASS-001 | see Objects and fields |
| PHP-CMP-001 | `==`, `!=`, `switch`, loose `in_array` or `strcmp` on passwords, tokens or hashes (includes the `0e...` case that still exists in PHP 8). Plain timing differences stay with PHP-013 |
| PHP-LOG-001 | request data joined into a log message (context arrays are fine) |
| PHP-RES-002 | a regex pattern from the client |
| PHP-CONSUME-001 | outbound HTTP replies reaching the uses above |

### Output and templates

- **Plain PHP and `.phtml`:** `echo`, `print`, `<?=`, `printf`, `vprintf`, and
  `exit`/`die` with a string, `print_r`, `var_dump`, `var_export`, writes to
  `php://output`, and what an output buffer still holds at the end. The HTML text
  before the value decides the place: text, quoted attribute, unquoted
  attribute, URL attribute, script, style.
- **Responses:** a string returned by a Laravel route or controller,
  `response($html)`, `response()->make()`, `Response::make()`,
  `new Response($html)`, `->setContent()`, `HtmlString`. Not HTML only when
  every path sets a constant type that browsers never run: JSON, plain text,
  CSV, `octet-stream`, PDF or a raster image. SVG and XML do run scripts.
- **Blade:** a small reader finds `{{ }}`, `{!! !!}`, `@php`, `@lang`,
  `@choice`, `@json`, `@js`, `@include`, `@extends`, components, slots,
  `@verbatim`, `@{{`, `{{-- --}}`. The PHP inside is read by the same grammar.
  Raw: `{!! !!}`, `echo`, `@lang`/`@choice` with replacements, and `HtmlString`
  or `toHtml` values even inside `{{ }}`.
- **Twig:** a small tokenizer (`{{`, `{%`, `{#`, `-` and `~`, strings, nested
  brackets, `verbatim`, `#` comments inside tags). Raw: `|raw`,
  `autoescape false`, `Markup`, project filters marked `is_safe`, and `.txt`
  templates that are sent as HTML. Custom delimiters make the file unread.
- **Linking:** `view('a.b', [...])`, `compact`, `->with`, `render('x.html.twig',
  [...])`, `#[Template]`, followed when the name is constant.
- PHP-XSS-001: tainted value printed raw. PHP-XSS-002: escaped, but in a place
  where that is not enough (script, style, event handler, unquoted
  attribute, any URL attribute). PHP-XSS-003: escaping switched off for a file or the project.
- An unknown value printed raw is REVIEW. These are grouped per template, one
  finding listing the lines, so that a page of `{!! $slot !!}` is one item.

### Routes

- **Plain pages:** when the project has a web root (`public`, `web`, `htdocs`,
  `public_html`, `www` holding PHP), the PHP files below it; and everywhere, files with
  top-level code that reads a superglobal or prints. Files that only
  define things, or are only included, are not pages. A front controller that
  boots Laravel or Symfony is not a page.
- **Laravel 8-13:** `routes/*.php` loaded by `RouteServiceProvider` (to 10) or
  `bootstrap/app.php` `withRouting` (11+), and `loadRoutesFrom`. All verbs
  (`query` in 13), `match`, `any`, `resource`, `apiResource`, `singleton`,
  `view`, `redirect`, `fallback`, `health`, `Route::inertia`; every chained
  group attribute, nesting, controller groups, `only`/`except`. A route file
  nobody loads is listed as such.
- **Symfony 5.4-8.2:** `#[Route]` in both namespaces, class prefix, invokable
  controllers, project subclasses of `Route`, doc-comment `@Route` (to 6.4),
  YAML, PHP and XML route files with `prefix` and `resource`, localized paths.
  No `methods` means every verb. `when@dev` routes are marked dev only.
- A registration that cannot be read (loop, computed path, macro, wrapper) is
  counted in the note with its place. Its routes are missing, never guessed.
- `meta["api_surface"]`: true for Laravel's `api` group, JSON responses,
  `JsonResource`, Symfony `$this->json`/`JsonResponse`; false for views; absent
  when not known.

### Login: one judge, one short list

Each framework hands the judge an ordered list of what runs before the
handler. The judge answers **protected** only when the whole list was read and
one entry is on the list below. Nothing found in a fully read list is
**unprotected**. Everything else is **unknown**, with what could not be read. Names never count as proof. `--allow-path` works
as for other languages.

"Protected" means a login is required. It does not mean the login is well
made, or that the right person is logged in. The report says so.

**Laravel**
1. Route, group or controller middleware `auth`, `auth:<guards>`,
   `auth.basic`, `Authenticate::class`, where the name leads to the framework
   class, or to a project subclass that overrides nothing except `redirectTo`.
2. The guards named, or the default guard when none is named (also for
   `Auth::check()`), use a built-in driver (`session`, `token`, `sanctum`,
   `passport`) in a readable `config/auth.php`. `Auth::viaRequest`,
   `Auth::extend` or an unknown driver: unknown.
3. First statement of the handler: `abort_unless(Auth::check(), 4xx)`,
   `abort_if(Auth::guest(), 4xx)`, or an `if` on the same test whose branch
   leaves (abort, throw, return).

`withoutMiddleware`, `only`/`except`, group changes in the kernel or
`withMiddleware`, `HasMiddleware` (which cancels constructor middleware),
constructor middleware in 11+ (works only when the class extends the
framework's `Controller`), and `#[Middleware]`/`#[WithoutMiddleware]` in 13 are
applied by version, as are `middlewareFor` and `withoutMiddlewareFor` on
resources. If one of them cannot be read, or the route's chain has any method
the reader does not know, the route is unknown.
Not proof: `can:`, `verified`, `signed`, `password.confirm`, `auth.session`,
`guest`, `throttle`, project middleware, `FormRequest::authorize`,
`Gate::before`. `can:`, `verified` and project middleware give unknown; the
others are treated as absent.

**Symfony**
1. `#[IsGranted]` on the class or method with a constant `ROLE_*` or
   `IS_AUTHENTICATED`, `IS_AUTHENTICATED_FULLY`, `IS_AUTHENTICATED_REMEMBERED`,
   and no `methods` argument; the SensioFrameworkExtraBundle form (5.4 to
   6.1) only when that bundle is installed.
2. `denyAccessUnlessGranted` with the same constants as the first statement.
3. `access_control`: the first rule that matches has only `path` and `roles`,
   and every role in it is one of those constants (several roles mean "any of
   them"). A rule with any other key (`methods`, `ips`, `host`, `allow_if`,
   ...) proves nothing and makes the routes it might match unknown. Only paths
   that are `^` plus plain text (optionally `$` or `/`) are read. Any earlier
   rule that might match gives unknown. `PUBLIC_ACCESS` is not a login.

Conditions on all three: the request's firewall is known and is not
`security: false`; the voting strategy is the default; no project voter could
grant `ROLE_*` or `IS_AUTHENTICATED*` (each one's `supports` compares the
attribute with other constants).
Otherwise unknown. No matching rule means open. `when@prod` is applied;
`when@dev` and `when@test` are ignored. `isGranted()` whose result is not used
to leave the function protects nothing.

**Plain pages**
1. In the page itself, before any other effect: `if (!isset($_SESSION[key]))`
   or `empty(...)` whose branch ends in `exit`, `die`, `throw` or `return`.
2. The same in a file included by a constant path at the top, or in one
   project function called at the top. There only `exit`, `die` or `throw`
   count: a `return` goes back to the page, which carries on.

A `throw` counts only when no `try` surrounds the check, the include or the
call, and the project sets no exception handler that returns to the page.

Every write of that session key in the project must come after a passed
`password_verify` in the same function or page. The password given to it must
surely be what the client sent, on every way and at every call, and the hash
must not be one that may come from the client; when in doubt the state is
unknown. A write with a key that is not
constant, of the whole `$_SESSION` array (`array_merge`, assignment), through a
reference, or by `session_decode` or `extract` counts as a write of this key.
If a write
is elsewhere, cannot be read, or none is found, the state is unknown. The name
of the key proves nothing.

**When an open route becomes a finding.** Public pages are normal, so the
state is always shown in the Authentication tab, but AUTH-001 follows this one
table for all three kinds of route:

| Route | AUTH-001 |
|---|---|
| unknown state | REVIEW |
| unprotected, Laravel or Symfony, any verb, and a handler seen to change or delete an existing record | REVIEW, severity high (was: certain; changed 2026-12-30); in Laravel a GET that only counts, such as `increment('views')`, medium |
| the same with `guest`, `signed`, or a signature, password check or password hashing in the handler (login, sign-up, webhooks) | REVIEW |
| the same, but the handler only adds a record or sends mail (contact forms, sign-up) | REVIEW |
| unprotected, any verb, handler seen to write something else | REVIEW |
| unprotected, Laravel or Symfony, any other verb that changes data | REVIEW |
| unprotected, loads a record by a client id, or reaches another finding | REVIEW |
| unprotected plain page that changes data or touches files | REVIEW |
| any other unprotected route or page | no finding; listed, and counted in the note |

Changed on 2026-12-30, by the user: in Laravel, Symfony and WordPress no AUTH-001
is certain. An open route or entry point that changes or deletes an existing
record is REVIEW with severity high, and the finding asks to confirm that
anyone may do this. These frameworks can check a login in many places that the
scanner does not read, so correct code would be called certain. Plain PHP pages
keep their levels.

**PHP-AUTHZ-004**, a check that does not stop anyone:
`header("Location: ...")` with no `exit` in a login check; an ignored
`isGranted`, `Gate::allows`, `Auth::check`; a voter or policy that always
returns true.

### Objects and fields

- **The logged-in user** is `$request->user()`, `auth()->user()`,
  `Auth::user()`, `auth()->id()`, `Auth::id()`; Symfony `$this->getUser()`,
  `Security::getUser()`, a non-nullable `#[CurrentUser]`; in plain PHP the
  session key the login judge accepted (otherwise none).
- **PHP-AUTHZ-001 (API1):** a record loaded by an id from the client
  (`Model::find`, `findOrFail`, route model binding, Doctrine `find`,
  `EntityValueResolver`, ParamConverter, SQL `WHERE id = ?`), with nothing
  proving whose it is. Proof, complete list:
  1. The query starts from a `hasOne` or `hasMany` relation of the logged-in
     user (`$request->user()->posts()->findOrFail($id)`), or has an owner
     column or field equal to that user or their id
     (`findOneBy(['id' => $id, 'owner' => $this->getUser()])`). No `or*`
     call or `OR` anywhere in the query or in the relation method, and every
     method in the chain is one the reader knows: a scope, `when`, macro or
     other project method gives REVIEW. `belongsToMany` is not proof.
  2. An `if` right after the load whose only test compares the record's owner
     with that user (`!==`, `!=`, `is()`, `isNot()`, on the owner id or the
     owner object) and whose mismatch branch leaves.
  3. `$this->authorize`, `Gate::authorize`, `can:ability,param`,
     `#[Authorize]`, `denyAccessUnlessGranted(attr, $record)` or
     `#[IsGranted(attr, subject)]` for that same record, whose policy or
     voter method was found and grants only when the owner equals the user
     (`===`, `==`, `is()`; never the reverse). A second way to be granted
     (`|| $post->published`, an admin role) gives REVIEW. The policy's
     `before()`, every `Gate::before`/`after`, and every other voter that may
     support the attribute count as ways to be granted.

  Any other comparison or check that involves both the record and the user, or
  the record and any session value, gives REVIEW, not a certain finding. Laravel scoped bindings prove parent
  and child belong together, not who owns the parent, and do not count.
- Certain only when the table or model has a visible owner column (`user_id`,
  `owner_id`, a `belongsTo(User)` or `ManyToOne` to the user class). Otherwise
  REVIEW. IDOR-001 stays for id-like inputs whose load is not visible.
- **MASS-001 (API3):** `create/update/fill($request->all())` or similar on a
  model with `$guarded` set to anything but `['*']` (`['id']` leaves
  `is_admin` open), `unguard`, `forceFill`, or a sensitive field in
  `$fillable`; 13's `#[Fillable]`, `#[Guarded]`, `#[Unguarded]`; Symfony
  deserializing or mapping a request straight into an entity. `validated()`
  data is judged by the rule keys when they can be read. `forceCreate` and
  `update()`/`insert()` on a query builder ignore `$fillable` and `$guarded`,
  so there `$request->all()` is a finding for any model.
- **PHP-AUTHZ-002 (API3):** a model or entity with password, token or secret
  fields returned as JSON with no `$hidden`, resource or serializer group.
- **PHP-AUTHZ-003 (API5):** admin-looking routes with a login but no role or
  ability check. REVIEW.

### Settings, sessions, errors and limits

`.env*` files, Laravel `config/*.php` (including `env('X', default)`: the
default is what ships), Symfony config with `when@prod`, `ini_set`, `php.ini`,
`.user.ini`, `.htaccess`. Local, test and example files are not judged for
settings. Secret values are masked with the existing snippet helper.

- CONFIG-001 debug: `APP_DEBUG` true with a production `APP_ENV` or as the
  config default, `display_errors`, `phpinfo()` on a page.
- CONFIG-002 CORS: any origin together with credentials; any origin alone on a
  protected API is low.
- AUTH-003 CSRF: `VerifyCsrfToken::$except`, `validateCsrfTokens`,
  `preventRequestForgery` (13) with wide patterns; `csrf_protection: false`;
  plain POST pages, and Symfony controllers that change data outside the form
  component with no token check, under a session (REVIEW). A token check
  is `isCsrfTokenValid` whose failure leaves before the change,
  `#[IsCsrfTokenValid]` with no `methods` argument, or a form that has not
  switched `csrf_protection` off.
- AUTH-006 cookies: `secure`, `httponly`, `samesite` in session settings and
  `setcookie`. Defaults depend on the version (PHP 8.6 turned `httponly` and
  `samesite=Lax` on; Symfony 7.0 set `auto` and `lax`), so an unknown version
  gives REVIEW. The PHP 8.6 change covers the session cookie only, not
  `setcookie`.
- PHP-CFG-001: trusted proxies `*`, no trusted hosts where the Host header
  builds links. PHP-CFG-002: `allow_url_include`, a dumped or backup PHP file
  or `.env` inside the web root.
- PHP-SESS-001: login without `session_regenerate_id` (plain PHP; `Auth::login`
  already does it). PHP-SESS-002: JWT decoded without checking the signature,
  `none` or a client-chosen algorithm. PHP-SESS-003: very long sessions or
  remember-me.
- PHP-CRY-001: Symfony hashers `plaintext`, `md5`, `sha1`; bcrypt cost under
  10. PHP-CRY-002: `APP_KEY`, `APP_SECRET` or a JWT key written in code or a
  committed non-example file.
- PHP-ERR-001: exception text or trace sent to the client. PHP-ERR-002: an
  empty `catch`, `@`, or a `catch` that allows access, around login,
  permission, signature or payment code.
- PHP-LOG-002: passwords, tokens or whole requests logged.
- PHP-RES-001: outbound calls with no timeout, page size taken from the client
  with no cap.
- PHP-DES-001 (API6): login, sign-up, reset, code, payment and coupon routes
  with no visible throttle or CAPTCHA. Laravel `throttle`, `RateLimiter`;
  Symfony `login_throttling`, rate limiter.
- PHP-INV-001 (API9): profiler, Telescope, Horizon, debug bar, API docs or
  `phpinfo` reachable outside dev, or two API versions side by side.

### Composer (A03)

`composer.json` and `composer.lock`, read offline as JSON.

- PHP-SCA-001: bundled advisories against locked versions (`packages`, and
  `packages-dev` at lower severity). First set: about 20-30 hand-checked
  entries for Laravel, Livewire, Ignition, Symfony, Twig, Guzzle, Doctrine,
  PHPUnit, Monolog, dompdf, phpseclib, each with its GHSA page and a date.
- PHP-SCA-002: `*`, `dev-*`, `>=` or `@dev` with no lock pinning them;
  `minimum-stability` below stable without `prefer-stable`.
- PHP-SCA-003: `http://` repositories, `secure-http: false`,
  `disable-tls: true`. PHP-SCA-004: `allow-plugins: true`, Composer's
  advisory blocking or policy switched off. PHP-SCA-005: no `composer.lock` in
  an application. An empty `shasum` is normal and not flagged.
- CONFIG-003: PHP, Laravel or Symfony past its security support, from a dated
  table. PHP 8.2 leaves support on 2026-12-31, Laravel 11 did in March 2026.
- Every scan with a Composer file notes the date of the bundled list and that
  only `--sca` is complete.
- Constraint reading covers `^`, `~`, wildcards, ranges, `||`, hyphens and
  stability flags. Anything else is unread, never "fine".

### WordPress (later part, designed here so nothing blocks it)

- Entry points: `wp_ajax_*`, `wp_ajax_nopriv_*`, `admin_post_*`,
  `register_rest_route`, menu pages, shortcodes, blocks, and `admin_init`,
  which also runs for visitors who are not logged in.
- Permission: only `current_user_can` whose false branch leaves, or a
  `permission_callback` that returns one. `is_admin()` is not a check. A nonce
  is CSRF protection, never permission. `wp_ajax_` alone means any subscriber.
- `$wpdb->prepare`, the `esc_*` family per output place, `wp_safe_redirect`,
  `wp_safe_remote_get`. WordPress adds slashes to request data, so quoted and
  unquoted SQL are judged differently.
- Until this part exists, WordPress is detected and LANG-COV-001 plus the note
  say its hooks, permissions and nonces were not checked.

## OWASP Top 10 to rules

| Web 2025 | PHP rules | Not covered |
|---|---|---|
| A01 Broken Access Control | AUTH-001, AUTH-003, IDOR-001, PHP-AUTHZ-001..004, PATH-001, REDIRECT-001, SSRF-001, PHP-011 | roles that are wrong but present; rules kept in a database; Livewire, Filament, Nova, GraphQL |
| A02 Misconfiguration | CONFIG-001, -002, PHP-CFG-001, -002, XML-001, PHP-INV-001 | web server and PHP settings outside the repo |
| A03 Supply Chain | PHP-SCA-001..005, PHP-010, CONFIG-003, SCA-001 with `--sca` | full advisory data offline; tampered `vendor/` code |
| A04 Cryptographic Failures | PHP-001..008, PHP-013..015, PHP-CRY-001, -002 | key rotation and storage |
| A05 Injection | SQLI-001, SORT-001, CMD-001, PHP-INJ-001..005, PHP-XSS-001..003 | input stored first and printed later; browser-side XSS |
| A06 Insecure Design | MASS-001, PHP-UPL-001, PHP-RES-001, -002, PHP-DES-001 | business logic |
| A07 Authentication Failures | SECRET-*, AUTH-006, PHP-CMP-001, PHP-SESS-001..003 | password policy, MFA |
| A08 Integrity Failures | DESER-001, PHP-012, PHP-CONSUME-001 | build pipelines (infra scanner) |
| A09 Logging Failures | PHP-LOG-001, -002, PHP-009 | whether anyone is alerted |
| A10 Exceptional Conditions | PHP-ERR-001, -002 | |

Shared ids and PHP-001..015 keep their present rows; where one of those rows
disagrees with this table, the row wins and the README table is generated from
the rows. New rows copy the Python row for the same risk:

| New ids | Web 2025 | Web 2021 | API 2023 | mode |
|---|---|---|---|---|
| PHP-AUTHZ-001 / -002 / -003, -004 | A01 | A01 | API1 / API3 / API5 | api_surface |
| PHP-INJ-001..005 | A05 | A03 | API8 | api_surface |
| PHP-XSS-001..003 | A05 | A03 | -- | |
| PHP-UPL-001 | A06 | A04 | -- | |
| PHP-CMP-001, PHP-SESS-001..003 | A07 | A07 | API2 | api_surface |
| PHP-CFG-001, -002 | A02 | A05 | API8 | api_surface |
| PHP-CRY-001, -002 | A04 | A02 | -- | |
| PHP-ERR-001 | A10 | A05 | API8 | api_surface |
| PHP-ERR-002 | A10 | A04 | -- | |
| PHP-LOG-001, -002 | A09 | A09 | -- | |
| PHP-RES-001, -002 | A06 | A04 | API4 | api_surface |
| PHP-DES-001 | A06 | A04 | API6 | always |
| PHP-INV-001 | A02 | A05 | API9 | always |
| PHP-CONSUME-001 | A08 | A08 | API10 | always |
| PHP-SCA-001 | A03 | A06 | -- | |
| PHP-SCA-002..005 | A03 | A08 | -- | |

API7 comes from SSRF-001. Coverage counts for the PHP family as a whole, and
separately for Laravel and Symfony routes. Plain PHP must reach A01-A10 but not
every API category, as most plain pages are not APIs.

## Known limits

**In the scan note, when it applies to this scan** (short, with counts and
first places) and in the README:
- files, functions or templates not read, budgets spent, PHP in skipped folders
- route registrations not read, route files nobody loads
- frameworks and parts not covered: WordPress, Drupal, Slim and others;
  Livewire, Filament, Nova, Fortify, GraphQL, API Platform
- "protected means a login is required, not that it is the right one"
- plain pages: how many are open and got no finding
- calls followed five levels deep; how many values were cut off
- bundled advisories: date, and "not complete, use `--sca`"
- stored input printed later: raw output is REVIEW, its origin is not followed

**Added after Part 2 was built** (README):

- after an include, the other variables of the including file are no longer
  taken as known: REVIEW
- the line patterns for unread code do not look inside strings
- what `render()` of a Twig environment gives is unknown, until Twig templates
  are read (Part 4)
- a session key written by `vendor` or outside code, by an unknown method that
  takes one element of the session by reference, or by PHP in an included file
  with another extension; what `__toString`, `__get`, `__set`, `__isset`,
  `__unset`, property hooks, `ArrayAccess` and iterators run
- CSRF protection, settings, sessions, error handling and Composer are not
  checked yet (Parts 5 and 6)

**README only:** the safe-form list and login list in full, project middleware
always unknown, custom voters, `can:` not counted, version defaults, settings
outside the repo, no type inference beyond declared types, encoding tricks in
PHP before 5.6, polyglot files.

## Testing

- **Failing test first** for every rule and every entry in a short list: one
  bad sample, one correct sample that stays quiet, one unreadable sample that
  gives REVIEW. The test must be seen to fail before the code is written.
- **Login negatives come first.** Each framework starts with a table of open
  routes that look protected (alias swapped, `withoutMiddleware`, rule order in
  `access_control`, `methods` and `allow_if` on a rule, missing `exit`,
  `return` in an included file, `only`/`except` slips, custom default guard).
  None may ever read as protected.
- **Sample apps** in `tests/fixtures/php/`: `plain_app`, `laravel_app` (one
  tree in 10 style, one in 11+ style), `symfony_app` (attributes and YAML),
  `mixed_html`, `broken`, `composer_*`. Each framework has a **correct twin**
  of the same app that must give no certain finding and at most the listed
  REVIEW items.
- Samples are short and generic. Anything resembling a real web shell is
  written to a temporary folder at test time, so that antivirus does not
  remove files from the repo.
- Coverage tests as for Python: the catalog against the source, and the sample
  apps against A01-A10 and API1-API10.
- Hostile input: deep nesting, huge arrays, long `elseif` chains, 10,000-branch
  functions. No crash, bounded time.
- **Trial on real projects** at the end of Parts 3, 4 and 6: one plain, one or
  two Laravel, one Symfony, public code. Downloading needs the user's yes, with
  names and sizes given then. Kept outside the repo and never named in it.
  Checked by hand, in this order:
  1. every "protected" route, up to 60 per app: none may be open
  2. 40 certain findings per app: at least 90% right
  3. known dangerous calls found by plain search but absent from the report
  4. REVIEW items per 1,000 lines, and the share of routes marked unknown.
     Aim: at most 25% unknown on an ordinary Laravel or Symfony app. Missing
     the aim is reported to the user; it is never met by loosening a list
  5. time: under 5 minutes for 3,000 PHP files
- Agents run only the PHP tests while working and the full suite once before
  handing back, in the repo's `.venv`. A Linux run in Docker at the end of
  Parts 2 and 6 if Docker is available.

## Parts, cost and stopping points

Standard API prices, including review and fix rounds. Hours are agent time.
Basis: Python's measured tasks ($45-90 each, hard login and ownership tasks
$120-240). Hard tasks have run at two to three times their estimate before,
which is why the lists here are short and the round limit is final.

| Part | Contents | Cost | Hours |
|---|---|---|---|
| 1. Stop the false "clean" | PHP detected in every scan; LANG-COV-001 and notes for what is not checked; SECRET-* on all PHP and `.env`; PHP-001..015 on every PHP project; ISR prefix fix. No new package | $40-70 | 2-4 |
| 2. Reader and plain PHP | grammar check, project model, following values (first inside one function, then across files), dangerous uses, output in plain HTML/PHP, plain pages and their login | $220-340 | 12-18 |
| 3. Laravel | routes, middleware, login, Blade, sources, ownership, mass assignment, first trial | $230-350 | 12-19 |
| 4. Symfony | routes, YAML, firewalls and `access_control`, attributes, voters, Doctrine, Twig, trial | $200-310 | 10-17 |
| 5. Settings and other rules | debug, CORS, CSRF, cookies, sessions, crypto, errors, logs, limits, flows, inventory | $140-220 | 7-12 |
| 6. Composer and proof | manifest reader, advisories, end-of-life dates, coverage tests, README, final trial | $120-190 | 6-10 |
| **First version** | | **$950-1,480** | **49-80** |
| 7. WordPress (later) | hooks, REST, capabilities, nonces, `$wpdb`, escaping | $150-250 | 8-14 |

- **Weekly share:** 34% of the week was used by all sessions together when this
  was written (2026-12-27; the week resets 2026-12-28 13:00 UTC). From the
  Python work, 1% of the week was very roughly $100 of this kind of work, so
  the first version may take about 10-20% of one week, and Part 1 under 1-2%.
  This is an estimate and is measured again after Part 1.
- **Every part is its own branch and pull request** and leaves the scanner
  correct: until a framework's part is merged, LANG-COV-001 says that framework
  was not checked. Parts 3, 4 and 5 need Part 2 but not each other. The
  Composer half of Part 6 needs nothing and can move earlier.
- **Stopping points:** after every part. Inside Part 2 after following values
  within one function; inside Parts 3 and 4 after routes and login.
- **Review.** Opus reviews only the login judge, ownership and secrets; Sonnet
  the rest; Haiku re-reviews. Blocking: a false "protected", a proof accepted
  that is not on a short list, a dangerous call missed with no note, a crash or
  hang, a certain finding on the correct twin. Everything else is logged as
  minor. Two fix rounds per task, three for the login judge, each by a new
  agent. What is open after that goes to the user as a list.
- **Cheaper option:** Parts 1-3 only (plain PHP and Laravel), about $490-760.
  Symfony then keeps the plain rules and a "not checked" finding.
- The cost gate is lifted until 2027-01-03. A part that starts or runs past
  that date needs the user's yes to its cost first.

## Decisions

By the user: Laravel, Symfony and plain PHP first, WordPress later; input
followed across files with a limit.

By the user, 2026-12-30: in Laravel, Symfony and WordPress an open route that
changes data is "high, for review", never certain (see the AUTH-001 table).
Plain PHP keeps its levels.

Still needed from the user: approval of this design and which part to start;
before Part 2, a yes to installing `tree-sitter-php`; before each trial, a yes
to the downloads; push, pull request and merge each time.

My calls, to check while reading:
1. Grammar version: the newest release that is at least 14 days old when Part 2
   starts. Version 0.26.0 (2026-12-23) fixes how heredoc text ends, which
   matters here, but was four days old at the time of writing. On 2026-12-28
   the rule gives 0.25.2; heredoc endings are tested, and a file whose heredoc
   may be read wrongly is named in the note.
2. `can:`, `verified` and project middleware give unknown, not protected.
3. Open routes become findings only as the AUTH-001 table says; other public
   routes are listed and counted.
4. PHP-001..015 stay in the crypto section, now run for every PHP project,
   and are not repeated.
5. Raw output of unknown values is one REVIEW item per template.
6. Environment is production unless a file says otherwise.
7. The corrections made after the first review were rechecked on 2026-12-28;
   nine of the fifteen still left a way to read as safe, and were tightened.

## Facts checked

Checked on 2026-12-27 against public documentation and source for each
major version; the builder rechecks a fact when writing its rule.

- Grammar: https://pypi.org/project/tree-sitter-php/ and its releases page.
- PHP: https://www.php.net/supported-versions.php, the 8.0-8.6 migration
  guides, https://wiki.php.net/rfc/phar_stop_autoloading_metadata,
  https://wiki.php.net/rfc/string_to_number_comparison.
- Laravel 8-13: https://laravel.com/docs/13.x/releases, `/routing`,
  `/middleware`, `/authorization`, `/eloquent`, `/blade`, and the framework's
  `Routing`, `Auth/Middleware`, `Foundation/Configuration` and
  `Foundation/Http/FormRequest.php` source on each version's branch. A
  `FormRequest` without `authorize()` passes in all of them.
- Symfony 5.4-8.2: https://symfony.com/releases, the `Routing`,
  `Security/Http`, `SecurityBundle` and Doctrine bridge source and change logs.
  No matching `access_control` rule means open.
- Twig and Doctrine: `src/Lexer.php`,
  `src/FileExtensionEscapingStrategy.php`,
  `docs/en/reference/security.rst`.
- WordPress: `admin-ajax.php`, `admin-post.php`, `pluggable.php`,
  `class-wpdb.php` and `class-wp-rest-server.php` on trunk.
- Composer: https://getcomposer.org/doc/06-config.md and
  https://getcomposer.org/doc/articles/versions.md.

Not confirmed, to be checked when used: API Platform's generated paths,
Symfony's proxy defaults per version, whether Laravel 8-10
`where($request->all())` allows full SQL injection or only a choice of column
and operator, `strcmp` with an array on PHP 8.

## Left to the builder

- Module boundaries inside `checks/php/`, helper names, budget values and the
  name of the depth variable.
- Severity per rule, following the Python rules for the same risk.
- Whether `yaml_min.py` starts from the private reader in
  `checks/py/dynamo_schema.py`. It must read the Symfony tags (`!php/const`,
  `!tagged_iterator`, `!service` and the rest) and mark what it cannot read.
- Which advisories go into the first bundled list.
