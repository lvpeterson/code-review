# PHP: credentials, crypto, dangerous uses of input, plain output and plain-page logins, so far

PHP support is being built in parts (design:
`docs/superpowers/specs/2026-12-27-php-design.md`). Today the scanner follows
values within and across functions and files to dangerous calls, and
every scan of a project with PHP carries one `LANG-COV-001` finding (medium,
`REVIEW`) that says what was not checked.

## How many findings are real

Measured by hand on 2026-12-30, on the own code of three public projects (260,
512 and 783 files): one insecure throughout, two written with
care. The findings are those of the version before the fixes that came out of it.

| | Checked | Real | False alarm | Undecided |
|---|---|---|---|---|
| Certain, all of them | 159 | 50 | 106 | 3 |
| REVIEW, a sample of 971 | 141 | 18 | 122 | 1 |

- 32 of the 50 are flaws, all in the insecure project; 18 are a TLS check that an
  option of the user turns off. Of the REVIEW ones 18 of 25 were real in the
  insecure project and none was confirmed in the other two.
- A script with a fixed seed drew the sample: a set number for each rule, by
  turns from the three projects, at random within each. Rare rules are therefore
  over-represented, so the totals are no share of a whole report, and three
  projects do not stand for all PHP. Nothing was run.
- The fixes that followed took 80 of the 106 wrong ones away from "certain", 61 of them to
  REVIEW, and none of the 32 flaws. They were written on these same projects, so
  on others expect less.

## How values are followed

- **Calls.** A function, static method, method of an object whose class is
  known, constructor, written-out callable, closure called where it was written,
  or literal `include` is followed: into it with the arguments, and back with the
  return value, by-reference parameters, `global` variables and the variables an
  include shares. A finding is reported once, at the dangerous call; its text
  names the first request value and how many others reach it, the functions
  passed, and the files it is reached from (the first 20).
- **Request input inside a called function** is seen where it reaches a
  dangerous call there, and where the function returns it or writes it to a
  by-reference parameter, a `global` variable or a property.
- **Certain** only when the whole way is certain. A call that may run one of up
  to three functions is followed and is `REVIEW`. With more than three, the call
  is not followed. A call that resolves to nothing: a tainted argument stays
  tainted in the result, and by-reference arguments are unknown.
- **Depth.** Calls are followed five deep (`CODE_REVIEW_PHP_DEPTH`) and not
  back into functions that call each other. A call past that, which is given a
  request value, is looked at once without following anything further, and is
  `REVIEW`; further down, only what each function shows on its own is left. A
  scan note counts the calls that were not followed.
- **Each function is also examined on its own**, with unknown parameters. So a
  helper that every caller gives a constant is still `REVIEW` where its
  parameter is built into a dangerous call.
- **Properties** are collected over the whole project, from writes through
  `$this` or a variable of a known class, and read as `$this->name`. All objects
  of a class, and of the classes that extend it, share one value, and the order
  of the calls is not looked at. Only a private property can be proven harmless,
  and only when every way it is written was followed. A function that is not the
  project's, and not one of PHP's known to write to an argument, is taken not
  to write to what it is given. Static properties are not followed.
- **Not followed:** a closure that is called somewhere else than it was written;
  a `[$object, 'method']` kept in a variable; `$GLOBALS`; a `global` value
  through a function in between that does not name it. A superglobal that a
  caller replaced is read as raw request data in the function it calls. What a
  function does to its argument without a by-reference parameter is not seen by
  the caller (objects).
- SQL and commands are looked for in the built-in database and process
  functions, PDO, mysqli, the Laravel `DB` and `Process` facades, the `*Raw`
  builder methods, and string conditions. A callable that is written out
  (`[$db, 'query']`, `'DB::select'`) counts as the call. Other wrappers and
  query-builder methods, and `Process::pool` and `Process::pipe`, are missed.
- Single elements of an array are told apart by written-out keys, one level
  deep. After a write with a computed key, a by-reference use, a sort or a
  merge of two paths, only what holds for the whole array may be left.
  `array_merge`, `array_replace` and `+` keep an element apart only when the
  arrays that could give it were written out with constant keys.
- After an `include` or `require`, the other variables of the including file are
  no longer taken as known, even when the included file does not name them: a
  text built before it and used after it is `REVIEW`.
- A check that is not on the design's list of safe forms (a comparison, `switch`,
  `preg_match`, a loose `in_array`) makes a finding `REVIEW`, not silent.

## The other dangerous uses

- **Certain or REVIEW.** A request value that reaches the call is certain. It
  is REVIEW after a check or change that is not on the design's list: a
  `realpath` test, a list of hosts, `parse_url`, `pathinfo`, `preg_replace` or
  `str_replace` filtering, `basename` without a constant extension, a signature
  check before `unserialize`, `tryFrom` of an enum, a `find()` on something that
  is only named like a MongoDB collection, an address after a base that could
  not be followed or that may not end in `/`. A string check (`strpos`,
  `str_starts_with`, `basename($x) != $x`) counts only for paths, addresses and
  uploads, and only when its failing way leaves. A function of the project
  that tests a value and can stop the request, or can answer no, counts as a
  check of it, also when the two do not hang together: such a finding is REVIEW.
  A value that could not be
  followed is REVIEW where it is part of a built text, and as a whole for
  `unserialize`, templates and XML with dangerous flags; otherwise a scan note
  counts it, as it does for log messages and `phar://` paths.
- **Quiet:** a redirect whose constant start keeps the site (`'/users/' . $id`,
  `'view.php?id=' . $id`, `route('name', $id)`); an uploaded file itself and its
  `tmp_name` used as a path; a whole request array given to a logger. A path
  from a database record or `date()` is counted in a scan note.
- **Names the program makes up** (`uniqid`, `random_bytes`, `md5`, `time`,
  `Str::uuid`) do not make a path or an upload name a finding.
- **A guessed extension** (`extension()`, `guessExtension()` and `hashName()`
  of an upload) comes from the content of the file and can be `php`. A file
  stored under it is PHP-UPL-001 at REVIEW, unless the extension was checked
  with `in_array` against a constant list, strictly. `store()` and `putFile()`
  name files the same way and are not reported.
- **Replies of outbound calls** (cURL, `file_get_contents` of a constant URL,
  `Http`, Guzzle, Symfony HttpClient) are followed like request values and
  reported as PHP-CONSUME-001, whatever they reach. Such a finding is certain
  only when the request surely picks the server that answers: request data in
  the host part, or as the whole address, of that call. Every other reply is
  REVIEW: a fixed, configured, stored or unknown address, and a cURL handle that
  anything but the cURL calls and options that leave the address alone uses in
  that function, also after the call (another function, a proxy, certificate
  checks that are off). A proxy or options given to an HTTP client or a stream
  context do not lower a reply whose address the request picks. The causes have
  findings of their own (SSRF-001, PHP-012).
- **Settings of outbound calls.** Certificate checks switched off for Guzzle or
  Laravel (`'verify' => false`, `withoutVerifying()`) are PHP-012: certain for a
  written `false` that surely reaches a known client, REVIEW where the value or
  the use is not seen in a file that names one of the two. A proxy that the
  request picks, or the target of `CURLOPT_RESOLVE` or `CURLOPT_CONNECT_TO`, is
  SSRF-001. Missed: cURL options inside Guzzle's `'curl'` option, options set in
  a loop, a `'verify' => false` in a file that names neither client, and all of
  the Guzzle and Laravel forms when only `crypto / php` runs.
- **Formatted values** (`number_format` and the like) are less than certain only
  where nothing but a formatted number or date can come back.
- **`phar://`** paths (DESER-001, REVIEW) only when `composer.json` allows PHP
  below 8, or names no PHP version.
- **Loose comparisons** (PHP-CMP-001) are read from the code: certain when one
  side is request data, otherwise REVIEW.
- **Code that was not read** gets line patterns for the main dangerous calls, at
  REVIEW. They do not look inside strings, so a variable written into an SQL
  text there is missed; the scan note still names the unread code.
- **Missed:** clients and builders that are not recognised (an HTTP client kept
  in an untyped property of another class, a `Client` class that is not
  imported, other HTTP, LDAP, MongoDB or XML libraries) and `where()` with a
  column that could not be followed. Also: `DOMDocument::load()` of an address;
  `getimagesize()` of one; dangerous XML flags kept in a class constant or a
  parameter default; `mb_ereg()` patterns; `import_request_variables()`; Smarty
  templates; `wp_redirect()`; request data written to a log file with
  `file_put_contents()`.
- A strict allow list that sets a fallback instead of leaving is REVIEW, not
  quiet, as for the other rules.

## Cross-site scripting in plain PHP and HTML

- **What prints:** `echo`, `print`, `<?=` (with one value: `<?= $a, $b ?>` is
  listed as code that was not read), `printf`, `vprintf`, `exit`/`die`
  with a text, `print_r`, `var_dump` and `var_export` (not with a `true` second
  argument, which gives the text back), `fwrite`, `fputs` and
  `file_put_contents` to `php://output`, and `response()`, `new Response()` and
  `new HtmlString()`. What an output buffer still holds when a function or the
  script ends is printed; what `ob_end_clean`, `ob_get_clean` or `ob_clean`
  throws away is not. PHP-XSS-001 is request data printed raw; PHP-XSS-002 is escaped data in a
  place where that is not enough.
- **The place** comes from the HTML written before the value: text, comments,
  quoted and unquoted attributes, URL attributes, event handlers, scripts
  (inside or outside a string) and styles, across PHP blocks, branches and
  loops. Branches that leave different places open give REVIEW. Every file and
  every function starts in HTML text: what a caller or an including file had
  open is not looked at, and a call or include is taken to close what it opens.
- **Escaping** is `htmlspecialchars`, `htmlentities` and `e()`, in text and in
  double-quoted `title`, `alt`, `value`, `class`, `id`, `name`, `placeholder`,
  `content`, `label` and `aria-*`; in single quotes only with `ENT_QUOTES`, or
  when `composer.json` asks for PHP 8.1 or later (REVIEW when it names no
  version). A URL attribute is correct when a constant scheme and host, or a
  constant path, stands before an escaped or `urlencode`d value. Numbers,
  booleans and names the program makes up are quiet everywhere.
- **`json_encode` in a script** is quiet outside strings, with `JSON_HEX_TAG`
  or without `JSON_UNESCAPED_SLASHES`: it escapes `/`, so `</script>` cannot
  end the block. A value with `<!--<script` can still stop the block from
  ending where it should, which breaks the page but runs nothing by itself.
  Inside a string of a script, and in HTML, `json_encode` is no escape; what it
  gives for numbers only, or for text that is escaped already, stays harmless
  in text (REVIEW in a double-quoted attribute, which its own quotes end).
  Flags that are not `JSON_` names or numbers are REVIEW.
- **Values that could not be followed** and are printed raw are one REVIEW
  finding for each file, which lists the lines; another lists those that are
  escaped where that may not be enough. Escaped in text or a plain attribute
  they are quiet.
- **Not HTML:** what follows `header('Content-Type: ...')` with a constant type
  that browsers never run (JSON, plain text, CSV, `octet-stream`, PDF, raster
  images) on every path (not one sent only by the right side of `&&`, `||` or
  `??`, or by one arm of a `?:`), a file that starts with `#!`, and code behind a check
  that `PHP_SAPI` or `php_sapi_name()` is `cli`. A header set by a function that
  is not followed is not seen. After `header($x)` or `header_remove($x)` with a
  name that is not known, the type is no longer sure: REVIEW.
- **JSON as the whole reply, without such a type,** can be read as HTML, so it
  is always reported. It is certain when a link or an ordinary form can send
  the value (`$_GET`, `$_POST`), and REVIEW for the request body
  (`php://input`, which needs a form made for it and no check of its origin),
  a request header or the reply of another server.
- **Certain on correct code** can happen where a request value goes into a
  method or function that is not the project's (an HTML purifier, a
  translator): the result is taken to hold the value. What a `NumberFormatter`
  or `DateTime` object answers is REVIEW when a request value only chose its
  language or date.
- **Twig** templates are not read, so what `render()` of a `Twig\Environment`
  gives is a value that could not be followed (`REVIEW` where it is printed).
- **Missed:** `setContent()`, `Response::make()` and `response()->make()`;
  `fputcsv` and `fpassthru` to `php://output`; `print_r` and its likes given as
  a callback; an HTML mail body; a buffer that is read back and never printed;
  where an attribute is built from a very long
  text (over 300 pieces) the place inside it is lost. Blade and Twig templates
  are not checked yet.

## What runs

| Section | Rules |
|---|---|
| `php / code` | `LANG-COV-001`; AUTH-001, PHP-AUTHZ-004 (plain PHP pages); PHP-XSS-001, PHP-XSS-002 (plain PHP and HTML output); SQLI-001, CMD-001, PHP-INJ-001 (code), PHP-INJ-002 (include), PHP-INJ-003 (LDAP, XPath, MongoDB), PHP-INJ-004 (variable overwrite), PHP-INJ-005 (templates); PATH-001, PHP-UPL-001, DESER-001, SSRF-001, XML-001, REDIRECT-001, SORT-001, PHP-CMP-001, PHP-LOG-001, PHP-RES-002, PHP-CONSUME-001; SECRET-001..006 over PHP and `.env` files |
| `crypto / php` | PHP-001..015, see `languages/crypto/README.md` |

Not checked: the routes, login and permission checks of other
frameworks (those of Laravel, Symfony and WordPress: see below), roles and ownership, mass assignment, Blade and Twig
templates, CSRF protection, sessions and error handling, configuration,
mail headers, links built from the `Host` header, Composer dependencies.
Run `--sca` for known-vulnerable packages in `composer.lock`.

## When a part fails

An error in the scanner's own code costs only the file, function or page where
it happened. A `SCAN-FAIL-001` result names the step and what was lost, and the
scan ends with exit code 3. A file that could not be taken in counts as unread,
what a function was not followed through counts as unknown, and a page that
could not be judged is unknown. After more than three pages that fail, the rest
is not judged.

## Laravel: routes

- **Listed:** the routes of the route files, of providers and of the bootstrap
  file, for Laravel 8 to 13. When some registrations cannot be listed, one
  REVIEW finding names their places; some of them may be calls that only look
  like a registration.
- **No route is called protected.** It is unknown when a login or check is seen
  on the way to the handler (the `auth` middleware, a check in the handler; it
  is named with its place), and when something on the way was not read or not
  understood: middleware of the project or of a package, a condition,
  constructor code, a call that asks who the visitor is, or a way to stop or
  turn away the request (`exit`, `throw`, `abort`, a redirect or 4xx answer
  under a condition, also after a failed validator). Only a plain 404 for a
  record of the path that was not found does not count, for a model without
  scopes of its own. It is unprotected otherwise.
- **An open route is for review, never certain:** high when it changes or
  deletes an existing record, also with GET. A GET that only counts, such as
  `increment('views')`, is medium.
- **"A login is named but not proven"** is low, so that other unknown routes
  come first. It is given only where the framework's own `auth` (or a subclass
  that changes no more than `redirectTo`) is on the route, with a guard of
  `config/auth.php` whose driver is the framework's (`session`, `token`,
  `sanctum`, `passport`), and nothing is seen that takes it off. A project
  with a login class of its own does not get it.
- **Missed:** a check under a name of its own that shows no stop in the handler
  or a helper reads as unprotected; model events and observers that refuse; a
  status or rule that is held in a variable or passed to a helper.

## Symfony: routes

- **Listed:** the routes of attributes, annotations, and YAML, XML and PHP route
  files, also those that a directory or glob import takes from outside
  `config/`. Routes that could not be listed (of bundles, of other route
  libraries, in files that cannot be read) are named in one REVIEW finding.
- **No route is called protected.** It is unknown, with the place named, when an
  `access_control` rule, `IsGranted` or `denyAccessUnlessGranted` asks for a
  login, and when something on the way may stop the request: in the handler,
  the constructor, what they call, or a listener. A call whose target is not
  known counts as such. Only a plain 404 in the handler does not count, for a
  record that `find()` did not return for a part of the path, or for an entity
  parameter. It is unprotected when nothing of the kind was seen.
- **An open route that changes or deletes existing records is high and for
  review, never certain,** also with GET. So
  is a route that stays unknown only because of the redirect after its own
  submitted form, when no login or permission check is named and nothing in the
  form type looks at who is asking. The text names the redirect to look at.
- **Low** is given only where a login is asked for by something that can have an
  effect: a firewall with security on covers the path, or `IsGranted` is that
  of Symfony 6.2 or later, or Sensio's with its bundle and its security
  annotations not switched off.
- **A voter that always grants** is certain only when everything it calls was
  read and cannot throw; otherwise it is for review.
- **Missed:** a service of a package that itself refuses; callbacks given to a
  few rare PHP functions, such as `register_shutdown_function`; a check of the
  user's password in a form type extension, a validation file or a data class
  that only the controller names (the route then reads high, not quieter). An
  access rule with a regular expression is not taken as a proven login.

## WordPress plugins and themes: entry points

- **Listed:** `wp_ajax_*` and `wp_ajax_nopriv_*`, `admin_post_*`,
  `register_rest_route`, admin menu pages, shortcodes, block render callbacks,
  and the handlers of `init`, `admin_init`, `template_redirect`, `wp_loaded`,
  `parse_request`, `shutdown`, `plugins_loaded`, `setup_theme`,
  `after_setup_theme`, `wp`, `send_headers`, `parse_query` and `widgets_init`
  (a widget is made there), unless all of the
  handler was read and it surely does not read the request. This includes the
  plugin's own callbacks on the hooks that the called WordPress functions
  apply. Registrations through a loader class are listed as unknown. What could
  not be listed gives one REVIEW finding with its places.
- **Hooks that are not listed,** though WordPress runs them on every request, or
  on every one of their kind: `muplugins_loaded`, `mu_plugin_loaded`,
  `plugin_loaded`, `network_plugin_loaded` and `sanitize_comment_cookies`; in
  the admin area `load-*`, `admin_action_*` and what builds the page, such as
  `admin_menu` and `admin_notices`; on the login page `login_init` and
  `login_form_*`; for pages of the site the filters `do_parse_request`,
  `query_vars`, `request` and `wp_headers`, `pre_get_posts`, `wp_head` and
  `wp_footer`; for the REST API `rest_api_init`, of which only the routes that
  it registers are listed. Look at their handlers by hand. A check in a
  `widgets_init` handler is not looked for either.
- **No entry point is called protected.** It is unknown when a permission or
  login check is seen (named with its place), when something on the way is not
  understood, when WordPress's user variables are read, or when something
  outside the handler may check: another callback on the hook, an `init` or
  `admin_init` handler, a REST authentication filter or the route's argument
  callbacks. It is unprotected otherwise.
- **An open entry point that changes data is high and for review, never
  certain.** The same holds, with the state unknown, when no check is seen in
  its handler and only something outside it may check: the finding names that
  place. Where it changes nothing and its handler holds another finding, the
  two are linked.
- **WordPress's own functions are not known.** A request value that went through
  `$wpdb->prepare()`, `esc_html()`, `esc_attr()`, `sanitize_text_field()` and
  the like stays reported (SQLI-001, PHP-XSS-001), also as certain, although
  they may make it safe. Look for them first when you check such a finding. Of
  the `$wpdb` methods only `query()` is looked at: request data in the SQL of
  `get_var()`, `get_row()`, `get_col()` and `get_results()` gives no finding.
- **Not checked:** the slashes WordPress adds to request data, and nonces as
  protection against forged requests.

## Plain pages and their login

- **Pages.** Under a web root (`public`, `web`, `htdocs`, `public_html`, `www`)
  every PHP file (`.php`, `.phtml`, `.php3`-`.php8`) that does more than define
  things. Elsewhere the same, but for a file that another file includes: it
  counts only if it reads `$_GET`, `$_POST`, `$_REQUEST` or `$_FILES`. There, a
  file of classes or functions that only includes besides is no page, nor is one
  whose includes only define things. Files that start with `#!` and Blade views
  are not pages. Files that boot Laravel or Symfony are not judged as pages; the
  scan note counts them. A file that was not read is listed as unknown, with the
  reason, and so is a file that includes it when it is opened. When the pages
  cannot be judged at all, every PHP file is listed as unknown.
  In such an application, pages outside the web root that look like settings or
  that return a class (migrations) stay in the list, but share one AUTH-001 per
  application, which names them and asks to check the web root. One with another
  finding keeps its own.
- **Protected** means a login is required, not that it is the right one. Only
  these prove it, before anything is printed or done:
  `if (!isset($_SESSION['key']))` or `if (empty($_SESSION['key']))`, with
  nothing else in the condition, whose branch ends in `exit`, `die`, `throw`,
  `return`, or a call of a project function that always exits. Before it, only
  what is in one table may stand (`checks/php/harmless.py`): code that only
  computes and assigns, the listed functions of PHP (those that look up or set
  up something, such as `file_exists` or `new PDO`, only with values that are
  not the client's, where the session, anything an object is made from and what
  most functions of PHP give back count as possibly the client's), and project
  code of the same kind. An `exit`, `die` or
  thrown exception may say only constants and why the database failed (`->error`
  of a database object, `getMessage()` of a caught exception), a header may
  carry only constants and what the client sent, and a function given to
  `ob_start`, `set_error_handler`, `register_shutdown_function` or
  `spl_autoload_register` is read as if called. A variable in such a value
  counts only when every place that sets it is seen and holds such a value.
  A file that `auto_prepend_file` names must be read and only prepare. It stands
  in the page, in a file read by `require` with a constant path, or in one project
  function called as a statement of its own. In an included file or a function
  `return` does not count; `throw` does not count when the project calls
  `set_exception_handler`.
- **The key** must be written only after a passed `password_verify` in the same
  function or file (`if (password_verify(...))`, or after
  `if (!password_verify(...))` that leaves). A computed key, a write of the
  whole session, a reference, `extract`, `session_decode`, `parse_str` into it,
  `eval`, code in a string, a string that names one of these functions, a call
  of a function whose name is not known from constants and that is given an
  argument, giving the session to a call whose target cannot be named,
  `global $$name`, and `$$name` outside a function count as writes of every key.
  Assigning `null` does not, nor does assigning an empty array to the whole
  session. A project that sets its own session handler proves nothing.
- **The password** given to `password_verify` must surely be what the client
  sent, on every way and at every call of the function it is in: a field of
  `$_POST`, `$_GET`, `$_REQUEST`, `$_SERVER['PHP_AUTH_PW']` or `filter_input`
  of them, at most passed through parameters, plain assignments, `trim`,
  `(string)` and `?? ''`. So a ternary with `isset`, a copy of the whole request
  in another variable, a JSON request body, a program that fills the field
  itself (trimming it is allowed; see the known faults), a function that is named in a string and a
  call by a computed method name give unknown.
- **The hash** must not be one that may come from the client: from the request,
  the session, `php://input`, a constant or property that holds such a value, an
  object made from one, or most functions of PHP given one, database functions
  apart; what is not caught is under the known faults. Arguments by name are not accepted.
- **Unknown**, not protected: any other test (`$_SESSION['role'] != 'admin'`
  joined with `||`, `!isset($_SESSION['user']['id'])`, `is_logged_in()`), a
  login that compares `md5()` or calls a helper to write the session, a check
  included with `include`, a denial branch that does more than redirect, print
  and call harmless PHP functions (so an included login form, too), and every
  include, call or
  class that is not one piece of the project's code. The reason says which login
  check was seen on the way, or that a test of the session was seen that is not
  known as a login; neither proves anything.
- **Unprotected** only when nothing on the way could be a check: the session, a
  cookie, a header, `session_id()` or a password or key taken from the request
  is at most printed or written, never tested, kept or handed on; no call that
  may log someone in by other means (`ldap_bind`, `imap_open`, `ftp_login`,
  `getenv('REMOTE_USER')` and the like); no condition asks for an element of an
  array by a name the client chose (unless the name is a word such as `page`);
  no condition compares what the client sent with anything but a word that picks
  what to do;
  no record is looked up by a column such as `token` or `api_key`; no exit on a
  condition (but for one that says why the database failed), no call on a
  condition of a function that always exits, nothing unread, no login or
  `auto_prepend_file` in `.htaccess`, `.user.ini` or `php.ini`. A password that
  is a plain word compared with `$_GET['action']` and the like, or a secret
  looked up in a column and request key that do not name it, is missed.
- **What was seen on an unknown page.** AUTH-001 and
  `meta["auth"]["why_unknown"]` name the login check the page runs into, with
  its file and line, or say that none was found. It is a hint for the check by
  hand, never a proof, and the page stays unknown. A check counts when the page
  reaches it through includes and calls that are one file or function of the
  project, and when it can end the request: a test of a `$_SESSION` key, or
  else a function that is named like a login check (`require_login`). A check
  that is never called or that goes on is not named. Not seen: a page that only
  wraps its content in `if (isset($_SESSION['uid'])) { ... }`, an API key, and
  a check in a method of an object whose class is not known.
- **Findings.** AUTH-001 (always REVIEW) for a page that is unknown, or
  unprotected and changes data, touches files, loads a record the client names
  or has another finding, in the page or in what it runs. Other open pages are
  listed and counted in the scan note. PHP-AUTHZ-004 for a login check that
  sends `Location` and goes on: certain when the key it asks for is written
  after a `password_verify`, something is printed or done after it, nothing
  else in the file, what includes it or what it includes reads the session and
  no file runs before each page,
  otherwise REVIEW, and nothing when the branch sets that key itself.
- **Known faults.** A page reads protected although it may not be when: the
  check stands in a file with the short tag `<?` and the server has
  `short_open_tag` off; `auto_append_file` prints something after a denial that
  ends in `return`; the password is checked against a made-up hash for unknown
  users and the code writes the session for them too; or the hash comes from the
  client through a file, an output argument that is a property or an element
  (`preg_match($a, $_POST['h'], $this->m)`), a reference to a property, a
  function that puts its argument in a `global` variable, an arrow
  function that is kept in a variable, a name such as `${'_' . 'POST'}`, an
  object whose class name is built from pieces, or PHP 8.5's `clone` with new
  values. PHP-AUTHZ-004 at REVIEW may say that
  a page goes on although its check ends in `return`. When code is nested too
  deeply to follow, that page and those after it are unknown, and a scan note
  names any other check that had to stop.
- **Often unknown:** a class of the project that sets its own hash property,
  unless only its constructor does and every `new` of it is seen (so not in a
  project that calls `unserialize`, `newInstance` or `class_alias`); a hash in a
  variable that a closure takes by reference (`use (&$hash)`), whatever the
  closure does with it; a page that includes more than 50 files.
- **Missed:** a session key written by code in `vendor` or outside the project.
  A session key written by an unknown method that takes one element of the
  session by reference. A session key written by PHP in an included file with
  another extension (the scan note counts these includes). What `__toString`,
  `__get`, `__set`, `__isset`, `__unset`, property hooks, `ArrayAccess` and
  iterators run. What a `__destruct` does, and what
  the files an autoloader reads do when loaded. A login set up in the web
  server's configuration. Code that writes the session file directly.
  `session_id()` set from the client is accepted: a login is still required, but
  the session can be fixed. A method with a harmless name, such as `format`, on
  an object that is not known. A `password_verify` hash that comes from a
  function that was not read or a method of an object that is not known is
  accepted. The value
  an `ob_start` callback returns. A branch that turns away someone who is not
  logged in and prints a secret. Changes of data are recognised from the SQL text, file
  functions and method names such as `save` and `delete`.

## Files

- PHP: `.php`, `.phtml`, `.php3`-`.php8` in any case, `.inc`, `.module`, `.install`,
  `.theme`, `.profile` and `.engine` files with a PHP open tag, and files without an extension whose first line runs `php`.
- `.env` and `.env.*`, except `.example`, `.sample`, `.template` and `.dist`.
- Not read: `vendor`, `node_modules` and the other folders every scanner skips.
- PHP in a file with any other extension (for example `.html`) is not noticed.
- PHP and `.env` below a folder named `bin`, `build`, `dist` or `target` is not checked;
  a scan note lists it.
- Each file is first parsed in a process of its own, for at most 5 seconds of
  processor time (8 for a file over 32 KB). The process is also stopped when it
  is seen to hold more than 1 GB of memory. On macOS neither can be read: the
  limit is twice that time on the clock, and there is none for memory. A file
  that needs more is not read. When that process cannot be started, or not
  again after it was stopped, no PHP file from there on is parsed. The scan note
  gives the reasons, how many places were not read and the first 20 of them.
- Values are followed through the app's own files first and through bundled
  libraries, tests and examples last. Such a file is known by its folder: one
  named `lib`, `libs`, `library`, `third_party`, `test`, `example` and the like,
  or one below the root with a licence file (`LICENSE`, `COPYING.txt`) or the
  `composer.json` of a package. Library code that an own page calls is followed
  with that page.
- This is a guess, and in doubt a file is the app's own (folders named `vendor`
  are not read at all):
  - A licence or a `composer.json` does not count when the folder has an entry
    file (`index.php`, `public/index.php`, `artisan`, `bin/console`,
    `routes/web.php` and the like) or a page that reads the request.
  - A file in `lib` with the namespace of the app's other files is own.
  - A file that reads the request (`$_GET`, `$_POST`, `php://input` and the
    like, not `$_SERVER`) is own in every folder except those named
    `third_party`, `test`, `example` and the like.
- Following stops after a fixed amount of work (12 million steps, about six
  minutes), so two scans of the same code give the same findings on a
  fast and on a slow computer. After 3.5 million steps no more library
  functions are begun, so a large library is followed only in part, and what
  only such a function puts in a property is unknown, and what it may have
  changed since it was last walked is for review. A scan note names the
  files, and says which of them may be the app's own code because only a
  licence, a `composer.json` or a folder named `lib` says otherwise. When some
  of the app's own files were not all followed, the report says "Degraded
  scan" at the top, with how many and which.
- There are time limits too, only as a safety stop: 4 minutes for reading the
  files, 2 for the login of the pages, 20 for following values and one for a
  single function. When one of them ends a part, the report says "Degraded
  scan" and that results may differ between runs.
- A file over 2 MB (read up to there) and a file that cannot be opened are
  named in a scan note. Lines over 2,000 characters are matched in overlapping
  pieces, so a single match longer than 300 characters can be missed there.
- `.env` lines are never quoted in the HTML report.

## Credentials in PHP

`$password = 'x'`, `'password' => 'x'`, `define('DB_PASSWORD', 'x')` and
`$config['password'] = 'x'` are read. In the last form a value with a space in
it is taken for a message (`$errors['password'] = '...'`) and not reported.
These array forms are not reported, because ordinary code is full of them:

- casts: `'password' => 'hashed'`, `'token' => 'encrypted'`
- Laravel validation rules: `'password' => 'required|string|min:8'`
- in a folder named `lang`, `language`, `translations`, `locale` or `i18n`
  (or a plural): values with a space in them, a label equal to its key, one
  capitalised word (`Passwort`), and words with accents or in another script. A
  value with a digit, a lower-case word and a default password stay

Two more are not reported anywhere: a whole SQL statement
(`$addTokens = 'INSERT INTO ...'`), and the code between two texts of an address
(`'?token=' . $t . '&id='`).

`'password' => 'password'` is a field name as often as a default password, so
it is `REVIEW`, medium. So is a name that says it is a column
(`column_name_password = 'password'`). A password that is exactly one of the words above (for
example `'password' => 'required'`) is missed.

The framework names in the finding come from `composer.json` and WordPress file
names. They change no result.
