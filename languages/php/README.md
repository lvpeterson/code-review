# PHP: credentials, crypto and injection, so far

PHP support is being built in parts (design:
`docs/superpowers/specs/2026-12-27-php-design.md`). Today the scanner follows
values within and across functions and files, to four kinds of dangerous call:
every scan of a project with PHP carries one `LANG-COV-001` finding (medium,
`REVIEW`) that says what was not checked.

## How values are followed

- **Calls.** A function, static method, method of an object whose class is
  known, constructor, written-out callable, closure called where it was written,
  or literal `include` is followed: into it with the arguments, and back with the
  return value, by-reference parameters, `global` variables and the variables an
  include shares. A finding is reported once, at the dangerous call; its text
  names the first request value and how many others reach it, and the
  functions passed.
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
- A check that is not on the design's list of safe forms (a comparison, `switch`,
  `preg_match`, a loose `in_array`) makes a finding `REVIEW`, not silent.

## What runs

| Section | Rules |
|---|---|
| `php / code` | `LANG-COV-001`; SQLI-001, CMD-001, PHP-INJ-001 (code), PHP-INJ-002 (include); SECRET-001..006 over PHP and `.env` files |
| `crypto / php` | PHP-001..015, see `languages/crypto/README.md` |

Not checked: routes, login and permission checks, other injection, `unserialize`, file paths, templates and
output escaping, uploads, outbound requests, redirects, configuration, Composer
dependencies. Run `--sca` for known-vulnerable packages
in `composer.lock`.

## Files

- PHP: `.php`, `.phtml`, `.php3`-`.php8` in any case, `.inc`, `.module`, `.install`,
  `.theme`, `.profile` and `.engine` files with a PHP open tag, and files without an extension whose first line runs `php`.
- `.env` and `.env.*`, except `.example`, `.sample`, `.template` and `.dist`.
- Not read: `vendor`, `node_modules` and the other folders every scanner skips.
- PHP in a file with any other extension (for example `.html`) is not noticed.
- PHP and `.env` below a folder named `bin`, `build`, `dist` or `target` is not checked;
  a scan note lists it.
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
  (or a plural): values with a space in them, and a label equal to its key

`'password' => 'password'` is a field name as often as a default password, so
it is `REVIEW`, medium. A password that is exactly one of the words above (for
example `'password' => 'required'`) is missed.

The framework names in the finding come from `composer.json` and WordPress file
names. They change no result.
