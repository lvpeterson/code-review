# PHP: credentials, crypto and injection inside one function, so far

PHP support is being built in parts (design:
`docs/superpowers/specs/2026-12-27-php-design.md`). Today the scanner follows
values **inside one function only**, to four kinds of dangerous call: every scan
of a project with PHP carries one `LANG-COV-001` finding (medium, `REVIEW`)
that says what was not checked.

## What "inside one function" means

- Nothing is followed into a called function or method, or into another file.
  A dangerous call that gets a parameter is `REVIEW` at most; the result of a
  call that was given client input is taken to still hold it. Input that the
  called function reads from the request itself, or writes to a property or a
  variable of the caller, is not seen. The one thing read in a called function
  of the project is whether it can return at all, for the branch of a check.
- SQL and commands are looked for in the built-in database and process
  functions, PDO, mysqli, the Laravel `DB` and `Process` facades, the `*Raw`
  builder methods, and string conditions. A callable that is written out
  (`[$db, 'query']`, `'DB::select'`) counts as the call. Other wrappers and
  query-builder methods, and `Process::pool` and `Process::pipe`, are missed.
- Single elements of an array are told apart by written-out keys, one level
  deep. After a write with a computed key, a by-reference use, a sort or a
  merge of two paths, only what holds for the whole array may be left.
- A check that is not on the design's list of safe forms (a comparison, `switch`,
  `preg_match`, a loose `in_array`) makes a finding `REVIEW`, not silent.

## What runs

| Section | Rules |
|---|---|
| `php / code` | `LANG-COV-001`; SQLI-001, CMD-001, PHP-INJ-001 (code), PHP-INJ-002 (include); SECRET-001..006 over PHP and `.env` files |
| `crypto / php` | PHP-001..015, see `languages/crypto/README.md` |

Not checked: routes, login and permission checks, values passed between
functions or files, other injection, `unserialize`, file paths, templates and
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
