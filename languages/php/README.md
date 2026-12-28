# PHP: credential and crypto checks only, so far

PHP support is being built in parts (design:
`docs/superpowers/specs/2026-12-27-php-design.md`). Today the scanner does
**not** analyse PHP code: every scan of a project with PHP carries one
`LANG-COV-001` finding (medium, `REVIEW`) that says so.

## What runs

| Section | Rules |
|---|---|
| `php / code` | `LANG-COV-001`; SECRET-001..006 over PHP and `.env` files |
| `crypto / php` | PHP-001..015, see `languages/crypto/README.md` |

Not checked: routes, login and permission checks, injection, file includes,
`unserialize`, templates and output escaping, uploads, outbound requests,
configuration, Composer dependencies. Run `--sca` for known-vulnerable packages
in `composer.lock`.

## Files

- PHP: `.php`, `.phtml`, `.php3`-`.php8` in any case, `.inc` files with a PHP
  open tag, and files without an extension whose first line runs `php`.
- `.env` and `.env.*`, except `.example`, `.sample`, `.template` and `.dist`.
- Not read: `vendor`, `node_modules` and the other folders every scanner skips.
- PHP below a folder named `bin`, `build`, `dist` or `target` is not checked;
  a scan note lists it.
- A file over 2 MB, a line over 10,000 characters and a file that cannot be
  opened are named in a scan note. The rest of a word after 200 characters is
  ignored without a note: no rule reads that far.

## Credentials in PHP arrays

These forms are not reported, because ordinary code is full of them:

- casts: `'password' => 'hashed'`, `'token' => 'encrypted'`
- Laravel validation rules: `'password' => 'required|string|min:8'`
- in a folder named `lang`, `language`, `translations`, `locale` or `i18n`
  (or a plural): values with a space in them, and a label equal to its key

`'password' => 'password'` is a field name as often as a default password, so
it is `REVIEW`, medium. A password that is exactly one of the words above (for
example `'password' => 'required'`) is missed.

The framework names in the finding come from `composer.json` and WordPress file
names. They change no result.
