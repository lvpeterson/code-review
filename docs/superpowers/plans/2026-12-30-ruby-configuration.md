# Ruby configuration and code rules (plan 3 of 4)

Spec: `docs/superpowers/specs/2026-11-17-ruby-design.md` (Configuration, Rule catalog). Three pieces, each mergeable alone:

- **3a (this branch): settings.** A `config` analyzer and the rules that read settings.
- **3b: code rules without request flow.** XXE-001, CRY-001..003, AUTH-002/004/005, ERR-001..004, INT-001..003, LOG-002/004, MASS-001/002, RES-001/004.
- **3c: rules over the route list.** AUTH-003, RES-003, DES-001, INV-001/002.

## What "certain" means (all rules)
A finding without `confidence="REVIEW"` needs every one of these; anything less is REVIEW, and never silence:
1. the value is a literal, or a constant assigned exactly once to a literal;
2. the line runs on every start in production: no `if`, `unless`, `case`, `rescue`, `&&`, `||`, loop or uncalled method around it;
3. no later line that applies to production sets it again;
4. the claim is a weakness by itself, not only "a hint is missing".
A value from `ENV`, credentials or a method is unknown: REVIEW when one of its possible values (such as the default of `ENV.fetch`) is dangerous,
otherwise nothing. An absent setting uses the version default; with an unknown version it is REVIEW.

## 3a: settings
`engine/config.py`:
- `Setting(path: str, value: Expr, file: str, line: int, scope: str, certain: bool)`; `path` such as `config.force_ssl`; `scope` is `all`, `production` or
  `staging`.
- `rails_settings(project) -> Settings` applies files in Rails' order: `config/application.rb`, `config/environments/production.rb`,
  `config/initializers/*.rb` by name, then `after_initialize` blocks. It understands `config.x = v`, `config.x.y = v`,
  `Rails.application.config.x = v`, `Rails.application.configure do`, `config.x << v`, `.delete(k)`, `.clear`, `merge!`, and `if Rails.env.production?` /
  `Rails.env.development?` around them. `ActionController::Base.x = v` counts as `config.action_controller.x`.
- `Settings.get(path) -> list[Setting]` gives the values that can hold in production, the last certain one first. In-repo engines' and
  gems' own settings files do not count for the application.
- `default(path, versions) -> value | None (unknown)`: the version table. A default follows `load_defaults` only where Rails really does so.
- `sinatra_settings(project)`: `set`, `enable`, `disable` and `configure :env do` for each app class.
- YAML files are read with a small line reader, never a YAML loader that builds objects.

`engine/rules_config.py`, and the `config` framework result (`config_analyzer.py`): it runs whenever Ruby is detected, has no routes, and each
finding is reported once however many Ruby frameworks run.

| Rule | Certain | REVIEW |
|---|---|---|
| CFG-001 | `consider_all_requests_local = true` in production; Sinatra `show_exceptions` on in production | value from `ENV` with a true default |
| CFG-002 | `config.hosts.clear` / `= nil` after hosts were set; Sinatra protection off | `hosts` never set (Rails sets none in production) is NOT reported |
| CFG-003 | `X-Frame-Options` removed or headers emptied without a CSP `frame-ancestors`; CSP with `unsafe-inline` for scripts and no nonce | no CSP at all |
| CFG-004 | rack-cors reflecting every origin with `credentials: true` | `origins '*'` on a non-public path |
| CFG-005 | `permit_all_parameters = true` | -- |
| CRY-004 | `force_ssl = false` written in production and no `ssl_options` | absent where the default is off; `assume_ssl` or a proxy may do it |
| LOG-001 | password missing from a written filter list | no filter file |
| LOG-005 | -- | `log_level = :debug` in production |
| SESS-001 | `httponly: false`; `same_site: :none` with `secure: false` | `secure` absent while `force_ssl` is not certain |
| AUTH-001 | Devise `password_length` minimum below 8; `stretches` below 10 in production | `paranoid`, `lock_strategy`, `reset_password_within` |
| SEC-001 | a literal key of real shape in a file used in production, or a committed `master.key` | other literals; never placeholders, test or development sections, `ENV` lookups, labels or translations |
| XSS-004 | `escape_html_entities_in_json = false` | -- |
| DESER-001 | `cookies_serializer` `:marshal` | `:hybrid`; `use_yaml_unsafe_load = true` |

A secret's value never appears in a finding. Where the shared secret check already reports the same line, only one of the two is kept.

Steps, tests first: settings reader and its order; defaults per version (4.2 to 8.0, unknown); one test group per rule with the dangerous form and
at least two harmless look-alikes; the analyzer, OWASP mapping and both README tables.
