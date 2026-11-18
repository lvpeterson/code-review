# Ruby: rails, sinatra, grape

All three analyzers run on one shared, cached engine (`languages/ruby/engine/`)
built on `tree-sitter-ruby` (imported only in `engine/frontend.py`): files are
lowered to an IR, a project model resolves constants, ancestors and methods,
and the analyzers (`rails_analyzer.py`, `sinatra_analyzer.py`,
`grape_analyzer.py`, shared plumbing in `_base.py`) turn that into routes,
effective auth and findings.

## Detection

`detector.py`: `rails` when the Gemfile or Gemfile.lock names the gem `rails`
or `railties`, or `config/routes.rb` / `config/application.rb` exists;
`sinatra` when either names `sinatra` or a `.rb` file contains
`Sinatra::Base` / `require 'sinatra'`; `grape` when either names `grape` or a
`.rb` file contains `< Grape::API`. More than one can match.

## What each analyzer reports

- **Routes**: Rails routes are evaluated from the routing DSL and resolved to
  the controller action (or the implicit-render template); Sinatra routes
  (classic, modular, `config.ru` mounts) use their block as the handler;
  Grape routes carry prefix, version and namespace segments. A Grape API
  mounted in Rails appears only in the grape result, under the mount path.
  `source_file` / `source_start_line` / `source_end_line` point at the
  resolved code, `extra_param_names` at the literal `params[...]` keys.
- **Auth**: every route has `meta["auth"]` with a state of `protected`,
  `anonymous`, `unprotected` or `unknown`, its source, reasons and any
  authorization evidence. Anything that cannot be evaluated is `unknown` plus
  an analysis gap, never protected.
- **Findings**: RB-AUTHN / RB-AUTHZ / RB-CSRF rules (`engine/rules_auth.py`)
  and the shared IDOR-001 check. The old name-based AUTH-001 check is gone.
- **Analysis gaps**: each gap is reported by exactly one analyzer, chosen by
  the file it concerns.
- **Versions**: `rails`, `sinatra`, `grape` versions from Gemfile.lock or the
  Gemfile feed `framework_version`.

## Still not covered

No injection, SSRF or file-path rules, no configuration checks and no
dependency analysis yet; ownership checks behind IDOR-001 are not traced.
