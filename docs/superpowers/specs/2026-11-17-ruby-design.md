# Ruby (Rails, Sinatra, Grape): full OWASP coverage on a Ruby engine

## Intent

The Ruby analyzers are among the thinnest in the scanner. Rails reads
`config/routes.rb` (named routes, `resources`, `namespace`/`scope`) but never
opens a controller, so there is no per-action auth, no parameter extraction and
no code in the report; the one global `before_action` note can over-claim
coverage on routes that opted out with `skip_before_action`. Sinatra matches
auth helper names as substrings of the route block. Together they emit two
rules (IDOR-001, AUTH-001), cover only A01 of Web 2025 and no API 2023
category at all (ruby is not in `API_CAPABLE`).

The goal is a report on a Rails, Sinatra or Grape codebase that is as complete
and as trustworthy as the dotnet_legacy report: routes resolved to the code
that handles them, effective auth per route, request input followed to sinks
with a source-to-sink path, configuration and dependency rules, and every
finding tagged with OWASP Web 2025, Web 2021 and API 2023 like the rest of the
scanner.

Ruby is the second of the per-language gap-filling projects (order agreed:
ASP.NET Core, Ruby, Go + JavaScript, Java + Python, SQL). Unlike ASP.NET Core
there is no existing engine to extend: this project builds one.

## Goals

- Rails routes (`config/routes.rb` and files it draws) are resolved to
  `controller#action` and then to the action's source (file, line range)
  before any per-route check runs.
- Effective auth per route for Rails (callback chains through inheritance and
  concerns, `only:`/`except:`/`if:`, `skip_before_action`, Devise route
  blocks), Sinatra (filters, helpers, Rack middleware) and Grape (`before`
  blocks, helpers).
- A taint engine over tree-sitter that follows request input through
  assignments, instance variables set in callbacks, private helpers, project
  methods in other files, and ERB views, to sinks, and reports the path.
- Every OWASP Web 2025 category (A01-A10), Web 2021 category and API 2023
  category (API1-API10) is reachable by at least one Ruby rule, enforced by a
  test (like `tests/test_owasp_coverage.py` for DNL) and by the README
  coverage table (ruby row: "none" in both gaps columns).
- Rails 4.2 through 8 modelled correctly, including version-dependent
  defaults.
- Analysis that loses the thread says so: a scoped REVIEW finding where it
  changes a verdict, and a per-scan analysis-gaps list for the rest.
- No new toolchain: pure Python plus the already pinned `tree-sitter-ruby`.
  Runs on Linux and Windows.

## Non-goals

- Hanami, Roda and other Rack frameworks as full analyzers. A Rack app
  mounted from Rails routes or `config.ru` is listed as a route with its
  mount path and auth, nothing more.
- Full `config.ru` / Rack middleware modelling beyond what Sinatra auth needs
  (see Auth, Sinatra).
- Haml and Slim as parsed templates. They get pattern-level REVIEW rules and a
  gap entry (see Views).
- Live vulnerability lookups or a bundled copy of the full rubysec advisory
  database. Full CVE matching stays with `--sca` (osv-scanner), and the README
  says so.
- Rails 3.x and older modelled precisely. They are scanned, get an
  end-of-life finding, and version-dependent defaults become REVIEW.
- Type inference beyond what the engine needs for receivers (see Engine).
- ActionCable, ActionMailbox and GraphQL (graphql-ruby) resolver internals.
  Their entry points are listed (see Entry points); taint into them is not
  followed in this project.

## Anti-goals (a failure even if it "works")

- **A false "safe".** A route reported as authenticated when it is not, a
  callback assumed to deny when it might not, or a sink silently skipped
  because a call or constant did not resolve, is the worst outcome. Unknown is
  REVIEW, never clean. Noise is secondary.
- Two route or auth models for the same code that can disagree in one report
  (the old Rails/Sinatra auth checks are retired, not kept alongside).
- Touching `checks/dnl/` or `languages/dotnet*` while the ASP.NET Core branches
  are in flight.
- Anything in the repo naming a client, engagement, target app, local path or
  person. All fixtures are synthetic.

## Constraints

- Public repo: generic fixtures, tests, docs and commit messages only.
- Real targets are read-only; scan outputs stay outside the repo.
- Parser: `tree-sitter-ruby==0.23.1` (already pinned). No Ruby interpreter is
  required or invoked.
- Rule ids must be quoted literals (the OWASP inventory reads source).
- Every new rule is mapped in `core/owasp_web.py` (`_add`), or
  `tests/test_owasp_all_rules.py` fails.
- The existing suite stays green; the venv is used.
- Shared files this project must touch (`core/owasp_web.py`,
  `tests/owasp_inventory.py`, `core/models.py`, `core/report.py`,
  `core/html_report.py`, `README.md`, `pyproject.toml`) are also touched by
  the ASP.NET Core branches. Changes there stay small and additive, and the
  implementation branches rebase onto `main` before merging (see Decisions).

## Approaches

1. **A Ruby-specific engine (chosen).** A project model, a small IR lowered
   from tree-sitter, an intra-method evaluator with per-method summaries,
   route and auth resolvers for Rails, Sinatra and Grape, and rule modules.
   It borrows DNL's design (taint values as origins plus a cleansed set,
   summaries, REVIEW on unknown) but none of its code, because Ruby differs
   where it matters: no static types, implicit returns, blocks, `send`,
   `params` as a method, callbacks, and instance variables shared between
   callbacks, actions and views.
2. A language-neutral IR and solver now, with Ruby as the first frontend.
   Better reuse for Go/JS/Java/Python later, but the general shape would be
   guessed from one dynamic language, and the scope roughly doubles.
3. Lower Ruby into the DNL IR and reuse `checks/dnl/taint_solver.py`. Least
   new solver code, but the DNL IR assumes resolved static types and the work
   would have to edit `checks/dnl/`, which the ASP.NET Core branches own.

The user picked option 1. Generalising shared pieces out of the Ruby and DNL
engines is left to the Go/JavaScript project, once there are two real
examples to generalise from.

## Design

### Packaging and naming

- **The engine lives in `languages/ruby/engine/` (author's call).** The
  approach was discussed as "`checks/rb/`"; the location changes because the
  engine has one consumer and because the OWASP inventory attributes any id
  literal under `languages/ruby/` to the ruby family with no inventory change,
  whereas a `checks/rb/` subpackage would need a DNL-style import walker in
  `tests/owasp_inventory.py` (a file the ASP.NET Core branches are also
  changing). If Go or JavaScript later share pieces, they move to `checks/`
  then.
- `pyproject.toml` gains the `languages.ruby.engine` package and package data
  for the bundled advisory table (`languages/ruby/engine/data/*.json`).
- `languages/ruby/` keeps the `ruby` language name. Analyzers, all on one
  shared `RubyProject` model built once per scan and cached (same pattern as
  `languages/dotnet_legacy/analyzers.py`):
  - `rails` -- routes, auth, taint and per-route rules for Rails
  - `sinatra` -- the same for Sinatra (classic and modular)
  - `grape` -- the same for Grape (standalone or mounted in Rails)
  - `config` -- project-wide configuration rules (environments, initializers,
    Sinatra settings, Rack)
  - `deps` -- Gemfile / Gemfile.lock rules
  Findings with no route (configuration, dependencies) belong to `config` and
  `deps`, so they are reported once even when Rails and Grape both match.
- The detector adds `grape` (Gemfile mentions `grape`, or a class inheriting
  `Grape::API`), always reports `config` and `deps` when Ruby is detected, and
  stops treating any Gemfile line containing "rails" as Rails (it matches
  `rails` / `railties` gem names in Gemfile or Gemfile.lock, or
  `config/application.rb`).
- **Rule ids:** `RB-<FAMILY>-NNN`, for example `RB-INJ-001`. The shared
  `checks/auth.check_missing_auth_indicator` and
  `checks/idor.check_id_param_routes` calls are removed from the Ruby
  analyzers and superseded by `RB-AUTHN-*` and `RB-IDOR-001`, so one auth
  model produces every auth verdict. IDOR-001 and AUTH-001 remain for the
  other languages.

### Project model (`engine/project.py`)

- Walks every `.rb` file (skipping `vendor/`, `node_modules/`, `tmp/`,
  `log/`, `coverage/`, `spec/`, `test/` -- tests are not production entry
  points) and every template under `app/views/`.
- Parses each file once with tree-sitter and lowers it to IR (below).
- **Constant table.** Every `module`/`class` definition with its lexical
  nesting (`module Admin; class OrdersController` and
  `class Admin::OrdersController` give the same name), superclass, and
  `include` / `extend` / `prepend` lists. Reopened classes merge.
  `ActiveSupport::Concern` modules record their `included do ... end` and
  `class_methods do ... end` bodies, which are applied to the including class.
- **Zeitwerk / classic autoload mapping.** `admin/orders#show` resolves to
  `Admin::OrdersController` by naming convention; the file is found from the
  constant table first and from `app/controllers/admin/orders_controller.rb`
  second. Engines in the repo (`engines/*/`, `components/*/`, gems with
  `lib/**/engine.rb`) are walked the same way with their own isolated
  namespace.
- **Method lookup.** Instance and singleton methods per class, visibility
  (`private`, `protected`, `private def`, `private :name`), and a method
  resolution order (prepends, the class, includes in reverse order,
  superclass chain). Framework base classes (`ActionController::Base`,
  `ActionController::API`, `Sinatra::Base`, `Grape::API`) are leaves with
  known behaviour from tables.
- **Versions.** Rails version from `Gemfile.lock` (`rails` or `railties`),
  else from the Gemfile requirement, else unknown. `config.load_defaults` from
  `config/application.rb`. Ruby version from `.ruby-version`, the Gemfile
  `ruby` directive or the lockfile `RUBY VERSION` section. Sinatra and Grape
  versions from the lockfile. These fill `ScanResult.framework_version*`.
- **Schema.** `db/schema.rb` (or `db/structure.sql`, column names only) gives
  each model's columns, used by property-level rules (RB-MASS-002).

### IR (`engine/ir.py`, `engine/frontend.py`)

A small, Ruby-shaped IR, deliberately not the DNL IR:

- `MethodIR`: owner constant, name, singleton or instance, parameters
  (positional, optional, splat, keyword, block), body statements, file, line
  range.
- Statements: assignment (local, instance variable, class variable, global,
  constant, multiple assignment, op-assign `||=`), call, return, `if` /
  `unless` / `case` / `case ... in` / ternary / modifiers, loops, `begin` /
  `rescue` / `ensure` (rescue clauses keep their exception classes and body
  for the error rules), and `yield`.
- Expressions: literals, string interpolation (lowered to a concat of parts so
  taint flows through `"#{x}"`, heredocs and `%Q`), symbol interpolation,
  arrays and hashes (hash keys kept, for keyword-argument sinks like
  `render inline:`), calls with receiver, name, positional and keyword
  arguments, block-pass (`&:sym`) and attached block, `self`, constants,
  instance variable reads, safe navigation (`&.`), ranges, regex literals,
  backtick and `%x` command literals (lowered to a command-sink call).
- Implicit return: the last expression of a method or block is its return
  value.
- Blocks are lowered as nested callables with their own parameters;
  `each` / `map` / `select` / `tap` / `then` and similar flow the receiver's
  element taint into the block parameter (table-driven).
- tree-sitter `ERROR` nodes: the enclosing method is marked partially parsed;
  any rule result inside it is REVIEW, and a gap entry is recorded.

### Engine (`engine/taint.py`, `engine/solver.py`, `engine/tables.py`)

- A taint value is a set of origins (kind: `source`, `param`, `ivar`,
  `external`; detail; file; line) plus `cleansed`, the sink kinds the value is
  already safe for (`*` = all). Merge unions origins and intersects
  `cleansed`.
- **Evaluation** is per method, in statement order, conservative: both
  branches run from a copy and merge; loops run twice; `rescue` bodies run
  from the state at the `begin`.
- **Unknown calls propagate.** A call that resolves to nothing (gem method,
  dynamic receiver) returns the union of its receiver and argument taint.
  This is the opposite of DNL's default and is required to avoid false safes.
  Table entries can override it (`to_i` cleanses everything, `.count`
  returns clean, `where(hash)` is safe).
- **Receivers without types.** Sinks match on method name plus a receiver
  hint, not a resolved type. For example, `where` / `order` / `pluck` with a
  tainted string argument is a SQL sink whatever the receiver, because
  wrongly treating a non-ActiveRecord `where` as a sink is noise, while
  missing an ActiveRecord one is a false safe. Receiver hints (a model
  constant, an association chain from one, `ActiveRecord::Base.connection`)
  raise confidence from REVIEW to a firm finding.
- **Project calls** resolve through the constant table: implicit-self and
  `self.` calls by method lookup on the current class, `Const.meth` and
  `Const.new.meth` directly, and `obj.meth` with an unknown receiver to the
  single project method of that name when exactly one exists (more than one:
  union of their summaries; none: unknown-call propagation).
- **Summaries.** Per method: which parameters reach which sinks (with the
  path), what flows to the return value, and what flows into instance
  variables. Computed bottom-up over the call graph and iterated to a fixed
  point with a cap. Hitting the cap is a gap, and the affected summary falls
  back to "all parameters flow to the return value and to every sink they
  were seen near", so the result is REVIEW, not clean.
- **Dynamic dispatch.** `send` / `public_send` / `__send__` /
  `method(x).call` with a literal name resolve like a normal call. With a
  tainted name they are a code-injection sink (RB-INJ-003); with an untainted
  non-literal name they are a gap, and any auth verdict that depends on them
  is unknown. `define_method`, `method_missing` and `respond_to_missing?` in a
  controller or helper mark that class as dynamically extended (gap; auth on
  its routes cannot be "none", only "unknown" or better).
- **Instance variables carry state across a request.** For each route, the
  evaluator runs the applicable `before_action` / `around_action` callbacks
  first (in resolved order), then the action, sharing one instance-variable
  environment. The resulting instance-variable taint is passed to the
  rendered view. `@order = Order.find(params[:id])` in a callback is
  therefore visible to the action and to the template.
- **Sources** (table): Rails `params` and everything reached from it
  (`[]`, `fetch`, `dig`, `require`, `permit`, `to_unsafe_h`, `to_h`, `slice`,
  `values_at`), `request.*` (`headers`, `env`, `body`, `raw_post`,
  `query_string`, `params`, `path`, `fullpath`, `url`, `referer`,
  `user_agent`, `host`, `format`), `cookies` (plain, signed and encrypted are
  all sources: their value is client-chosen even when tamper-proof), uploaded
  file attributes (`original_filename`, `content_type`, `read`), Sinatra
  `params` / `request` / `env`, Grape `params` / `declared(params)` /
  `headers` / `env` / `route_param` values. Outbound HTTP response bodies are
  `external` origins (used only by RB-CONSUME-001).
- **Cleansers** (table, per sink kind): numeric conversion (`to_i`,
  `to_f`, `Integer()`, `Float()`), `sanitize_sql*`, `connection.quote`,
  placeholder and hash conditions, `Shellwords.escape` /
  `shellescape`, array-form `system`, `File.basename` (path only),
  `ERB::Util.html_escape` / `h` / `sanitize` / `strip_tags` (HTML only),
  `Regexp.escape`, `URI.parse(x).host` compared against a literal allowlist
  (SSRF and redirect only), `ActiveRecord` `find` / `find_by(hash)` (SQL only,
  not IDOR).

### Rails routes (`engine/rails_routes.py`)

Walks `Rails.application.routes.draw` (and `Engine.routes.draw` for in-repo
engines) with a scope stack holding path prefix, module, controller, name
prefix, defaults, constraints and an auth context. Supported:

- Verbs `get` / `post` / `put` / `patch` / `delete` / `match ... via:` /
  `root`, with targets as `to: 'c#a'`, `'path' => 'c#a'`,
  `controller:` / `action:` keys, `to: redirect(...)` (listed, no handler),
  and a bare `get :action` inside a `controller` / `resources` block.
- `resources` and `resource` (singular, no `:id`, no index) with `only:`,
  `except:`, `path:`, `controller:`, `module:`, `param:`, `shallow:`, and both
  `PATCH` and `PUT` for update. Nested resources build `:parent_id`
  segments; shallow nesting moves member routes to the top level.
- `member` and `collection` blocks and `on: :member` / `on: :collection`.
- `namespace` (path plus module plus name prefix), `scope` (with `path:`,
  `module:`, `as:`, a positional path, and dynamic segments like
  `scope ':locale'`), `controller` blocks, `defaults`, `constraints` (hash
  constraints are recorded; lambda or class constraints become part of the
  auth context, see Auth).
- `concern :name do ... end` and `concerns: [...]` / `concerns :name`.
- `draw(:name)` (Rails 6.1+) loads `config/routes/name.rb` in the current
  scope.
- `devise_for` expands from a table of Devise's controllers and routes per
  module (`database_authenticatable`, `registerable`, `recoverable`,
  `confirmable`, `lockable`, `omniauthable`), honouring `skip:`, `only:`,
  `controllers:` and `path:`. `devise_scope`, `authenticate :user do`,
  `authenticated :user do` and `unauthenticated do` set the auth context of
  routes nested inside.
- `mount X => '/path'` / `mount X, at:`: an in-repo engine or Grape API is
  expanded under the mount path; a known gem app (Sidekiq::Web, Resque,
  RailsAdmin, Flipper, GraphiQL, letter_opener_web, PgHero, Blazer and
  similar, from a table) becomes one route with kind `mounted-app`; anything
  else becomes a `mounted-app` route with unknown auth.
- Anything the walker cannot evaluate (routes built in loops over runtime
  data, method calls defined elsewhere, string-built paths) is a gap. Routes
  it can still see are kept. A Rails app with a `routes.rb` that yields no
  routes at all gets a REVIEW finding (RB-AUTHN-002 at the routes file),
  never an empty clean result.

Each route becomes a `Route` with `handler_name` `admin/orders#show`, the
routes.rb line as `file` / `line`, and the resolved action as
`source_file` / `source_start_line` / `source_end_line`. An action with no
method but an existing template (implicit render) still resolves (to the
template). A missing controller or action is a gap, and that route's auth is
unknown. `meta` carries `controller`, `action`, `auth` (below),
`api_surface`, and `mount` for mounted apps. `extra_param_names` comes from
the `params[...]` keys the action and its callbacks read.

### Sinatra routes (`engine/sinatra_routes.py`)

- Classic (top-level) and modular apps (`class App < Sinatra::Base` or
  `Sinatra::Application`), verbs including `options` / `link` / `unlink`,
  string, regex and `mustermann` patterns, and `namespace` from
  sinatra-contrib (prefixes nest).
- `before` / `after` filters with optional path patterns and conditions,
  `helpers do ... end` and `helpers Module`, `register`, `set` / `enable` /
  `disable` settings, `use` middleware inside the class.
- `config.ru`: `map '/prefix' do run App end` prefixes, `run`, and `use`
  middleware (see Auth). An app class not reachable from `config.ru` keeps
  its paths unprefixed.

### Grape routes (`engine/grape_routes.py`)

- `class API < Grape::API` (and `Grape::API::Instance`), `prefix`, `version`
  (path versions add a segment; header and param versions are recorded in
  `meta`), `namespace` / `resource` / `resources` / `group` / `segment`,
  `route_param`, verbs and `route`, `mount Other` and `mount Other => '/x'`
  (recursive), and mounts from Rails routes.
- `params do requires / optional ... end` blocks are recorded per route
  (names and types). A typed param (`type: Integer`) cleanses that param for
  SQL, command and path sinks.
- Every Grape route is an API surface.

### Auth (`engine/auth.py`)

One resolver produces `Route.meta["auth"]` with the same shape the ASP.NET
Core branch uses: `{"state": "authenticated" | "anonymous" | "none" |
"unknown", "sources": [(file, line, description)], "authorization":
[...]}`. `auth_decorators` is filled from `sources` so the existing report
columns work, and `state == "unknown"` renders as `?` in the console (the
ASP.NET Core branch already adds that to `core/report.py`; this project
reuses it).

**Rails.** For each route:

1. Collect callbacks on the controller's ancestors (concerns' `included`
   blocks included): `before_action`, `prepend_before_action`,
   `append_before_action`, `around_action`, their legacy `*_filter` names,
   `skip_before_action` / `skip_around_action` (with `raise: false`), and
   `only:` / `except:` / `if:` / `unless:` options, in Rails' order.
2. Classify each callback that applies to the action:
   - **Known authenticators** (table): Devise `authenticate_<scope>!`,
     `http_basic_authenticate_with`, `authenticate_or_request_with_http_basic`
     / `_token` / `_digest`, `doorkeeper_authorize!`, Rails 8
     `require_authentication` from the authentication generator, Clearance
     `require_login`, Sorcery `require_login`, and similar.
   - **Project methods** are classified from their body: "denies" when every
     path where the user is absent reaches a deny (`redirect_to`, `head
     :unauthorized` / `:forbidden`, `render ... status: 401/403`, `raise`, a
     call to another denying method, Devise `throw :warden`); "never denies"
     when no path does; otherwise unknown.
   - Lambda / proc callbacks, callbacks whose method cannot be found (gem
     concern not in the repo) and callbacks with `if:` / `unless:` conditions
     are unknown, never authenticators.
3. `skip_before_action` of an authenticator for this action makes the route
   `anonymous` (an explicit opt-out, reported by RB-AUTHZ-001 when the action
   is state-changing or on a sensitive path).
4. Route-level auth context (Devise `authenticate` blocks, lambda constraints
   that check `warden` / `session` / `current_user`) counts as an
   authenticator; other lambda constraints are unknown.
5. Result: `authenticated` when at least one known or "denies" authenticator
   applies unconditionally; `anonymous` when the only authenticators are
   skipped; `none` when nothing auth-like applies and nothing unknown applies;
   `unknown` otherwise.

Authorization is recorded separately: Pundit `authorize` / `policy_scope` /
`after_action :verify_authorized`, CanCanCan `authorize!` /
`load_and_authorize_resource` / `check_authorization`, Action Policy
`authorize!`, and inline role checks (`current_user.admin?`, `role ==`)
that guard a deny.

**Sinatra.** `before` filters that apply to the route's path (pattern match,
conditions unknown) and helper calls in the route block are classified the
same way (deny = `halt 401/403`, `redirect`, `error 401/403`, `throw
:halt`). Middleware: known auth middleware (`Rack::Auth::Basic`,
`Rack::Auth::Digest::MD5`, Warden with a failure app, `Rack::JWT`, and
similar) used by the app class or in `config.ru` above the app makes every
route under it `authenticated`. A project-defined middleware class whose
`call` can return 401/403 makes routes under it `unknown`, not `none`
(author's call: this stops AUTH flooding on middleware-protected apps without
claiming coverage the engine cannot verify).

**Grape.** `before` blocks and helpers classified the same way (deny =
`error!(..., 401/403)`), plus known Grape auth helpers (`doorkeeper_authorize!`
from wine_bouncer / grape-doorkeeper, `http_basic`, `auth :http_digest`).
Grape mounted in Rails also inherits nothing from Rails controllers; only a
Rails route constraint around the mount counts.

### Views (`engine/views.py`)

- ERB templates (`.erb`, including `.html.erb`, `.json.erb`, `.js.erb`) are
  split into text and Ruby segments by a small tokenizer (`<% %>`,
  `<%= %>`, `<%== %>`, `<%- -%>`, `<%# %>`); Ruby segments are parsed with
  tree-sitter as one synthetic method so instance variables, locals and
  helper calls flow normally. `<%= %>` escapes (sinks only through `raw`,
  `html_safe`, `safe_join` misuse, `content_tag` with `escape: false`, or
  `link_to` / `href` with a tainted URL); `<%== %>` is raw.
- Template resolution: the convention (`app/views/<controller>/<action>.*`),
  explicit `render 'x'` / `render template:` / `render action:` /
  `render partial:` with `locals:`, and layouts. An unresolved render target
  is a gap.
- `render inline:`, `render html:`, `render plain:` (with `content_type`
  html), `render json:` with `raw` in JSONP callbacks, and `ERB.new(x).result`
  are handled in Ruby code, not templates.
- Haml / Slim (and Sinatra templates in those languages): pattern rules only
  (`!=`, `==`, `.html_safe`, `raw(`, `!=` attributes), reported as REVIEW
  with a gap entry "template language not modelled".

### Entry points

Non-HTTP entry points become `EntryPoint`s (no taint followed into them in
this project): ActiveJob `perform`, Sidekiq / Sidekiq::Job `perform`, Resque
`self.perform`, rake tasks, ActionCable channel actions, ActionMailbox
`process`, GraphQL schema root types, and `whenever` / `sidekiq-cron`
schedules where literal.

### API surface

`Route.meta["api_surface"]` is set to True when the route's controller
inherits (transitively) from `ActionController::API`, the route has
`defaults: { format: :json }` or `format: :json` constraints, the action's
only `respond_to` / `render` formats are json/xml, or the route is a Grape
route. It is set to False for routes known to render HTML templates. It is
left unset when unknown, so `api_surface_for` falls back to the framework
name. `grape` is added to `API_FRAMEWORKS` (project-wide Grape findings are
on an API surface). `ruby` is added to `API_CAPABLE` in
`tests/owasp_inventory.py`.

### Configuration (`engine/config.py`)

Reads `config/application.rb`, `config/environments/production.rb` (and
`staging.rb` when present), `config/initializers/*.rb`, `config/*.yml`
(`database.yml`, `secrets.yml`, `storage.yml`, `cable.yml`),
`config/credentials*.yml.enc` / `master.key` presence, and Sinatra `set` /
`configure :production do` blocks. A setting is read from the file that sets
it; when no file sets it, the Rails version's default applies (table keyed by
`load_defaults`, else by Rails version); when the version is unknown and the
default matters, the rule is REVIEW. Examples of version-dependent defaults
the table must hold: `default_protect_from_forgery` (5.2+),
`cookies_serializer` (`:json` for apps generated on 4.1+, but `:marshal` /
`:hybrid` when set), `force_ssl` (generated on in production from 7.1 with
`assume_ssl` from 8), `per_form_csrf_tokens` (5.0), `action_dispatch.default_headers`
contents per version, `escape_html_entities_in_json`, and
`ActiveRecord.yaml_column_permitted_classes` / `use_yaml_unsafe_load`.

### Dependencies (`engine/deps.py`)

Parses the Gemfile (sources, gems with requirements, `git:` / `github:` /
`path:` options, `ref:` / `tag:` / `branch:`, groups, `ruby`) and
`Gemfile.lock` (specs with versions, `GIT` / `PATH` sections, `PLATFORMS`,
`RUBY VERSION`, `BUNDLED WITH`). Rules are offline: a small bundled advisory
table (`engine/data/rb_advisories.json`) of high-impact gem advisories with
affected ranges, end-of-life tables for Ruby, Rails, Sinatra and Grape, and
source / pinning hygiene. Full CVE matching is `--sca`'s job; the Ruby README
says so.

## Rule catalog

Severities follow DNL conventions and are the builder's call. "always" marks
an API tag emitted regardless of API surface. Every rule's REVIEW variant
(same id, `confidence="REVIEW"`) is used when the path crosses a gap.

| Id | What | 2025 | 2021 | API 2023 |
|---|---|---|---|---|
| RB-AUTHN-001 | route with auth state `none` | A01 | A01 | API5 |
| RB-AUTHN-002 | route with auth state `unknown` (REVIEW), or routes file yielding no routes | A01 | A01 | API5 |
| RB-AUTHZ-001 | authenticator skipped (`skip_before_action`) on a state-changing or sensitive action | A01 | A01 | API5 |
| RB-AUTHZ-002 | admin/namespace or privileged action authenticated but with no authorization check | A01 | A01 | API5 |
| RB-AUTHZ-003 | Pundit/CanCanCan in use but `verify_authorized` / `check_authorization` missing or skipped | A01 | A01 | API5 |
| RB-AUTHZ-004 | mounted admin/ops app (Sidekiq::Web, RailsAdmin, ...) with no auth constraint | A01 | A01 | API5 |
| RB-IDOR-001 | record looked up by request id without scoping (`Model.find(params[:id])` not via `current_user.<assoc>`, `policy_scope`, `authorize`, or an ownership comparison) | A01 | A01 | API1 |
| RB-CSRF-001 | forgery protection off for a cookie-session controller (`skip_forgery_protection`, `protect_from_forgery` missing pre-5.2, `with: :null_session` with cookie auth, Sinatra sessions without `Rack::Protection::AuthenticityToken`), or a state-changing `get` route | A01 | A01 | -- |
| RB-PATH-001 | tainted path into `File.*`, `IO.*`, `send_file`, `render file:`, `Pathname`, `FileUtils`, Sinatra `send_file` | A01 | A01 | -- |
| RB-REDIR-001 | tainted `redirect_to` / `redirect` (and `allow_other_host: true`) | A01 | A01 | -- |
| RB-SSRF-001 | tainted URL/host into Net::HTTP, open-uri / `URI.open`, Faraday, HTTParty, RestClient, Excon, Typhoeus, HTTP.rb | A01 | A10 | API7 always |
| RB-CFG-001 | detailed errors in production (`consider_all_requests_local = true`, Sinatra `show_exceptions` / `dump_errors` on in production) | A02 | A05 | API8 |
| RB-CFG-002 | host authorization disabled (`config.hosts.clear`, `hosts << nil`) or Sinatra `disable :protection` / `set :protection, false` | A02 | A05 | API8 |
| RB-CFG-003 | security headers removed or weakened (`default_headers` cleared, X-Frame-Options removed), CSP absent or `unsafe-inline` / `unsafe-eval` | A02 | A05 | API8 |
| RB-CFG-004 | CORS (rack-cors) `origins '*'` with `credentials: true`, or reflected origin | A02 | A05 | API8 |
| RB-CFG-005 | `config.action_controller.permit_all_parameters = true` or `action_on_unpermitted_parameters` silenced with `permit!` usage | A02 | A05 | API8 |
| RB-XXE-001 | Nokogiri parse with `NOENT` / `DTDLOAD` / `noent`, LibXML `default_substitute_entities = true`, REXML entity expansion limits raised | A02 | A05 | API8 |
| RB-INV-001 | development or debug surface reachable in production (`web-console`, `better_errors`, `letter_opener_web`, GraphiQL, `/rails/info`, Swagger UI, `mini-profiler` outside dev/test groups or mounted unconditionally) | A02 | A05 | API9 always |
| RB-INV-002 | multiple API versions routed where an older version lacks auth or authorization the newer one has | A02 | A05 | API9 always |
| RB-SCA-001 | gem version matches a bundled advisory | A03 | A06 | -- |
| RB-SCA-002 | end-of-life Ruby, Rails, Sinatra or Grape | A03 | A06 | API9 always |
| RB-SCA-003 | gem from a non-HTTPS source, or `git:` / `github:` gem without a pinned `ref:` / `tag:` | A03 | A08 | -- |
| RB-SCA-004 | no `Gemfile.lock`, or lockfile out of step with the Gemfile | A03 | A08 | -- |
| RB-SCA-005 | more than one global `source` (dependency confusion), or gems pulled outside a `source` block from a private source | A03 | A08 | -- |
| RB-CRY-001 | weak hash for passwords or tokens (`Digest::MD5` / `SHA1`, unsalted `SHA256` of a password) | A04 | A02 | -- |
| RB-CRY-002 | weak cipher or mode (`DES`, `RC4`, `ECB`, static or reused IV, `Cipher#random_iv` absent with `encrypt`) | A04 | A02 | -- |
| RB-CRY-003 | non-cryptographic randomness for security values (`rand`, `Random.new`, `SecureRandom` absent for tokens / reset codes) | A04 | A02 | -- |
| RB-CRY-004 | TLS not enforced in production (`force_ssl` false or absent by version default) | A04 | A02 | API8 |
| RB-INJ-001 | SQL injection (tainted string into `where` / `order` / `group` / `having` / `joins` / `select` / `pluck` / `from` / `lock` / `exists?` / `find_by_sql` / `count_by_sql` / `calculate` / `connection.execute` / `exec_query` / `select_*`, Sequel `Sequel.lit` / string filters) | A05 | A03 | API8 |
| RB-INJ-002 | command injection (`system` / `exec` / `spawn` / backticks / `%x` / `IO.popen` / `Open3.*` with a string, `Kernel#open` / `IO.read` with a leading pipe) | A05 | A03 | API8 |
| RB-INJ-003 | code injection (`eval`, `instance_eval` / `class_eval` / `module_eval` with a string, `send` / `public_send` with a tainted name, `constantize` / `safe_constantize` / `const_get` of a tainted name, `Object.const_get`, `require` / `load` of a tainted path) | A05 | A03 | API8 |
| RB-INJ-004 | server-side template injection (`render inline:` with tainted template, `ERB.new(tainted)`, `Liquid::Template.parse` with tainted template and unsafe filters, Sinatra `erb tainted_string`) | A05 | A03 | API8 |
| RB-INJ-005 | LDAP injection (tainted string filter into `Net::LDAP::Filter.construct` / `search(filter:)`) | A05 | A03 | API8 |
| RB-XSS-001 | tainted value into `raw` / `html_safe` / `<%==` / `render html:` / `content_tag` with `escape: false` | A05 | A03 | -- |
| RB-XSS-002 | tainted URL into `link_to` / `href` / `src` / `redirect` target rendered in a page (`javascript:` scheme) | A05 | A03 | -- |
| RB-XSS-003 | `html_safe` / `raw` on a non-literal with no taint path (REVIEW), Haml/Slim unescaped output | A05 | A03 | -- |
| RB-XSS-004 | JSON escaping off (`escape_html_entities_in_json = false`), `to_json` emitted raw into a script block, JSONP callback from params | A05 | A03 | -- |
| RB-MASS-001 | mass assignment (`params.permit!`, `permit` of privilege attributes such as `role` / `admin` / `*_id` ownership keys, `update(params[:x])` raw hash outside strong parameters, `attr_accessible` with privilege attributes on 4.2 with protected_attributes) | A06 | A04 | API3 |
| RB-MASS-002 | whole model serialized to the client (`render json: @user`, `to_json` without `only:` / serializer) whose schema has sensitive columns (`*password*`, `*token*`, `*secret*`, `otp_*`, `*_digest`) | A06 | A04 | API3 |
| RB-RES-001 | unbounded collection returned (`Model.all` / unscoped `where` rendered on an index action without `limit` / pagination) | A06 | A04 | API4 |
| RB-RES-002 | ReDoS (`Regexp.new(tainted)`, or a nested-quantifier literal regex applied to input) | A06 | A04 | API4 |
| RB-RES-003 | no rate limiting anywhere (no Rack::Attack, no Rails 8 `rate_limit`, no throttling middleware) in an app with API routes | A06 | A04 | API4 |
| RB-RES-004 | outbound HTTP without timeouts (Net::HTTP `read_timeout` / `open_timeout` unset, Faraday / HTTParty without timeout) or tainted size into `send_data` / `read(n)` / `* n` allocations | A06 | A04 | API4 |
| RB-DES-001 | sensitive business flow (checkout, payment, signup, password reset, invitation, coupon / voucher redemption, OTP verification) with no rate limit or bot check | A06 | A04 | API6 always |
| RB-AUTH-001 | weak Devise configuration (`password_length` minimum below 8, low `stretches` in production, `paranoid = false`, no `lock_strategy` on login, `expire_all_remember_me_on_sign_out = false`, `reset_password_within` long) | A07 | A07 | API2 |
| RB-AUTH-002 | custom password handling (plaintext password column, `==` comparison of secrets or tokens instead of `secure_compare`, missing `has_secure_password` / Devise with a password column) | A07 | A07 | API2 |
| RB-AUTH-003 | login / token endpoint with no rate limiting or lockout | A07 | A07 | API2 |
| RB-AUTH-004 | JWT decoded without verification (`JWT.decode(t, nil, false)`, `algorithm: 'none'`, no `algorithm:` pin, key from the token header) | A07 | A07 | API2 |
| RB-AUTH-005 | session fixation (custom login sets `session[:user_id]` without `reset_session`) | A07 | A07 | API2 |
| RB-SEC-001 | hardcoded secret (`secret_key_base`, `secret_token`, API keys, `http_basic_authenticate_with password: 'literal'`, `database.yml` passwords, committed `config/master.key` / `*.key`) | A07 | A07 | API2 |
| RB-SESS-001 | session or auth cookie flags weak (`secure: false` in production, `httponly: false`, `same_site: :none` without secure, cookie store without expiry) | A07 | A07 | API2 |
| RB-DESER-001 | unsafe deserialization (`Marshal.load`, `YAML.load` on Psych < 4 / `YAML.unsafe_load`, `Oj.load` in object mode, `JSON.load` / `JSON.parse(create_additions: true)` of tainted data, `cookies_serializer = :marshal / :hybrid`, `use_yaml_unsafe_load`) | A08 | A08 | -- |
| RB-INT-001 | external script or stylesheet without SRI (`javascript_include_tag` / `<script src>` to a third-party host without `integrity`) | A08 | A08 | -- |
| RB-INT-002 | TLS certificate verification off (`VERIFY_NONE`, `ssl: { verify: false }`, `verify: false`, `ssl_verify_mode`) | A08 | A08 | API10 always |
| RB-INT-003 | webhook endpoint (routes named or pathed `webhook` / `callback`, Stripe / GitHub / Slack payload handlers) that never verifies a signature | A08 | A08 | -- |
| RB-LOG-001 | `filter_parameters` missing password / token / secret (or `filter_parameter_logging.rb` absent) | A09 | A09 | -- |
| RB-LOG-002 | sensitive value or whole `params` / `request.headers` logged | A09 | A09 | -- |
| RB-LOG-003 | tainted value interpolated into a log line (log forging) | A09 | A09 | -- |
| RB-LOG-004 | auth or authorization failures handled without logging (`rescue_from Pundit::NotAuthorizedError` / `CanCan::AccessDenied`, custom deny paths) | A09 | A09 | -- |
| RB-LOG-005 | production log level `:debug` | A09 | A09 | -- |
| RB-ERR-001 | exception swallowed (`rescue Exception`, empty `rescue`, `rescue nil` modifier) in an action, callback or auth/authorization helper | A10 | A04 | -- |
| RB-ERR-002 | exception detail sent to the client (`e.message`, `e.backtrace`, `e.inspect` rendered or returned) | A10 | A05 | API8 |
| RB-ERR-003 | fail-open: an auth, authorization or validation helper returns truthy or skips the deny on exception | A10 | A04 | -- |
| RB-ERR-004 | `rescue_from StandardError` / `Exception` that responds with a success status | A10 | A04 | -- |
| RB-CONSUME-001 | outbound HTTP response data reaching a sink (SQL, command, deserialization, redirect, HTML) unvalidated | A08 | A08 | API10 always |

Every category of the three lists is reached: Web 2025 A01-A10 and Web 2021
A01-A10 (A10:2021 by RB-SSRF-001, A06:2021 by RB-SCA-*), API1 (IDOR),
API2 (AUTH/SEC/SESS), API3 (MASS), API4 (RES), API5 (AUTHN/AUTHZ), API6
(DES, always), API7 (SSRF, always), API8 (CFG/INJ/XXE/ERR), API9 (INV and
SCA-002, always), API10 (INT-002 and CONSUME, always). The "always" rules
guarantee API6, API7, API9 and API10 are reachable even when no route is an
API surface; the rest are reachable through Rails `ActionController::API`
and Grape routes.

## Finding model and OWASP

- Findings are created through one helper (`engine/findings.py`) that sets
  `check_id`, `severity`, `title`, `description`, `file`, `line`, `route`
  and `confidence`. Taint findings put the source-to-sink path (each hop as
  `file:line expression`) in the description, like DNL.
- OWASP tags come from `core/owasp_web.py`: one new block of `_add` lines for
  the RB- ids exactly as in the catalog above. `tag_results()` fills them;
  Ruby findings do not self-tag.
- `ScanResult.analysis_gaps: list[tuple[str, int, str]]` (file, line,
  reason) is a new, optional field in `core/models.py` (default empty). Ruby
  is its first user; other analyzers may adopt it later.

## Report

- Console: an `ANALYSIS GAPS: n` line per result with the first entries;
  auth `?` for unknown (reusing the ASP.NET Core branch's change).
- JSON: `analysis_gaps` per result.
- HTML: an amber banner when any result has gaps (distinct from the red
  degraded banner), and a collapsible "Analysis gaps" section per result
  listing file, line and reason.
- SARIF: unchanged (gaps are not results).
- `languages/ruby/README.md` is rewritten in the style of
  `languages/dotnet_legacy/README.md`: what each analyzer does, the rule
  catalog with triggers, the version defaults table, the gaps it records, an
  OWASP coverage table per category (test-enforced), and what still needs a
  human.
- Root `README.md`: ruby line in "Currently implemented", the API-surface
  paragraph (Rails `ActionController::API` and Grape now stamp the route),
  and the regenerated coverage table.

## Testing

- Unit tests per engine module with small inline Ruby snippets (frontend
  lowering, constant table and MRO, call resolution, summaries, each source,
  cleanser and sink table entry, each route DSL feature, each auth
  classification outcome, ERB tokenizing, config defaults per Rails version,
  Gemfile / lockfile parsing).
- Synthetic fixture apps under `tests/fixtures/ruby/`: a Rails 4.2-style app
  (`protected_attributes`, `secret_token.rb`, `before_filter`), a Rails
  7/8-style app (concerns, `draw`, Devise, Pundit, `ActionController::API`
  namespace, mounted Sidekiq::Web and an in-repo engine), a classic and a
  modular Sinatra app with `config.ru` middleware, and a Grape API mounted in
  Rails. Each fixture has an expected-findings file asserting ids, files,
  lines and confidence, including negative cases (a properly scoped `find`,
  a `before_action` that really denies, placeholders in `where`).
- **False-safe tests** are mandatory for every resolver: a lambda callback,
  a gem concern not in the repo, a conditional callback, `define_method` in a
  controller, a missing controller, an unparseable file and an unresolvable
  route must each yield `unknown` / REVIEW plus a gap entry, never
  `authenticated` or silence.
- **Coverage test** (`tests/test_ruby_owasp_coverage.py`): every Web 2025,
  Web 2021 and API 2023 category has an RB- rule in `RULES` (API tags
  counted in either mode), with a mutation test like the DNL one, plus the
  `languages/ruby/README.md` per-category table matching `RULES` exactly.
- The root README table test keeps passing with the regenerated ruby row
  (no gaps).
- `tests/test_rails_analyzer.py` and `tests/test_sinatra_analyzer.py` are
  updated: route expectations grow (PUT alias, resolved sources), AUTH-001 /
  IDOR-001 expectations become RB- ids.

### Acceptance on real code (user's decision)

Before each plan merges, 2-3 public open-source apps (one large Rails app,
one Sinatra app, one using Grape) are scanned locally. App names, outputs and
measurements stay outside the repo. Targets:

- at most 15% of routes with auth state `unknown`;
- a full scan of a large Rails monorepo in under 10 minutes on a typical
  Linux developer machine.

A miss is either fixed before the merge or written up as a known limit in
`languages/ruby/README.md` (in generic terms). The false-safe tests take
precedence: a fix for unknown volume may never turn an unverifiable route
into `authenticated` or `none`.

## Suggested plan split

1. **Foundation**: project model, IR frontend, constant table and MRO,
   Rails / Sinatra / Grape route resolution with handler sources, auth
   resolver, API-surface stamping, `analysis_gaps` plumbing and report
   rendering, detector changes, RB-AUTHN / AUTHZ / CSRF, retiring the shared
   AUTH-001 check from Ruby (IDOR-001 stays until plan 2, see Decisions).
2. **Taint**: evaluator, summaries and solver, sources / cleansers / sinks
   tables, callback-action-view instance-variable flow, ERB views, RB-INJ /
   XSS / PATH / REDIR / SSRF / DESER / IDOR / LOG-003 / CONSUME.
3. **Configuration and code rules**: config reader with version defaults,
   RB-CFG / XXE / CRY / SEC / SESS / AUTH / LOG / ERR / INT / MASS / RES /
   DES / INV.
4. **Dependencies and coverage**: Gemfile / lockfile parsing, advisory and
   end-of-life tables, RB-SCA, entry points, the coverage test, both READMEs.

Plans 3 and 4 depend on 1, not on 2, and can run in parallel with 2 in
separate worktrees if the shared files (`core/owasp_web.py`, READMEs) are
merged in order.

## Decisions settled after the builder check (author's calls)

- **Branching and interim state.** Each plan is its own branch cut from the
  previous one and merged to `main` in order (1, then 2; 3 and 4 after 1, in
  either order relative to 2). `main` must never lose Ruby coverage it has
  today: plan 1 keeps calling the shared `checks/idor.check_id_param_routes`
  until plan 2 lands RB-IDOR-001 and removes it in the same change. The root
  README table is regenerated in every plan (it is test-enforced, so it can
  never over-claim). The `languages/ruby/README.md` per-category table and
  `tests/test_ruby_owasp_coverage.py` arrive in plan 4, when the claim is
  true.
- **Not blocked on the ASP.NET Core merge.** Plan 1 adds the
  `Route.meta["auth"]` shape and the console `?` rendering itself, with the
  same code as the ASP.NET Core branch (a two-line, additive change in
  `core/report.py`), so whichever lands second resolves a trivial conflict.
  The Ruby branches rebase onto `main` before merging; cutting them after the
  ASP.NET Core merge is preferred, not required.
- **Inline auth in a Rails action.** The action body is classified like a
  Sinatra route block: if every path where the user is absent reaches a deny
  before any sink or render (`redirect_to login_path unless current_user`,
  `return head :unauthorized unless ...`, a call to a project helper
  classified as "denies"), the route is `authenticated` with the action line
  as its source. A conditional or late check, or a call to a helper
  classified as unknown, makes it `unknown`. Callbacks are still checked first.
- **Existing tests.** `tests/test_rails_analyzer.py` and
  `tests/test_sinatra_analyzer.py` are rewritten in place: their route
  assertions stay (extended for the PUT alias and resolved sources), their
  AUTH-001 / IDOR-001 assertions move to RB- ids when the corresponding plan
  lands. The fixture apps are added alongside, not instead.
- **Detector compatibility.** A repo is Rails when the Gemfile or
  Gemfile.lock names the `rails` or `railties` gem, or when
  `config/routes.rb` or `config/application.rb` exists. A Gemfile-only repo
  naming `rails` is still Rails. What stops being Rails is a Gemfile whose
  only "rails" text is inside another gem's name (`rails-html-sanitizer`,
  `sprockets-rails`) with no Rails files. Existing detector tests keep
  passing. `config` and `deps` run whenever Ruby is detected.
- **Exit codes.** REVIEW findings count toward `--fail-on` at their severity,
  exactly like REVIEW findings from DNL today (unknown must not be easier
  to pass CI with than a known gap). Analysis gaps are not findings and never
  affect the exit status.

## Left to the builder

- Severities per rule (follow DNL for the same risk).
- Exact table contents (sources, cleansers, sinks, known authenticators,
  known mounted apps, advisory entries, end-of-life dates), as long as each
  catalog row's examples are covered and tested.
- Fixed-point cap values and the summary fallback's exact shape, as long as
  the fallback is never cleaner than the truth.
- Internal module boundaries inside `languages/ruby/engine/` beyond the ones
  named here.
- Wording of titles and descriptions.
