# ruby: Rails, Sinatra, Grape

## What it is

An appsec review analyzer for Ruby web apps: Rails (4.x to 8.x), Sinatra
(classic and modular) and Grape. It runs automatically when `main.py` detects
such a target, and every finding carries OWASP Web Top 10 2025 and 2021 tags
plus an API Security Top 10 2023 tag where it applies. It covers routes,
effective authentication and authorization evidence, the CSRF rules, rules
over settings and secrets, code rules, rate limit and exposure hints over the
route list, dependency rules, a list of non-HTTP entry points, and the flow of
request input into dangerous calls (see "Taint findings"), also into ERB views
(see "Views").

The overriding rule is **never a false safe**: anything the engine cannot
evaluate becomes `unknown` / `REVIEW` plus an analysis gap, never `protected`
or clean, and never silently dropped. A parse error, an unresolvable route
target, a dynamic class or a callback it cannot classify all end up there (the one narrow exception, for a
callback with nothing auth-like about it, is the callback rule below, and it can only make a route `unprotected`).

## How it is built

All three analyzers run on one shared engine (`languages/ruby/engine/`) built
on `tree-sitter-ruby` (imported only in `engine/frontend.py`; prebuilt wheel,
no Ruby needed). Files are lowered to an IR (`ir.py`), a project model
(`project.py`) resolves constants, ancestors (including concerns and
`include`d modules) and methods, and the analyzers (`rails_analyzer.py`,
`sinatra_analyzer.py`, `grape_analyzer.py`, shared plumbing in `_base.py`) turn
that into routes, effective auth and findings. The engine is built once per
scan (`begin_scan`, called by the enumerator), so project-level gaps and
route-less findings are reported exactly once, in the first Ruby result;
route-bound findings are reported with the route's framework.

## Detection

`detector.py`: `rails` when the Gemfile or Gemfile.lock names the gem `rails`
or `railties`, or `config/routes.rb` / `config/application.rb` exists;
`sinatra` when either names `sinatra` or a `.rb` file contains
`Sinatra::Base` / `require 'sinatra'`; `grape` when either names `grape` or a
`.rb` file contains `< Grape::API`. More than one can match, and each match is
its own result. A further `config` result (no routes) is there whenever Ruby
code is found, with or without a web framework. Versions of `rails`, `sinatra` and `grape` come from
Gemfile.lock (else the Gemfile) and feed `framework_version`; `load_defaults`
from `config/application.rb` is used for version-dependent defaults such as
CSRF.

`deps` is added for every Ruby project. It has no routes. A project where only
`deps` matches still gets `LANG-COV-001`: none of its code was analysed.

## Frameworks reported as separate results

- **rails** -- one route per verb and path, resolved to the controller action
  (or to the implicit-render template). A Grape API mounted in Rails appears
  only in the grape result, under the mount path.
- **sinatra** -- classic and modular apps, `config.ru` mounts; the route block
  is the handler.
- **grape** -- prefix, version and namespace segments are part of the path.

`source_file` / `source_start_line` / `source_end_line` point at the resolved
handler code, `file` / `line` at the route registration, and
`extra_param_names` at the literal `params[...]` keys the handler reads.

## Route DSL coverage

**Rails** (`engine/rails_routes.py`, Devise and mounts in
`engine/rails_devise_mounts.py`): `get` / `post` / `put` / `patch` / `delete` /
`match ... via:` / `root`, with `to: 'c#a'`, `'path' => 'c#a'`, `controller:` /
`action:`, redirects (listed, no handler); `resources` and `resource` with
`only:`, `except:`, `path:`, `controller:`, `module:`, `param:`, `shallow:`
(update is both PATCH and PUT); nested resources; `member` / `collection` /
`on:`; `namespace`, `scope`, `controller` blocks, `defaults`, `constraints`;
`concern` / `concerns`; `draw(:name)` (files under `config/routes/`);
`devise_for` expanded per Devise module (with `skip:`, `only:`, `controllers:`,
`path:`); `devise_scope`; `authenticate :user do`, `authenticated`,
`unauthenticated` as route auth context; `mount` of an in-repo engine (its own
`Engine.routes.draw`), of a Grape API, or of any other Rack app (one
`mounted-app` route; a controller is never looked up for it). Literal
`each` loops over arrays of symbols are expanded.

**Sinatra** (`engine/sinatra_routes.py`): `Sinatra::Base` and
`Sinatra::Application` subclasses and top-level classic routes; verbs incl.
`options` / `link` / `unlink`; string patterns; `namespace` (sinatra-contrib);
`before` / `after` filters with patterns; `helpers` blocks and modules;
`register`, `set` / `enable` / `disable`, `use` middleware in the class;
`config.ru` with `map`, `run`, `use`.

**Grape** (`engine/grape_routes.py`): `Grape::API` classes, `prefix`,
`version`, `namespace` / `resource` / `resources` / `group` / `segment`,
`route_param`, verbs and `route`, recursive `mount`, `params do` blocks,
`before` filters and `helpers`; mounts from Rails routes.

## Auth states and how each is decided

Every route has `Route.meta["auth"] = {"state", "source", "reasons", "notes",
"authorization"}` with the same names the ASP.NET Core branch uses:

| State | Meaning | How it is decided |
|---|---|---|
| `protected` | a plain, proven authenticator applies unconditionally | one of the forms F1-F7 below, and everything that runs before it passes the handle rule below. `Route.auth_decorators` is set to the source. |
| `anonymous` | an explicit opt-out | the only authenticators are skipped for the action, or the route is a stock Devise controller (no project class). `Route.explicit_access = "PermitAll"`. |
| `unprotected` | nothing auth-like applies and nothing unknown applies | every callback, filter, constraint and middleware in scope was evaluated and none authenticates, or the only unknowns are unresolved callbacks with nothing auth-like about them (callback rule below). |
| `unknown` | cannot be decided | an authenticator that is not on the proven list (`authenticator form not on the proven list: <source>`), a lambda / proc / block callback, a conditional callback (`if:` / `unless:`), a callback whose method is not in the repo (gem concern), a project method that only sometimes denies -- each of these only when something about it is auth-like or it could deny (see the callback rule) --, a dynamic class (`method_missing`, `define_method`), a callback declared in a block, a partial (syntax-error) class or file, a missing or unresolvable controller (also under a route `authenticate` block), an overridden framework entry point, a project that redefines the authenticator via a non-literal `alias` / `define_method`, a mounted Rack app with no authenticating route context, an unresolved resolver exception. Always paired with an analysis gap. |

### What an `unknown` route says

An `unknown` route carries a short explanation in `meta["auth"]["why_unknown"]`, shown in RB-AUTHN-002, the console and
the HTML report. It names the login check that was seen, with the file and line where it is declared (`check_found`), and
the one or two causes that the scanner puts first (`causes`). It is made from the finished reason list and never changes
a state; `reasons` keeps the full list, in the JSON. Above the routes, the console and the Authentication tab print one
line per cause; a route counts once, under its first cause.

It is a hint for the check by hand, never a proof. A check is named when the engine recognised it but did not trust it, or
when a callback that may deny is named like a login check (`require_logged_in_user`). "No login check found" therefore
does not mean there is none. Fixing the named causes may bring up others: a later gate is only reached once the earlier
causes are gone.

### Proven forms: the only authenticators that count as `protected`

The engine recognises many authenticators (below), but a route is `protected` only when at least one of them is written
in one of these plain forms. Every other one makes the route `unknown` with the reason
`authenticator form not on the proven list: <source>` and an analysis gap. The gate (`engine/proven.py`) can only turn
`protected` into `unknown`, and serves Rails, Sinatra and Grape. An authenticator that is not proven is read like any
other earlier code, so it can also taint a proven one that runs after it.

"Gem name" below means a name the project does not define, alias, delegate or redefine anywhere.

- **F1. Devise helpers.** `authenticate_<scope>!` (a gem name) as a callback, or a Rails route `authenticate :scope do` /
  `authenticated :scope do` block, when `devise` is in the Gemfile. A scope containing `_from_`, `_with_`, `_by_`,
  `_if_` or `_unless_` (`authenticate_user_from_token!`) is not a Devise helper. Devise forms (this one and the Devise
  predicates in F3) count only for Rails routes, and not when the project reopens or changes
  `Devise::Controllers::Helpers`. A route block counts only in front of a controller action that was found (not a
  mounted Rack app or Grape API, a missing or gem controller, or an action with no method), and only when the project
  defines no `authenticate` / `authenticated` method anywhere and never touches `ActionDispatch::Routing`.
- **F2. Warden.** `warden.authenticate!`, `env['warden'].authenticate!` or `request.env['warden'].authenticate!` with
  literal or no arguments, as a callback or a Sinatra / Grape `before` filter.
  Forms in this list that the resolvers do not read as a deny in the first place (the `env['warden']` spellings,
  `request_http_basic_authentication`, `M&.find_by`) stay `unknown`: the gate never adds protection.
- **F3. One guard.** A project method or filter block whose body is exactly one statement (a leading `return` is fine):
  `DENY unless P`, `DENY if !P`, `DENY if P.nil?` / `P.blank?`, or the same as an `if` / `unless` block with nothing
  else in it and no `else`.
  - `DENY` is `redirect_to <anything>`; in Rails `head` or `render ... status:` with 401 / 403 / `:unauthorized` /
    `:forbidden`, or `request_http_basic_authentication`; `raise Constant` or `raise Constant, message`; in Sinatra
    `halt 401|403 ...`; in Grape `error!(..., 401|403)`; `throw :warden`. The method named must be a gem name.
  - `P` is Devise's `current_<x>`, `signed_in?` or `<x>_signed_in?` (gem names, with `devise`), or an F4 reader called
    `current_<x>`; `session[<literal>]`; `warden.user` / `warden.authenticated?(...)`; or `@current_<x>` when an
    earlier callback in the chain certainly set it (it is an F4 reader, or its body is one F4 assignment or one call to
    an F4 reader).
- **F4. Reader.** `def current_<x>` with no parameters whose body is `@current_<x> ||= M.find_by(id: S)`, `M.find(S)` or
  `M.find_by_id(S)`, optionally under `if S`, where `S` is `session[<literal>]`, `cookies.signed[<literal>]`,
  `cookies.encrypted[<literal>]` or a warden read, and the model does not override the finder.
- **F5. HTTP auth.** `http_basic_authenticate_with` with literal or constant `name:` and `password:`;
  `authenticate_or_request_with_http_basic` / `_token`, or Sinatra `use Rack::Auth::Basic`, with a block that takes two
  parameters and whose body is exactly `U == A && P == B`: `U` and `P` are those parameters in order, bare; `A` and `B`
  are string literals, `ENV["LIT"]` or `ENV.fetch("LIT")`. Either side may come first, and either comparison may be
  `ActiveSupport::SecurityUtils.secure_compare` / `Rack::Utils.secure_compare` of the same two values. Nothing else
  (no digest or BCrypt call, constant, number, symbol, method call, `and` or `&`).
- **F6. One step of indirection.** A project method (or filter block) whose body is exactly one call to an F1 helper, or
  to a method that is itself an F2, F3 or F5 form. Deeper chains are `unknown`.
- **F7. The project's own login check (Rails callbacks).** `if @user ... else <turn away> end`, in any spelling of the test
  (`unless @user`, `!@user`, `@user.nil?`, `@user.present?`), on `@user`, `@admin`, `@account`, `@member`, `@customer`,
  `@employee`, or `@current_` followed by `user`, `admin`, `account`, `member`, `customer`, `employee`, `staff`,
  `operator` or `identity`; or a method whose first statement is a call of such a check. After it only
  `if @user ... end` without an `else` may follow (a role check). *Turn away* is `redirect_to`, `head 401 / 403`, `raise
  Constant` or `render ... status:` with 400, 401, 403 or 404. Before it the method may only keep the page to return to
  (`session[:redirect_to] = request.fullpath`; the key must say redirect, return, back, forward, previous, referer or
  location) or set a `flash` message, under conditions that only read the request.
  An earlier callback must certainly set the ivar from the session: `M.find(S)`, `M.find_by_id(S)` or `M.find_by(id: S)`
  with `S` = `session[<literal>]`, `cookies.signed[<literal>]` or `cookies.encrypted[<literal>]` (`.to_s` / `.to_i`
  allowed), directly or through a local. Another column has to hold a secret made at login (`session_token`,
  `user_token`, `auth_token`, `remember_token`, `token`, `uuid`, `authentication_token` or `api_token`; a reset or
  invitation token is none), and only where `S` is known to be there (`if session[:u] && (u = M.find_by(session_token: session[:u]))`): without
  that, a caller with no session gets a user whose column is empty. `M` is a project class that does not define the
  finder. No earlier code may write the ivar in any other way (nil is fine), write any session or cookie key, or be a
  callback whose source is not in the project.

  The model and the key must name a user who has logged in:
  - The last part of the model's name ends in `User`, `Admin`, `Member`, `Customer`, `Employee`, `Staff`, `Operator`,
    `Account` or `Person`.
  - The key (any case) is `u`, `uid`, `user`, `user_id`, `userid`, `current_user`, `current_user_id`,
    `logged_in_user_id`, `admin`, `admin_id`, `admin_user_id`, `member_id`, `customer_id`, `employee_id` or `staff_id`.
    A lookup by a secret column may also use `session_token`, `user_token`, `auth_token`, `remember_token` or `token`.
    Other keys may hold a user who has not logged in (a password reset, a second factor still to come).

  **Between the guard and the lookup** there may only be reads of `session[..]`, `cookies.signed[..]` or
  `cookies.encrypted[..]` with literal keys, and `present?`, `blank?`, `nil?`, `to_s` or `to_i` on them. Any other call
  may remove the key, so the guard ends there. So does a write to anything but a variable. Code before the guard does
  not matter. `x ||= session[..]` proves nothing about the key (`x` may have been set before). A loop that loses the key
  is read again with nothing proven, and so is every lookup of a method that uses `retry`.

  **Code the engine cannot see** unproves F7:
  - A class-level line in the controller, its superclasses, modules and concerns (also in `included do`) that calls a
    macro which is neither Rails' or Ruby's own nor a project class method. A gem's macro such as `load_resource` can
    set `@user`. A project macro is read the same way, and may not declare callbacks itself. Where the line stands
    does not matter. A project macro with a bare `super` goes on to code that is not read.
  - The controller class handed to other code (`SomeGem.install(self)`, `SomeGem.install(ApplicationController)`), or a macro
    given to it from another file (`ApplicationController.load_resource`, in a `class_eval` or an
    `on_load(:action_controller)` block). Not followed: such a line inside a method, and a controller that is not named
    directly there (`[ApplicationController].each { |c| ... }`, `"ApplicationController".constantize`).
  - A `self.included`, `extended`, `prepended`, `inherited`, `append_features`, `prepend_features` or `extend_object` hook that does more than call `helper_method` / `helper`
    on its argument, mix modules of the project into it (also under `if base.respond_to?`) or call `super`.
  - `include`, `extend` or `prepend` of a module that is not in the project, and a superclass that is not. Known
    exceptions: `Pundit`, `Pundit::Authorization`, `Pagy::Backend`, `Pagy::Method`,
    `Rails.application.routes.url_helpers`, and anything under `ActionController`, `ActionView`, `ActiveSupport`,
    `AbstractController` or `Rails`.
  - A before or around callback passed as `&something`, or as an object or a constant.
  - A callback before the check whose code (also in a block, a lambda, or a method it calls) makes a call without a
    receiver that is not in the project and is not a known method of a controller or Kernel. The same goes for `super`
    with no parent method in the project, and for `send` with a computed name. A method declared by `delegate`,
    `attr_reader`, `define_method` ... counts as the project's only in the controller itself or what it comes from.
  - A lambda or block given to a callback or its options that takes an argument (`if: ->(c) { ... }`): calls on the
    argument are not followed.
  - A project method called `session` or `cookies`: those are not where Rails keeps the login.

Nothing else is proven. In particular: inline guards in an action or route body, route constraint lambdas, a Grape
`authenticate!` the project does not define, `require_login` / `doorkeeper_authorize!` from a gem, the Grape
`http_basic` / `http_digest` / `auth` / `oauth2` DSL, `Rack::JWT::Auth` and Digest middleware, Sinatra `redirect`,
policy and role checks, methods with several statements or with parameters, and anything reached through `send`,
`method_missing`, `define_method`, a constant or a lambda.

**Redefinitions that unprove forms for the whole project** (a method defined anywhere in the project, in any file,
class or block, by `def`, `alias`, `alias_method`, `define_method`, `define_singleton_method` or a declaring macro such
as `delegate` / `attr_reader`):

- F3 and F5 are not proven when the project defines `==`, `!=`, `eql?`, `equal?`, `!`, `nil?`, `blank?`, `present?` or
  `secure_compare`, or defines a method whose name cannot be read (`define_method(name)`).
- No form is proven when the project defines `constraints`, `constraints_for`, `devise_controller?`, `warden`,
  `authenticate!`, `authenticate?`, `authenticated?`, `performed?`, `process_action`, `redirect_to`, `head`, `render`,
  `halt`, `error!`, `throw`, `raise`, `sign_in`, or a `current_user` that is not an F4 reader; or when it reopens,
  evaluates code in, or mixes into anything under `AbstractController`, `ActionController`, `ActionDispatch`, `Devise`,
  `Warden`, `Rack`, `Sinatra` or `Grape` (`on_load(:action_controller)` with a mixin or a `def` counts). Reading
  `ActionController::Base.helpers` changes nothing and does not count. Nor does a patch of
  `ActionController::Caching::Pages::PageCache` inside such a block, when it does not touch the request: that class of
  the page caching gem only writes finished pages to files.
  A plain `def` with one of these names does not count when it cannot reach a controller. That holds for the app's own
  view helper (a module in `app/helpers/`) that no code names except `helper X`, as long as every `include` /
  `prepend` / `extend` in the project can be read; and for the app's own class elsewhere under `app/` (not
  `app/controllers/`, not named `...Controller`, no framework ancestor, not inherited). "Own" means that every
  definition stands in the file Rails loads for that name (`Admin::Box` in `app/<any>/admin/box.rb`); a class reopened
  anywhere else, or one of Ruby's own, still counts. A check that
  uses the name itself (`redirect_to` in F3) stays unproven. In `lib/`, `config/` or a controller, a common name such
  as `authenticate!` or `render` still makes every route of the project `unknown`.
- F1, F2 and the Devise and Warden predicates of F3 are not proven when the project registers a Warden strategy
  (`Warden::Strategies.add`, or a class under `Warden::Strategies` / `Devise::Strategies`), or defines a method called
  `serialize_from_session` or `serialize_into_session` anywhere: Devise asks the user model whose session it is.

**Calls on a plain value.** A call on a receiver of unknown class counts as a call of every project method of that name.
When the class is certain -- a literal, Rails' own `params` (the project assigns no `params` or `@_params` in any way, `instance_variable_set` and `send(:params=)` included), or `Rails.application.config.session_options` -- the methods
that stand directly in one of the app's own classes, and the methods of a module object itself (`def self.x`), are left
out: such a value cannot have them. Methods of modules, of reopened Ruby or framework classes, and methods given to any
class from outside still count.

**Methods replaced from outside a class.** `X.prepend M`, `X.include M` and `X.extend M` (also through `send`,
`singleton_class`, `to_prepare` or a `class_eval` block), a `def` in such a block, and Ruby in a string given to
`class_eval` / `eval`, and `attr`, `attr_*` or `delegate` given to `X` from outside (also in such a block or string, or
through `send`), may replace a method of `X` and of everything that inherits from it (`engine/outside.py`). A check
that may be replaced this way is not proven, and an earlier callback, or a method it calls, is read together with every
possible replacement. A receiver that cannot be read counts for every class; a string that builds the method's name
(`"def #{name}"`) counts for every method of the class it is given to, and is not seen when the class cannot be read.

Rails middleware (`config.middleware`, `config.ru`) is read as earlier code for Rails controllers and for Sinatra and
Grape apps, which may be mounted behind it.

**Framework entry points.** A route is `unknown` when a project class or module in the ancestry of its controller, app
or API (or a route helper) defines or aliases `initialize`, `process`, `process_action`, `dispatch`, `send_action`,
`run_callbacks`, `call`, `call!`, `perform_action`, `method_missing` or `respond_to_missing?` (Sinatra also `dispatch!`,
`route!`, `invoke`, `filter!`, `process_route`), unless that method's body is only `super` or `super(<its parameters>)`.

**Conditions run too** (`engine/conditions.py`). Rails runs the `if:` / `unless:` of a callback before the login check, so a
condition may log somebody in. It counts as code that may set the user, and no login check after it is trusted (`unknown`),
unless every part of it is proven harmless:

- literals and comparisons (`!`, `&&`, `||`, `==`, `=~`, a ternary);
- plain reads of the request (`request.format.json?`, `request.headers[...]`, `request.path`, `params[...]`), `action_name`,
  `controller_name`, `controller_path`;
- the environment (`Rails.env.x?`, `ENV[...]`);
- Devise's `devise_controller?`, `is_navigational_format?`, `user_signed_in?` and `current_user` (also for `admin`, `account`, `member`);
- a method of the project without parameters whose whole body is read and does nothing else (`return` and `if` allowed).

None of these counts when the project redefines the name, also in a Ruby or Rails class. One harmless name does not excuse the
rest of the condition. `if: CONST`, `**OPTIONS`, `:x.to_proc`, a string of code, a local variable and a gem's method are not
proven.

The rule holds for callbacks and for `protect_from_forgery` (a `with:` that is no symbol counts too),
`skip_forgery_protection`, `skip_before_action`, `rate_limit`, `force_ssl` and `with_options`, wherever the line stands: the
class body, a hook, a class macro, another file. A line that no class can be told for (`base.before_action ...`, a method of
a module) counts for every controller; a line in another class does not count. A callback whose `except:` names the action
still has its `if:` asked, and so has one that is skipped for some actions only. A condition of a callback that comes after
the check, or whose `only:` leaves the action out, does not count.

**Skips.** `skip_before_action :x` removes `x` only when it stands in the class body, has no condition and certainly covers the
action. With `if:` / `unless:` (also next to an `only:` for another action: Rails skips when either holds), with
`only: CONSTANT`, or inside an `if`, a hook or a class macro, `x` may still run. If `x` can set the user, no login check after it
is trusted; if `x` is the login check, the route is not `protected`. A class macro of the project (`def self.open_up`) that
skips or declares callbacks makes the controllers that call it `unknown`, except when it only skips Rails' forgery check.

The project's own version of a method of the forgery check (`verified_request?`, `handle_unverified_request` ...) runs before
the login check as well and is read like an earlier callback.

**A check in the action itself.** An action that turns someone away because of the user (`return head(:not_found) unless
@post.changeable_by?(@user)`, `raise ... if current_user.nil?`) is `unknown`, not `unprotected` (`engine/refusal.py`). The
user is `current_user` and the like, or an instance variable that an earlier callback certainly loads from the login
session and nothing else sets. Turning away is a redirect, a `raise`, or an answer with a 4xx status other than 422. A
check after the action has already changed data does not count, nor does one in a method that the action calls.

The report's "Global auth mechanism detected" note names an `ApplicationController` authenticator only when it is
proven; otherwise it says the authenticator is not proven.

### Callback rule: unresolved callbacks with nothing auth-like

When the engine cannot resolve a callback (`before_action` / `around_action`, a concern hook, a Sinatra `before` filter,
a Grape `before` / `before_validation` / `after_validation` filter), that callback does not turn an otherwise
`unprotected` route into `unknown` as long as nothing about it is auth-like: its name, the methods it calls, and any
block or arguments. This covers a named callback with no project definition, a callback whose project method is unknown
only because of such unresolved calls, a literal block or lambda that never denies, a callback with `if:` / `unless:` /
a non-literal `only:` / `except:` whose own verdict is "does not authenticate", an included or prepended module that is
not in the project, and a literal Sinatra / Grape filter block. The text is auth-like when it contains, case-insensitively,
any of: `auth`, `authorization`, `authentication`, `login`, `logon`, `signin`, `session`, `user`, `current_user`,
`policy`, `permission`, `role`, `admin`, `staff`, `access`, `acl`, `token`, `jwt`, `oauth`, `oidc`, `identity`,
`claim`, `security`, `guard`, `require`, `verify`, `check_`. The text is also tested with underscores removed, so
`sign_in` and `log_in` match, and `signedin` / `loggedin` are matched as well (`signed_in`, `logged_in`,
`ensure_logged_in`). The same test covers everything that decides whether the unresolved call runs:
every condition around it (`if`, `unless`, `case`, loops, `rescue` classes, the left side of `&&` / `||`, ternaries,
the call owning a block and every call around that), the children of any expression node written as a value
(`x = if ... then ... else bounce end`, `(bounce unless cond)`, `"#{...}"`, a node type the engine does not know: every
child counts as enclosing its siblings), an early `return` / `next` / `break` under such a condition, the call's own
receiver, arguments and options, and the values behind a variable used as a condition: whatever is assigned to it,
stored into it (`h[:a] ||= x`, `self.foo = x`, `a << x` and the other mutating calls, a `for` iterable, block
parameters taken from the call's receiver and arguments, default values of parameters) or aliased to it (after
`b = a`, a value stored through either name counts for both). A name counts as a variable only when it is one: an
assignment target, a parameter, a `for` variable or a block parameter (`self.foo = x` counts as `foo` and `@foo`). A call
that is not one of those is always followed as a method, also when it is only stored into a variable (`y = other_ok?`
followed by `bounce unless y` follows `other_ok?`); a name that is both is followed both ways, and the harder answer
wins. Assignment targets of any shape are handled (nested and splat multiple assignments give every name the whole
right-hand side); a target the engine does not recognise makes the whole method opaque, and every variable read
in it is then unknown. Names that Ruby binds without an assignment statement are locals too, and take their value from
where it comes from: a named capture (`/(?<who>.+)/ =~ text`, from `text`), the names of a pattern (`in {name:}`,
`in {name: n}`, `in [a, *b]`, `in x`, `in Integer => n`, `=> x`, `value in pattern`, from the matched expression), the
variable of `rescue => e` / `rescue Cls => e` (from the `begin` body) and the parameters of a lambda or proc literal
(from the arguments of the `.call` / `.()` / `[]` / `yield` that runs it, direct or through the variable it was stored
in). A lambda that is used any other way (passed on, returned, never called) has parameters the engine cannot tie to a
value, and so does a binding form it has no rule for: a local that a condition reads and that was never recorded
(not assigned, not a parameter, not bound by one of the forms above) is unknown in every mode, so the default is hard. `Regexp.last_match`, `$~`, `$1` and the other match globals follow the same rule: without a
recorded value they are hard. A constant read but not assigned in the method follows every assignment of that name in
the project (matched by its last segment, so an ambiguous name follows every candidate, and `const_set` also through
`send(:const_set, ...)`); a constant the project never assigns is judged by its text only. A write the engine cannot
read that could assign a constant (a target of an unknown kind, a constant reached through an expression, a string
passed to `eval` / `instance_eval` / `class_eval` / `module_eval`, a dispatch whose method name is not a literal
(`m = :const_set; Object.send(m, ...)`), and any `method(:const_set)`) makes every constant unknown; a write that cannot
assign a constant (`self[:k] = 1`, `h[:a] = 1`, `foo.bar = 1`) does not. Project predicates are followed (plain,
`self.` / `self.class.` receivers, literal `send` / `public_send` / `try` / `method(:x)`, as an argument or receiver,
and when named in an `if:` / `unless:` option as a symbol, string, array or lambda body); an option that names a
method outside the project is judged by its text only. A read of an instance variable (or a method parameter) that
nothing in the method assigns cannot be followed and keeps the callback unknown. So does any use of
`instance_variable_get`, `instance_variable_set`, `binding`, `eval`, `instance_eval`, `instance_exec`, `class_eval`,
`to_proc`, or a non-literal `send` / `public_send` / `__send__` / `method` / `try` in those places.

An unresolved receiver-less call whose name starts with `redirect`, `halt`, `error`, `throw`, `abort`, `deny`, `reject`,
`forbid`, `fail`, `raise`, `render`, `head`, `respond` or `exit` is never assumed harmless (it may be a deny the engine
does not model, such as `redirect_back`). A callback whose name matches the identity family (`become_*`, `impersonate*`,
`switch_user`, `remember_me`, `restore_user`, `from_cookie` ...) may establish an identity from client input and also
stays `unknown`.

Everything else stays `unknown`: a callback that may deny (any deny statement, `halt`, `error!`, `throw`, in the callback
or a project method it calls), dynamic dispatch, `super`, partial or dynamic classes, redefined names, an opaque
superclass, an auth-like callback, known authenticators and authorizers, route constraints that read identity, and every
case where an authenticator was found but is not trusted. The rule never produces `protected` or `anonymous` and never
changes which authenticators are trusted. Each assumed callback is listed in the route's notes as
"assumed not to authenticate (unresolved, nothing auth-like): ...", and RB-AUTHN-001 names up to three of them and says
the route should be checked by hand if one of them enforces login.

Limit: a callback that does enforce login but has no auth-like text (an unusual name such as `gatekeeper`, defined in a gem
or in a concern outside the repository) is missed, so its route is reported `unprotected` -- a false alarm,
never "protected".

### Identity set before a check (all three frameworks)

A check is only trusted when nothing that runs before it on the same request may establish who the caller is. The rule
is a default of "taint" with a short list of safe uses; it does not list unsafe forms. One rule (`engine/identity.py`)
serves `resolve_rails`, `resolve_sinatra` and `resolve_grape`, and middleware and Warden hooks
(`engine/identity_sources.py`).

**Handles.** Earlier code can only change the identity through a handle: `session`, `request`, `env`, `warden`,
`cookies`, `reset_session`, `binding`; `self` (the controller, app or endpoint) when it is passed on, returned or stored;
`Current` and any `ActiveSupport::CurrentAttributes` class; `Thread.current` and `Fiber[]`; `Warden` and
`Warden::Manager`; the known identity setters (`sign_in`, `login`, `set_user`, `current_user=` ...). Anything derived
from a handle is a handle (a local, a parameter, a return value, an element of `env`, a request built from `env`), and
so is `x.session`, `x.request`, `x.env`, `x.warden` or `x.cookies` on any receiver. A value read from `session`,
`cookies`, `params` or `request` is not a handle.

**Identity slots.** Every ivar, cvar, gvar, constant and session, cookie or env key that the check (or an identity method
such as `current_user`, directly or through a project method) reads, plus `@current_*` and `@user`, `@admin`,
`@account`, `@member`, `@customer`, `@employee`.

Every use of a handle, and every write to an identity slot, taints every check that runs after it, unless it is one of
these safe uses:

- a. A read that does not let the handle escape: `[]` / `fetch` (without a block) with a literal key, `key?`,
  `present?`, `blank?`, `nil?`, `to_s`, comparisons, and the read-only request attributes (`request.path`,
  `request.host`, `request.headers` ...; not `env`, `session`, `cookies`).
- b. `session[<literal>] = v`, `cookies[<literal>] = v` and `cookies.signed / encrypted / permanent[<literal>] = v`
  when the key is neither an identity slot nor auth-like (the callback rule's word list) and `v` holds no handle; also
  `session.delete(<literal>)`, `cookies.delete(<any>)` and `reset_session`; `cookies.each { |name, _value| ... }` when
  the block leaves the value alone; and `request.env['exception_notifier.exception_data'] = v`. `response.set_cookie(key, ...)` is judged like
  `cookies[key] = v`.
- c. A handle passed to the handle itself (`session[:a] = session[:b]`), when both keys are safe under b.
- d. A write to an ivar or local that is not an identity slot, when the value holds no handle.
- e. A write to an identity slot from a trusted lookup only: a lookup keyed only by session, signed or encrypted
  cookies or warden reads (the same rule the check itself is judged by), with `||=`, `&.` and an `if session[:k]`
  guard allowed. Any `||`, `or`, ternary, fallback, rescue value, `params`, `headers`, plain cookie, `.first`, `.new`,
  `.create` or literal (other than nil or false) on the right side taints. (`@current_user ||=
  User.find_by(id: session[:user_id])` before a check that reads `@current_user` is the ordinary pattern.)
  A local counts as a trusted lookup when everything the method ever stores in it is one, also in a condition
  (`if session[:u] && (user = User.find_by(...))`), and it is no parameter, block parameter or `rescue => e` name.
- f. A call to a project method whose body, defaults and blocks were all read and are safe. Its parameters take the
  handles passed in and its return value carries any handle it may return. `super` goes to the next project
  definition, `alias` / `alias_method` to their targets, `attr_*` to their ivars, `self.x = v` to the writer or the
  ivar, literal `send` / `public_send` / `method(:x).call` count as direct calls, and `yield` runs the caller's block
  with the arguments passed.
- g. A call with no handle as receiver, argument, block value or captured variable, to something outside the project
  (gem code): it cannot reach the request. A receiver-less call to a name with no project definition is code the engine
  cannot read; today's answer stays (see the limits below), unless a handle is passed to it or its name is in the
  identity family.

- h. Rails only: Devise's documented token login as a callback of exactly three statements, `t = params[K].presence`,
  `u = t && M.find_by(authentication_token: t.to_s)` (or `M.find_by_authentication_token(t.to_s)`) and
  `sign_in u, store: false if u`. `K` is a literal or a method of a model that returns one; `M` is a project class; the
  project defines none of the methods used (a `params` method of a class outside the controller's ancestry is fine); and the
  callback has one definition in the whole project. A bare `t` is accepted only for a Mongoid model with
  `field :authentication_token, type: String` on Rails 5 or later: with ActiveRecord a list as the parameter can match
  users whose token is empty, and before Rails 5 a hash is a Mongo operator. The form only signs in the holder of a
  token, and it protects nothing by itself: the check after it decides.
  The engine does not look at how the tokens are made.

Everything else taints, including a node kind the engine does not know when a handle or an identity slot appears
anywhere inside it: string evals, `instance_eval` / `class_eval` blocks that touch a handle, `binding`,
`instance_variable_set` / `get` with a non-literal name (a literal name counts as that ivar), dispatch on a non-literal
name with `self` as the receiver, and a handle that escapes into a container, closure, exception, constant or global.
Every check is also tested with its own parameter defaults (and those of the helpers it calls).

**Where earlier code comes from.** Rails: `prepend_` callbacks first, then the callbacks in declaration order (around
callbacks are read as a whole; conditional ones and ones whose `only:` / `except:` cannot be decided count; `if:` /
`unless:` lambdas count), then the action's defaults and statements before an inline guard. Sinatra: project
middleware, every earlier `before` filter that applies or may apply (an undecidable pattern counts), then the route
block before an inline guard. Grape: middleware of the API and of every API that mounts it, directly or through other
mounts, then `before`, `before_validation`, `after_validation`, then the endpoint. Project middleware is read from
`config.middleware.*` in any file, from `config.ru` (also for a Rails app) and from Sinatra and Grape `use`; it runs
before routing, so it also taints a route-level `authenticate :user do`. In middleware the handles are the `env`
argument (whatever its name) and requests built from it; `@app.call(env)` is safe and code after it does not count.
Project Warden hooks (`on_request`, `after_set_user`, `after_authentication`, `before_failure`, ...) and strategies
are read with the proxy as a handle and taint every check that relies on warden or Devise. Code that runs after the
check never makes it untrusted. `Rack::Auth::Basic` does not read the session, so it stays trusted.

**Limits.** (1) Code the engine cannot read: a receiver-less call to a name with no project definition, a
callback with no project definition, a `super` that goes to a gem, and an undefined callback keep today's answer unless a
handle is passed to them or their name is in the identity family (`become_*`, `impersonate*`, `switch_user`,
`remember_me`, `restore_user`, `from_cookie` ...). (2) Gem internals are not read: a gem call that is given no handle is
assumed not to reach the request. (3) Only the handles listed above are known; code that gets at the session another way
the engine does not see (for example a Rack middleware added by a gem) is not modelled. Uses of a handle that are
harmless but not on the list (for example `Current.request_id = ...`, `request.variant = ...`) make the route
`unknown`: a false "needs review", never a false "protected".

Which callbacks, filters and middleware are read as authenticators at all (before the proven-form gate): known authenticators come from a table (`engine/tables.py`: Devise
`authenticate_<scope>!`, `http_basic_authenticate_with`, `authenticate_or_request_with_http_*`,
`doorkeeper_authorize!`, `require_login`, `require_authentication`, and
similar). A project definition with the same name is classified from its body
instead, so a no-op override is never trusted. Known auth middleware
(`Rack::Auth::Basic`, `Rack::Auth::Digest::MD5`, `Rack::JWT::Auth`) counts only
when it provably checks something: a credential block (Basic, Digest, Grape
`http_basic`, Rails `authenticate_or_request_with_http_*`) must compare its own
parameters against something (`==`, `secure_compare`, `authenticate`, a record
lookup) -- a missing, always-true or presence-only block is `unknown` -- and
`Rack::JWT::Auth` is `unknown` when it sets `exclude:`, `optional_routes:` or
`verify:` other than `true`, has a nil / non-literal secret, or any non-literal
option. `Warden::Manager` is not an authenticator (it only runs strategies and
never denies by itself). A project-defined middleware does not decide a route
(it is `unknown`).

A route constraint object (`constraints Foo.new`, `constraints Foo do ... end`) whose `matches?` provably does not
inspect identity is ignored for authentication, since a constraint only narrows which requests match: the route follows
its callbacks and the result carries a note. "Inspects identity" means: session, cookies, warden or the Authorization
header; a `current_*` / user / signed-in test or an authenticator call; dynamic dispatch or an unresolved call with no
receiver or on `self`; or a header, env or cookie read through any receiver (`[]`, `fetch`, `dig`, `get_header`,
`fetch_header`, `has_header?`, `key?`, `has_key?`, `values_at`, `fetch_values`) whose key is not a literal, checked two
calls deep. When `.new` has arguments (positional, keyword or block), a `matches?` that reads an instance, class or
global variable is not understood either, because the argument may be the check itself. A `matches?` is also not
understood when it may hand the request to code the scanner does not follow: a call other than a followed method of
the constraint itself that gets a block, `&x` (other than `&:name`) or an argument that is not a literal or a constant
(`$check.call(r)`, `CHECK.call(r)`, `@check.call(r)`, `Gate.ok?(r.subdomain)`), a `case` on the request with a constant
or other non-literal `when` pattern, or storing a non-constant value in a global, a class variable or another object's
attribute (also as one element of a multiple assignment such as `$r, x = r, 1`). Methods called on the request itself or on a literal (`%w[a b].include?(r.subdomain)`) may take values read
from the request, though not the request itself. Such a constraint, a class not
in the project, a partial or dynamic class, or one with no matching `matches?` leaves the route `unknown`.

Authorization evidence is recorded separately in `meta["auth"]["authorization"]`:
Pundit `authorize` / `policy_scope` / `after_action :verify_authorized`,
CanCanCan `authorize!` / `load_and_authorize_resource` / `check_authorization`,
and role checks guarding a deny.

## Rules

| Id | Severity | Trigger |
|---|---|---|
| RB-AUTHN-001 | high (non-GET) / medium | route with state `unprotected`, except anonymous-by-design names (login, register, token, callback ...), stock Devise routes, redirects and known admin mounts; project controllers reached through `devise_for controllers:` are checked like any other controller |
| RB-AUTHN-002 | medium, REVIEW | route with state `unknown`; also `config/routes.rb` that exists but yields no routes |
| RB-AUTHZ-001 | medium, REVIEW | route with state `anonymous` (an authenticator was skipped) that is state-changing or on a sensitive path; stock Devise flows (no project controller) are not reported, but a project controller reached through `devise_for controllers:` is. The action may still check an API key itself |
| RB-AUTHZ-002 | medium, REVIEW | `protected` route on a sensitive controller/path or action (admin, delete, approve ...) with no authorization evidence |
| RB-AUTHZ-003 | low, REVIEW | one finding per scanned project that lists every controller that includes Pundit without `after_action :verify_authorized` (or with it skipped by `skip_after_action` / `skip_after_filter` / `skip_callback :process_action, :after`), with the reason per controller; one finding per controller that uses CanCanCan without `check_authorization` (or with `skip_authorization_check`) |
| RB-AUTHZ-004 | high / medium REVIEW | a known admin tool (Sidekiq::Web, Resque, RailsAdmin, Flipper, PgHero, Blazer ...) mounted without authentication (`unprotected`), or with authentication that could not be determined (`unknown`) |
| RB-CSRF-001 | low to medium, REVIEW | no `protect_from_forgery` where the Rails version does not default it on (before 5.2), or `ActionController::API` with the forgery module; `skip_forgery_protection` / `skip_before_action :verify_authenticity_token` on a state-changing action; conditional `protect_from_forgery`; `with: :null_session` on a session-authenticated controller; a routed controller that is not a project class; a state-changing-looking action reachable by GET; a Sinatra app with sessions and no token-based protection |
| RB-IDOR-001 | medium, or low REVIEW | a record looked up by an id from the request, or by another value and then changed, with no ownership check found (see below) |

## Records looked up by an id (RB-IDOR-001)

This replaces the shared IDOR-001 for Ruby.

A lookup is `find`, `find_by`, `find_by_<id>`, `where(id: ..)` (also `"id = ?"` text), `exists?`, `get`, or
`destroy` / `delete` / `update` / `update_all` by id, with an id that comes from the request, followed through calls.
There is one finding per lookup line, naming the routes that reach it.

A lookup is **not** reported only when one of these forms limits it to the logged-in person. The list is closed:
anything else stays REVIEW.

- A chain from `current_<noun>` (or a variable only ever assigned from one) that stays inside what that model declares:
  `has_many`, `has_one`, `has_many through:` on the person, `has_and_belongs_to_many` on the person, a named `scope`,
  ordinary query steps and finders. After a finder only `has_many` / `has_one` of the record found. No `belongs_to` step
  (but for `current_user.<team or account>.<has_many>`), `unscoped`, `or`, `rewhere`, `merge`, or `where` with SQL text.
  - A named scope counts when its lambda is one expression that starts with a query step of its own (`where(..)`,
    `order(..)`), with no constant or other call.
  - An association is not declared when it has a block or `extend:` / `extending`, or when its name is defined any
    other way anywhere (`def`, `define_method`, `delegate`, `attr_*`, `alias`). With a computed method name anywhere,
    nothing is declared.
- A condition on the person in the same chain (`where(user: current_user)`), with no splat or computed key. Without a
  login, `current_user` and `current_user&.id` do not count.
- `policy_scope`, `authorized_scope` or `accessible_by` whose scope or ability puts an owner condition (below).
- `authorize` of that very record with the default policy class, when the policy method is one expression comparing the
  record's owner with the person: `record.user == user` or `record.user_id == user.id` (either order; also `owner`,
  `author`, `creator`), alone or joined by `&&`.
- An owner condition in a policy scope is `scope.where(user: user)` or `scope.where(user_id: user.id)`, with only
  narrowing steps. In CanCan every `can` rule that reaches the model needs that hash (`user: user`), and no block.
- A model that answers `record.user` (or `user_id`, `owner`, ..) with a method of its own gets no guard, policy or
  ability proof. A `can` rule for a constant that is not a class of the project makes the ability unreadable.
- Roles (`admin?`, `has_role?`), `||`, early returns, helpers and ternaries prove nothing.
- No `authorize`, policy or ability counts when the project defines `policy`, `policy_class`, `pundit_user` or
  `current_ability`, or when a `rescue_from`, `error` or `rescue` of a refusal does more than refuse.
- An own `authorize` method counts only when it is nothing but an owner guard on what it is given.
- A guard comparing the record's owner with the person, whose refusing branch only refuses (`head`, `raise`,
  `redirect_to`, a literal `render`, `return`). No role beside the comparison.
- Either check must come on every path, before anything else uses the record.
- CanCan's `load_and_authorize_resource`, declared in that controller with nothing but `only:` / `except:`, no `skip_*`,
  such an ability, loading the same record by the same parameter.

No policy, scope or ability counts on a route without a proven login, nor with `user ||= ..` or `user&.` in it; CanCan's
loader proves nothing for `id` on `new`, `create` or `index`; an ability that passes `self` on is not read.

A creating finder (`find_or_create_by`, `find_or_initialize_by`, `first_or_create`, `create_or_find_by`, `build`,
`new`, `create`) that a request value reaches is never quiet.

`current_<noun>` is no owner when any code of the project lets the request choose it: request data reaching
`session[..]`, `Current.x`, `current_x` or `@current_x`, or a definition reading a parameter, header or unsigned cookie
that is no credential; nor when the code assigns `current_<noun>.id`. When any request value is written into the session (`[]=`, `store`, `merge!`, `update`,
`replace`), no `current_<noun>` other than a person is an owner. A login checked by a password or a provider, or a
record the request creates, is not such a choice.

It is **certain** only when all of this holds:

- `current_user` is a `User` (its definition names no other model, and `devise_for` sets no `class_name`);
- the route requires the plain user's login, through one login mechanism, under no constraint, `authenticate` block or
  condition;
- the record is found by one id and nothing else;
- the write is `destroy` / `delete`, or an update with a value that is plainly the request's (`params[..]` or a
  `*_params` method that is nothing else);
- every step before the write is a plain load;
- the model is the person model or `belongs_to :user`, with no hook, `scope` or `delegate` that replaces a finder or
  write, nothing naming `Current` or the person, and it is changed from nowhere else;
- no tenant gem, session `SET` or own middleware is present, and nothing suggests a role guard.

A route with an id in its path or body also keeps one low REVIEW finding unless every read of that id is the key of a
scoped lookup, in code that was all read. For this proof views are not followed: a view, helper or class under `app/` outside the
controllers that reads the id or `request`, or takes `params` as a whole, keeps the finding; so do templates that are
not found, `__END__` templates, `layout :method`, `default_url_options` and error handlers that read the request.

Known limits (these stay quiet or unseen):

- `current_user.<team or account>.<has_many>.find(id)` is taken as scoped: every member of the same team or account
  may reach those records. The same holds for a guard on `account_id == current_user.account_id`.
- A `has_many through:` or `has_and_belongs_to_many` on the person counts, although the rows of a shared table may be
  other people's too.
- An id under a nested body key (`params[:comment][:user_id]`) is not looked at.
- A Sinatra regex capture that reaches a block parameter is not followed as an id.
- GraphQL resolvers are not judged.
- A person model that is not in the project, or whose associations come from a gem, gives REVIEW.
- Not seen beside an owner policy or rule: an STI subclass's own open policy or `can` rule, `Admin::Post` beside `Post`,
  `Ability.class_eval`, an `ApplicationPolicy#initialize` that replaces `@user`, and an error handler that renders
  `e.record` or rescues `Pundit::Error`. A `current_<noun>` chosen through an aliased session or a cache (`Rails.cache`,
  Redis) is still an owner, and an all-capitals model (`FAQ`) keeps only the low route finding.

### Records found by another column

A slug, a name or a user name can be guessed or read from a page, so `find_by` / `find_by!`, `find_by_<column>`,
`where(column: value)`, `destroy_by` / `delete_by` and `find_or_create_by` / `find_or_initialize_by` with a request value
are judged too. So is SQL text with a placeholder in `find_by` or `where`, also as an array (`=`, `IN`, `LIKE`, `ILIKE`,
`?` or `:name`, with `lower(..)` on either side). Always REVIEW.

- Reported only when a change of the record, or of something reached from it, is seen; the finding names its line:
  `update*`, `save`, `destroy`, `delete`, `toggle!`, `increment!` (also through `try`), `create` or `build` + `save` on
  its relations, `post.tag_ids = ..` / `post.tags = ..`, `Post.destroy(post.id)`, `Post.where(id: post.id).update_all`,
  `[post].each(&:destroy)` (also through a variable), another bang method, a model method that writes, or a call that
  says so by its name (`DeletePostJob.perform_later(post)`). **A read alone is quiet**, so a public page shown by its
  slug is not reported.
- The record is followed to the lookup's callers: a loader (also inherited), an `attr_reader` / `attr_accessor` of the
  class or its ancestors, `new(record)` inside the class that holds the lookup, a class method or a scope called on the
  model itself (`Post.by_slug!(x)`, `Post.slugged(x).first`).
- The lookup is counted in one analysis gap per project, which names the first places, when the record goes where it is
  not followed (`self.x =` or `other.x =`, a hash, a destructuring, `yield`, `instance_variable_set`, a job with the
  record or `post.id`, `new(post)` of a class that writes), or when its use could not be followed (a search lambda, a
  scope with no change seen).
- Quiet when the record is scoped or checked in one of the ways listed above for ids. SQL text counts like the hash
  form when it has no `OR` or `NOT`; `where` with `user_id = ?` in its text is also read as an id lookup, as before.
- Quiet when the request fills a column only its holder knows: `token`, `*_token`, `*_digest`, `*token_hash`,
  `hashed_*key`, `api_key`, `secret`, `otp*`, `passcode`, `invite_code`, `reset_code`, `verification_code` and the like;
  also `code` / `*_code` when the model, the column or the parameter says what it is for (invite, reset, confirm, verify,
  activate, otp, login, magic). Another `code` (a coupon, a country or a product) is no secret. SQL text with `OR` is
  never quiet for this. A fixed value in such a column checks nothing. `uuid` counts as an id, as before.
- Quiet for `email`, `username`, `login` or `phone` when `authenticate`, `valid_password?`, `authenticated?` or a
  secret or `code` of the record itself is checked on every path before each change. A new value for any name of the
  record ends the check, and in a callback a plain `return` is no refusal. A reset-request step that changes the record
  without such a check stays REVIEW.
- A lookup by an id and another column is the id's finding.

Not seen (quiet although the record may be changed; some are in the gap above, the rest leave nothing): a change made by
a service or presenter whose name and method do not say so; a model method without `!` that writes through another
object, or whose model is not under `models/`; an attribute set without `save`; a record that goes on through `tap` with
`it` / `_1`, a renamed keyword argument, a keyword argument of `new` (`Remover.new(post: post).call`) or an instance
variable of another object; what a class method finds, when it is kept in `@post` and then only used through
`attr_reader :post`; a `code` lookup over an association whose last scope sounds like a secret
(`@shop.orders.awaiting_confirmation.find_by(code: ..)`); a model's own `find_by_slug` that looks up inside an arrow lambda
or wraps the result (`[find_by(slug: s)].compact.first`); the result of a finder reached
through another class's instance (`Finder.new(slug).call.destroy`); a scope reached through an association or given the
person; `load_and_authorize_resource find_by:`, `rewhere`, Arel and `where.not`; a lookup whose columns come as a whole
hash (`find_by(params.permit(:slug))`), or SQL text with the value written into it (that line is reported as SQL
injection). Other SQL forms are not read: `CONCAT`, `CAST`, `::text`, `COALESCE`, `ANY`, constants and `squish`. An owner
check by the caller of a scope or class method is not credited. The change is followed by variable name without regard
to order, so it may name a line that runs on another path.

## Rules over the route list

Hints read off the finished routes (`engine/limits.py`, `engine/rules_routes.py`,
`engine/rules_inventory.py`). Route names are matched as whole words of the
controller, action or a path segment. One finding per cause, listing the routes
(the first 10, then a count). They read the auth verdict and never change it.

| Id | Reported | Not reported |
|---|---|---|
| RB-AUTH-003 | REVIEW, per controller: a login, token or second-factor POST route with no limit that covers it. A POST action that reads a password and checks it (`authenticate`, `valid_password?`, `authenticate_by`, `sign_in`) is a login under any name; a code or second-factor check is reported behind a login too | a login or token route that needs a login already; OAuth / SAML callbacks, sign-out, token refresh; a limit in one of the five forms below |
| RB-RES-003 | REVIEW, once per project: API routes and no limiting anywhere | a Rack::Attack throttle in one of the forms below (for any path), a `Rack::Throttle` / `Rack::Ratelimit` middleware, a `rate_limit` without a condition anywhere, or no API route |
| RB-DES-001 | REVIEW, once per kind: sign-up (also `users#create` open to visitors), password reset, invitation, voucher redemption, checkout or payment, code verification (POST / PUT / PATCH) | admin, webhook and settings routes; a flow covered by a limit or a captcha check; a route already listed by RB-AUTH-003 |
| RB-INV-001 | always REVIEW: `web-console`, `better_errors`, `binding_of_caller` or `letter_opener_web` that may be reachable outside development, with what was found (the gem's groups, the line that mounts or switches it on, its condition, a `Rack::Auth` that may not cover it) and what the tool does by itself; GraphiQL / Swagger UI mounted without a login. Something set up only in `staging.rb` is reported as staging | the code surely limits it to development and test (`if Rails.env.development?`, also around `draw`, a `return unless` guard, `case Rails.env`), a development or test group with no such mount outside it, or a login that is unconditional and covers the mount (an `authenticate` block, the engine's own `Rack::Auth`, Swagger UI basic auth) |
| RB-INV-002 | REVIEW: the same path in two API versions, the older one needing no login and the newer one needing it | equal states, a stricter older one, or a newer one that is unknown |

A route is left out as limited only when the limit has one of these forms, read
completely (`engine/limits.py`, `engine/throttle_forms.py`,
`engine/limit_evidence.py`). Nothing is run.

1. `rate_limit` with literal `only:` / `except:` or none, no `if:` / `unless:`,
   under no condition, in the controller or an ancestor.
2. A Rack::Attack `throttle` that production runs, whose block is one of:
   - the client address alone: `req.ip` or `req.remote_ip`;
   - that key under one condition of path and method comparisons with literals,
     joined by `&&`, that holds for the route;
   - that key under one call that gets a list of `{ controller:, action: }` pairs
     with the route's pair, plus the request, its path or method. The list is
     literals, or a constant or local set once and never changed, or `+` of
     such. The called method must be in the project and have the plain form:
     `recognize_path` with the request's method, then `list.any?` comparing
     controller and action (or `list.include?` of the pair).
3. A `Rack::Throttle` or `Rack::Ratelimit` middleware used without a condition:
   `config.middleware.use`, `use` in `config.ru` outside `map`, or `use` in the
   Sinatra or Grape app that serves the route.
4. `verify_recaptcha` as the condition of an `if` / `unless` / `&&` around or
   before the action's work, in the action or a callback, directly or through one
   helper that returns it; or `invisible_captcha` covering the action.
5. Devise `lockable`, with a lock strategy, on the model the route signs in.

Anything else that looks like a limit gives the REVIEW "no limit could be
confirmed" with the place and the reason: among others a negation, `else`, a
ternary, `next` or a second condition; a key the client chooses or may leave out
(`req.params`, `req.env`); a `track` or a fail-to-ban `blocklist`; another
captcha method, or a captcha answer that is stored; a Sinatra app without
`use Rack::Attack`; `Rack::Attack.enabled` not certainly true. When throttle
blocks are not one of the forms, the routes left over make one finding per rule
for the project. Limits in a proxy, a firewall or a gateway are not visible.

## Dependencies

The `deps` result (`deps_analyzer.py`, `engine/deps.py`, `engine/rules_sca.py`)
reads the Gemfile (or `gems.rb`), the lockfile (or `gems.locked`) and
`.ruby-version` of each application: every folder with a Gemfile or lockfile of
its own, except test, spec, example, sample, template, fixture, dummy and vendor
folders and folders of in-repo gems (a `.gemspec`). Nothing is run or fetched.

| Id | Severity | Certain | REVIEW |
|---|---|---|---|
| RB-SCA-001 | medium / high | the lockfile version of a gem is in an affected range of a bundled advisory | no lockfile and every version the requirement allows is affected; gem used only by development / test; gem from git or a path; lockfile out of step; the advisory depends on a setting, a mitigating gem or an unknown Ruby version |
| RB-SCA-002 | medium | Rails (lockfile) or Ruby (lockfile, `.ruby-version`, exact `ruby` line) series past its published end of life | known only from a requirement whose every version has ended; the project states different Ruby versions |
| RB-SCA-003 | medium / low | `http://` or `git://` source or remote | the same on a development-only or conditional gem; a git gem without `ref:` / `tag:` and no revision in a lockfile |
| RB-SCA-004 | medium / low | -- | application without a lockfile, or a Gemfile gem missing from it. Gem libraries (gemspec) are not reported |
| RB-SCA-005 | medium | two global `source` lines | two sources under conditions |

One finding per gem and locked version lists all its advisories.

**The advisory list is short.** `engine/data/rb_advisories.json` holds 25
well-known advisories, each checked on its rubysec page, and the end-of-life
dates of Ruby (ruby-lang.org) and Rails (rubyonrails.org), dated in the file
(`as_of`). It is never updated at scan time, so anything newer or less known is
missing. `--sca` (osv-scanner, its own `SCA-001` result) does the full
matching; with it, a gem in this list can appear in both places. Every `deps`
result says in its notes how far known vulnerabilities were checked, or that
they were not and why. Sinatra and Grape publish no end-of-life dates, so their
versions are not judged. JRuby and TruffleRuby versions are not judged either.

A Gemfile is read, not run. A statement that could add gems and cannot be
followed (a loop, a helper call, a computed name or version) is an analysis gap,
and a gem whose group could then not be told is REVIEW.

## Non-HTTP entry points

`engine/entry_points.py` lists ActiveJob and Sidekiq `perform`, Resque
`self.perform`, rake tasks, ActionCable channel actions, ActionMailbox
`process` and the fields of GraphQL root types, with no finding of their own.
Request data is followed into one only from a call in the project (see "Taint
findings"). `whenever` / `sidekiq-cron` schedules are not read.

The old name-based AUTH-001 check is gone. Severity is `high | medium | low |
info`; `confidence` is `REVIEW` whenever the verdict depends on something the
engine could not resolve.

## Settings and secrets (the `config` result)

`engine/config.py` reads settings in the order Rails applies them:
`config/application.rb`, `config/environments/production.rb`,
`config/initializers/**/*.rb` by name, then `after_initialize` and `on_load`
blocks; Sinatra `set` / `enable` / `disable` / `configure` per app, `config.ru`
included. A hash of cookie options held in a variable or constant is read when
it is a literal assigned once, else it is a gap. Of `secure_headers` only the
literal `csp`, `csp_report_only` and `x_frame_options` of
`Configuration.default` are read (REVIEW). Nothing is
executed, and YAML is read line by line. Development and test settings, and
the settings files of engines and gems, do not count.

A finding without REVIEW needs all of these: a literal value (or a constant
assigned once to one); a line that runs on every production start (no
condition the environment does not decide, loop, rescue, `&&` or method around
it); no later write that changes it; and a claim that is a weakness by itself.

| Id | Certain | REVIEW |
|---|---|---|
| RB-CFG-001 | `consider_all_requests_local = true`; Sinatra `show_exceptions` on | an `ENV` default that turns it on; Sinatra environment set to development |
| RB-CFG-002 | allowed hosts cleared (or `/.*/` added) after some were set; Sinatra protection off | the same behind a condition. `config.hosts` never set is not reported: Rails sets none in production |
| RB-CFG-003 | `X-Frame-Options` removed without a CSP `frame-ancestors`; CSP with `unsafe-inline` scripts and no nonce | no CSP at all (not for API-only apps or with `secure_headers`); report-only; headers replaced in an initializer |
| RB-CFG-004 | rack-cors echoing every origin (`/.*/`, a block that only returns true) with `credentials: true` | `origins '*'` (also as an `ENV` default), a block that is not a comparison with fixed hosts, or any origin on a path that does not look public |
| RB-CFG-005 | `permit_all_parameters = true` | behind a condition |
| RB-CRY-004 | `force_ssl = false` in production and no `ssl_options` | not set or read at run time (one finding, not also RB-SESS-001); `assume_ssl`, a controller `force_ssl`, an `ENV` default or the SSL middleware taken out of the stack (`delete` / `swap`) |
| RB-LOG-001 | a written filter list that does not cover `password` | no filter list; a list with entries that cannot be read |
| RB-LOG-005 | -- | a written `:debug` log level |
| RB-SESS-001 | `httponly: false`; `same_site: :none` with `secure: false` while TLS is not forced | `secure` not set while `force_ssl` is off; `ssl_options` that turns `secure_cookies` off, switches the redirect off (`redirect: false` or an `exclude` that is always true: cookies lose the Secure flag too) or cannot be read |
| RB-AUTH-001 | Devise `password_length` minimum below 6; `stretches` below 10 | a minimum of 6 or 7 (6 is what the generator writes); `paranoid = false`, `lock_strategy :none`, long `reset_password_within`, per-model overrides |
| RB-SEC-001 | a value of a real key shape or a private key in a file production uses; a literal password of `http_basic_authenticate_with`, or one an HTTP basic block compares its password parameter with; `master.key` or a production key tracked by git | other literals under secret-sounding names, `ENV` fallbacks included; other comparisons with a literal in those blocks; any literal under a name that ends in password, passwd, pwd, passphrase or secret. Names that describe a secret, and other plain words in `app/`, are left out |
| RB-XSS-004 | `escape_html_entities_in_json = false` | the same through `config` in an initializer |
| RB-DESER-001 | `cookies_serializer = :marshal` | `:hybrid`; no serializer set on a version that defaults to Marshal; `use_yaml_unsafe_load` |

RB-SEC-001 also reads the key argument of `JWT.encode` / `JWT.decode`,
`OpenSSL::HMAC` and Rails' message verifier and encryptor. It does not report
a password literal with spaces (`'correct horse battery staple'` reads like a
label), except in `http_basic_authenticate_with`; every `config` result says
so in its notes. A value that starts with `/` counts as a path only when all
its parts look like words.

RB-CRY-001 needs no telling argument name when the digest goes to, or is
compared with, a password column. RB-MASS-002 reads the secret columns from
`db/schema.rb`. A model whose table is not there (`db/structure.sql` is not
read) is reported only for `has_secure_password`; any other one that is sent as
a whole record is named in the notes. The notes also list what RB-INT-003,
RB-ERR-003, RB-RES-001 and RB-AUTH-002 can miss.

RB-SEC-001 never holds the secret's value. The HTML report quotes no lines for
any finding of the `config` result: settings files hold secrets, so the file
and line are all it shows. A tracked key file that the infra `repo_files` check
also lists is reported once, here. The secret rule reads its YAML files with a
small reader; a value under a secret-sounding name that it cannot follow is an
analysis gap.

Limits: a setting written by a method, a gem, `config.send` or a file that is
`require`d from the config files is not seen; a value from `ENV`, credentials or
a method is unknown and is reported only when a literal it can fall back to is
dangerous; `staging` and other environments are not judged.

## Code rules

These read the code itself and need no request flow. They never read test, spec, seed, `db/`, `vendor/` or generated
files, development and test settings, or a branch that `Rails.env` rules out in production. RB-INT-003 and RB-RES-001
go with their route's framework result; the others are in the `config` result.

Only RB-XXE-001, RB-CRY-001, RB-INT-002 and RB-MASS-001 are ever certain.
A certain finding is also unconditional: no `if`, `case`, ternary, `&&` or `||` around it, no earlier guard
clause, not in a `rescue` and not in a method that nothing calls. Anything else is REVIEW.
Sinatra `configure :development` / `:test` blocks are not read; another environment's block is a condition.

| Id | Certain | REVIEW |
|---|---|---|
| RB-XXE-001 | a Nokogiri / LibXML parse call with `NOENT` | `DTDLOAD`, `default_substitute_entities = true`, raised REXML limits, `NOENT` outside a parse call |
| RB-CRY-001 | the plain MD5 / SHA1 / unsalted SHA2 of a password, with nothing around it, written to or compared with a record's password or digest attribute | other password hashing, a token made with MD5 / SHA1 |
| RB-CRY-002 | -- | DES, RC4, RC2, ECB, triple DES, a fixed or missing IV (key wrapping and file formats force these) |
| RB-CRY-003 | -- | `rand` / `sample` for a token, code, password or salt |
| RB-AUTH-002 | -- | request value or method parameter compared (`==`, `!=`, `eql?`, `casecmp?`) with a secret by name (attribute, constant, setting, ENV or credentials, also inside interpolation or `+`); a secret-named request value against a literal of 8+ characters; a plain `password` column |
| RB-AUTH-004 | -- | unverified or `none` decode; algorithm from the token. The text says where a verified decode was seen. A missing `algorithm:` is not reported: the gem pins HS256 |
| RB-AUTH-005 | -- | user id written into the session with no unconditional reset in the method, callback or helper |
| RB-ERR-001 | -- | dropped error around a check call, `nil` / `false` answers in a callback included |
| RB-ERR-002 | -- | broad or unrecognised rescue, `rescue_from`, Sinatra `error` sends the exception or its text |
| RB-ERR-003 | -- | a callback, `authorize*`, predicate or validation method goes on after it raises |
| RB-ERR-004 | -- | `rescue_from StandardError` / `Exception` answering with a success status |
| RB-INT-001 | -- | a third-party script or stylesheet without `integrity` in a `.rb` file. **ERB, Haml and Slim templates are not checked by this rule** |
| RB-INT-002 | `VERIFY_NONE` / `verify: false` on a Net::HTTP, Faraday, HTTParty, RestClient, Excon, Redis or OpenSSL client connection | unknown receiver, other libraries, mail settings. A server's verify mode is not reported |
| RB-INT-003 | -- | webhook route where nothing compares or verifies the request (followed into methods); a check that cannot be read is named |
| RB-LOG-002 | -- | `params`, `request.headers`, `request.env` or a secret-sounding value written to the log |
| RB-LOG-004 | -- | one finding listing `rescue_from` handlers of auth errors that do not log |
| RB-MASS-001 | `permit!`, raw `to_unsafe_h` / `to_h` or a permit list of all columns reaching a record write, directly, through one local, one `*_params` method or `expose`, with no callback or `params` override that may change `params` | not proven to reach a record; a filter callback or `params` override that may change `params`; privilege key in `permit`, at any depth, named by its path such as `membership.role` (not in admin-only controllers). `expect` is not read |
| RB-MASS-002 | -- | a whole model rendered as JSON while its table has secret columns, unless its own JSON is proven to leave them out |
| RB-RES-001 | -- | an index action returns a whole table (a date window needs a lower bound) |
| RB-RES-004 | -- | one finding per class listing outbound calls with no timeout. Request-controlled sizes are not traced |

## Taint findings

### How request data is followed

Each route is run in the framework's order: callbacks or filters, then the action. Request data is followed across
assignments, instance variables, blocks and project methods (callbacks, concerns, services, models, helpers), and into
a job or mail that the code itself queues (`perform_later`, `perform_async`, `deliver_later`). The templates the action
renders are then read with the same values (see "Views"). Code no route reaches is read on its own.

### Sources

- `params`, also in a Sinatra or Grape app, and Grape's `declared(params)`. `params[:controller]` and `params[:action]`
  are not sources: the Rails router sets them. In Sinatra and Grape the client sets them, so they count there.
- `request`: the body, the query string and parameters, headers, cookies, the user agent, the path and the URL.
- `request.env` / `env` keys the client writes (`HTTP_*`, `QUERY_STRING`, `CONTENT_TYPE`, `rack.input`, the path keys),
  and `headers[...]` in Grape. OmniAuth's `omniauth.origin` and `omniauth.params` are among them: the visitor sets them.
  `omniauth.auth` is the provider's answer and counts as another service's response (RB-CONSUME-001, REVIEW).
- `cookies`. Signed and encrypted cookies only give REVIEW.
- Stored data and the responses of HTTP clients (see below). These only give REVIEW.

**`expose` (decent_exposure).** `expose(:u) { .. }`, `expose :u do .. end`, `expose :u, -> { .. }` and `expose!`, in a
controller, a parent or a concern, are read as a helper method of the controller: actions, callbacks, other exposes and
views call it. A bare `expose :post` is a stored record of the model (`expose :posts`: its records); where the project
defines `post_params`, also what those build (REVIEW). With any other option, argument or block parameter, a call of it is
never certain and a gap names it; so is a name that is not literal, or a bare one with no model. Ownership of the record a
bare `expose` looks up is not judged.

A name may have several values: each `expose` of it anywhere in the hierarchy of a controller that has it, and what
`self.u =` assigns there. Each is judged by itself, the findings are united, and none is certain; this holds too where
Ruby would take only one, as when a subclass exposes a parent's name again. Nor is any `expose` certain in a project
whose Gemfile and lockfile do not name `decent_exposure`. Limits: where one value is a record and another is request
data, a column read off the name is judged on the request data only; what `self.u, other = ..` assigns is not read back
(the name is not certain, but that value is not followed).

**Devise path hooks.** With `devise` in the project, every value returned by `after_sign_in_path_for`,
`after_sign_out_path_for`, `after_sign_up_path_for`, `after_inactive_sign_up_path_for`, `after_update_path_for`,
`after_resetting_password_path_for`, `after_confirmation_path_for`, `after_omniauth_failure_path_for`,
`after_accept_path_for` or `after_invite_path_for` of a controller is judged as a `redirect_to` target (RB-REDIR-001).
It is certain in a subclass of a Devise controller, and for sign in and sign out also in what
`ApplicationController` has; otherwise REVIEW (Devise's controllers define the other hooks themselves). A column of the
record the hook is given, or of another record, is stored data and only REVIEW; given to a `*_path` route helper it
stays inside the application and is not reported (a `*_url` helper is). A column that cannot name a host in practice, such
as an e-mail address or an enum, is reported like any text column. An instance variable the hook reads but
does not set is not followed, and is named in a gap.

### Rules

| Id | Severity | When |
|---|---|---|
| RB-INJ-001 | high | request data in SQL text |
| RB-INJ-002 | high | request data in a system command |
| RB-INJ-003 | high | request data evaluated as code, or naming the method or class to use |
| RB-INJ-004 | high | request data rendered as a template (`render inline:`, `ERB.new`, a Sinatra template string) |
| RB-INJ-005 | high | request data in an LDAP filter; REVIEW in `Net::LDAP::Filter.eq` / `ne` / `ge` / `le`, which do not escape it |
| RB-XSS-001 | high | request data in `html_safe` / `raw` / `<%==`, in a Sinatra response body, or written into markup outside quotes |
| RB-XSS-002 | medium | request data as the target of `link_to` and its relatives, or at the start of a link attribute in a view |
| RB-XSS-003 | medium, REVIEW | `html_safe` / `raw` / `<%==` (or Sinatra's unescaped `<%=`) on a value that is no literal, where no request data was followed to it |
| RB-XSS-004 | medium | request data in script output (a JSONP callback name, a `<script>` or `on*` attribute of a view) |
| RB-PATH-001 | high | request data in a file path |
| RB-REDIR-001 | medium | request data chooses a redirect target, also through `head location:` or a `Location` header |
| RB-SSRF-001 | high | request data chooses the address of an outbound request |
| RB-DESER-001 | high | request data deserialized into objects |
| RB-LOG-003 | low, REVIEW | request data written to the log |
| RB-CONSUME-001 | medium, REVIEW | the response of another service in SQL, a command, code, `Marshal` / YAML, a redirect or HTML |
| RB-MASS-001 | high | unfiltered parameters written to a record, or a privilege attribute permitted (see "Code rules") |
| RB-IDOR-001 | medium, or low REVIEW | a record looked up by a request id without an ownership check (see "Records looked up by an id") |

There is one finding per rule, file and line (RB-IDOR-001: per lookup, or per route). A flow finding shows the path from
the source to the call, and names up to three of the routes that reach it.

### What makes a finding REVIEW

A flow finding **without** REVIEW needs all of this; anything else is REVIEW:

- the value is a parameter, the body, a header or an unsigned cookie, as the client sends it. Values the server or a
  proxy shapes are not (`request.host`, `request.url`, `request.path`, the referer, the client address, `Host` and
  `X-Forwarded-*` headers);
- the dangerous call is one the engine knows, with the value in the dangerous position;
- a route reaches it, and every callback or filter of the route was read (a missing Devise `authenticate_*!` or
  `verify_authenticity_token` callback is the one exception);
- every step between is read: no call that could not be resolved, no filter or rewrite;
- nothing may have rejected the value: no condition or early exit that asks about it (presence tests aside), no call that
  takes it and whose result is thrown away, no callback that may not run, no route constraint that may read it. The same
  holds where the result is kept (`r = reject_bad(params[:q])`) and the call is the project's or unknown: it counts
  unless the method is read in full and provably neither raises, redirects, halts nor changes the value (known
  libraries, view helpers and a model's own query methods are not checks);
- `params` is not written, or handed to code that might write it.

Always REVIEW, never certain: signed and encrypted cookies, stored data, log lines, code no route reaches, code after
an unconditional `return` / `raise`, under `if false` or a development or test check, after a guard that leaves outside development
and test (`return head(404) unless Rails.env.development?`, also as a `before_action`, and after a call of a method
that holds such a guard), or behind a callback that always
ends the request; a link whose text starts with `/`, `http:` or `https:` (it cannot be a script URL, but `/` followed by
input may become `//host`); a URL helper given options that may name a host (`posts_url(opts)`, `url_for(record.url)`);
on Rails 7 defaults, a redirect without `allow_other_host: true` (Rails refuses other hosts);
raw SQL through Sequel, pg, mysql2 or sqlite3; `head location:` and a `Location` header set by hand;
`response_body=`, `PTY.spawn`, `CSV.foreach` / `open` / `read`, `get` / `post` of a class that includes HTTParty,
`sum` / `average` / `minimum` / `maximum` of a column from input; a value read back from `session`, `Current` or an
interactor's `context` where some code writes a request value to that name; a Grape param under a validator or type that
is not read, and HTML from a Grape API. A raise that is rescued leaves the value unchecked. Data sent to jobs, channels
and mailers by something outside the project is only counted in a note. A method called on a relation or association
whose model cannot be told is followed into the one to four models that define it (REVIEW), and named in a gap when
there are more.

### Guards that count

A guard cleans only the value it tests: a variable or one `params[:key]`.

| Guard | Safe for |
|---|---|
| `==` with a literal; `include?` / `member?` / `key?` / `has_key?` / `in?` on a literal list, set or hash (or a constant defined once and never changed); `case` with literal `when` | everything |
| `Integer()`, `Float()`, `BigDecimal()` | everything |
| a pattern anchored `\A ... \z`, without options, of one class over letters, digits, `_` and `-` | everything but code and template |
| `URI.parse(x).host` compared with a literal or a fixed list | redirect and outbound address |
| `x.start_with?(base)` where `x` is an expanded path and `base` ends in `/` | file path |

The guard may be an `if`, an early exit, or a project method that raises or returns the test (two calls deep).

Cleansers: `to_i` / `to_f` (everything); `quote`, and what `sanitize_sql*` binds to a statement of an array (SQL; a string
comes back unchanged and is judged like any other); `shellescape` (command); `h`,
`html_escape`, `sanitize` (HTML); `j` (inside a quoted script string); `File.basename` (path); `url_from` (redirect and
link); `CGI.escape` / `url_encode` (redirect, outbound address, link, path, HTML); `inspect` and `to_json` (log).

Look-alikes that do not count: `^...$` anchors, a pattern that allows `.` or `/`, a list read at run time,
`start_with?` on a path that was not expanded or under a base without `/`, `Regexp.escape`, and `permit`. A check the
engine does not understand leaves the finding in place as REVIEW.

Also not reported: `%d` in a format, numeric route constraints, Grape params typed as a number, boolean, `Date` or `Time`
(`String`, `Symbol` and other types are reported), a readable Grape `values:` or
anchored `regexp:`, `only_path: true`, redirects and links to the route helpers below (and to a project method proven to
return only what they give), to a record or association (also the record of `if x.save` / `if x.update(..)`), or, for a
link, starting with a fixed path (`/a...`) or a fixed host followed by `/`, `render` of an object made on the spot
(`Component.new`), names for `send` / `constantize` from literals, Arel nodes and symbols in SQL calls, a relation or
record of a known model in a SQL call, `raw t(".key")` with a written key (also through a project `t` that only gives
back a translation), `html_safe` inside a body that is not HTML, and ActiveRecord hash or placeholder conditions.

### Views

ERB templates are turned into Ruby with the same line numbers and read after the action, with its instance variables,
`locals:`, `params`, `request` and `cookies`. Followed: the implicit view when the action may not have answered,
`render` with a name, `action:`, `template:`, `partial:` (`locals:`, `collection:`, `object:`, `as:`), a record or a
collection, `layout`, `yield`, `content_for`, nested and layout partials, `helper_method` methods and `app/helpers`,
ViewComponent sidecar templates, mails the code sends, and Sinatra's `erb` (also after `__END__`). Grape has no views.
A partial, a `yield` or a `content_for` block takes the context of the place it lands in: rendered inside a script or a
tag, it is read as part of it.

Sinatra's ERB escapes nothing by itself, so in a template a Sinatra app renders `<%= x %>` counts as `<%== x %>`. It is
read as escaped only when `escape_html: true` is proven (a literal `set :erb` of the app or a class it inherits,
unconditional and not changed, or in the render call) and erubi is in the bundle. A setting that cannot be read, or no
erubi, makes those findings REVIEW with the reason. So does a response that may not be HTML (a `content_type`
anywhere in the route, its filters or helpers, or in the render call), for every output of the template. An output that is a whole call to `h`, `html_escape`,
`escape_html`, `escapeHTML`, `url_encode`, `CGI.escape` or another template is read as escaped; an app's own `h` is
followed. Haml and Slim defaults are not modelled. In the table, "escaped" means Rails, or Sinatra with escaping on.

Where an output lands decides what is dangerous there:

| Place | `<%= x %>` (escaped) | `<%== x %>`, `raw x`, `x.html_safe` |
|---|---|---|
| text, a quoted attribute | never reported | RB-XSS-001 |
| the start of `href`, `src`, `action`, `formaction`, `data` | RB-XSS-002, REVIEW | RB-XSS-001 |
| an unquoted attribute, a tag or attribute name, `srcdoc` | RB-XSS-001, REVIEW | RB-XSS-001 |
| `<script>`, `on*`, `javascript:`, `javascript_tag`, `.js.erb`, an `on*:` option of a helper | RB-XSS-004, REVIEW (`j` inside a quoted string is quiet) | RB-XSS-004 |
| a `data:` page in `iframe` or `a`, a meta refresh address | RB-XSS-001 / 002, REVIEW | RB-XSS-001 |
| `.json.erb`, `.text.erb`, `.csv.erb` | no HTML or script finding | no HTML or script finding |

An escaper counts only in the context it is made for: `j` / `escape_javascript` protect inside a quoted script
string, not in bare script code and not in HTML (`raw j(x)` is RB-XSS-001); `h` in a script is REVIEW.

A link is quiet when the address cannot begin with the value: after a fixed path, host, `#` or `?`, for a route helper
whose arguments cannot be a Hash (text, a number, `to_s`, a plain column or a method proven to return text), for a
record or a `belongs_to` / `has_one`, for a `{controller: .., action: ..}.merge(..)` that no host can be merged into,
and as the address of an image, video or audio (no script runs there); `"/#{x}"` is REVIEW. A name is judged by the
class of its receiver when that is known, else by every meaning it has in the project. `f.select :x, choices` of a form
is no SQL, and `render` of the `has_many` of a known class is no file path. Text given to `javascript_tag`,
`content_tag(:script, ..)` or `tag.script` is script output. A view finding is **certain** only for request data in `raw` / `html_safe` /
`<%==` or Sinatra's unescaped `<%=` (in a script also `to_json` when the app switches `escape_html_entities_in_json` off), in a template a route
provably renders. It is REVIEW when the template could be more than one file, when a `respond_to` lists no HTML format,
when the layout or the render call is conditional in a way that is not proven, for mail, and for a template no route
renders.

In templates and in Ruby code a bare `x_url` / `x_path` counts as a **route helper** only when the route table
certainly defines that name (`resources` / `resource`, `member` / `collection`, `as:`, namespaces, nesting, `root`, a
verb with a plain path) and the project's code gives the name no meaning of its own (`def`, `delegate`,
`define_method`, `attr_reader` ...). Asset helpers, gem helpers, names made by `direct`, routes under a condition, an
unknown block or an engine, and nouns whose plural Rails may not form plainly do not count; with a `resolve` in the
routes, `url_for(record)` does not either. A method gives back a record only through a finder chain that starts at a
known model, with nothing in between but plain query calls and its associations.

**RB-XSS-003** is read from the text of the code and of the templates. Quiet: literals, `t("key")` with literal
arguments, Rails' HTML builders (`content_tag`, `tag`, `link_to`, `safe_join`, `sanitize`, `simple_format`,
`button_tag`, `image_tag`, `render`, `capture`, `content_for`, `yield`), a constant of literals mapped into markup, escaping helpers, numbers and route helpers,
`to_json` / `json_escape` outside attributes while escaping is on, arithmetic with a written number, `strftime` with a
written format, a lookup in a constant that holds only literals, and a file read from a literal path. More than 50 in
one project are all listed, with one note that says how many.

**Haml and Slim** are not modelled: each file is a gap, and each `!=`, `==`, `.html_safe` or `raw` on something that is
not literal is RB-XSS-003. A missing template, a target chosen at run time, a layout chosen by a method, a cycle and a
template that cannot be read or parsed are gaps. A note names what else the project renders that is not followed:
ViewComponent `erb_template`, Phlex views, `ApplicationController.render`, `helpers.render`, a `.render` of another
object in a template, `content_for` with a value written in Ruby code, and `flash` values written where escaping is not
enough.

**Stored data.** A record or relation looked up by a request value (`find`, `find_by`, `where(..).first`, an association
of it) is not the request: it carries a weaker mark, and so does every attribute read from a record. It is reported
(REVIEW, "stored data from a record") at SQL, a command, code, a template, a file path, an outbound address, a redirect
to a column, raw HTML, a link target and deserialization; not for a redirect or link to the record itself, or a log line.
Columns that `db/schema.rb` declares as numbers, booleans or dates, and `id` / `*_id` without a schema entry, carry no
text. A record built or changed with request attributes keeps the request's own mark. Inside a model's method,
`self[:col]`, `read_attribute`, `attributes["col"]` and `super` are the column, the same as its bare name. Responses of
HTTP clients are reported as RB-CONSUME-001.

**Records in loops.** What walks a model or a collection of records (`each`, `find_each`, `find_in_batches`,
`in_batches`, `for`, `map`, `each_slice`, `group_by`, after `to_a` / `sort_by` / `page`, through `policy_scope`,
`Rails.cache.fetch`, a helper that returns a relation, `[User.first, User.last]`) is given records of that model: they
carry the stored mark, their text columns and computed methods are followed, and the limits above apply. A collection
that request data was also put into is not treated as quiet records. `current_user`, `current_account` and so on are a
record of the model of that name.

**Kept addresses.** `session.delete(:return_to)` and `session[:return_to]` are reported where the project writes the
referer, a parameter or the request URL there; keeping only `request.path` or `request.fullpath` is not.

## Analysis gaps

Everything the engine could not evaluate is recorded as an analysis gap
`(file, line, reason)` and shown in the report. Each gap is reported once, in
the first Ruby result. The engine records gaps for, among others:

- one note for each of decent_exposure, Mongoid and Draper, when the project uses it, naming what is not followed;
- files that cannot be read or parse with errors (the partial file is still
  analyzed, nothing it is missing is treated as absent);
- routes: non-literal paths, options, `only:` / `except:`, loops over runtime
  data, conditionals and `case` in route files, `draw` / `concerns` targets
  not found, unevaluable Devise options, engine routes files not found, a
  route target (controller or action) not found or in a partially analyzed
  class;
- Sinatra / Grape: non-literal route paths, versions, namespaces, `set` keys
  and helpers, middleware or DSL inside a conditional or method, regex
  filters under a prefix, an app mounted with different middleware stacks;
- auth: every route whose state is `unknown` (the first reason), and a
  resolver that raised;
- a controller that is not a project class (CSRF not verified);
- a Grape API mounted in Rails when the grape analyzer does not run;
- Gemfile statements that cannot be followed, a lockfile or rake file that
  cannot be read, and an unreadable advisory table;
- an inline login check looked for only in the first 120 statements of a very long method;
- taint: a route or method whose analysis failed or ran out of time, callbacks that are not followed; a template that
  is missing, unreadable, broken, Haml or Slim, or a render target chosen at run time;
  request data written to `session`, `Current` or `context` in a way that is not followed.

## Known limits

### Not reported yet

Remove a line once it is repaired.

**No finding in these places is not an all-clear.** They came up when four real applications were read by hand, and several
are common. Only some are named in a note of the report, so search for them by hand:

- A sensitive column in `params.expect(..)`, or in a `permit` list held in a constant or method
  (`permit(membership: ROLES)`).
- The record a bare `expose :post` looks up by id is not judged by RB-IDOR-001 (named in the gap for the library).
- `expose` blocks that use each other in a circle are cut after a few rounds: a finding inside one can be missing or
  REVIEW. A gap (`no fixed point for ..`) names the block.
- Common with these libraries: a Mongoid `field` used in a method of its own model (`HTTParty.post(addr)`), a Mongoid
  relation inside a loop (`p.svc.url`), records in Draper's `decorate_collection`, and `h.link_to`, `h.raw` or
  `helpers.raw` in a decorator.
- Common, low risk: a log value given as a keyword or a hash (`logger.info("m", error: params[:e])`).
- Rare: `instance_variable_set` with a name from the request; a column that decides about rights under a name that does not
  show it (`permit(:github)`).

Further open points where the scanner says nothing although there is a risk:

- A request value as the attribute name in `Net::LDAP::Filter.equals`, `begins`, `ends` or `contains`: **not reported**.
- `where("a = %s", x)` and `where(["a = %s", x])`: a `%s` outside quotes is not safe there, and it is **not reported**.
  The same holds for `sanitize_sql_array([SQL, x])` when the text of the statement is not in the array itself.
- `File.basename("..")` and `CGI.escape("..")` are still `..`: a path built with either is **not reported**, so one
  level up stays reachable (`rm_rf(File.join("u", File.basename(name)))`).

### Other limits

- A class macro of the project that skips the login check is not noticed when a module hook calls it
  (`def self.included(base); base.open_up; end`), nor when it is reached through `inherited` or `super`: a false `protected`.
  `included do open_up end` is noticed.
- `allow_browser`, `content_security_policy`, `permissions_policy` and `http_basic_authenticate_with` with an `if:` are read
  in the class body only, not in a class macro, a hook or another file. The `block:` of `allow_browser` is not read, nor is a
  controller reached through a second constant (`K = ApplicationController; K.protect_from_forgery ...`).
- Only `devise_for` keys the engine knows are evaluated; an unknown or non-literal key (for example `path_names:`) becomes an analysis gap and the default paths are assumed.
- Haml and Slim templates are not modelled: only their unescaped outputs are listed.
- `set :erb, escape_html: true` in a Sinatra app leaves a gap.
- A bare view helper such as `link_to` in a controller is reported, although it would fail at run time there.
- `helpers.link_to` and `view_context.link_to` in Ruby code are not seen.
- There is no rule for response header injection. Only a `Location` header is judged, as a redirect.
- A Grape API mounted by `map` in `config.ru` is listed without the `map` path.
- Views: an app helper that calls a controller `helper_method` which reads request data is a gap, not followed. One
  that calls `controller.x` or `controller.send(:x)` itself is silent.
- Views, silent: the block form `javascript_tag { .. }`, `helpers.javascript_tag` / `view_context.javascript_tag`,
  `send(:helper)` in a template, `x = render 'a'` printed later inside a script, the `yield` of a layout partial inside
  a script, `flash` through a variable or `link_to`, `on*` options given through simple_form or `**opts`, `src:` of
  script tags, and a subclass that overrides an association with text.
- Views: locals of a `render` written inside a method or helper are not followed; `flash` is not traced; in a script,
  whether a place is inside a string is read from the text around it, without the branches of the template.
- `mount` ignores inline `constraints:` / `defaults:` options; an engine's
  routes are looked up from its `lib/` directory only.
- A Rack middleware is matched by its constant name only, across mounts.
- A `skip_after_action` nested in a block, conditional or `with_options` still makes the controller's auth `unknown` (conservative); top-level ones do not.
- Callbacks given as `method(:name)` objects and a `private_constant` /
  `module_function` / `protected` sym are handled conservatively; a gem
  concern that is not in the repository makes the route `unknown` when its name is auth-like, and is assumed not to
  authenticate otherwise (callback rule).
- A heredoc opened inside another heredoc's interpolation, whose body lies inside that outer heredoc, is not read by the
  parser; its value is unknown, and its text counts as part of the outer heredoc.
- Default values of optional and keyword parameters of methods, blocks and lambdas are kept (`MethodIR.defaults` and
  `Block.defaults`) and the callback rule checks them: a default counts as assigned to its parameter, its text is
  tested wherever the method body's text is, and a call, skip or authenticator that appears only in a default is seen
  by the callback walkers, so it can only move a route towards `unknown`, never to `protected` or `anonymous`. The
  taint rules use the same fields.
  A default that is neither a literal nor a pure read (anything but `page = 1`, `q = params[:q]`, `opts = {}`; a call
  such as `Time.now` is not one, because the class may be redefined) runs
  before the body: an action method or route block with one is `unknown` instead of `unprotected`, a guard behind it
  is not trusted, an identity method or path helper with one is not trusted, and a `use`, `draw` or
  `require 'sinatra'` found only in a default is recorded with a gap.
- A project method chain deeper than four calls (an unresolved call reached through more than four project methods)
  stays `unknown` under the callback rule.
- Authorization is recorded as evidence, not proven: `authorize` is trusted
  only as "an authorization call exists", and `rails_auth_note` reports a
  controller's presence of an authenticator, not subclass re-declarations.
- The Rails route DSL is evaluated statically; a route table generated at
  runtime is a gap, not a route.
- Admin-tool mounts can be reported by both RB-AUTHZ-004 and RB-AUTHN-002.
- On large real applications nearly all routes were `unknown` in acceptance testing: custom route constraint objects that inspect identity or cannot be resolved,
  `define_method` / `alias_method` of common names anywhere in the project, `send` with a computed name in a shared
  concern, and callbacks that call framework-provided methods the engine does not model all leave routes `unknown`, and one
  unresolvable global callback with something auth-like about it makes every route that inherits it `unknown`.
  `protected` is only reported for the proven forms above, so most routes of an application with its own
  authentication code are `unknown`; that path is backed by synthetic fixtures. This is deliberate: a false
  "needs review" costs less than a false "protected". The engine reports `unprotected` for an
  unresolved callback only under the callback rule above. The console prints a per-state route count (`auth states: ...`); the
  JSON, HTML and SARIF reports carry every analysis gap.
- A Grape API mounted by a `mount` the scanner does not follow as part of a Grape class (an engine initializer,
  `to_prepare`, a method or any other code outside a Grape class body; `X.mount` with an explicit receiver; or a `mount`
  inside a block given to `X.class_eval`, `instance_eval`, `class_exec` or `instance_exec`, also when written inside a
  Grape class body; the string form of these is the eval rule below)
  may run behind filters and a mount path the scanner cannot see. A Rails `mount` of the constant in a routes file is
  followed and is not one. The routes of such an API, and of every API mounted inside it, are never `unprotected`. They
  stay `protected` only through a trusted authenticator declared in the route's own API class (its superclasses and
  included modules count); one declared by an API or routes file that mounts it elsewhere does not. Otherwise they are
  `unknown` with the reason `API <X> is also mounted outside a Grape class (<file>:<line>)` and a gap. Their paths are
  reported without the hidden mount path.
- A route, namespace or filter written inside `X.class_eval`, `instance_eval`, `class_exec`, `instance_exec` or
  `module_eval` / `module_exec` in a Grape class body belongs to `X`, not to that class: such a route is `unknown` with
  the reason `Grape route defined inside another API's eval block`, with a gap.
- A `class_eval`, `instance_eval`, `module_eval`, `class_exec` or `instance_exec` that is given an argument (a string,
  a heredoc or any other expression; also through `send`), on any receiver or none, anywhere in the project, may run
  code that mounts any API: it is treated like the unnameable `mount` below.
- A `mount` whose target the scanner cannot name (a variable or loop element, any other expression that is not a
  constant, such as `ActionCable.server` or `App.new`, a constant alias, or a `send` with a non-literal method or
  target involving a Grape API) may mount any API: every Grape route in the project is then `unknown` with the reason
  `Grape API mounted through a target the scanner cannot resolve (<file>:<line>)`, with a gap at the mount. A constant
  the project never assigns is taken to be an external class.
- Authentication enforced inside a delegate object (for example a Sinatra route that hands the request to an object taken
  from the Rack env) is not followed: the route is reported `unprotected` (RB-AUTHN-001) even if the delegate checks credentials.
- A bare `redirect_to` / `raise` that does not depend on the caller (or a project method that only does that) is not an
  authentication check; it never makes a route `protected`. An unconditional `head :unauthorized` /
  `error!(..., 401)` does count as a deny.
- `warden.authenticate!` counts as a deny only when the project is a Devise project that defines no custom Warden strategy
  (no `Strategies.add`, no `default_strategies`, no `Warden::Strategies::*` subclass); otherwise the route is `unknown`.
- The identity analysis stops after `MAX_ANALYSES` method analyses or `MAX_SOLVER_SECONDS` seconds in the solver, or
  when the process's resident memory reaches `MAX_SOLVER_MB` (engine/identity.py; 60% of a cgroup v2 memory limit if
  that is lower), so a very large project may give different `unknown` routes on a slower or smaller machine. Every
  route resolved from then on is `unknown` with the reason "identity analysis stopped at the solver limit" and an
  analysis gap. The memory limit is applied on Linux and Windows only: where the memory cannot be read (any other
  system, or an error), there is no memory limit.
- Taint: nothing links a write to the database with a later read; job arguments are followed only from calls in the
  project; a Sinatra response array (`[status, headers, body]`) is REVIEW; a Sinatra body that starts with a record lookup
  or write on a constant (`Note.get(...)`) is not reported as HTML; a halt inside a method that a callback calls is not
  seen.
- Taint: a link that starts with `request.path` is not reported although a path may begin with `//`; a `has_many` name of
  any model makes `x.name` count as a relation when `x` carries no request data; a method of a record found without
  its model is matched by name only; `html_safe` assigned to a variable and then sent as plain text is still reported.
- Taint: `x.name` (also `slug`, `title`, `key`, `value`, `type`, `label`) is followed into a model's reader as REVIEW
  unless `x` is provably something else: an Arel node, `x.class`, a model class's columns or reflections, a `job`, an `event`
  in a subscriber, an object of another known class. This is noisy where `x` is an unrelated object. In a controller a
  call without a receiver does not reach a method of an unrelated class (a reopened `Object` / `Kernel`, a module and
  `def_delegators` are reached).
- Taint: a `render` of a new object is quiet even if its class is a `String`; `to_model` overrides are not read.
- The detector reads every `.rb` file in full, and some project lookups scan
  the whole tree: large monorepos cost time.

## What still needs a human

- Configuration: what a proxy, the environment or the encrypted credentials
  set in production (TLS, allowed hosts, headers, secret values).
- Dependencies: the bundled list is short; run `--sca`. Whether an affected
  gem's vulnerable feature is used is not traced.
- Taint: every REVIEW flow, and Haml and Slim templates.
- Authorization quality: whether a policy or ability actually restricts the
  right users, and every RB-IDOR-001 finding: whether the record is meant to
  be reachable by that person.
- Every `unknown` route and every REVIEW finding: open the reason, read the
  handler, decide.
- Behaviour that depends on runtime state: environment-specific middleware,
  gem-provided controllers and engines outside the repository, monkey
  patches.
