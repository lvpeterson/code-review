"""Laravel: which routes need a login. The open routes that look protected come first: none may read as protected --
and none does: a login is named, not proven."""
import pytest

from tests import laravel_sites as s

DEL = "Route::delete('/p/{id}', [PostController::class, 'destroy'])"
P = "/p/{id}"


def seen(result, path="/p", method=None):
    """The state of a route; "named" for unknown with a login that is named and, as always, not proven."""
    state = s.state(result, path, method)
    assert state != "protected"
    return "named" if state == "unknown" and "that it holds was not proven" in s.why(result, path, method) else state


def one(tmp_path, routes, app=s.app11, **files):
    return s.scan(tmp_path, app(routes, **files))


# ------------------------------------------------------------------ plain proofs

@pytest.mark.parametrize("app", [s.app10, s.app11])
def test_auth_middleware_protects_and_without_it_the_route_is_open(tmp_path, app):
    result = one(tmp_path, f"{DEL}->middleware('auth');\nRoute::delete('/open/{{id}}', [PostController::class, "
                           "'destroy']);", app)
    assert seen(result, P) == "named"
    assert [f.confidence for f in s.auth_findings(result, P)] == ["REVIEW"]
    assert s.state(result, "/open/{id}") == "unprotected"
    finding, = s.auth_findings(result, "/open/{id}")
    assert finding.confidence == "REVIEW" and finding.severity == "high"


@pytest.mark.parametrize("middleware", [
    "'auth:web,api'", "'auth.basic'", "['web', 'auth:api']", "\\Illuminate\\Auth\\Middleware\\Authenticate::class",
    "\\Illuminate\\Auth\\Middleware\\Authenticate::using('api')", "'auth:' . 'web'"])
def test_forms_of_the_auth_middleware(tmp_path, middleware):
    result = one(tmp_path, f"{DEL}->middleware({middleware});")
    assert seen(result, P) == "named"


@pytest.mark.parametrize("routes", [
    "Route::middleware('auth')->group(function () {\n" + DEL + ";\n});",
    "Route::group(['middleware' => ['auth'], 'prefix' => 'x'], function () {\n" + DEL + ";\n});",
    "Route::prefix('x')->group(function () {\n Route::middleware('auth')->group(function () {\n" + DEL
    + ";\n });\n});",
    "Route::middleware(['auth'])->controller(PostController::class)->group(function () {\n"
    " Route::delete('/p/{id}', 'destroy');\n});",
])
def test_groups_hand_the_middleware_down(tmp_path, routes):
    result = one(tmp_path, routes)
    assert seen(result, "/x/p/{id}" if "prefix" in routes else P) == "named"


@pytest.mark.parametrize("app", [s.app10, s.app11])
@pytest.mark.parametrize("first", [
    "abort_unless(Auth::check(), 401);", "abort_if(Auth::guest(), 403);",
    "if (!Auth::check()) {\n abort(403);\n }", "if (Auth::guest()) {\n return redirect('/login');\n }",
    "if (!Auth::check()) {\n throw new \\Exception('no');\n }"])
def test_a_check_as_the_first_statement_of_the_handler(tmp_path, app, first):
    result = one(tmp_path, DEL + ";", app, app__Http__Controllers__PostController=s.controller(
        s.method(body=first + "\n        Post::destroy($id);")))
    assert seen(result, P) == "named"


@pytest.mark.parametrize("body", [
    "Post::destroy($id);\n abort_unless(Auth::check(), 401);",
    "abort_unless(Auth::check(), 200);",
    "if (!Auth::check()) {\n return Post::destroy($id);\n }",
    "if (!Auth::check()) {\n Post::destroy($id);\n return redirect('/');\n }",
    "if (!Auth::check()) {\n logger('x');\n }\n Post::destroy($id);",
    "if (Auth::check()) {\n Post::destroy($id);\n }",
    "abort_unless(auth('device')->check(), 401);",
    "Auth::check();\n Post::destroy($id);",
    "$this->authorize('delete', Post::class);\n Post::destroy($id);",
    "$this->ensureOwner();\n Post::destroy($id);",
])
def test_a_check_that_is_not_on_the_list_is_no_proof(tmp_path, body):
    helper = "    private function ensureOwner()\n    {\n        abort(403);\n    }\n"
    result = one(tmp_path, DEL + ";",
                 app__Http__Controllers__PostController=s.controller(s.method(body=body) + helper))
    assert s.state(result, P) != "protected"


def test_an_ignored_check_is_reported_and_stops_no_one(tmp_path):
    body = "Auth::check();\n        Gate::allows('delete-post');\n        Post::destroy($id);"
    result = one(tmp_path, DEL + ";", app__Http__Controllers__PostController=s.controller(s.method(body=body)))
    assert s.state(result, P) == "unprotected"
    assert len([f for f in result.findings if f.check_id == "PHP-AUTHZ-004"]) == 2


# ------------------------------------------------------------------ the dangerous twins

@pytest.mark.parametrize("app", [s.app10, s.app11])
def test_without_middleware_takes_the_login_away(tmp_path, app):
    result = one(tmp_path, "Route::middleware('auth')->group(function () {\n" + DEL
                 + "->withoutMiddleware('auth');\n});", app)
    assert s.state(result, P) == "unprotected"
    assert s.auth_findings(result, P)


@pytest.mark.parametrize("excluded", ["$skip", "'auth:api'",
                                      "\\Illuminate\\Auth\\Middleware\\Authenticate::class"])
def test_without_middleware_that_cannot_be_told_apart(tmp_path, excluded):
    result = one(tmp_path, "Route::middleware('auth')->group(function () {\n" + DEL
                 + f"->withoutMiddleware({excluded});\n}});")
    assert s.state(result, P) != "protected"


def test_a_project_class_named_authenticate_that_does_nothing(tmp_path):
    fake = """<?php
namespace App\\Http\\Middleware;

class Authenticate
{
    public function handle($request, $next)
    {
        return $next($request);
    }
}
"""
    result = one(tmp_path, DEL + "->middleware('auth');", s.app10, app__Http__Middleware__Authenticate=fake)
    assert s.state(result, P) == "unknown"


def test_a_subclass_that_overrides_handle_is_no_proof(tmp_path):
    changed = s.project_middleware("Authenticate", "Illuminate\\Auth\\Middleware\\Authenticate",
                                   "    public function handle($request, $next, ...$guards)\n    {\n"
                                   "        return $next($request);\n    }")
    result = one(tmp_path, DEL + "->middleware('auth');", s.app10, app__Http__Middleware__Authenticate=changed)
    assert s.state(result, P) == "unknown"


def test_an_alias_auth_pointed_to_another_class(tmp_path):
    other = "<?php\nnamespace App\\Http\\Middleware;\nclass Open\n{\n}\n"
    site = s.app11(DEL + "->middleware('auth');", app__Http__Middleware__Open=other)
    site["bootstrap/app.php"] = s.bootstrap(
        "$middleware->alias(['auth' => \\App\\Http\\Middleware\\Open::class]);")
    result = s.scan(tmp_path, site)
    assert s.state(result, P) == "unknown"


def test_an_alias_replaced_at_run_time(tmp_path):
    provider = """<?php
namespace App\\Providers;

use Illuminate\\Support\\ServiceProvider;

class AppServiceProvider extends ServiceProvider
{
    public function boot($router)
    {
        $router->aliasMiddleware('auth', 'App\\Http\\Middleware\\Open');
    }
}
"""
    result = one(tmp_path, DEL + "->middleware('auth');", app__Providers__AppServiceProvider=provider)
    assert s.state(result, P) == "unknown"


def test_a_group_the_kernel_no_longer_holds_protects_nothing(tmp_path):
    kept = s.app10(DEL + ";", app__Http__Kernel=s.kernel(
        web_group="\\App\\Http\\Middleware\\Authenticate::class,"))
    assert seen(s.scan(tmp_path / "a", kept), P) == "named"
    gone = s.app10(DEL + ";", app__Http__Kernel=s.kernel(web_group=""))
    assert s.state(s.scan(tmp_path / "b", gone), P) == "unprotected"


@pytest.mark.parametrize("change, expected", [
    ("$middleware->web(append: [\\Illuminate\\Auth\\Middleware\\Authenticate::class]);", "named"),
    ("$middleware->appendToGroup('web', 'auth');", "named"),
    ("$middleware->web(append: ['auth']);\n $middleware->web(remove: ['auth']);", "unknown"),
    ("$middleware->web(append: ['auth']);\n $middleware->removeFromGroup('web', 'auth');", "unknown"),
    ("$middleware->web(append: $extra);", "unknown"),
    ("$middleware->somethingNew(['auth']);", "unknown"),
    ("if (app()->isProduction()) {\n $middleware->web(append: ['auth']);\n }", "unknown"),
])
def test_changes_in_with_middleware(tmp_path, change, expected):
    site = s.app11(DEL + ";")
    site["bootstrap/app.php"] = s.bootstrap(change)
    assert seen(s.scan(tmp_path, site), P) == expected


@pytest.mark.parametrize("guard", ["'auth:device'", "'auth:nobody'", "'auth:web,device'"])
def test_a_guard_whose_driver_is_not_built_in(tmp_path, guard):
    assert s.state(one(tmp_path, f"{DEL}->middleware({guard});"), P) == "unknown"


@pytest.mark.parametrize("auth", [
    s.AUTH.replace("env('AUTH_GUARD', 'web')", "'device'"),
    s.AUTH.replace("env('AUTH_GUARD', 'web')", "env('AUTH_GUARD')"),
    "<?php\nreturn array_merge(require 'other.php', []);\n"])
def test_a_default_guard_that_is_not_known(tmp_path, auth):
    assert s.state(one(tmp_path, DEL + "->middleware('auth');", config__auth=auth), P) == "unknown"


@pytest.mark.parametrize("call", ["Auth::viaRequest('token', fn ($r) => null);", "Auth::extend($name, $make);"])
def test_a_driver_the_project_defines(tmp_path, call):
    provider = ("<?php\nnamespace App\\Providers;\nuse Illuminate\\Support\\Facades\\Auth;\n"
                f"class AuthServiceProvider\n{{\n    public function boot($name, $make)\n    {{\n        {call}\n"
                "    }\n}\n")
    result = one(tmp_path, DEL + "->middleware('auth:api');", app__Providers__AuthServiceProvider=provider)
    assert s.state(result, P) == "unknown"


@pytest.mark.parametrize("middleware", [
    "'can:delete,post'", "'verified'", "'project'", "'role:admin'", "\\Vendor\\Pack\\Guard::class", "$extra"])
def test_what_may_be_a_check_gives_unknown(tmp_path, middleware):
    result = one(tmp_path, f"{DEL}->middleware({middleware});")
    assert s.state(result, P) == "unknown"
    assert [f.confidence for f in s.auth_findings(result, P)] == ["REVIEW"]


@pytest.mark.parametrize("middleware", ["'signed'", "'guest'", "'throttle:3,1'", "'auth.session'"])
def test_what_is_no_login_is_open(tmp_path, middleware):
    result = one(tmp_path, f"{DEL}->middleware({middleware});")
    assert s.state(result, P) == "unprotected"


def test_a_chain_with_an_unknown_method(tmp_path):
    result = one(tmp_path, f"{DEL}->middleware('auth')->tenanted();")
    assert s.state(result, P) == "unknown"
    group = one(tmp_path / "g", "Route::tenant()->middleware('auth')->group(function () {\n" + DEL + ";\n});")
    assert s.state(group, P) == "unknown"


@pytest.mark.parametrize("routes", [
    "foreach (names() as $name) {\n Route::post('/' . $name, fn () => 1);\n}",
    "while (more()) {\n Route::post('/y', fn () => 1);\n}",
    "Route::post($path, fn () => 1);",
    "Route::crud('posts', PostController::class);",
    "Auth::routes();"])
def test_a_registration_that_cannot_be_read_is_counted(tmp_path, routes):
    result = one(tmp_path, routes)
    assert [r.path for r in result.routes if r.path != "/up" and not r.path.endswith(".php")] == []
    assert "not read (1)" in s.note(result)
    assert "routes/web.php:" in s.note(result)


def test_route_files_that_nobody_loads(tmp_path):
    result = one(tmp_path, "", routes__admin=s.web("Route::post('/a', fn () => 1);"))
    assert "routes/admin.php" in s.note(result)
    assert not [r for r in result.routes if r.path == "/a"]


def test_a_route_file_that_is_required_takes_the_group_of_the_place(tmp_path):
    result = one(tmp_path, "Route::middleware('auth')->group(function () {\n require __DIR__.'/admin.php';\n});",
                 routes__admin=s.web("Route::post('/p', fn () => 1);"))
    assert seen(result) == "named"


@pytest.mark.parametrize("action", ["[PostController::class, 'gone']", "[\\Vendor\\Pack\\Controller::class, 'x']",
                                    "'Missing@index'", "$action"])
def test_a_handler_that_is_not_found(tmp_path, action):
    result = one(tmp_path, f"Route::post('/p', {action});")
    assert s.state(result) == "unknown"


# ------------------------------------------------------------------ controllers

CONSTRUCT = """    public function __construct()
    {{
        $this->middleware('auth'){chain};
    }}
"""


@pytest.mark.parametrize("chain, destroy, index", [
    ("", "named", "named"), ("->only('destroy')", "named", "unprotected"),
    ("->only(['index'])", "unprotected", "named"), ("->except('destroy')", "unprotected", "named"),
    ("->except(['index'])", "named", "unprotected"), ("->only($some)", "unknown", "unknown")])
def test_constructor_middleware(tmp_path, chain, destroy, index):
    body = CONSTRUCT.format(chain=chain) + s.method() + s.method("index", "return 1;", "")
    result = one(tmp_path, DEL + ";\nRoute::get('/p', [PostController::class, 'index']);", s.app10,
                 app__Http__Controllers__PostController=s.controller(body))
    assert (seen(result, P), seen(result, "/p")) == (destroy, index)


def test_constructor_middleware_needs_the_framework_controller(tmp_path):
    result = one(tmp_path, DEL + ";", app__Http__Controllers__PostController=s.controller(
        CONSTRUCT.format(chain="") + s.method()))
    assert s.state(result, P) == "unknown"      # the base class of 11 has no middleware()


def test_a_parent_constructor_that_is_not_called(tmp_path):
    base = s.controller(CONSTRUCT.format(chain=""), "Locked", "Controller")
    child = "    public function __construct()\n    {\n    }\n" + s.method()
    result = one(tmp_path, DEL + ";", s.app10, app__Http__Controllers__Locked=base,
                 app__Http__Controllers__PostController=s.controller(child, extends="Locked"))
    assert s.state(result, P) == "unprotected"


HAS = """    public function __construct()
    {
        $this->middleware('auth');
    }

    public static function middleware(): array
    {
        return [new Middleware('auth', only: ['index'])];
    }
"""


def test_has_middleware_cancels_the_constructor(tmp_path):
    text = s.controller(HAS + s.method() + s.method("index", "return 1;", ""),
                        extends="Controller implements HasMiddleware",
                        uses="use Illuminate\\Routing\\Controllers\\HasMiddleware;\n"
                             "use Illuminate\\Routing\\Controllers\\Middleware;")
    result = one(tmp_path, DEL + ";\nRoute::get('/p', [PostController::class, 'index']);",
                 app__Http__Controllers__PostController=text)
    assert (seen(result, P), seen(result, "/p")) == ("unprotected", "named")


ATTRIBUTE = "use Illuminate\\Routing\\Attributes\\Controllers\\Middleware;"


@pytest.mark.parametrize("version, expected", [("^13.0", "named"), ("^12.0", "unknown"),
                                               ("^12.0|^13.0", "unknown")])
def test_the_middleware_attribute_counts_from_13(tmp_path, version, expected):
    text = s.controller(s.method(), head="#[Middleware('auth')]", uses=ATTRIBUTE)
    site = s.app11(DEL + ";", app__Http__Controllers__PostController=text)
    site["composer.json"] = s.composer(version)
    assert seen(s.scan(tmp_path, site), P) == expected


def test_the_lock_file_says_the_version(tmp_path):
    text = s.controller(s.method(), head="#[Middleware('auth')]", uses=ATTRIBUTE)
    site = s.app11(DEL + ";", app__Http__Controllers__PostController=text)
    site["composer.json"] = s.composer("^12.0|^13.0")
    site["composer.lock"] = '{"packages": [{"name": "laravel/framework", "version": "v13.2.0"}]}'
    assert seen(s.scan(tmp_path, site), P) == "named"


def test_the_without_middleware_attribute(tmp_path):
    text = s.controller("    #[WithoutMiddleware('auth')]\n" + s.method(),
                        uses="use Illuminate\\Routing\\Attributes\\Controllers\\WithoutMiddleware;")
    site = s.app11(DEL + "->middleware('auth');", app__Http__Controllers__PostController=text)
    site["composer.json"] = s.composer("^13.0")
    assert s.state(s.scan(tmp_path, site), P) != "protected"


def test_a_form_request_that_authorizes_is_not_read_as_open(tmp_path):
    request = ("<?php\nnamespace App\\Http\\Requests;\nclass Gone extends \\Illuminate\\Foundation\\Http\\FormRequest\n"
               "{\n    public function authorize()\n    {\n        return auth()->check();\n    }\n}\n")
    text = s.controller(s.method(params="\\App\\Http\\Requests\\Gone $request, $id"))
    result = one(tmp_path, DEL + ";", app__Http__Requests__Gone=request, app__Http__Controllers__PostController=text)
    assert s.state(result, P) == "unknown"


# ------------------------------------------------------------------ calls that replace, and unread files

@pytest.mark.parametrize("routes", [
    "Route::middleware('auth')->middleware('throttle')->group(function () {\n" + DEL + ";\n});",
    "Route::middleware('auth')->can('x')->group(function () {\n" + DEL + ";\n});",
    "Route::middleware('auth')->delete('/p/{id}', ['uses' => 'App\\Http\\Controllers\\PostController@destroy', "
    "'middleware' => 'throttle']);",
    "Route::resource('p', PostController::class)->only('destroy')->middleware('auth')->middleware('throttle');",
    "Route::resource('p', PostController::class, ['middleware' => 'auth'])->only('destroy')"
    "->middleware('throttle');",
])
def test_a_second_middleware_call_may_replace_the_first(tmp_path, routes):
    result = one(tmp_path, routes)
    assert s.state(result, "/p/{p}" if "resource" in routes else P) == "unknown"


def test_a_route_file_with_a_syntax_error_protects_nothing(tmp_path):
    result = one(tmp_path, "Route::middleware('auth')->group(function () {\n" + DEL + ";\n});\n$a = (;")
    assert not [r for r in result.routes if r.path == P and r.meta["auth"]["state"] == "protected"]
    assert "not read" in s.note(result)


@pytest.mark.parametrize("call", ["app('router')->post('/y', fn () => 1);",
                                  "$this->app['router']->post('/y', fn () => 1);"])
def test_a_registration_through_the_router_of_the_container_is_counted(tmp_path, call):
    provider = ("<?php\nnamespace App\\Providers;\nuse Illuminate\\Support\\ServiceProvider;\n"
                f"class P extends ServiceProvider\n{{\n    public function boot()\n    {{\n        {call}\n    }}\n}}\n")
    result = one(tmp_path, "", app__Providers__P=provider)
    assert "not read (1)" in s.note(result)
