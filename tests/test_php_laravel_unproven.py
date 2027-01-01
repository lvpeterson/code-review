"""Laravel names a login, it never proves one: no route is "protected". And what may be a check, what is not listed and
what leaves doubt, is never reported as open or certain."""
import time

import pytest

from tests import laravel_sites as s

DEL = "Route::delete('/p/{id}', [PostController::class, 'destroy'])"
P = "/p/{id}"
AUTH = "Illuminate\\Auth\\Middleware\\Authenticate"


def one(tmp_path, routes, app=s.app11, **files):
    return s.scan(tmp_path, app(routes, **files))


def controlled(tmp_path, text, routes=DEL + ";", app=s.app11, **files):
    return one(tmp_path, routes, app, app__Http__Controllers__PostController=text, **files)


def handled(tmp_path, body, **files):
    helper = "    private function gate()\n    {\n    }\n"
    return controlled(tmp_path, s.controller(s.method(body=body) + helper), **files)


def high(result, path=P):
    return [f for f in s.auth_findings(result, path) if f.severity == "high"]


def incomplete(result):
    return " ".join(f.description for f in result.findings if f.title == "The list of routes is incomplete")


# ------------------------------------------------------------------ every form that was a proof

FIRST = ["abort_unless(Auth::check(), 401);", "abort_if(Auth::guest(), 403);",
         "if (!Auth::check()) {\n abort(403);\n }", "if (Auth::guest()) {\n return redirect('/login');\n }",
         "if (!Auth::check()) {\n throw new \\Exception('no');\n }"]
MIDDLEWARE = ["'auth'", "'auth:web,api'", "'auth.basic'", "['web', 'auth:api']", f"\\{AUTH}::class",
              f"\\{AUTH}::using('api')"]


def forms():
    for app in (s.app10, s.app11):
        for middleware in MIDDLEWARE:
            if app is s.app11 or middleware != "'auth.basic'":      # the kernel of the test has no such alias
                yield app, f"{DEL}->middleware({middleware});", {}
        yield app, "Route::middleware('auth')->group(function () {\n" + DEL + ";\n});", {}
        for first in FIRST:
            text = s.controller(s.method(body=first + "\n        Post::destroy($id);"))
            yield app, DEL + ";", {"app__Http__Controllers__PostController": text}
    construct = "    public function __construct()\n    {\n        $this->middleware('auth');\n    }\n"
    yield s.app10, DEL + ";", {"app__Http__Controllers__PostController": s.controller(construct + s.method())}
    declared = "    public static function middleware(): array\n    {\n        return ['auth'];\n    }\n"
    yield s.app11, DEL + ";", {"app__Http__Controllers__PostController": s.controller(
        declared + s.method(), extends="Controller implements HasMiddleware",
        uses="use Illuminate\\Routing\\Controllers\\HasMiddleware;")}
    yield s.app11, "Route::resource('p', PostController::class)->middlewareFor('destroy', 'auth');", {}


@pytest.mark.parametrize("app, routes, files", list(forms()))
def test_no_form_of_a_login_reads_protected(tmp_path, app, routes, files):
    result = one(tmp_path, routes, app, **files)
    path = "/p/{p}" if "resource" in routes else P
    found = s.route(result, path, "DELETE")
    assert found.meta["auth_state"] == "unknown" and found.auth_decorators == []
    assert "that it holds was not proven" in s.why(result, path, "DELETE")
    assert [f.confidence for f in s.auth_findings(result, path) if f.route.methods == ["DELETE"]] == ["REVIEW"]
    assert not [r for r in result.routes if r.meta.get("auth_state") == "protected"]


def test_the_reason_names_the_check_and_its_place(tmp_path):
    result = one(tmp_path, f"{DEL}->middleware('auth');")
    assert s.why(result, P).startswith("Laravel's `auth` is on this route (routes/web.php:")
    cause, = s.route(result, P).meta["auth"]["why_unknown"]["causes"]
    assert cause["file"] == "routes/web.php" and cause["line"] and "not proven" in cause["text"]
    assert "named, not proven" in s.note(result)
    assert "named, not proven" in s.auth_findings(result, P)[0].description


# ------------------------------------------------------------------ what may be a check is not "unprotected"

@pytest.mark.parametrize("body", [
    "auth()->user() ?? abort(401);\n Post::destroy($id);",
    "abort_unless(request('k') === 'x', 403);\n Post::destroy($id);",
    "if (request('k') !== 'x') {\n return response('no', 401);\n }\n Post::destroy($id);",
])
def test_a_handler_that_may_refuse_is_unknown(tmp_path, body):
    assert s.state(handled(tmp_path, body), P) == "unknown"


def test_a_check_two_calls_down_is_seen(tmp_path):
    text = s.controller(s.method(body="$this->one();\n Post::destroy($id);")
                        + "    private function one()\n    {\n        $this->two();\n    }\n"
                        + "    private function two()\n    {\n        abort(403);\n    }\n")
    assert s.state(controlled(tmp_path, text), P) == "unknown"


@pytest.mark.parametrize("app", [s.app10, s.app11])
@pytest.mark.parametrize("body", [
    "if (config('a')) {\n return;\n }\n        $this->middleware('auth');",
    "gate_keeper();",
    "$this->middleware = [['middleware' => 'auth', 'options' => []]];",
    "$this->user = current_user_or_fail();",
    "$this->middleware = $list;",
])
def test_constructor_code_is_unknown(tmp_path, app, body):
    construct = f"    public function __construct()\n    {{\n        {body}\n    }}\n"
    result = controlled(tmp_path, s.controller(construct + s.method()), app=app)
    assert s.state(result, P) == "unknown"


def test_a_constructor_that_only_keeps_what_it_is_given_is_open(tmp_path):
    construct = ("    public function __construct(Repo $repo)\n    {\n        $this->repo = $repo;\n"
                 "        $this->name = 'x';\n    }\n")
    result = controlled(tmp_path, s.controller(construct + s.method()))
    assert s.state(result, P) == "unprotected"
    assert high(result)


def test_an_injected_class_that_may_refuse(tmp_path):
    construct = "    public function __construct(\\App\\Gatekeeper $g)\n    {\n    }\n"
    keeper = ("<?php\nnamespace App;\nclass Gatekeeper\n{\n    public function __construct()\n    {\n"
              "        abort(403);\n    }\n}\n")
    result = controlled(tmp_path, s.controller(construct + s.method()), app__Gatekeeper=keeper)
    assert s.state(result, P) == "unknown"


@pytest.mark.parametrize("trait", [
    "public static function middleware(): array\n    {\n        return ['auth'];\n    }",
    "public function __construct()\n    {\n        abort(403);\n    }",
    "public function callAction($method, $parameters)\n    {\n        abort(403);\n    }",
    "use \\Vendor\\Locked;",
])
def test_a_trait_of_a_controller_that_may_add_a_check(tmp_path, trait):
    text = f"<?php\nnamespace App\\Http;\ntrait Extra\n{{\n    {trait}\n}}\n"
    result = controlled(tmp_path, s.controller("    use \\App\\Http\\Extra;\n" + s.method()), app__Http__Extra=text)
    assert s.state(result, P) == "unknown"


def test_a_middleware_that_refuses_in_its_constructor(tmp_path):
    text = ("<?php\nnamespace App\\Http\\Middleware;\nclass Extra\n{\n    public function __construct()\n    {\n"
            "        abort_unless(auth()->check(), 403);\n    }\n    public function handle($request, $next)\n    {\n"
            "        return $next($request);\n    }\n}\n")
    result = one(tmp_path, DEL + "->middleware(\\App\\Http\\Middleware\\Extra::class);",
                 app__Http__Middleware__Extra=text)
    assert s.state(result, P) == "unknown"


def test_password_confirm_refuses_a_guest_so_it_may_be_a_check(tmp_path):
    assert s.state(one(tmp_path, DEL + "->middleware('password.confirm');"), P) == "unknown"


def provider(boot, more=""):
    return ("<?php\nnamespace App\\Providers;\nuse Illuminate\\Support\\Facades\\Route;\n"
            "class P extends \\Illuminate\\Support\\ServiceProvider\n{\n"
            f"    public function boot()\n    {{\n        {boot}\n    }}\n{more}}}\n")


@pytest.mark.parametrize("call", [
    "$kernel->setMiddlewareGroups([]);", "$kernel->setGlobalMiddleware(['auth']);",
    "$router->setMiddlewareAliases([]);",
    "foreach (Route::getRoutes() as $r) {\n $r->middleware('auth');\n }",
    "Route::getRoutes()->getByName('d')->middleware('auth');",
    "$this->app->singleton('router', \\App\\Router::class);",
    "$this->app->bind(\\Illuminate\\Contracts\\Http\\Kernel::class, \\App\\Kernel::class);",
])
def test_middleware_added_at_run_time(tmp_path, call):
    assert s.state(one(tmp_path, DEL + ";", app__Providers__P=provider(call)), P) == "unknown"


def test_middleware_changed_in_a_test_of_the_project_is_no_doubt(tmp_path):
    test = "<?php\nfunction t() {\n    Route::pushMiddlewareToGroup('web', 'auth');\n}\n"
    assert s.state(one(tmp_path, DEL + ";", tests__T=test), P) == "unprotected"


def test_a_change_of_middleware_in_a_package_of_the_repository(tmp_path):
    site = s.app11(DEL + ";")
    site["packages/a/composer.json"] = s.composer()
    site["packages/a/src/P.php"] = provider("Route::pushMiddlewareToGroup('web', 'auth');")
    assert s.state(s.scan(tmp_path, site), P) == "unknown"


def test_two_with_middleware_calls(tmp_path):
    site = s.app11(DEL + ";")
    site["bootstrap/app.php"] = s.bootstrap("").replace("->withExceptions", "->withMiddleware(function (Middleware "
                                                        "$m) {\n })->withExceptions")
    assert s.state(s.scan(tmp_path, site), P) == "unknown"


# ------------------------------------------------------------------ a route in doubt

@pytest.mark.parametrize("routes", [
    DEL + ";\n" + DEL + "->middleware('auth');",
    DEL + ";\nRoute::delete('/p/{post}', fn () => 1)->middleware('auth');",
    "$r = " + DEL + ";\n$r->middleware('auth');",
    "if (!app()->isLocal()) {\n return;\n}\n" + DEL + ";",
    "if (config('a')) {\n " + DEL + ";\n}",
    "if (config('a')) {\n if (config('b')) {\n exit;\n }\n}\n" + DEL + ";",
    "abort_unless(config('a'), 404);\n" + DEL + ";",
    "return;\n" + DEL + ";",
])
def test_a_route_in_doubt_is_not_open(tmp_path, routes):
    result = one(tmp_path, routes)
    assert [r.meta["auth_state"] for r in result.routes if "DELETE" in r.methods] \
        == ["unknown"] * len([r for r in result.routes if "DELETE" in r.methods])


def test_the_same_path_twice_is_said_and_is_not_high(tmp_path):
    result = one(tmp_path, DEL + ";\nRoute::delete('/p/{id}', fn () => 1);")
    assert not high(result)
    assert "more than once" in s.auth_findings(result, P)[0].description


def test_a_provider_method_that_nobody_calls(tmp_path):
    text = provider("", "    public function mapIn()\n    {\n        Route::delete('/in', fn () => 1);\n    }\n")
    result = one(tmp_path, "", app__Providers__P=text)
    assert s.state(result, "/in") == "unknown"
    assert "not seen to be called" in s.why(result, "/in")


# ------------------------------------------------------------------ registrations that are not listed

@pytest.mark.parametrize("app", [s.app10, s.app11])
def test_the_router_variable_of_a_route_file_is_read(tmp_path, app):
    result = one(tmp_path, "$router->delete('/x', fn () => 1);", app)
    assert s.state(result, "/x") == "unprotected"


@pytest.mark.parametrize("call", [
    "$r = app('router');\n $r->delete('/x', fn () => 1);",
    "app()->make('router')->delete('/x', fn () => 1);",
    "app(\\Illuminate\\Routing\\Router::class)->delete('/x', fn () => 1);",
    "resolve('router')->resource('x', X::class);",
    "$this->app->router->delete('/x', fn () => 1);",
    "$this->app->booted(function () {\n Route::delete('/x', fn () => 1);\n });",
    "$this->callAfterResolving('router', function ($r) {\n $r->delete('/x', fn () => 1);\n });",
    "Route::macro('x', function () {\n Route::delete('/x', fn () => 1);\n });",
    "\\Vendor\\Admin::routes();",
    "\\Illuminate\\Support\\Facades\\Broadcast::routes();",
    "\\Laravel\\Folio\\Folio::path(resource_path('pages'));",
])
def test_a_registration_in_a_provider_that_is_not_listed(tmp_path, call):
    result = one(tmp_path, "", app__Providers__P=provider(call))
    assert "app/Providers/P.php:" in incomplete(result), incomplete(result)


def test_a_router_given_to_a_method(tmp_path):
    text = ("<?php\nnamespace App;\nuse Illuminate\\Routing\\Router;\nclass R\n{\n    public function add(Router $x)\n"
            "    {\n        $x->delete('/x', fn () => 1);\n    }\n}\n")
    assert "app/R.php:" in incomplete(one(tmp_path, "", app__R=text))


@pytest.mark.parametrize("routes", [
    "\\Vendor\\Admin::routes();", "\\Vendor\\Admin::register();", "vendor_routes();",
    "$r = app('router');\n$r->delete('/x', fn () => 1);", "app('router')->delete('/x', fn () => 1);",
])
def test_a_helper_in_a_route_file_that_is_not_listed(tmp_path, routes):
    assert "routes/web.php:" in incomplete(one(tmp_path, routes))


@pytest.mark.parametrize("extra", ["->booted(function () {\n Route::delete('/x', fn () => 1);\n })", ""])
def test_callbacks_and_pages_of_bootstrap(tmp_path, extra):
    site = s.app11("")
    routing = "web: __DIR__.'/../routes/web.php'" + ("" if extra else ", pages: __DIR__.'/../resources/pages'")
    site["bootstrap/app.php"] = s.bootstrap(routing=routing).replace("->create()", extra + "->create()")
    assert "bootstrap/app.php:" in incomplete(s.scan(tmp_path, site))


def test_a_route_attribute_of_a_package(tmp_path):
    text = s.controller("    #[Delete('/x')]\n" + s.method(), uses="use Vendor\\Attributes\\Delete;")
    assert "PostController.php:" in incomplete(controlled(tmp_path, text, ""))


def test_nothing_is_reported_as_unlisted_in_a_plain_application(tmp_path):
    other = provider("Cache::get('router');\n $this->items->get('x');\n $this->router->current();")
    result = one(tmp_path, DEL + ";\nBroadcast::channel('a', fn () => 1);", app__Providers__P=other)
    assert incomplete(result) == ""


# ------------------------------------------------------------------ time

def test_many_routes_to_one_large_handler_stay_fast(tmp_path):
    body = "".join("$a->b($id);\n" for _ in range(2550)) + "Post::destroy($id);"
    routes = "".join(f"Route::delete('/r{i}/{{id}}', [PostController::class, 'destroy']);\n" for i in range(850))
    start = time.monotonic()
    controlled(tmp_path, s.controller(s.method(body=body)), routes)
    assert time.monotonic() - start < 20


def test_a_large_middleware_stays_fast(tmp_path):
    body = "$response = $next($request);\n" + "$response->headers->set('a', 'b');\n" * 2700 + "return $response;"
    text = ("<?php\nnamespace App\\Http\\Middleware;\nclass Extra\n{\n    public function handle($request, $next)\n"
            f"    {{\n{body}\n    }}\n}}\n")
    start = time.monotonic()
    result = one(tmp_path, DEL + "->middleware(\\App\\Http\\Middleware\\Extra::class);",
                 app__Http__Middleware__Extra=text)
    assert time.monotonic() - start < 20
    assert s.state(result, P) == "unprotected"


def test_a_controller_whose_parent_is_declared_twice(tmp_path):
    base = "<?php\nnamespace App\\Http\\Controllers;\nclass Base\n{\n}\n"
    result = controlled(tmp_path, s.controller(s.method(), extends="Base"), app__Http__Controllers__Base=base,
                        app__Http__Controllers__Other=base)
    assert s.state(result, P) == "unknown"


def test_a_secret_looked_at_keeps_it_from_high(tmp_path):
    assert not high(handled(tmp_path, "Post::destroy($id);\n hash_equals('a', $id);"))


@pytest.mark.parametrize("hook", ["passedValidation", "prepareForValidation"])
def test_a_form_request_that_may_refuse_outside_authorize(tmp_path, hook):
    request = ("<?php\nnamespace App\\Http\\Requests;\nclass Save extends \\Illuminate\\Foundation\\Http\\FormRequest\n"
               f"{{\n    protected function {hook}()\n    {{\n        abort(403);\n    }}\n}}\n")
    text = s.controller(s.method(params="\\App\\Http\\Requests\\Save $r, $id"))
    assert s.state(controlled(tmp_path, text, app__Http__Requests__Save=request), P) == "unknown"
