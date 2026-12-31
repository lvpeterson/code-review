"""Laravel: set-ups of an application's own -- its application class, provider helpers, put-together route files and
its own middleware. Each form that reads as protected or open has a twin that must not."""
import pytest

from tests import laravel_sites as s

DEL = "Route::delete('/p/{id}', [PostController::class, 'destroy'])"
P = "/p/{id}"
AUTH_DEL = DEL + "->middleware('auth');"
USE_ROUTE = ("use App\\Http\\Controllers\\PostController;\nuse Illuminate\\Support\\Facades\\Route;\n")


def seen(result, path="/p", method=None):
    """The state of a route; "named" for unknown with a login that is named and, as always, not proven."""
    state = s.state(result, path, method)
    assert state != "protected"
    return "named" if state == "unknown" and "that it holds was not proven" in s.why(result, path, method) else state


def method(signature, body):
    return f"    {signature}\n    {{\n        {body}\n    }}\n"


# ------------------------------------------------------------------ the application's own class

def custom_app(body, routes=AUTH_DEL):
    site = s.app10(routes)
    site["bootstrap/app.php"] = s.BOOTSTRAP10.replace("Illuminate\\Foundation\\Application(", "App\\Application(")
    site["app/Application.php"] = ("<?php\nnamespace App;\n\nclass Application extends "
                                   f"\\Illuminate\\Foundation\\Application\n{{\n{body}}}\n")
    site["app/Config/auth.php"] = site.pop("config/auth.php")
    return site


CONFIG_PATH = method("public function configPath($path = '')",
                     "return $this->basePath . DIRECTORY_SEPARATOR . 'app' . DIRECTORY_SEPARATOR . 'Config'\n"
                     "            . ($path ? DIRECTORY_SEPARATOR . $path : $path);")


def test_an_application_class_that_moves_the_settings(tmp_path):
    result = s.scan(tmp_path, custom_app(CONFIG_PATH))
    assert seen(result, P) == "named"


@pytest.mark.parametrize("body", [
    method("public function configPath($path = '')", "return env('CONFIG_DIR') . $path;"),
    CONFIG_PATH + method("public function boot()", "parent::boot();"),
    CONFIG_PATH + method("public function __construct($base = null)",
                         "parent::__construct($base);\n        $this->singleton('router', Other::class);"),
    CONFIG_PATH + "    protected $bindings = [];\n",
])
def test_an_application_class_that_may_change_more(tmp_path, body):
    result = s.scan(tmp_path, custom_app(body))
    assert s.state(result, P) == "unknown"


# ------------------------------------------------------------------ providers and route files

def provider(boot, more=""):
    return ("<?php\nnamespace App\\Providers;\n\n"
            "use Illuminate\\Foundation\\Support\\Providers\\RouteServiceProvider as ServiceProvider;\n" + USE_ROUTE
            + "\nclass RouteServiceProvider extends ServiceProvider\n{\n"
            + method("public function boot()", boot) + more + "}\n")


def test_a_helper_of_the_provider_gets_the_group_it_is_called_in(tmp_path):
    text = provider("$this->routes(function () {\n Route::middleware('auth')->group(function () {\n"
                    "  $this->mapIn();\n });\n $this->mapOut();\n });",
                    method("protected function mapIn()", "require base_path('routes/in.php');")
                    + method("protected function mapOut()",
                             "Route::group(['middleware' => 'web'], function ($router) {\n"
                             "  require base_path('routes/out.php');\n });"))
    result = s.scan(tmp_path, s.app10("", app__Providers__RouteServiceProvider=text,
                                      routes__in=s.web("Route::delete('/in', fn () => 1);"),
                                      routes__out=s.web("Route::delete('/out', fn () => 1);")))
    assert seen(result, "/in") == "named"
    assert s.state(result, "/out") == "unprotected"
    assert "not read" not in s.note(result)


VERSIONS = method(
    "public static function load(string $type): void",
    "Route::group([], base_path(sprintf('routes/%s.base.php', $type)));\n"
    "        $version = request()->header('X-Version');\n"
    "        $file = $version ? base_path(sprintf('routes/%s.%s.php', $type, $version)) : null;\n"
    "        if ($file && file_exists($file)) {\n            Route::group([], $file);\n        }")


def test_a_static_helper_called_from_with_routing_and_files_chosen_at_run_time(tmp_path):
    site = s.app11("", app__Providers__RouteServiceProvider=provider("", VERSIONS))
    site["bootstrap/app.php"] = s.bootstrap(routing="using: function () {\n"
                                            "  \\App\\Providers\\RouteServiceProvider::load('web');\n },")
    del site["routes/web.php"], site["routes/api.php"]
    site["routes/web.base.php"] = s.web("Route::middleware('auth')->group(function () {\n" + DEL + ";\n});")
    site["routes/web.v2.php"] = s.web("Route::delete('/v2', fn () => 1);")
    result = s.scan(tmp_path, site)
    assert seen(result, P) == "named"
    assert s.state(result, "/v2") == "unknown"      # it is loaded only when the file is there
    assert "not read" not in s.note(result) and "nobody" not in s.note(result)


def test_a_loop_over_a_constant_list_of_files(tmp_path):
    result = s.scan(tmp_path, s.app11(
        "foreach (['one', 'two'] as $name) {\n Route::middleware('auth')->prefix($name)"
        "->group(base_path(\"routes/{$name}.php\"));\n}",
        routes__one=s.web(DEL + ";"), routes__two=s.web(DEL + ";")))
    assert seen(result, "/one" + P) == "named"
    assert seen(result, "/two" + P) == "named"


def test_a_loop_over_a_list_that_is_not_constant_is_counted(tmp_path):
    result = s.scan(tmp_path, s.app11("foreach (glob(base_path('routes/x/*.php')) as $file) {\n require $file;\n}"))
    assert "not read" in s.note(result)


def test_a_route_under_a_condition_is_listed_and_never_certain(tmp_path):
    result = s.scan(tmp_path, s.app11("if (config('a')) {\n" + DEL + ";\n} else {\n"
                                      "Route::delete('/q', fn () => 1)->middleware('auth');\n}"))
    assert s.state(result, P) == "unknown"
    finding, = s.auth_findings(result, P)
    assert finding.confidence == "REVIEW"
    assert seen(result, "/q") == "named"


# ------------------------------------------------------------------ lists held by a variable

def without(variable):
    return (variable + "\nRoute::middleware('auth')->group(function () use ($skip) {\n" + DEL
            + "->withoutMiddleware($skip);\n});")


def test_without_middleware_of_a_constant_variable(tmp_path):
    result = s.scan(tmp_path, s.app11(without("$skip = [\\Illuminate\\Session\\Middleware\\StartSession::class];")))
    assert seen(result, P) == "named"


@pytest.mark.parametrize("variable, expected", [
    ("$skip = ['auth'];", "unprotected"),
    ("$skip = ['x'];\n$skip[] = 'auth';", "unknown"),
    ("$skip = ['x'];\narray_push($skip, 'auth');", "unknown"),
    ("$skip = ['x'];\nif (config('a')) {\n $skip = ['auth'];\n}", "unknown"),
    ("$skip = ['x'];\ninclude __DIR__ . '/more.php';", "unknown"),
])
def test_without_middleware_of_a_variable_that_is_not_that_certain(tmp_path, variable, expected):
    result = s.scan(tmp_path, s.app11(without(variable)))
    assert seen(result, P) == expected or s.state(result, P) == expected


# ------------------------------------------------------------------ what is no new kind of login

def own(body, head="class Authenticate\n{\n"):
    return ("<?php\nnamespace App\\Http\\Middleware;\n\nuse Closure;\nuse Illuminate\\Support\\Facades\\Auth;\n\n"
            + head + body + "}\n")


@pytest.mark.parametrize("text", [
    own(method("public function handle($request, Closure $next)",
               "if (!Auth::check()) {\n abort(403);\n }\n        return $next($request);")),
    own(method("public function handle($request, Closure $next)", "return $next($request);")),
    s.project_middleware("Authenticate", "Illuminate\\Auth\\Middleware\\Authenticate", method(
        "protected function authenticate($request, array $guards)",
        "parent::authenticate($request, $guards);")),
])
def test_a_project_class_as_auth_that_is_not_on_the_list_is_unknown(tmp_path, text):
    result = s.scan(tmp_path, s.app10(AUTH_DEL, app__Http__Middleware__Authenticate=text))
    assert s.state(result, P) == "unknown"
    assert "`auth`" in s.why(result, P) or "Authenticate" in s.why(result, P)


# ------------------------------------------------------------------ a check in the handler

def handled(tmp_path, body, params="$id", **files):
    return s.scan(tmp_path, s.app11(DEL + ";", app__Http__Controllers__PostController=s.controller(
        s.method(body=body + "\n        Post::destroy($id);", params=params)), **files))


def test_a_refusal_with_a_message_and_a_redirect(tmp_path):
    check = "if (!Auth::check()) {\n return redirect()->route('login')->with('m', __('no'));\n }"
    assert seen(handled(tmp_path, check), P) == "named"


# ------------------------------------------------------------------ routes that are not on the list

def test_routes_that_cannot_be_listed_give_one_finding(tmp_path):
    lines = "".join(f"Route::post($path{i}, fn () => 1);\n" for i in range(25))
    result = s.scan(tmp_path, s.app11(lines))
    finding, = [f for f in result.findings if f.check_id == "AUTH-001" and f.route is None]
    assert finding.confidence == "REVIEW" and finding.file == "routes/web.php"
    assert "and 5 more" in finding.description


# ------------------------------------------------------------------ a middleware that only hands on

def beside(body, more=""):
    text = ("<?php\nnamespace App\\Http\\Middleware;\n\nuse Illuminate\\Support\\Facades\\Log;\n\n"
            "class Extra\n{\n" + more + method("public function handle($request, $next)", body) + "}\n")
    return s.app11(DEL + "->middleware(\\App\\Http\\Middleware\\Extra::class);", app__Http__Middleware__Extra=text,
                   app__Support__Tag="<?php\nnamespace App\\Support;\n\nclass Tag\n{\n"
                                     + method("public static function id()", "return md5('x');")
                                     + method("public static function refuse()", "abort(403);") + "}\n")


@pytest.mark.parametrize("body", [
    "return $next($request);",
    "Log::info('x', ['id' => \\App\\Support\\Tag::id()]);\n        $response = $next($request);\n"
    "        if (config('a')) {\n $response->headers->set('X-A', '1');\n }\n        return $response;",
])
def test_a_middleware_that_cannot_stop_the_request_is_no_doubt(tmp_path, body):
    result = s.scan(tmp_path, beside(body))
    assert s.state(result, P) == "unprotected", s.why(result, P)


@pytest.mark.parametrize("body", [
    "abort_unless($request->ip(), 403);\n        return $next($request);",
    "if ($request->ip()) {\n return response('no', 403);\n }\n        return $next($request);",
    "\\App\\Support\\Tag::refuse();\n        return $next($request);",
    "app('gate')->authorize('x');\n        return $next($request);",
    "$request->validate(['a' => 'required']);\n        return $next($request);",
    "return $this->other($request, $next);",
    "$response = $next($request);\n        $response = response('no', 403);\n        return $response;",
    "Other::stop($next);\n        return $next($request);",
    "$next($request);\n        return response('no');",
])
def test_a_middleware_that_may_stop_the_request_stays_a_doubt(tmp_path, body):
    result = s.scan(tmp_path, beside(body))
    assert s.state(result, P) == "unknown"


def test_a_subclass_of_a_global_middleware_with_private_helpers_is_no_doubt(tmp_path):
    hosts = s.project_middleware("TrustProxies", "Illuminate\\Http\\Middleware\\TrustHosts",
                                 method("public function hosts()", "return [self::one()];")
                                 + method("private static function one()", "return 'a';"))
    result = s.scan(tmp_path, s.app10(DEL + ";", app__Http__Middleware__TrustProxies=hosts))
    assert s.state(result, P) == "unprotected"


# ------------------------------------------------------------------ what is beside a proof

@pytest.mark.parametrize("middleware", ["['auth', 'nothing']", "['auth', $more]", "['auth', 'auth:device']"])
def test_what_is_not_understood_beside_a_login_does_not_take_it_away(tmp_path, middleware):
    result = s.scan(tmp_path, s.app11(f"{DEL}->middleware({middleware});"))
    assert seen(result, P) == "named"


def test_sanctum_that_first_asks_a_guard_of_the_project(tmp_path):
    auth = s.AUTH.replace("'device' => ['driver' => 'device-key'],",
                          "'sanctum' => ['driver' => 'sanctum'],").replace("'session'", "'device-key'")
    routes = DEL + "->middleware('auth:sanctum');"
    assert s.state(s.scan(tmp_path / "a", s.app11(routes, config__auth=auth)), P) == "unknown"
    none = "<?php\nreturn ['guard' => []];\n"
    assert seen(s.scan(tmp_path / "b", s.app11(routes, config__auth=auth, config__sanctum=none)), P) == "named"


def test_a_loop_over_a_constant_map_of_paths_and_controllers(tmp_path):
    result = s.scan(tmp_path, s.app11(
        "$list = ['one' => PostController::class, 'two' => PostController::class];\n"
        "Route::middleware('auth')->group(function () use ($list) {\n foreach ($list as $path => $controller) {\n"
        "  Route::delete(\"{$path}/x\", $controller);\n }\n});",
        app__Http__Controllers__PostController=s.controller(s.method(name="__invoke"))))
    assert seen(result, "/one/x") == "named"
    assert seen(result, "/two/x") == "named"


# ------------------------------------------------------------------ how Laravel puts middleware together
# The behaviour and its source are listed in checks/php/laravel_middleware.py.

@pytest.mark.parametrize("routes", [
    "Route::middleware('web')->resource('p', PostController::class, ['middleware' => 'auth']);",
    "Route::resource('p', PostController::class)->middlewareFor('destroy', 'auth')"
    "->middlewareFor('destroy', 'web');",
    DEL + "->middleware('auth');\nRoute::delete('/p/{id}', fn () => 1);",
])
def test_what_laravel_drops_or_replaces_protects_nothing(tmp_path, routes):
    result = s.scan(tmp_path, s.app11(routes))
    found = [r for r in result.routes if r.path in (P, "/p/{p}") and "DELETE" in r.methods]
    assert found and all(r.meta["auth"]["state"] != "protected" for r in found)


@pytest.mark.parametrize("change, expected", [
    ("$middleware->group('g', ['x']);\n $middleware->replaceInGroup('g', 'x', 'auth');", "named"),
    ("$middleware->group('g', ['x']);\n $middleware->replaceInGroup('g', 'y', 'auth');", "unknown"),
    ("$middleware->group('g', []);\n $middleware->appendToGroup('g', 'x');\n"
     " $middleware->replaceInGroup('g', 'x', 'auth');", "unknown"),
    ("$middleware->group('g', ['auth']);\n $middleware->removeFromGroup('g', 'auth');", "unprotected"),
])
def test_a_replacement_only_counts_where_it_finds_something(tmp_path, change, expected):
    site = s.app11(DEL + "->middleware('g');")
    site["bootstrap/app.php"] = s.bootstrap(change)
    result = s.scan(tmp_path, site)
    assert seen(result, P) == expected, s.why(result, P)


