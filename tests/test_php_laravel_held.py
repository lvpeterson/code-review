"""Laravel: nothing is certain, a route that cannot be listed is named, a check of an unread object gives unknown, and
large input stays fast."""
import time

import pytest

from tests import laravel_sites as s

DEL = "Route::delete('/p/{id}', [PostController::class, 'destroy'])"
P = "/p/{id}"
NO_CHECK = "no login check was found on the way to it; confirm that anyone may do this"


def one(tmp_path, routes, app=s.app11, **files):
    return s.scan(tmp_path, app(routes, **files))


def controlled(tmp_path, text, routes=DEL + ";", app=s.app11, **files):
    return one(tmp_path, routes, app, app__Http__Controllers__PostController=text, **files)


def handled(tmp_path, body, params="$id", **files):
    uses = "use Illuminate\\Support\\Facades\\Hash;\nuse Symfony\\Component\\HttpFoundation\\Response;"
    return controlled(tmp_path, s.controller(s.method(body=body, params=params), uses=uses), **files)


def incomplete(result):
    return " ".join(f.description for f in result.findings if f.title == "The list of routes is incomplete")


# ------------------------------------------------------------------ nothing is certain

@pytest.mark.parametrize("body, params", [
    ("Post::destroy($id);", "$id"), ("Post::findOrFail($id)->delete();", "$id"), ("$post->delete();", "Post $post")])
def test_an_open_change_of_a_record_is_high_and_for_review(tmp_path, body, params):
    finding, = s.auth_findings(handled(tmp_path, body, params), P)
    assert (finding.confidence, finding.severity) == ("REVIEW", "high")
    assert NO_CHECK in finding.description


# ------------------------------------------------------------------ registrations on an object that is not known

def in_class(body, head="", params="$x, $h"):
    return (f"<?php\nnamespace App;\n\nclass R\n{{\n{head}    public function add({params})\n    {{\n"
            f"        {body}\n    }}\n}}\n")


@pytest.mark.parametrize("body", [
    "$x->group([], function ($g) { $g->delete('/y', fn () => 1); });",
    "$y = app('router'); $y->group([], fn () => 1);",
    "app()->router->group([], function ($g) {});",
    "tap(app('router'), function ($r) { $r->delete('/y', fn () => 1); });",
    "$make = fn ($r) => $r->delete('/y', fn () => 1);",
    "$this->r->delete('/y', fn () => 1);",
    "$x->version('v1', function ($api) { $api->delete('users', 'App\\Api\\Users@destroy'); });",
    "$x->get('/y', [R::class, 'add']);",
    "$x->get('/y', ['uses' => 'A@b']);",
    "$x->get('/y', ['as' => 'a', fn () => 1]);",
    "$x->get('users', 'UsersController');",
    "$x->get('/y', 'index');",
    "$x->post('y', $h);",
    "$x->put($x, $h);",
    "$x->patch(uri: '/y', action: $h);",
    "$x->options('/y', $h);",
    "$x->any('/y', $this->handler);",
    "$x->delete(...$h);",
    "$x->match(['get', 'post'], '/y', $h);",
    "$x->resource('photos', PhotoController::class);",
    "$x->apiResource('photos', 'PhotoController');",
    "$x->singleton('profile', ProfileController::class);",
    "$x->resources(['photos' => PhotoController::class]);",
    "$x->apiResources($h);",
    "$x->group(['prefix' => 'a'], base_path('routes/x.php'));",
    "$x->group($h, $x);",
    "$x->group($h);",
    "$x->fallback(fn () => 1);",
    "$x->view('/y', 'welcome');",
    "$x->redirect('/y', '/z');",
    "$x->addRoute(['DELETE'], '/y', $h);",
    "$x->loadRoutesFrom($h);",
    "$x->domain('a')->delete('/y', $h);",
    "\\Vendor\\Api::router()->delete('/y', $h);",
    "Api::delete('/y', $h);",
])
def test_a_call_that_may_register_on_an_unknown_object(tmp_path, body):
    result = one(tmp_path, DEL + ";", app__R=in_class(body))
    assert "app/R.php:" in incomplete(result), incomplete(result)


@pytest.mark.parametrize("text", [
    "<?php\nnamespace App;\nuse Illuminate\\Contracts\\Routing\\Registrar;\nclass R\n{\n"
    "    public function boot(Registrar $r)\n    {\n        $r->delete('/y', fn () => 1);\n    }\n}\n",
    in_class("$this->r->delete('/y', fn () => 1);", "    public function __construct(private Router $r) {}\n"),
    in_class("$x->delete('/y', $h);", params="\\Dingo\\Api\\Routing\\Router $x, $h"),
])
def test_a_router_that_is_given_to_a_class(tmp_path, text):
    assert "app/R.php:" in incomplete(one(tmp_path, DEL + ";", app__R=text))


def test_a_registration_in_a_package_beside_the_application(tmp_path):
    site = {f"apps/web/{k}": v for k, v in s.app11(DEL + ";").items()}
    site["packages/blog/composer.json"] = '{"require": {"illuminate/support": "^11.0"}}'
    site["packages/blog/src/P.php"] = ("<?php\nuse Illuminate\\Support\\Facades\\Route;\n"
                                       "Route::delete('/y', fn () => 1);\n")
    site["packages/blog/tests/T.php"] = site["packages/blog/src/P.php"]
    found = incomplete(s.scan(tmp_path, site))
    assert "packages/blog/src/P.php:3" in found and "tests" not in found


def test_a_call_after_a_group_in_one_chain(tmp_path):
    result = one(tmp_path, "Route::prefix('a')->group(function () {\n})->delete('/y', fn () => 1);")
    assert "routes/web.php:" in incomplete(result)


@pytest.mark.parametrize("body", [
    "$x->delete();",
    "$x->get('/y');",
    "$x->get('a', 'b');",
    "$x->get('page', 1);",
    "$x->put(0, $h);",
    "$x->get(R::class, $h);",
    "$x->get('/y', null);",
    "$x->get('https://a.test/y', ['headers' => []]);",
    "$x->post($h, ['json' => $x]);",
    "$x->post($h, []);",
    "$x->group('type');",
    "$x->match('a', 'b');",
    "$x->view('emails.a', $h);",
    "$x->redirect($h, 302);",
    "$this->app->singleton('foo', Foo::class);",
    "$x->singleton('foo', fn () => 1);",
    "\\Cache::get('k', fn () => 1);",
    "\\Illuminate\\Support\\Facades\\Http::post($h, $x);",
    "\\Illuminate\\Support\\Facades\\Storage::disk('a')->put($h, $x);",
    "request()->get($h, $x);",
    "cache()->put($h, $x);",
    "collect($h)->put($h, $x);",
    "(new \\Illuminate\\Support\\Collection())->put($h, $x);",
])
def test_a_plain_look_alike_is_not_listed(tmp_path, body):
    assert incomplete(one(tmp_path, DEL + ";", app__R=in_class(body))) == ""


@pytest.mark.parametrize("text", [
    in_class("$x->put($h, $x);", params="\\Illuminate\\Contracts\\Filesystem\\Filesystem $x, $h"),
    in_class("$this->d->put($h, $h);", "    private \\Illuminate\\Contracts\\Cache\\Repository $d;\n"),
    in_class("$this->d->put($h, $h);",
             "    public function __construct(private \\Psr\\SimpleCache\\CacheInterface $d) {}\n"),
    in_class("$this->put($h, $h);", "    public function put($a, $b) {}\n"),
    in_class("$x->put($h, $h);", "    public function put($a, $b) {}\n", "R $x, $h"),
    in_class("\\App\\R::put($h, $h);", "    public static function put($a, $b) {}\n"),
])
def test_a_call_on_an_object_that_is_known_is_not_listed(tmp_path, text):
    assert incomplete(one(tmp_path, DEL + ";", app__R=text)) == ""


# ------------------------------------------------------------------ a check of an object that was not read

@pytest.mark.parametrize("body", [
    "if (!$this->auth->check()) {\n return redirect('login');\n }\n Post::destroy($id);",
    "if ($guard->guest()) {\n throw new AuthenticationException;\n }\n Post::destroy($id);",
    "$this->auth->check();\n Post::destroy($id);",
    "$this->guard->ensure($id);\n Post::destroy($id);",
    "Guard::authorizeOwner($id);\n Post::destroy($id);",
    "\\Cartalyst\\Sentinel::check();\n Post::destroy($id);",
    "$this->tokens->validate($id);\n Post::destroy($id);",
    "$this->auth->user();\n Post::destroy($id);",
    "check_login();\n Post::destroy($id);",
    "Hash::check('a', 'b');\n Post::destroy($id);",
    "$user = auth()->userOrFail();\n Post::destroy($id);",
    "auth('api')->authenticate();\n Post::destroy($id);",
    "return response()->json([], Response::HTTP_UNAUTHORIZED);",
    "abort_unless($id === 'x', Response::HTTP_FORBIDDEN);\n Post::destroy($id);",
    "abort_if($id === 'x', \\App\\Status::UNAUTHORIZED);\n Post::destroy($id);",
])
def test_what_may_check_the_visitor_is_unknown(tmp_path, body):
    assert s.state(handled(tmp_path, body), P) == "unknown"


@pytest.mark.parametrize("body, params", [
    ("$request->validate(['a' => 'required']);\n Post::destroy($id);", "Request $request, $id"),
    ("request()->validate(['a' => 'required']);\n Post::destroy($id);", "$id"),
    ("$this->validate($request, ['a' => 'required']);\n Post::destroy($id);", "Request $request, $id"),
    ("\\Illuminate\\Support\\Facades\\Validator::make([], [])->validate();\n Post::destroy($id);", "$id"),
    ("$request->user();\n Post::destroy($id);", "Request $request, $id"),
    ("auth()->user();\n Post::destroy($id);", "$id"),
])
def test_validating_and_reading_the_request_is_no_check(tmp_path, body, params):
    assert s.state(handled(tmp_path, body, params), P) == "unprotected"


def test_a_check_of_an_unread_object_in_a_called_method(tmp_path):
    text = s.controller(s.method(body="$this->one();\n Post::destroy($id);")
                        + "    private function one()\n    {\n        $this->guard->ensure();\n    }\n")
    assert s.state(controlled(tmp_path, text), P) == "unknown"


def test_the_user_in_a_rule_of_a_form_request_is_no_check(tmp_path):
    request = ("<?php\nnamespace App\\Http\\Requests;\nclass Save extends \\Illuminate\\Foundation\\Http\\FormRequest\n"
               "{\n    public function rules()\n    {\n        return ['a' => $this->user()->id];\n    }\n}\n")
    text = s.controller(s.method(params="\\App\\Http\\Requests\\Save $r, $id"))
    assert s.state(controlled(tmp_path, text, app__Http__Requests__Save=request), P) == "unprotected"


# ------------------------------------------------------------------ time

def quick(tmp_path, routes, limit=20, **files):
    start = time.monotonic()
    result = one(tmp_path, routes, **files)
    assert time.monotonic() - start < limit
    return result


@pytest.mark.parametrize("names", [["'a'"] * 12400, [f"'a{i}'" for i in range(9000)]])
def test_a_long_middleware_list_of_a_group_is_expanded_once(tmp_path, names):
    routes = (f"Route::group(['middleware' => [{', '.join(names)}]], function () {{\n"
              + "Route::get('/a', f);\n" * 2500 + "});")
    result = quick(tmp_path, routes)
    assert "is not defined" in next(r for r in result.routes if r.path == "/a").meta["auth"]["reasons"][0]


def test_many_constructor_middleware_and_many_methods(tmp_path):
    construct = ("    public function __construct()\n    {\n" + "        $this->middleware('a');\n" * 2200
                 + "    }\n")
    body = construct + "".join(s.method(f"m{i}", "return 1;", "") for i in range(1500))
    routes = "".join(f"Route::get('/r{i}', [PostController::class, 'm{i}']);\n" for i in range(1500))
    start = time.monotonic()
    controlled(tmp_path, s.controller(body), routes, s.app10)
    assert time.monotonic() - start < 20


def test_one_path_registered_many_times(tmp_path):
    quick(tmp_path, "Route::any('/p', f);\n" * 5000)


def test_many_unknown_steps_around_many_routes(tmp_path):
    routes = ("Route::middleware('x')" + "->odd()" * 4000 + "->group(function () {\n"
              + "Route::get('/a', f)->odd();\n" * 2000 + "});")
    quick(tmp_path, routes)


# ------------------------------------------------------------------ each boundary of what is left out of the list

@pytest.mark.parametrize("text", [
    "<?php\nfunction cache() { return app('router'); }\n" + in_class("cache()->put('/y', $h);")[6:],
    in_class("app('api')->put($h, $x);"),
    in_class("(new \\Vendor\\Api())->delete('/y', $h);"),
    "<?php\nclass Cache\n{\n}\n" + in_class("\\Cache::delete('/y', $h);")[21:],
    in_class("$this->delete('/y', $h);"),
    in_class("$this->api()->delete('/y', $h);", "    public function delete($a, $b) {}\n"),
    in_class("$x->delete('/y', $h);", params="R $x, $h"),
    in_class("\\App\\R::delete('/y', $h);"),
    "<?php\nclass Mine extends \\Illuminate\\Support\\Facades\\Route\n{\n}\n"
    + in_class("\\Mine::delete('/y', $h);")[21:],
    in_class("$this->d->delete('/y', $h);",
             "    public function __construct(\\Illuminate\\Contracts\\Cache\\Repository $d) {}\n"),
    in_class("$x->get('{id}', 'show');"),
    in_class("$x->get('a', 'App\\\\Show');"),
    in_class("$x->get('a', \"{$h}Controller\");"),
    in_class("$x->group(__DIR__ . '/web.php');"),
    in_class("$x->group(['prefix' => 'a'], 'b');"),
])
def test_what_is_only_near_a_known_object_is_listed(tmp_path, text):
    assert "app/R.php:" in incomplete(one(tmp_path, DEL + ";", app__R=text)), text


def test_a_model_is_no_router(tmp_path):
    text = in_class("$x->put($h, $h);", params="\\App\\Models\\Post $x, $h")
    assert incomplete(one(tmp_path, DEL + ";", app__R=text)) == ""


# ------------------------------------------------------------------ each boundary of what is no check

@pytest.mark.parametrize("body", [
    "$request->check();\n Post::destroy($id);", "$this->form->validate($id);\n Post::destroy($id);",
    "$this->user();\n Post::destroy($id);", "app('x')->validate($id);\n Post::destroy($id);",
    "\\Illuminate\\Support\\Facades\\Auth::userOrFail();\n Post::destroy($id);",
    "$this->g->verify();\n Post::destroy($id);", "$this->g->can('x');\n Post::destroy($id);",
])
def test_a_check_near_what_is_left_out(tmp_path, body):
    assert s.state(handled(tmp_path, body, "Request $request, $id"), P) == "unknown"


def test_a_request_function_of_the_project_is_not_the_request(tmp_path):
    helper = "<?php\nfunction request() { return app('gate'); }\n"
    result = handled(tmp_path, "request()->validate($id);\n Post::destroy($id);", app__helpers=helper)
    assert s.state(result, P) == "unknown"


def test_a_function_of_php_is_no_check(tmp_path):
    assert s.state(handled(tmp_path, "assert($id);\n Post::destroy($id);"), P) == "unprotected"


# ------------------------------------------------------------------ a middleware of the application

EXTRA = "->middleware(\\App\\Http\\Middleware\\Extra::class);"
HANDS_ON = "    public function handle($request, $next)\n    {\n        return $next($request);\n    }\n"
TAG = """<?php
namespace App\\Support;

class Tag
{
    public static function a() { return self::b(); }
    public static function b() { return self::c(); }
    public static function c() { return self::d(); }
    public static function d() { return self::e(); }
    public static function e() { return 1; }
}
"""


def extra(tmp_path, members=HANDS_ON, head="class Extra", routes=DEL + EXTRA, **files):
    text = f"<?php\nnamespace App\\Http\\Middleware;\n\n{head}\n{{\n{members}}}\n"
    return one(tmp_path, routes, app__Http__Middleware__Extra=text, **files)


def handle(body, params="$request, $next", more=""):
    return f"{more}    public function handle({params})\n    {{\n        {body}\n    }}\n"


def test_the_plain_middleware_of_these_tests_is_open(tmp_path):
    assert s.state(extra(tmp_path), P) == "unprotected"


@pytest.mark.parametrize("members", [
    handle("include 'x.php';\n return $next($request);"),
    handle("if (config('a')) {\n throw $request;\n }\n return $next($request);"),
    handle("if (config('a')) {\n exit;\n }\n return $next($request);"),
    handle("new Gate();\n return $next($request);"),
    handle("\\Illuminate\\Support\\Facades\\Log::info('a', [$next]);\n return $next($request);"),
    handle("\\App\\Support\\Tag::a();\n return $next($request);"),
    handle("\\Illuminate\\Support\\Facades\\App::abort(403);\n return $next($request);"),
    handle("$this->thing->get('a');\n return $next($request);", more="    private \\Vendor\\Thing $thing;\n"),
    handle("$t->get('a');\n return $next($request);", "$request, $next, \\Vendor\\Thing $t = null"),
    handle("$r = $next($request);\n if (config('a')) {\n $r = 'no';\n }\n return $r;"),
    handle("if (config('a')) {\n return $next($request);\n }"),
    handle("if (config('a')) {\n return 'no';\n }\n return $next($request);"),
    HANDS_ON + "    public function __invoke()\n    {\n    }\n",
    "    use \\App\\Support\\Tag;\n" + HANDS_ON,
])
def test_a_handle_that_may_not_only_hand_on(tmp_path, members):
    assert s.state(extra(tmp_path, members, app__Support__Tag=TAG), P) == "unknown"


def test_a_helper_of_the_framework_that_the_project_defines(tmp_path):
    result = extra(tmp_path, handle("config('a');\n return $next($request);"),
                   app__helpers="<?php\nfunction config($a) { abort(403); }\n")
    assert s.state(result, P) == "unknown"


def test_a_called_method_of_a_file_that_was_not_read(tmp_path):
    broken = "<?php\nnamespace App\\Support;\n\nclass Tag\n{\n    public static function a() { $x = (; }\n}\n"
    result = extra(tmp_path, handle("\\App\\Support\\Tag::a();\n return $next($request);"), app__Support__Tag=broken)
    assert s.state(result, P) == "unknown"


TRUST = "class Extra extends \\Illuminate\\Http\\Middleware\\TrustHosts"


@pytest.mark.parametrize("members, head", [
    ("    use \\App\\Support\\Tag;\n", TRUST),
    (handle("abort(403);"), TRUST),
    ("", "class Extra extends \\Illuminate\\Auth\\Middleware\\EnsureEmailIsVerified"),
    (HANDS_ON, "class Extra extends \\Vendor\\Base"),
])
def test_a_subclass_that_is_not_harmless(tmp_path, members, head):
    assert s.state(extra(tmp_path, members, head, app__Support__Tag=TAG), P) == "unknown"


def test_a_subclass_of_a_harmless_one_is_open(tmp_path):
    assert s.state(extra(tmp_path, "", TRUST), P) == "unprotected"


def test_a_middleware_that_logs_a_visitor_in_is_said(tmp_path):
    result = extra(tmp_path, handle("auth()->loginUsingId(1);\n return $next($request);"))
    assert "may log a visitor in" in s.why(result, P)


def test_a_middleware_of_the_frameworks_name_declared_twice(tmp_path):
    twice = "<?php\nnamespace Illuminate\\Extra;\nclass Gate\n{\n}\n"
    result = one(tmp_path, DEL + "->middleware(\\Illuminate\\Extra\\Gate::class);", app__A=twice, app__B=twice)
    assert s.state(result, P) == "unknown"


def test_a_middleware_that_the_container_builds_another_way(tmp_path):
    bind = ("<?php\nnamespace App\\Providers;\nclass P extends \\Illuminate\\Support\\ServiceProvider\n{\n"
            "    public function register()\n    {\n        $this->app->bind(\\App\\Http\\Middleware\\Extra::class, "
            "\\App\\Other::class);\n    }\n}\n")
    assert s.state(extra(tmp_path, app__Providers__P=bind), P) == "unknown"


def test_a_constructor_two_classes_down_that_may_refuse(tmp_path):
    one_ = "<?php\nnamespace App;\nclass One\n{\n    public function __construct(Two $t) {}\n}\n"
    two = "<?php\nnamespace App;\nclass Two\n{\n    public function __construct() { abort(403); }\n}\n"
    result = extra(tmp_path, "    public function __construct(\\App\\One $o) {}\n" + HANDS_ON,
                   app__One=one_, app__Two=two)
    assert s.state(result, P) == "unknown"


def test_a_middleware_name_that_nothing_defines(tmp_path):
    assert "is not defined" in s.why(one(tmp_path, DEL + "->middleware('nothing');"), P)


@pytest.mark.parametrize("routes", [
    DEL + "->withoutMiddleware($skip);",
    DEL + "->middleware('can:a')->withoutMiddleware('can');",
])
def test_an_exclusion_that_does_not_surely_take_a_check_away(tmp_path, routes):
    assert s.state(one(tmp_path, routes), P) == "unknown"


@pytest.mark.parametrize("routes", [
    "Route::group(['middleware' => 'auth', 'excluded_middleware' => 'auth'], function () {\n" + DEL + ";\n});",
    "Route::resource('p', PostController::class, ['middleware' => 'auth', 'excluded_middleware' => 'auth']);",
])
def test_excluded_middleware_of_a_group_or_resource_takes_the_login_away(tmp_path, routes):
    result = one(tmp_path, routes)
    assert s.state(result, "/p/{p}" if "resource" in routes else P, "DELETE") == "unprotected"


def test_group_attributes_that_cannot_be_read(tmp_path):
    result = one(tmp_path, "Route::group($attributes, function () {\n" + DEL + ";\n});")
    assert s.state(result, P) == "unknown"


# ------------------------------------------------------------------ the set-up of the application

def kernel_site(text):
    return s.app10(DEL + ";", app__Http__Kernel=text)


@pytest.mark.parametrize("kernel", [
    s.kernel(more="    protected function schedule()\n    {\n    }\n"),
    s.kernel().replace("class Kernel", "class Other"),
    s.kernel().replace("protected $middleware = [", "protected $middleware = SOME; protected $other = ["),
    s.kernel(aliases="'x' => $unread,"),
])
def test_a_kernel_that_was_not_read_leaves_doubt(tmp_path, kernel):
    routes = DEL + "->middleware('x');" if "$unread" in kernel else DEL + ";"
    result = s.scan(tmp_path, s.app10(routes, app__Http__Kernel=kernel))
    assert s.state(result, P) == "unknown"
    assert "x' could not be read" in s.why(result, P) or "$unread" not in kernel


def test_an_alias_with_a_computed_name_puts_every_name_in_doubt(tmp_path):
    kernel = s.kernel(aliases="'signed' => \\Illuminate\\Routing\\Middleware\\ValidateSignature::class,\n"
                              " $name => \\App\\Other::class,")
    result = s.scan(tmp_path, s.app10(DEL + "->middleware('signed');", app__Http__Kernel=kernel))
    assert s.state(result, P) == "unknown"


def test_a_bootstrap_file_that_was_not_read_in_full(tmp_path):
    site = s.app11(DEL + ";")
    site["bootstrap/app.php"] = s.bootstrap("") + "$x = $y $z;\n"
    result = s.scan(tmp_path, site)
    assert "was not read in full" in s.why(result, "/up")


def provided(call):
    return ("<?php\nnamespace App\\Providers;\nclass P extends \\Illuminate\\Support\\ServiceProvider\n{\n"
            f"    public function boot($kernel, $router)\n    {{\n        {call}\n    }}\n}}\n")


@pytest.mark.parametrize("call, routes", [
    ("$kernel->pushMiddleware(\\App\\Locked::class);", DEL + ";"),
    ("$kernel->pushMiddleware('auth');", DEL + ";"),
    ("$router->aliasMiddleware('signed', \\App\\Locked::class);", DEL + "->middleware('signed');"),
])
def test_middleware_that_is_added_while_running(tmp_path, call, routes):
    assert s.state(one(tmp_path, routes, app__Providers__P=provided(call)), P) == "unknown"


def test_a_route_file_that_was_not_read_in_full_leaves_doubt(tmp_path):
    result = one(tmp_path, DEL + ";\n$a = (;")
    assert s.state(result, P) == "unknown"


# ------------------------------------------------------------------ controllers

def construct(body):
    return f"    public function __construct()\n    {{\n        {body}\n    }}\n"


@pytest.mark.parametrize("members, extends, said", [
    ("    public function callAction($a, $b) {}\n", "Controller", "code of its own"),
    ("    public function getMiddleware() {}\n", "Controller", "own way to list"),
    ("", "\\Vendor\\Base", "which was not read"),
    ("    public function boot() { $this->middleware('signed'); }\n", "Controller", "outside its constructor"),
    (construct("$this->authorizeResource(Post::class);"), "Controller", "authorizeResource"),
    (construct("if (config('a')) {\n $this->middleware('signed');\n }"), "Controller", "could not be read"),
    ("    use \\Vendor\\Locked;\n", "Controller", "trait"),
    (construct("$this->middleware('signed', ['when' => 1]);"), "Controller", "could not be read"),
])
def test_what_a_controller_may_add(tmp_path, members, extends, said):
    result = controlled(tmp_path, s.controller(members + s.method(), extends=extends), app=s.app10)
    assert s.state(result, P) == "unknown" and said in s.why(result, P), s.why(result, P)


ATTRIBUTES = "use Illuminate\\Routing\\Attributes\\Controllers\\{};"


def thirteen(tmp_path, text, **files):
    site = s.app11(DEL + ";", app__Http__Controllers__PostController=text, **files)
    site["composer.json"] = s.composer("^13.0")
    return s.scan(tmp_path, site)


@pytest.mark.parametrize("attribute, name", [("#[WithoutMiddleware('a')]", "WithoutMiddleware"),
                                             ("#[Authorize('a')]", "Authorize")])
def test_an_attribute_that_may_change_what_runs(tmp_path, attribute, name):
    text = s.controller(f"    {attribute}\n" + s.method(), uses=ATTRIBUTES.format(name))
    assert s.state(thirteen(tmp_path, text), P) == "unknown"


def test_the_middleware_attribute_of_a_parent_class(tmp_path):
    base = s.controller("", "Base", "Controller", head="#[Middleware('signed')]", uses=ATTRIBUTES.format("Middleware"))
    result = thirteen(tmp_path, s.controller(s.method(), extends="Base"), app__Http__Controllers__Base=base)
    assert s.state(result, P) == "unknown"


@pytest.mark.parametrize("call", ["\\Illuminate\\Support\\Facades\\Gate::authorize('x');",
                                  "$this->audit($id);"])
def test_a_call_in_the_handler_that_may_stop(tmp_path, call):
    assert s.state(handled(tmp_path, call + "\n Post::destroy($id);"), P) == "unknown"


@pytest.mark.parametrize("body", [
    "$x" + "->get($h, $h)" * 7000 + ";",
    "$x" + "->validate()" * 7000 + ";",
    "$x->put($h, $h);\n" * 5500,
])
def test_many_calls_on_unknown_objects_stay_fast(tmp_path, body):
    params = ", ".join(f"$p{i}" for i in range(3000)) + ", $x, $h"
    quick(tmp_path, DEL + ";", app__R=in_class(body, params=params))


def test_a_handler_of_many_checks_stays_fast(tmp_path):
    start = time.monotonic()
    result = handled(tmp_path, "$this->a" + "->check()" * 8000 + ";")
    assert time.monotonic() - start < 20
    assert s.state(result, P) == "unknown"
