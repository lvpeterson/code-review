"""Laravel: every way a route is registered, when an open route is a finding, and what is no Laravel at all."""
import time
from pathlib import Path

import pytest

from checks.php import laravel
from checks.php.project import build
from languages.php.analyzers import PhpCodeAnalyzer
from tests import laravel_sites as s

DEL = "Route::delete('/p/{id}', [PostController::class, 'destroy']);"
P = "/p/{id}"


def seen(result, path="/p", method=None):
    """The state of a route; "named" for unknown with a login that is named and, as always, not proven."""
    state = s.state(result, path, method)
    assert state != "protected"
    return "named" if state == "unknown" and "that it holds was not proven" in s.why(result, path, method) else state


def one(tmp_path, routes, app=s.app11, **files):
    return s.scan(tmp_path, app(routes, **files))


def listed(result):
    return {(m, r.path) for r in result.routes if not r.path.endswith(".php") for m in r.methods}


def handled(tmp_path, body, routes=DEL, params="$id", app=s.app11, **files):
    text = s.controller(s.method(body=body, params=params),
                        uses="use Illuminate\\Support\\Facades\\DB;\nuse Illuminate\\Support\\Facades\\Hash;")
    return one(tmp_path, routes, app, app__Http__Controllers__PostController=text, **files)


# ------------------------------------------------------------------ registrations

def test_every_verb_and_its_path(tmp_path):
    result = one(tmp_path, """
Route::get('/a', fn () => 1);
Route::post('b', function () { return 1; });
Route::put('/c', fn () => 1);
Route::patch('/d', fn () => 1);
Route::options('/e', fn () => 1);
Route::match(['get', 'post'], '/f', fn () => 1);
Route::any('/g', fn () => 1);
Route::view('/h', 'welcome');
Route::redirect('/i', '/a');
Route::inertia('/j', 'Page');
Route::fallback(fn () => 1);
Route::get('/k', fn () => 1)->prefix('z');
""")
    found = listed(result)
    for pair in [("GET", "/a"), ("POST", "/b"), ("PUT", "/c"), ("PATCH", "/d"), ("OPTIONS", "/e"), ("GET", "/f"),
                 ("POST", "/f"), ("DELETE", "/g"), ("GET", "/h"), ("POST", "/i"), ("GET", "/j"),
                 ("GET", "/{fallback}"), ("GET", "/z/k"), ("GET", "/up")]:
        assert pair in found, pair


@pytest.mark.parametrize("routes, expected", [
    ("Route::resource('posts', PostController::class);",
     {("GET", "/posts"), ("GET", "/posts/create"), ("POST", "/posts"), ("GET", "/posts/{post}"),
      ("GET", "/posts/{post}/edit"), ("PUT", "/posts/{post}"), ("PATCH", "/posts/{post}"),
      ("DELETE", "/posts/{post}")}),
    ("Route::apiResource('posts', PostController::class)->only(['index', 'destroy']);",
     {("GET", "/posts"), ("DELETE", "/posts/{post}")}),
    ("Route::resource('posts', PostController::class, ['only' => ['store']]);", {("POST", "/posts")}),
    ("Route::apiResources(['posts' => PostController::class], ['only' => ['show']]);", {("GET", "/posts/{post}")}),
    ("Route::resource('posts.notes', PostController::class)->only('show');",
     {("GET", "/posts/{post}/notes/{note}")}),
    ("Route::singleton('profile', PostController::class);",
     {("GET", "/profile"), ("GET", "/profile/edit"), ("PUT", "/profile"), ("PATCH", "/profile")}),
    ("Route::apiSingleton('profile', PostController::class);",
     {("GET", "/profile"), ("PUT", "/profile"), ("PATCH", "/profile")}),
])
def test_resources(tmp_path, routes, expected):
    result = one(tmp_path, routes, routes__api=s.web(""))
    assert {p for p in listed(result) if p[1] != "/up"} == expected


def test_middleware_for_one_action_of_a_resource(tmp_path):
    result = one(tmp_path, "Route::resource('posts', PostController::class)->only(['store', 'destroy'])"
                           "->middlewareFor('destroy', 'auth');")
    assert seen(result, "/posts/{post}") == "named"
    assert s.state(result, "/posts", "POST") != "protected"
    other = one(tmp_path / "b", "Route::middleware('auth')->group(function () {\n Route::resource('posts', "
                                "PostController::class)->only(['destroy'])->withoutMiddlewareFor('destroy', 'auth');"
                                "\n});")
    assert s.state(other, "/posts/{post}") != "protected"


def test_api_routes_are_an_api_surface_and_views_are_not(tmp_path):
    result = one(tmp_path, "Route::view('/h', 'x');\nRoute::get('/w', fn () => 1);",
                 routes__api=s.web("Route::get('/a', fn () => 1);"))
    assert s.route(result, "/api/a").meta["api_surface"] is True
    assert s.route(result, "/h").meta["api_surface"] is False
    assert "api_surface" not in s.route(result, "/w").meta


def test_an_api_prefix_and_then(tmp_path):
    site = s.app11("", routes__api=s.web("Route::get('/a', fn () => 1);"),
                   routes__extra=s.web("Route::get('/e', fn () => 1);"))
    site["bootstrap/app.php"] = s.bootstrap(routing="api: __DIR__.'/../routes/api.php', apiPrefix: 'v1', "
                                            "then: function () { Route::middleware('auth')->prefix('x')->group("
                                            "base_path('routes/extra.php')); },").replace(
        "use Illuminate\\Foundation\\Application;",
        "use Illuminate\\Foundation\\Application;\nuse Illuminate\\Support\\Facades\\Route;")
    result = s.scan(tmp_path, site)
    assert listed(result) == {("GET", "/v1/a"), ("GET", "/x/e")}
    assert seen(result, "/x/e") == "named"
    assert "routes/web.php" in s.note(result)


def test_the_old_provider_with_a_namespace_and_map_methods(tmp_path):
    provider = """<?php
namespace App\\Providers;

use Illuminate\\Foundation\\Support\\Providers\\RouteServiceProvider as ServiceProvider;
use Illuminate\\Support\\Facades\\Route;

class RouteServiceProvider extends ServiceProvider
{
    protected $namespace = 'App\\Http\\Controllers';

    public function map()
    {
        $this->mapWebRoutes();
    }

    protected function mapWebRoutes()
    {
        Route::middleware('web')->namespace($this->namespace)->group(base_path('routes/web.php'));
    }
}
"""
    result = one(tmp_path, "Route::delete('/p/{id}', 'PostController@destroy')->middleware('auth');", s.app10,
                 app__Providers__RouteServiceProvider=provider)
    assert seen(result, P) == "named"
    assert s.route(result, P).source_file == "app/Http/Controllers/PostController.php"


def test_routes_a_provider_loads_get_no_group(tmp_path):
    provider = """<?php
namespace App\\Providers;

use Illuminate\\Support\\ServiceProvider;

class AdminServiceProvider extends ServiceProvider
{
    public function boot()
    {
        $this->loadRoutesFrom(__DIR__.'/../../routes/admin.php');
    }
}
"""
    result = one(tmp_path, "", app__Providers__AdminServiceProvider=provider,
                 routes__admin=s.web("Route::post('/a', fn () => 1);"))
    assert s.state(result, "/a") == "unprotected"


def test_the_older_group_array_and_action_array(tmp_path):
    result = one(tmp_path, "Route::group(['prefix' => 'a', 'namespace' => 'App\\Http\\Controllers'], function "
                           "($router) {\n $router->post('p', ['uses' => 'PostController@destroy', "
                           "'middleware' => 'auth']);\n});")
    assert seen(result, "/a/p") == "named"


def test_an_invokable_controller(tmp_path):
    text = s.controller(s.method("__invoke", "abort_unless(Auth::check(), 403);", ""), name="Show")
    result = one(tmp_path, "Route::post('/p', \\App\\Http\\Controllers\\Show::class);",
                 app__Http__Controllers__Show=text)
    assert seen(result) == "named"


def test_two_applications_in_one_folder_are_read_apart(tmp_path):
    site = {f"{name}/{path}": text for name, routes in (("a", DEL), ("b", ""))
            for path, text in s.app11(routes).items()}
    result = s.scan(tmp_path, site)
    assert s.state(result, P) == "unknown"      # two classes of one name: neither is certain


# ------------------------------------------------------------------ when an open route is a finding

@pytest.mark.parametrize("body", [
    "Post::destroy($id);",
    "Post::findOrFail($id)->delete();",
    "$post = Post::findOrFail($id);\n $post->update(['a' => 1]);",
    "$post = Post::find($id);\n $post->title = 'x';\n $post->save();",
    "Post::where('id', $id)->delete();",
    "DB::table('posts')->where('id', $id)->delete();",
    "return Post::destroy($id);"])
def test_high_when_an_existing_record_is_changed(tmp_path, body):
    finding, = s.auth_findings(handled(tmp_path, body), P)
    assert (finding.confidence, finding.severity) == ("REVIEW", "high")


def test_a_post_that_counts_is_high(tmp_path):
    result = handled(tmp_path, "Post::where('id', $id)->increment('balance', 5);")
    assert [f.severity for f in s.auth_findings(result, P)] == ["high"]


def test_high_for_a_bound_model(tmp_path):
    result = handled(tmp_path, "$post->delete();", params="Post $post")
    assert s.auth_findings(result, P)[0].severity == "high"


@pytest.mark.parametrize("body", [
    "Post::create(['a' => 1]);",
    "$post = new Post();\n $post->save();",
    "\\Mail::to('a@example.com')->send(null);",
    "$thing = make_thing();\n $thing->delete();"])
def test_medium_when_no_existing_record_is_seen_to_change(tmp_path, body):
    result = handled(tmp_path, body)
    assert [(f.confidence, f.severity) for f in s.auth_findings(result, P)] == [("REVIEW", "medium")]


@pytest.mark.parametrize("middleware", ["guest", "signed"])
def test_open_by_design_is_not_high(tmp_path, middleware):
    result = handled(tmp_path, "Post::destroy($id);", DEL[:-1] + f"->middleware('{middleware}');")
    assert [f.severity for f in s.auth_findings(result, P)] == ["medium"]


GET = "Route::get('/admin/posts/{id}', [PostController::class, 'destroy']);"


@pytest.mark.parametrize("body,severity", [
    ("Post::destroy($id);", "high"),
    ("$post = Post::findOrFail($id);\n $post->update(['a' => 1]);", "high"),
    ("Post::where('id', $id)->increment('views');\n Post::destroy($id);", "high"),
    ("Post::where('id', $id)->increment('views');", "medium"),       # a page that counts its visitors
    ("$post = Post::findOrFail($id);\n $post->decrement('left');", "medium"),
    ("Post::create(['a' => 1]);", "medium"),
    ("return Post::findOrFail($id);", "low")])
def test_a_get_is_rated_by_what_it_does(tmp_path, body, severity):
    finding, = s.auth_findings(handled(tmp_path, body, GET), "/admin/posts/{id}")
    assert (finding.confidence, finding.severity) == ("REVIEW", severity)
    assert ("link" in finding.description) == (severity == "high")


def test_a_get_that_deletes_and_a_get_that_only_reads(tmp_path):
    routes = "Route::get('/p/{id}', [PostController::class, 'destroy']);\nRoute::get('/q', fn () => view('x'));"
    result = handled(tmp_path, "Post::truncate();", routes)
    assert [f.confidence for f in s.auth_findings(result, P)] == ["REVIEW"]
    assert not s.auth_findings(result, "/q")
    assert "with no finding" in s.note(result)
    other = handled(tmp_path / "b", "return Post::findOrFail($id);", routes)
    assert [(f.confidence, f.severity) for f in s.auth_findings(other, P)] == [("REVIEW", "low")]


# ------------------------------------------------------------------ not Laravel, odd input

@pytest.mark.parametrize("files", [
    {"index.php": "<?php\necho 1;\n"},
    {"composer.json": '{"require": {"illuminate/support": "^11.0"}}', "src/a.php": "<?php\nclass A {}\n"},
    {"bootstrap/app.php": "<?php\n$app = new Laravel\\Lumen\\Application(__DIR__);\n"}])
def test_no_laravel(tmp_path, files):
    s.scan(tmp_path, files)
    assert laravel.found(build(tmp_path)) is None


def test_a_broken_composer_and_lock_file(tmp_path):
    site = s.app11(DEL)
    site["composer.lock"] = "[" * 100000
    result = s.scan(tmp_path, site)
    assert s.state(result, P) == "unprotected"


def test_long_chains_and_deep_groups_stay_fast(tmp_path):
    chain = "Route::middleware('auth')" + "->name('a')" * 4000 + "->post('/p', fn () => 1);\n"
    deep = "Route::group([], function () {\n" * 150 + "Route::post('/q', fn () => 1);\n" + "});\n" * 150
    start = time.monotonic()
    result = one(tmp_path, chain + deep)
    assert time.monotonic() - start < 60
    assert seen(result, "/p") == "named"
    assert s.state(result, "/q") == "unprotected"


# ------------------------------------------------------------------ the sample applications

def _sample(name):
    result = PhpCodeAnalyzer(Path(__file__).parent / "fixtures" / "php" / name).analyze()
    return [f for f in result.findings if f.route is not None and not f.route.path.endswith(".php")]


def test_the_sample_application_and_its_fixed_twin():
    open_app = {(f.route.methods[0], f.route.path, f.confidence) for f in _sample("laravel_app")}
    assert open_app == {("POST", "/posts", "REVIEW"), ("DELETE", "/posts/{id}", "REVIEW"),
                        ("DELETE", "/api/posts/{id}", "REVIEW"), ("GET", "/posts/{post}", "REVIEW")}
    fixed = _sample("laravel_app_fixed")      # its logins are named, not proven: to be checked by hand
    assert {f.confidence for f in fixed} <= {"REVIEW"}
