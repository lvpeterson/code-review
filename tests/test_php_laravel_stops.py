"""Laravel: a stop written in the handler itself may be a check; large input is read once; and a route whose first
reason is a framework login stands out from the other unknown routes."""
import time

import pytest

from tests import laravel_sites as s

DEL = "Route::delete('/p/{id}', [PostController::class, 'destroy'])"
P = "/p/{id}"
AT = "app/Http/Controllers/PostController.php:"
K = "if ($request->header('X-Key') !== config('app.key')) "
USES = ("use Illuminate\\Support\\Facades\\Validator;\nuse Illuminate\\Support\\Facades\\Redirect;\n"
        "use Symfony\\Component\\HttpFoundation\\Response;")
FIND = "$post = Post::find($id);\n "
CHECKED = "$v = Validator::make($request->all(), ['a' => 'required']);\n "
NAMED = "A login is named but not proven"
UNKNOWN = "Whether this route needs a login could not be determined"


def handled(tmp_path, body, params="Request $request, $id", more="", **files):
    text = s.controller(s.method(body=body, params=params) + more, uses=USES)
    return s.scan(tmp_path, s.app11(DEL + ";", app__Http__Controllers__PostController=text, **files))


# ------------------------------------------------------------------ a stop in the handler itself

@pytest.mark.parametrize("stop", [
    K + "{ exit; }", K + "{ die('no'); }", K + "exit();",
    K + "{ throw new \\Illuminate\\Auth\\Access\\AuthorizationException(); }",
    K + "{ throw new \\Illuminate\\Auth\\AuthenticationException(); }",
    K + "{ throw new \\Symfony\\Component\\HttpKernel\\Exception\\AccessDeniedHttpException(); }",
    "abort_unless($request->bearerToken() === config('services.k'), 404);",
    "if (!$request->hasValidSignature()) { abort(404); }",
    "throw_if($request->ip() !== '1', \\App\\Nope::class);",
    "throw_unless($request->ip() === '1', \\App\\Nope::class);",
    "\\Illuminate\\Support\\Facades\\App::abort(404);",
    "if (empty($_SESSION['admin'])) { return redirect('/login'); }",
    K + "{ return to_route('login'); }", K + "{ return back(); }", K + "{ return Redirect::to('/'); }",
    K + "{ return redirect()->route('login'); }",
    K + "{ $no = redirect('/login');\n return $no; }",
    K + "{ return response('no', 404); }", K + "{ return response()->json([], 422); }",
    K + "{ return response()->view('errors.no', [], 404); }",
    K + "{ return response('no')->setStatusCode(405); }",
    K + "{ return new \\Illuminate\\Http\\Response('no', 400); }",
    K + "{ return response()->json([], Response::HTTP_NOT_FOUND); }",
    K + "{ return $this->refuse('no', 404); }",
    K + "{ http_response_code(404);\n return; }",
    K + "{ header('Location: /login');\n return; }",
    "$ok = $request->ip() === '1' ?: redirect('/login');",
    "$request->ip() === '1' or redirect('/login')->send();",
    "switch ($request->ip()) { case '1': break;\n default: return redirect('/login'); }",
    "if ($request->header('k') === config('k')) {\n Post::destroy($id);\n return 1;\n }\n return redirect('/no');",
])
def test_a_stop_in_the_handler_makes_the_route_unknown(tmp_path, stop):
    result = handled(tmp_path, stop + "\n Post::destroy($id);")
    assert s.state(result, P) == "unknown"
    assert AT in s.why(result, P), s.why(result, P)


@pytest.mark.parametrize("body", [
    "Post::destroy($id);",
    "Post::destroy($id);\n return redirect('/p');",
    "Post::destroy($id);\n return back();",
    "Post::destroy($id);\n return response()->json([], 204);",
    "Post::destroy($id);\n return response('ok', Response::HTTP_OK);",
    "if ($request->has('a')) {\n $x = substr($id, 0, 400);\n }\n Post::destroy($id);",
    FIND + "if (!$post) {\n abort(404);\n }\n $post->delete();",
    FIND + "if ($post === null) return response('', 404);\n $post->delete();",
    FIND + "abort_if(!$post, 404);\n $post->delete();",
    FIND + "abort_unless($post, 404);\n $post->delete();",
    FIND + "abort_if(!$post, 404, 'gone');\n $post->delete();",
    FIND + "if (!$post) {\n abort(404);\n }\n $post->delete();\n return redirect('/p');",
    FIND + "if (empty($post)) {\n return response()->json(['m' => 'none'], 404);\n }\n $post->delete();",
    FIND + "if (!$post) {\n return response(status: 404);\n }\n $post->delete();",
    FIND + "if (!$post) {\n throw new \\Illuminate\\Database\\Eloquent\\ModelNotFoundException();\n }\n $post->delete();",
    FIND + "if (!$post) {\n throw new \\Symfony\\Component\\HttpKernel\\Exception\\NotFoundHttpException('no');\n }\n"
    " $post->delete();",
    "$request->validate(['current_password' => 'required']);\n Post::destroy($id);",
])
def test_what_surely_is_no_check_stays_open(tmp_path, body):
    result = handled(tmp_path, body)
    assert s.state(result, P) == "unprotected", s.why(result, P)


@pytest.mark.parametrize("body", [
    # what was looked up is not the record of the path: it may be a key
    "$k = Post::find($request->header('k'));\n if (!$k) {\n abort(404);\n }",
    "$k = Post::where('t', $id)->first();\n if (!$k) {\n abort(404);\n }",
    "$id = $request->header('k');\n $k = Post::find($id);\n if (!$k) {\n abort(404);\n }",
    "$k = Post::find($id);\n $k = $request->header('k');\n if (!$k) {\n abort(404);\n }",
    "$k = Keys::find($id);\n if (!$k) {\n abort(404);\n }",
    "$k = Post::first($id);\n if (!$k) {\n abort(404);\n }",
    "$k = Post::find($id)->keys()->where('k', $request->ip())->first();\n if (!$k) {\n abort(404);\n }",
    FIND + "if ($post !== null) {\n abort(404);\n }",
    FIND + "if (!$post) {\n return $request->ip() ? abort(404) : 1;\n }",
    CHECKED + "if ($v->passes()) {\n abort(404);\n }",
    # the condition asks more than that
    FIND + "if (!$post || $request->ip() !== '1') {\n abort(404);\n }",
    FIND + "if ($post) {\n abort(404);\n }",
    FIND + "if (!$post) {\n $a = 1;\n } else {\n abort(404);\n }",
    FIND + "if (!$post) {\n if ($request->ip()) {\n abort(404);\n }\n }",
    FIND + "abort_if(!$post->mine, 404);",
    FIND + "abort_unless(!$post, 404);",
    "$v = Gate2::make($request->all());\n if ($v->fails()) {\n abort(404);\n }",
    CHECKED + "if (!$v->fails()) {\n abort(404);\n }",
    CHECKED + "$v = $this->other;\n if ($v->fails()) {\n abort(404);\n }",
])
def test_near_what_is_left_out(tmp_path, body):
    assert s.state(handled(tmp_path, body + "\n Post::destroy($id);"), P) == "unknown"


@pytest.mark.parametrize("body", [
    "$request->validate(['password' => 'required|current_password']);",
    "$request->validate(['password' => ['required', 'current_password:api']]);",
    "$this->validate($request, ['password' => 'current_password|required']);",
])
def test_the_current_password_rule_is_unknown(tmp_path, body):
    assert s.state(handled(tmp_path, body + "\n Post::destroy($id);"), P) == "unknown"


def test_the_current_password_rule_of_a_form_request(tmp_path):
    request = ("<?php\nnamespace App\\Http\\Requests;\nclass Save extends \\Illuminate\\Foundation\\Http\\FormRequest\n"
               "{\n    public function rules()\n    {\n        return ['p' => 'required|current_password'];\n    }\n}\n")
    result = handled(tmp_path, "Post::destroy($id);", "\\App\\Http\\Requests\\Save $r, $id",
                     app__Http__Requests__Save=request)
    assert s.state(result, P) == "unknown"


def test_a_helper_that_answers_404_under_a_condition(tmp_path):
    more = ("    private function no($r)\n    {\n        if ($r->ip()) {\n            return response('', 404);\n"
            "        }\n    }\n")
    result = handled(tmp_path, "return $this->no($request) ?: Post::destroy($id);", more=more)
    assert s.state(result, P) == "unknown"


# ------------------------------------------------------------------ time

def quick(tmp_path, routes, limit=20, **files):
    start = time.monotonic()
    result = s.scan(tmp_path, s.app11(routes, **files))
    assert time.monotonic() - start < limit
    return result


def test_a_method_that_is_called_many_times_is_read_once(tmp_path):
    body = "".join(f"Route::get('/a{i}', f);\n" for i in range(1200))
    provider = ("<?php\nnamespace App\\Providers;\nuse Illuminate\\Support\\Facades\\Route;\n"
                "class P extends \\Illuminate\\Support\\ServiceProvider\n{\n    function boot() {\n"
                + "self::r();\n" * 5000 + "    }\n    static function r() {\n" + body + "    }\n}\n")
    result = quick(tmp_path, DEL + ";", app__Providers__P=provider)
    assert len(result.routes) > 1200


@pytest.mark.parametrize("names, routes", [(1, 2000), (4000, 1500)])
def test_middleware_from_a_variable_is_worked_out_once(tmp_path, names, routes):
    text = f"$mw = [{', '.join(['\'auth\''] * names)}];\n"
    text += "".join(f"Route::middleware($mw)->get('/a{i}', f);\n" for i in range(routes))
    result = quick(tmp_path, text)
    assert "that it holds was not proven" in s.why(result, "/a0")


# ------------------------------------------------------------------ a named login stands out

def one(tmp_path, routes, app=s.app11, **files):
    return s.scan(tmp_path, app(routes, **files))


def found(result, path=P, verb="DELETE"):
    finding, = [f for f in s.auth_findings(result, path) if verb in f.route.methods]
    assert finding.confidence == "REVIEW" and s.state(result, path, verb) == "unknown"
    return finding.title, finding.severity


@pytest.mark.parametrize("app", [s.app10, s.app11])
def test_a_route_with_a_named_login_is_low_and_names_it(tmp_path, app):
    result = one(tmp_path, DEL + "->middleware('auth');", app)
    assert found(result) == (NAMED, "low")
    text = s.auth_findings(result, P)[0].description
    assert "`auth`" in text and "routes/web.php:" in text and "Confirm" in text


@pytest.mark.parametrize("routes", [
    "Route::middleware('auth')->group(function () {\n" + DEL + ";\n});",
    DEL + "->middleware(['web', 'auth:api']);",
    DEL + "->middleware('auth')->middleware('throttle:1');",
    "Route::middleware('auth')->delete('/p/{id}', fn () => 1)->middleware('throttle:1');",
    DEL + "->middleware('auth')->withoutMiddleware('throttle:1');",
    DEL + "->middleware(['auth', 'role:admin']);",
])
def test_forms_that_stay_low(tmp_path, routes):
    assert found(one(tmp_path, routes)) == (NAMED, "low")


def test_a_login_of_the_constructor_and_a_stop_in_the_handler_stay_low(tmp_path):
    construct = "    public function __construct()\n    {\n        $this->middleware('auth');\n    }\n"
    text = s.controller(construct + s.method(body="abort_unless($id, 404);\n Post::destroy($id);"))
    result = one(tmp_path, DEL + ";", s.app10, app__Http__Controllers__PostController=text)
    assert found(result) == (NAMED, "low")


@pytest.mark.parametrize("routes", [
    DEL + "->middleware('auth')->withoutMiddleware($skip);",
    DEL + "->middleware('auth')->withoutMiddleware('auth:api');",
    DEL + "->middleware(['auth', 'x', 'y', 'z'])->withoutMiddleware(\\Illuminate\\Auth\\Middleware\\Authenticate::class);",
    "if (config('a')) {\n " + DEL + "->middleware('auth');\n}",
    "return;\n" + DEL + "->middleware('auth');",
    DEL + "->middleware('auth');\n" + DEL + ";",
    "$r = " + DEL + "->middleware('auth');",
    DEL + "->middleware('auth')->tenanted();",
    "Route::middleware('auth')->middleware('throttle:1')->group(function () {\n" + DEL + ";\n});",
    "Route::middleware('auth')->middleware('throttle:1')->group(function () {\n Route::prefix('')->group(function () {\n"
    + DEL + ";\n });\n});",
    "Route::middleware('auth')->can('x')->group(function () {\n" + DEL + ";\n});",
    "Route::middleware('auth')->delete('/p/{id}', ['uses' => 'App\\Http\\Controllers\\PostController@destroy', "
    "'middleware' => 'throttle']);",
])
def test_a_login_that_may_be_taken_off_keeps_its_title(tmp_path, routes):
    result = one(tmp_path, routes)
    findings = [f for f in s.auth_findings(result, P) if f.route.meta["auth_state"] == "unknown"]
    assert findings and {(f.title, f.severity) for f in findings} == {(UNKNOWN, "medium")}


@pytest.mark.parametrize("routes", [
    "Route::resource('p', PostController::class)->only('destroy')->middleware('auth')->middleware('throttle:1');",
    "Route::resource('p', PostController::class, ['middleware' => 'auth'])->only('destroy')->middleware('throttle:1');",
    "Route::resource('p', PostController::class)->only('destroy')->middleware('auth')"
    "->middlewareFor('destroy', 'throttle:1');",
])
def test_a_resource_login_that_may_be_replaced(tmp_path, routes):
    assert found(one(tmp_path, routes), "/p/{p}") == (UNKNOWN, "medium")


def test_without_middleware_attribute_keeps_the_title(tmp_path):
    uses = "use Illuminate\\Routing\\Attributes\\Controllers\\WithoutMiddleware;"
    text = s.controller("    #[WithoutMiddleware('auth')]\n" + s.method(), uses=uses)
    site = s.app11(DEL + "->middleware('auth');", app__Http__Controllers__PostController=text)
    site["composer.json"] = s.composer("^13.0")
    assert found(s.scan(tmp_path, site)) == (UNKNOWN, "medium")


def test_a_controller_that_lists_its_middleware_its_own_way(tmp_path):
    body = ("    public function __construct()\n    {\n        $this->middleware('auth');\n    }\n"
            "    public function getMiddleware()\n    {\n        return [];\n    }\n")
    result = one(tmp_path, DEL + ";", s.app10,
                 app__Http__Controllers__PostController=s.controller(body + s.method()))
    assert found(result) == (UNKNOWN, "medium")


@pytest.mark.parametrize("members", [
    "    public function handle($request, $next, ...$guards)\n    {\n        return $next($request);\n    }",
    "    protected function unauthenticated($request, array $guards)\n    {\n    }",
    "    use \\App\\Support\\Open;",
])
def test_a_login_subclass_that_changes_more_than_the_redirect(tmp_path, members):
    changed = s.project_middleware("Authenticate", "Illuminate\\Auth\\Middleware\\Authenticate", members)
    result = one(tmp_path, DEL + "->middleware('auth');", s.app10, app__Http__Middleware__Authenticate=changed)
    assert found(result) == (UNKNOWN, "medium")


def test_a_check_in_the_handler_alone_keeps_the_title(tmp_path):
    result = handled(tmp_path, "if (!Auth::check()) {\n abort(403);\n }\n Post::destroy($id);")
    assert found(result) == (UNKNOWN, "medium")


# ------------------------------------------------------------------ registrations that vanished

def provider(boot, params="$r"):
    return ("<?php\nnamespace App\\Providers;\nuse Illuminate\\Routing\\RouteRegistrar;\nuse Livewire\\Volt\\Volt;\n"
            "class P extends \\Illuminate\\Support\\ServiceProvider\n{\n"
            f"    public function boot({params})\n    {{\n        {boot}\n    }}\n}}\n")


@pytest.mark.parametrize("boot, params", [
    ("$r->delete('/x', fn () => 1);", "RouteRegistrar $r"),
    ("$r->group(function () {});", "RouteRegistrar $r"),
    ("Volt::route('/x', 'page');", ""),
    ("\\Livewire\\Volt\\Volt::route('/x', 'page');", ""),
])
def test_a_registration_that_is_listed(tmp_path, boot, params):
    result = one(tmp_path, DEL + ";", app__Providers__P=provider(boot, params))
    listed = " ".join(f.description for f in result.findings if f.title == "The list of routes is incomplete")
    assert "app/Providers/P.php:9" in listed


@pytest.mark.parametrize("stop", ["die;", "die();", "\\die('no');", "DIE('no');", "$ok or die;"])
def test_die_in_the_handler(tmp_path, stop):
    body = "if (!$request->ip()) {\n " + stop + "\n }\n Post::destroy($id);"
    assert s.state(handled(tmp_path, body), P) == "unknown"


@pytest.mark.parametrize("stop", ["die;", "die('no');", "exit();"])
def test_die_before_a_route_of_a_route_file(tmp_path, stop):
    result = s.scan(tmp_path, s.app11("if (config('a')) {\n " + stop + "\n}\n" + DEL + ";"))
    assert s.state(result, P) == "unknown"


def login_with(tmp_path, members):
    changed = s.project_middleware("Authenticate", "Illuminate\\Auth\\Middleware\\Authenticate", members)
    return one(tmp_path, DEL + "->middleware('auth');", s.app10, app__Http__Middleware__Authenticate=changed)


def authenticate(body, name="authenticate"):
    return f"    protected function {name}($request, array $guards)\n    {{\n        {body}\n    }}"


@pytest.mark.parametrize("body", [
    "parent::authenticate($request, $guards);",      # the project's own code decides, too
    "parent::authenticate($request, $guards);\n if (!$request->ip()) {\n $this->unauthenticated($request, $guards);\n }",
    "if ($request->ip()) {\n return;\n }\n parent::authenticate($request, $guards);",
    "try {\n parent::authenticate($request, $guards);\n } catch (\\Exception $e) {\n }",
    "$this->auth->shouldUse('x');",
    "parent::other($request, $guards);",
    "self::authenticate($request, $guards);",
    "",
])
def test_a_login_class_with_its_own_way_to_ask_keeps_the_title(tmp_path, body):
    assert found(login_with(tmp_path, authenticate(body))) == (UNKNOWN, "medium")


def test_middleware_changed_in_an_unread_way_keeps_the_title(tmp_path):
    change = ("<?php\nnamespace App\\Providers;\nclass P extends \\Illuminate\\Support\\ServiceProvider\n{\n"
              "    public function boot($kernel)\n    {\n        $kernel->setMiddlewareGroups([]);\n    }\n}\n")
    result = one(tmp_path, DEL + "->middleware('auth');", app__Providers__P=change)
    assert found(result) == (UNKNOWN, "medium")


# ------------------------------------------------------------------ what a validator or a lookup may really check

@pytest.mark.parametrize("body", [
    CHECKED + "if ($v->fails()) {\n abort(422);\n }",
    CHECKED + "if ($v->fails()) {\n abort(404);\n }",
    "$v = Validator::make(['t' => $request->bearerToken()], ['t' => 'required|exists:api_tokens,token']);\n"
    " if ($v->fails()) {\n return redirect('/login');\n }",
])
def test_a_stop_after_a_failed_validator_is_unknown(tmp_path, body):
    assert s.state(handled(tmp_path, body + "\n Post::destroy($id);"), P) == "unknown"


@pytest.mark.parametrize("stop", [
    "return redirect('/login');", "return redirect('/p');", "return back();",
    "throw new \\Illuminate\\Auth\\AuthenticationException();", "throw new \\Exception();", "exit;", "die;",
    "abort(419);", "abort($request->ip());", "abort(404, $this->why($request));", "return response('', 422);",
    "return response($this->why($request), 404);", "return response()->view('no', [], 404);",
    "header('Location: /login');\n return;",
    "header('HTTP/1.1 401 Unauthorized');\n abort(404);",
    "return redirect('/login')->setStatusCode(404);",
    "return response()->redirectTo('/login', 404);",
    "throw new \\Symfony\\Component\\HttpKernel\\Exception\\NotFoundHttpException($this->why($request));",
])
def test_only_a_plain_404_is_left_out_for_a_missing_record(tmp_path, stop):
    result = handled(tmp_path, FIND + "if (!$post) {\n " + stop + "\n }\n $post->delete();")
    assert s.state(result, P) == "unknown"


@pytest.mark.parametrize("body", [
    FIND + "abort_if(!$post, 403);", FIND + "abort_if(!$post, 404, $this->why($request));",
    FIND + "abort_unless($post, $request->ip());",
])
def test_a_missing_record_with_another_status_is_unknown(tmp_path, body):
    assert s.state(handled(tmp_path, body + "\n $post->delete();"), P) == "unknown"


GONE = FIND + "if (!$post) {\n abort(404);\n }\n $post->delete();"
SCOPE = "static::addGlobalScope('o', fn ($q) => $q->where('user_id', auth()->id()));"


def model(head="", body="", parent="Model"):
    return ("<?php\nnamespace App\\Models;\nuse Illuminate\\Database\\Eloquent\\Model;\n"
            "use Illuminate\\Database\\Eloquent\\SoftDeletes;\n"
            f"{head}\nclass Post extends {parent}\n{{\n{body}\n}}\n")


@pytest.mark.parametrize("files", [
    {"app__Models__Post": model(body=f"    protected static function booted()\n    {{\n        {SCOPE}\n    }}")},
    {"app__Models__Post": model(body="    protected static function boot()\n    {\n        parent::boot();\n    }")},
    {"app__Models__Post": model("#[\\Illuminate\\Database\\Eloquent\\Attributes\\ScopedBy(Mine::class)]")},
    {"app__Models__Post": model(body="    use \\App\\Models\\Owned;"),
     "app__Models__Owned": "<?php\nnamespace App\\Models;\ntrait Owned\n{\n}\n"},
    {"app__Models__Post": model(body="    use \\Vendor\\BelongsToTenant;")},
    {"app__Models__Post": model(body="    public static function find($k)\n    {\n    }")},
    {"app__Models__Post": model(body="    public function newQuery()\n    {\n    }")},
    {"app__Models__Post": model(parent="Base"),
     "app__Models__Base": "<?php\nnamespace App\\Models;\nclass Base extends \\Illuminate\\Database\\Eloquent\\Model\n"
                          f"{{\n    protected static function booted()\n    {{\n        {SCOPE}\n    }}\n}}\n"},
    {"app__Providers__P": "<?php\nApp\\Models\\Post::addGlobalScope('o', fn ($q) => $q);\n"},
])
def test_a_model_with_a_scope_is_not_just_not_found(tmp_path, files):
    assert s.state(handled(tmp_path, GONE, **files), P) == "unknown"


def test_a_model_with_the_frameworks_own_traits_is_just_not_found(tmp_path):
    result = handled(tmp_path, GONE, app__Models__Post=model(body="    use SoftDeletes;"))
    assert s.state(result, P) == "unprotected", s.why(result, P)


# ------------------------------------------------------------------ the current password only as a rule

@pytest.mark.parametrize("body", [
    "$data = $request->except('current_password');", "$data = $request->only(['current_password']);",
    "$data = $request->all();\n unset($data['current_password']);", "logger('current_password');",
    "$a = $request->input('current_password');", "$a = $this->only(['current_password']);",
])
def test_the_name_of_the_current_password_is_no_rule(tmp_path, body):
    result = handled(tmp_path, body + "\n Post::destroy($id);")
    assert s.state(result, P) == "unprotected", s.why(result, P)


@pytest.mark.parametrize("body", [
    "$request->validateWithBag('b', ['p' => 'current_password']);",
    "Validator::make($request->all(), ['p' => ['required', 'current_password']])->validate();",
    "validator($request->all(), ['p' => 'current_password'])->validate();",
    "validator()->make($request->all(), ['p' => 'current_password'])->validate();",
    "$rules = ['p' => 'current_password'];\n $request->validate($rules);",
    "$rules['p'] = 'current_password';\n $request->validate($rules);",
    "$request->validate(array_merge(['p' => 'current_password'], []));",
    "$this->apply($request, ['p' => 'current_password']);",
])
def test_the_current_password_given_as_a_rule(tmp_path, body):
    more = "    private function apply(\\Illuminate\\Http\\Request $r, $rules)\n    {\n        $r->validate($rules);\n    }\n"
    result = handled(tmp_path, body + "\n Post::destroy($id);", more=more)
    assert s.state(result, P) == "unknown"


def test_the_current_password_rule_from_a_helper(tmp_path):
    more = "    private function passwordRules()\n    {\n        return ['required', 'current_password'];\n    }\n"
    body = "$request->validate(['p' => $this->passwordRules()]);\n Post::destroy($id);"
    assert s.state(handled(tmp_path, body, more=more), P) == "unknown"


# ------------------------------------------------------------------ more ways to stop

@pytest.mark.parametrize("stop", [
    K + "{ header('HTTP/1.1 401 Unauthorized');\n return; }",
    K + "{ header(\"HTTP/1.0 403 Forbidden\");\n return; }",
    K + "{ header('HTTP/1.1 ' . '404');\n return; }",
    K + "{ header('X-No: 1', true, 404);\n return; }",
    K + "{ header('Location: /login');\n return; }",
    K + "{ return response(status: 404); }",
    K + "{ return response()->json([], status: 403); }",
    K + "{ return response(content: 'no', status: 422); }",
    "$request->header('X-Key') === config('app.key') ?: die;",
    "$a = $request->header('X-Key') === config('app.key') ? 1 : exit;",
    "match ($request->header('X-Key')) { config('app.key') => 1, default => die };",
    "match ($request->header('X-Key')) { null => exit, default => 1 };",
    K + "return die;",
])
def test_more_ways_to_stop_in_the_handler(tmp_path, stop):
    result = handled(tmp_path, stop + "\n Post::destroy($id);")
    assert s.state(result, P) == "unknown"


@pytest.mark.parametrize("body", [
    "header('HTTP/1.1 200 OK');", "if ($request->has('a')) {\n header('X-A: 401');\n }",
    "if ($request->has('a')) {\n header('X-A: 1', true, 200);\n }", "return response(status: 201);",
    "$a = $id->exit;",
])
def test_near_more_ways_to_stop(tmp_path, body):
    result = handled(tmp_path, "Post::destroy($id);\n " + body)
    assert s.state(result, P) == "unprotected", s.why(result, P)


# ------------------------------------------------------------------ when no login is named as low

def said(tmp_path, routes=DEL + "->middleware('auth');", app=s.app11, **files):
    result = s.scan(tmp_path, app(routes, **files))
    finding, = [f for f in s.auth_findings(result, P) if "DELETE" in f.route.methods]
    return finding.title, finding.severity


def booted(boot, uses=""):
    return ("<?php\nnamespace App\\Providers;\nuse Illuminate\\Support\\Facades\\Route;\n"
            f"use Illuminate\\Support\\Facades\\Auth;\n{uses}\n"
            "class P extends \\Illuminate\\Support\\ServiceProvider\n{\n"
            f"    public function boot()\n    {{\n        {boot}\n    }}\n}}\n")


LOW, OTHER = (NAMED, "low"), (UNKNOWN, "medium")


@pytest.mark.parametrize("boot", [
    "foreach (Route::getRoutes() as $r) {\n $r->withoutMiddleware('auth');\n }",
    "foreach (Route::getRoutes() as $r) {\n $a = $r->getAction();\n $a['middleware'] = [];\n $r->setAction($a);\n }",
    "$all = app('router')->getRoutes();", "$all = $router->routes;", "$all = $this->app->router->routes;",
    "$all = app('router')->routes;",
    "Route::getCurrentRoute()->withoutMiddleware('auth');", "$route->withoutMiddleware('auth');",
    "$route->setAction([]);", "Route::matched(fn ($e) => $e->route->withoutMiddleware('auth'));",
    "$this->app->instance('middleware.disable', true);",
])
def test_a_provider_that_reaches_the_routes(tmp_path, boot):
    assert said(tmp_path, app__Providers__P=booted(boot)) == OTHER


@pytest.mark.parametrize("routes", [
    "$r = " + DEL + "->middleware('auth');\n$x->setAction([]);",
    DEL + "->middleware('auth');\nforeach (Route::getRoutes() as $r) {\n}",
])
def test_a_route_file_that_reaches_the_routes(tmp_path, routes):
    result = s.scan(tmp_path, s.app11(routes))
    titles = {(f.title, f.severity) for f in s.auth_findings(result, P) if f.route.meta["auth_state"] == "unknown"}
    assert titles == {OTHER}


def test_a_bootstrap_file_that_reaches_the_routes(tmp_path):
    site = s.app11(DEL + "->middleware('auth');")
    site["bootstrap/app.php"] = s.bootstrap().replace(
        "->create()", "->booted(function ($app) {\n $app['router']->getRoutes();\n })->create()")
    result = s.scan(tmp_path, site)
    assert [(f.title, f.severity) for f in s.auth_findings(result, P)] == [OTHER]


@pytest.mark.parametrize("boot", [
    "Route::middleware('web')->withoutMiddleware('x')->group(base_path('routes/more.php'));",
    "Route::get('/q', f)->withoutMiddleware('x');",
    "$router->get('/q', f)->withoutMiddleware('x');",
])
def test_taken_off_the_registration_itself_stays_low(tmp_path, boot):
    assert said(tmp_path, app__Providers__P=booted(boot), routes__more="<?php\n") == LOW


GUARDS = "'web' => ['driver' => 'session'],\n 'api' => ['driver' => 'token'],\n"


def config(guards=GUARDS, default="env('AUTH_GUARD', 'web')"):
    return f"<?php\nreturn ['defaults' => ['guard' => {default}],\n 'guards' => [\n {guards} ]];\n"


@pytest.mark.parametrize("routes, guards", [
    ("auth", GUARDS), ("auth:api", GUARDS), ("auth:web,api", GUARDS), ("auth.basic", GUARDS),
    ("auth:s", "'s' => ['driver' => 'sanctum'],"), ("auth:p", "'p' => ['driver' => 'passport'],"),
    ("auth.basic:api,email", GUARDS),
])
def test_a_guard_of_the_framework_is_low(tmp_path, routes, guards):
    default = "env('AUTH_GUARD', 'web')" if "web" in guards else "'s'"
    assert said(tmp_path, DEL + f"->middleware('{routes}');", config__auth=config(guards, default)) == LOW


@pytest.mark.parametrize("routes, guards, default", [
    ("auth:device", "'device' => ['driver' => 'device-key'],", "'web'"),
    ("auth:nothing", GUARDS, "'web'"),
    ("auth:web,device", GUARDS + "'device' => ['driver' => 'device-key'],", "'web'"),
    ("auth.basic:device", "'device' => ['driver' => 'device-key'],", "'web'"),
    ("auth", GUARDS, "env('AUTH_GUARD')"), ("auth", GUARDS, "config('app.guard')"), ("auth", GUARDS, "'nothing'"),
    ("auth:web", "'web' => ['driver' => env('D', 'session')],", "'web'"),
    ("auth:web", "'web' => $guard,", "'web'"),
    ("auth:web", "...$more, 'web' => ['driver' => 'session'],", "'web'"),
])
def test_a_guard_that_is_not_surely_the_frameworks(tmp_path, routes, guards, default):
    assert said(tmp_path, DEL + f"->middleware('{routes}');", config__auth=config(guards, default)) == OTHER


def test_without_config_auth_no_guard_is_known(tmp_path):
    site = s.app11(DEL + "->middleware('auth');")
    del site["config/auth.php"]
    result = s.scan(tmp_path, site)
    assert [(f.title, f.severity) for f in s.auth_findings(result, P)] == [OTHER]


@pytest.mark.parametrize("boot", [
    "Auth::viaRequest('token', fn ($r) => new \\App\\Models\\User());",
    "\\Illuminate\\Support\\Facades\\Auth::extend('token', fn () => 1);",
    "Auth::extend($name, fn () => 1);", "auth()->extend('token', fn () => 1);",
    "$this->app['auth']->extend('token', fn () => 1);", "Auth::resolved(fn ($auth) => $auth->viaRequest($n, $f));",
    "Auth::shouldUse('device');", "Auth::setDefaultDriver('device');",
    "config(['auth.guards.api.driver' => 'mine']);", "config()->set('auth.defaults.guard', 'device');",
])
def test_a_guard_that_the_project_replaces(tmp_path, boot):
    routes = DEL + ("->middleware('auth');" if "shouldUse" in boot or "DefaultDriver" in boot
                    else "->middleware('auth:api');")
    assert said(tmp_path, routes, app__Providers__P=booted(boot)) == OTHER


@pytest.mark.parametrize("boot", [
    "Auth::viaRequest('other', fn ($r) => null);", "Auth::extend('other', fn () => 1);",
    "Validator::extend('token', fn () => 1);", "$x = config('auth.defaults.passwords');",
])
def test_another_driver_of_the_project_stays_low(tmp_path, boot):
    assert said(tmp_path, DEL + "->middleware('auth:api');", app__Providers__P=booted(boot)) == LOW


def test_every_login_of_a_route_needs_a_guard_of_the_framework(tmp_path):
    assert said(tmp_path, DEL + "->middleware(['auth:web', 'auth:device']);") == OTHER


@pytest.mark.parametrize("type_", ["\\Illuminate\\Auth\\AuthManager", "\\Illuminate\\Contracts\\Auth\\Factory"])
def test_a_driver_given_to_the_auth_manager(tmp_path, type_):
    change = ("<?php\nnamespace App\\Providers;\nclass P extends \\Illuminate\\Support\\ServiceProvider\n{\n"
              f"    public function boot({type_} $m)\n    {{\n        $m->extend('token', fn () => 1);\n    }}\n}}\n")
    assert said(tmp_path, DEL + "->middleware('auth:api');", app__Providers__P=change) == OTHER
