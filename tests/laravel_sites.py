"""Small invented Laravel applications for the tests, in the set-up of 10 and of 11+."""
from languages.php.analyzers import PhpCodeAnalyzer


def composer(version="^11.0", **extra):
    more = "".join(f', "{name.replace("__", "/").replace("_", "-")}": "{v}"' for name, v in extra.items())
    return f'{{"require": {{"php": "^8.2", "laravel/framework": "{version}"{more}}}}}\n'


AUTH = """<?php
return [
    'defaults' => ['guard' => env('AUTH_GUARD', 'web'), 'passwords' => 'users'],
    'guards' => [
        'web' => ['driver' => 'session', 'provider' => 'users'],
        'api' => ['driver' => 'token', 'provider' => 'users'],
        'device' => ['driver' => 'device-key'],
    ],
    'providers' => ['users' => ['driver' => 'eloquent', 'model' => App\\Models\\User::class]],
];
"""
MODEL = """<?php
namespace App\\Models;

use Illuminate\\Database\\Eloquent\\Model;

class Post extends Model
{
}
"""


def bootstrap(middleware="", routing="web: __DIR__.'/../routes/web.php', api: __DIR__.'/../routes/api.php',"
                              " health: '/up',"):
    return f"""<?php
use Illuminate\\Foundation\\Application;
use Illuminate\\Foundation\\Configuration\\Exceptions;
use Illuminate\\Foundation\\Configuration\\Middleware;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting({routing})
    ->withMiddleware(function (Middleware $middleware) {{
        {middleware}
    }})
    ->withExceptions(function (Exceptions $exceptions) {{
    }})->create();
"""


def controller(body, name="PostController", extends="Controller", head="", uses=""):
    return f"""<?php
namespace App\\Http\\Controllers;

use App\\Models\\Post;
use Illuminate\\Http\\Request;
use Illuminate\\Support\\Facades\\Auth;
use Illuminate\\Support\\Facades\\Gate;
{uses}
{head}
class {name} extends {extends}
{{
{body}
}}
"""


def method(name="destroy", body="Post::destroy($id);", params="$id"):
    return f"    public function {name}({params})\n    {{\n        {body}\n    }}\n"


def web(routes, uses=""):
    return ("<?php\nuse App\\Http\\Controllers\\PostController;\nuse Illuminate\\Support\\Facades\\Route;\n"
            f"{uses}\n{routes}\n")


BASE11 = "<?php\nnamespace App\\Http\\Controllers;\n\nabstract class Controller\n{\n}\n"
BASE10 = """<?php
namespace App\\Http\\Controllers;

use Illuminate\\Routing\\Controller as BaseController;

class Controller extends BaseController
{
}
"""


def app11(routes, **files):
    site = {"composer.json": composer(), "bootstrap/app.php": bootstrap(), "config/auth.php": AUTH,
            "app/Models/Post.php": MODEL, "app/Http/Controllers/Controller.php": BASE11,
            "app/Http/Controllers/PostController.php": controller(method()), "routes/web.php": web(routes),
            "routes/api.php": web("")}
    site.update({name.replace("__", "/") + ".php": text for name, text in files.items()})
    return site


def kernel(aliases="'auth' => \\App\\Http\\Middleware\\Authenticate::class,\n"
                   "        'guest' => \\App\\Http\\Middleware\\RedirectIfAuthenticated::class,\n"
                   "        'can' => \\Illuminate\\Auth\\Middleware\\Authorize::class,",
           web_group="\\App\\Http\\Middleware\\EncryptCookies::class,\n"
                     "            \\Illuminate\\Session\\Middleware\\StartSession::class,",
           api_group="'throttle:api',", everywhere="\\App\\Http\\Middleware\\TrustProxies::class,",
           prop="middlewareAliases", more=""):
    return f"""<?php
namespace App\\Http;

use Illuminate\\Foundation\\Http\\Kernel as HttpKernel;

class Kernel extends HttpKernel
{{
    protected $middleware = [
        {everywhere}
    ];

    protected $middlewareGroups = [
        'web' => [
            {web_group}
        ],
        'api' => [
            {api_group}
        ],
    ];

    protected ${prop} = [
        {aliases}
    ];
{more}
}}
"""


def project_middleware(name, extends, body=""):
    return f"""<?php
namespace App\\Http\\Middleware;

class {name} extends \\{extends}
{{
{body}
}}
"""


BOOTSTRAP10 = """<?php
$app = new Illuminate\\Foundation\\Application(dirname(__DIR__));
$app->singleton(Illuminate\\Contracts\\Http\\Kernel::class, App\\Http\\Kernel::class);
return $app;
"""
PROVIDER10 = """<?php
namespace App\\Providers;

use Illuminate\\Foundation\\Support\\Providers\\RouteServiceProvider as ServiceProvider;
use Illuminate\\Support\\Facades\\Route;

class RouteServiceProvider extends ServiceProvider
{
    public function boot()
    {
        $this->routes(function () {
            Route::prefix('api')->middleware('api')->group(base_path('routes/api.php'));
            Route::middleware('web')->group(base_path('routes/web.php'));
        });
    }
}
"""


def app10(routes, **files):
    site = {
        "composer.json": composer("^10.0"), "bootstrap/app.php": BOOTSTRAP10, "config/auth.php": AUTH,
        "app/Models/Post.php": MODEL, "app/Http/Kernel.php": kernel(),
        "app/Providers/RouteServiceProvider.php": PROVIDER10,
        "app/Http/Middleware/Authenticate.php": project_middleware(
            "Authenticate", "Illuminate\\Auth\\Middleware\\Authenticate",
            "    protected function redirectTo($request)\n    {\n        return route('login');\n    }"),
        "app/Http/Middleware/EncryptCookies.php": project_middleware(
            "EncryptCookies", "Illuminate\\Cookie\\Middleware\\EncryptCookies", "    protected $except = [];"),
        "app/Http/Middleware/TrustProxies.php": project_middleware(
            "TrustProxies", "Illuminate\\Http\\Middleware\\TrustProxies", "    protected $proxies;"),
        "app/Http/Controllers/Controller.php": BASE10,
        "app/Http/Controllers/PostController.php": controller(method()), "routes/web.php": web(routes),
        "routes/api.php": web("")}
    site.update({name.replace("__", "/") + ".php": text for name, text in files.items()})
    return site


def scan(root, site):
    for rel, text in site.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return PhpCodeAnalyzer(root).analyze()


def route(result, path="/p", method=None):
    found = [r for r in result.routes if r.path == path and (method is None or method in r.methods)]
    assert len(found) == 1, (path, [(r.methods, r.path) for r in result.routes], result.notes)
    return found[0]


def state(result, path="/p", method=None):
    return route(result, path, method).meta["auth"]["state"]


def why(result, path="/p", method=None):
    return route(result, path, method).meta["auth"]["reasons"][0]


def auth_findings(result, path="/p"):
    return [f for f in result.findings if f.check_id == "AUTH-001" and f.route is not None and f.route.path == path]


def note(result, start="Laravel"):
    return " ".join(n for n in result.notes if n.startswith(start))
