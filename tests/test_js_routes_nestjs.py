"""NestJS route discovery on the JS IR; every test runs on both frontends (js_mode)."""
import json
import time
from pathlib import Path

import pytest

from checks.jsengine import project
from checks.jsengine.bindings import origins
from checks.jsengine.routes_nestjs import decorators, discover

_PKG = json.dumps({"name": "a", "dependencies": {k: "1" for k in (
    "@nestjs/common", "@nestjs/core", "@nestjs/graphql", "@nestjs/websockets", "@nestjs/microservices",
    "@nestjs/config", "class-validator", "routing-controllers")}})
_C = ("import { Controller, Get, Post, Put, Patch, Delete, Head, Options, All, Module, Version, Render, Body, Query,"
      " Param, Headers, Req, Request, Ip, Session, UploadedFile, UploadedFiles, RawBody, HostParam, forwardRef,"
      " applyDecorators, UseGuards, Sse, RequestMapping, RequestMethod, Search, Propfind, VERSION_NEUTRAL,"
      " VersioningType, Global } from '@nestjs/common';\n")
_BOOT = ("import { NestFactory } from '@nestjs/core';\nimport { AppModule } from './app.module';\n"
         "import { RequestMethod, VersioningType } from '@nestjs/common';\n")


def _main(setup="", module="AppModule"):
    return _BOOT + ("async function bootstrap() {\n  const app = await NestFactory.create(%s);\n%s"
                    "  await app.listen(3000);\n}\nbootstrap();\n" % (module, setup))


def _module(controllers="", imports="", providers="", more="", name="AppModule"):
    return (_C + more + f"@Module({{ controllers: [{controllers}], imports: [{imports}], providers: [{providers}] }})\n"
            f"export class {name} {{}}\n")


def _ctrl(name="UsersController", arg="'users'", body="@Get() list() {}", more=""):
    return _C + more + f"@Controller({arg})\nexport class {name} {{\n  {body}\n}}\n"


def _app(body="@Get() list() {}", arg="'users'", setup="", more=""):
    return {"main.ts": _main(setup),
            "app.module.ts": _module("UsersController", more="import { UsersController } from './u';\n"),
            "u.ts": _ctrl(arg=arg, body=body, more=more)}


def _write(root: Path, files: dict):
    for rel, text in {"package.json": _PKG, **files}.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")


def _scan(root: Path, files: dict):
    _write(root, files)
    model = project.get_model(root)
    routes, context = discover(model)
    return model, routes, context


def _routes(root, files):
    return _scan(root, files)[1]


def _paths(routes):
    return sorted((r.path, ",".join(r.methods)) for r in routes)


def _just(routes):
    return sorted(r.path for r in routes)


def _flags(r, *names):
    return [n for n in names if r.meta.get(n)]


# -- plan tests ----------------------------------------------------------------

def test_controller_and_method_paths(tmp_path, js_mode):
    routes = _routes(tmp_path, _app("@Get() a() {}\n  @Post('x') b() {}\n  @Put('/:id/') c() {}\n"
                                    "  @Delete(':id') d() {}\n  @Patch('p') e() {}\n  @Head('h') f() {}\n"
                                    "  @Options('o') g() {}\n  helper() {}"))
    assert _paths(routes) == [("/users", "GET"), ("/users/:id", "DELETE"), ("/users/:id", "PUT"),
                              ("/users/h", "HEAD"), ("/users/o", "OPTIONS"), ("/users/p", "PATCH"), ("/users/x", "POST")]
    r = next(r for r in routes if r.path == "/users/x")
    assert r.meta["framework"] == "nestjs" and r.meta["kind"] == "http" and r.meta["api_surface"]
    assert r.meta["handler_fid"] and r.source_file == "u.ts" and r.file == "u.ts" and r.handler_name == "UsersController.b"
    assert r.source_start_line <= r.line <= r.source_end_line
    assert not _flags(r, "unmounted", "router_unresolved", "prefix_unverified", "path_dynamic")


def test_array_paths_and_object_controller(tmp_path, js_mode):
    routes = _routes(tmp_path, _app("@Get(['x', 'y']) a() {}", arg="{ path: ['a', 'b'], host: 'admin.example.test' }"))
    assert _just(routes) == ["/a/x", "/a/y", "/b/x", "/b/y"]
    assert all(r.meta["host"] == "admin.example.test" for r in routes)


def test_global_prefix_and_exclude(tmp_path, js_mode):
    body = "@Get() a() {}\n  @Get('health') h() {}\n  @Post('health') p() {}"
    routes = _routes(tmp_path, _app(body, setup="  app.setGlobalPrefix('/api/');\n"))
    assert _just(routes) == ["/api/users", "/api/users/health", "/api/users/health"]
    assert not any(r.meta.get("prefix_unverified") for r in routes)
    routes = _routes(tmp_path / "x", _app(body, setup="  app.setGlobalPrefix('api', "
                                          "{ exclude: [{ path: 'users/health', method: RequestMethod.GET }] });\n"))
    got = {(r.path, r.methods[0]): bool(r.meta.get("prefix_unverified")) for r in routes}
    assert got == {("/api/users", "GET"): False, ("/users/health", "GET"): True, ("/api/users/health", "POST"): False}


def test_uri_versioning_and_neutral(tmp_path, js_mode):
    body = ("@Get() a() {}\n  @Version('2') @Get('b') b() {}\n  @Version(VERSION_NEUTRAL) @Get('n') n() {}\n"
            "  @Version(['3', VERSION_NEUTRAL]) @Get('m') m() {}")
    routes = _routes(tmp_path, _app(body, arg="{ path: 'users', version: '1' }",
                                    setup="  app.setGlobalPrefix('api');\n  app.enableVersioning();\n"))
    assert _just(routes) == ["/api/users/m", "/api/users/n", "/api/v1/users", "/api/v2/users/b", "/api/v3/users/m"]


def test_router_module_prefixes(tmp_path, js_mode):
    files = {"main.ts": _main(),
             "app.module.ts": _module(imports="RouterModule.register([{ path: 'admin', module: A, children: "
                                      "[{ path: 'deep', module: B }, C] }]), A, B, C",
                                      more="import { RouterModule } from '@nestjs/core';\n"
                                      "import { A, B, C } from './m';\n"),
             "m.ts": _C + "".join(
                 f"@Controller('{n.lower()}')\nexport class {n}c {{ @Get() g() {{}} }}\n"
                 f"@Module({{ controllers: [{n}c]{', imports: [D]' if n == 'A' else ''} }})\nexport class {n} {{}}\n"
                 for n in "DABC")}
    routes = _routes(tmp_path, files)
    assert _just(routes) == ["/admin/a", "/admin/c", "/admin/deep/b", "/d"]


def test_reachability_through_imports_forward_ref_and_for_root(tmp_path, js_mode):
    files = {"main.ts": _main(),
             "app.module.ts": _module(imports="forwardRef(() => A), B.forRoot({}), ...extra, ConfigModule.forRoot()",
                                      more="import { A, B, C } from './m';\nimport { ConfigModule } from "
                                      "'@nestjs/config';\nconst extra = [C];\n"),
             "m.ts": _C + "".join(f"@Controller('{n.lower()}')\nexport class {n}c {{ @Get() g() {{}} }}\n"
                                  for n in ("A", "B", "Dyn", "C", "P"))
             + "@Module({ controllers: [Ac] })\nexport class A {}\n"
             "@Module({ controllers: [Bc] })\nexport class B {\n  static forRoot(o) {\n"
             "    return { module: B, controllers: [Dync] };\n  }\n}\n"
             "@Module({ controllers: [Cc], providers: [Pc] })\nexport class C {}\n"}
    model, routes, context = _scan(tmp_path, files)
    got = {r.path: _flags(r, "unmounted", "router_unresolved") for r in routes}
    assert got == {"/a": [], "/b": [], "/c": [], "/dyn": [], "/p": ["unmounted"]}
    (app,) = context.apps.values()
    assert sorted(c.name for _, c in app.modules) == ["A", "AppModule", "B", "C"] and not app.unresolved
    assert ("m.ts", "B") in context.module_meta
    for r in routes:
        n = context.routes[id(r)]
        assert n.kind == "http" and n.controller[1].name.endswith("c") and n.method[1].name == "g"
        assert n.apps == ([] if r.path == "/p" else [app.id])


def test_unreachable_controller_is_unmounted(tmp_path, js_mode):
    files = {**_app(), "x.ts": _ctrl("X", "'x'")}
    routes = _routes(tmp_path, files)
    assert {r.path: bool(r.meta.get("unmounted")) for r in routes} == {"/users": False, "/x": True}
    files["app.module.ts"] = _module("UsersController", imports="...load()",
                                     more="import { UsersController } from './u';\n")
    routes = _routes(tmp_path / "y", files)
    assert {r.path: _flags(r, "unmounted", "router_unresolved") for r in routes} == {
        "/users": [], "/x": ["router_unresolved"]}


def test_two_apps_in_a_monorepo(tmp_path, js_mode):
    files = {"shared.ts": _ctrl("Shared", "'s'")}
    for n, prefix in (("one", "api"), ("two", "")):
        files[f"apps/{n}/main.ts"] = _main(f"  app.setGlobalPrefix('{prefix}');\n" if prefix else "")
        files[f"apps/{n}/app.module.ts"] = _module(f"Shared, {n}", more="import { Shared } from '../../shared';\n"
                                                   f"import {{ {n} }} from './c';\n")
        files[f"apps/{n}/c.ts"] = _ctrl(n, f"'{n}'")
    _, routes, context = _scan(tmp_path, files)
    assert _just(routes) == ["/api/one", "/api/s", "/s", "/two"]
    assert len(context.apps) == 2 and all(len(context.routes[id(r)].apps) == 1 for r in routes)


def test_inherited_routes(tmp_path, js_mode):
    base = _C + ("export class Base {\n  @Get() all() {}\n  @Get(':id') one() {}\n  @Post() add() {}\n"
                 "  @Get('x') shadowed() {}\n}\n")
    files = {"main.ts": _main(),
             "app.module.ts": _module("A, B", more="import { A, B } from './u';\n"),
             "base.ts": base,
             "u.ts": _C + "import { Base } from './base';\n@Controller('a')\nexport class A extends Base {\n"
             "  add() {}\n  get shadowed() { return 1 }\n  @Get('own') own() {}\n}\n"
             "@Controller('b')\nexport class B extends Base {}\n"}
    routes = _routes(tmp_path, files)
    assert _paths(routes) == [("/a", "GET"), ("/a/:id", "GET"), ("/a/own", "GET"),
                              ("/b", "GET"), ("/b", "POST"), ("/b/:id", "GET"), ("/b/x", "GET")]
    assert next(r for r in routes if r.path == "/b/:id").file == "base.ts"


def test_graphql_and_gateway_routes(tmp_path, js_mode):
    resolver = ("import { Resolver, Query, Mutation, Subscription, ResolveField, Args } from '@nestjs/graphql';\n"
                "@Resolver(() => User)\nexport class R {\n  @Query(() => [User]) users(@Args('id') id: string) {}\n"
                "  @Mutation('makeUser') make() {}\n  @Subscription(() => User, { name: 'added' }) sub() {}\n"
                "  @ResolveField() posts() {}\n}\n")
    gateway = ("import { WebSocketGateway, SubscribeMessage, MessageBody } from '@nestjs/websockets';\n"
               "@WebSocketGateway(8080, { namespace: '/chat' })\nexport class G {\n"
               "  @SubscribeMessage('msg') m(@MessageBody('text') t: string) {}\n"
               "  @SubscribeMessage({ cmd: 'x' }) n() {}\n}\n"
               "@WebSocketGateway()\nexport class H {\n  @SubscribeMessage('ping') p() {}\n}\n")
    files = {"main.ts": _main("  app.setGlobalPrefix('api');\n"),
             "app.module.ts": _module(providers="R, G, H", more="import { R } from './r';\nimport { G, H } from './g';\n"),
             "r.ts": resolver, "g.ts": gateway}
    _, routes, context = _scan(tmp_path, files)
    assert _paths(routes) == [("/graphql#added", "POST"), ("/graphql#makeUser", "POST"), ("/graphql#users", "POST"),
                              ("/ws#ping", "WS"), ("/ws/chat#<dynamic>", "WS"), ("/ws/chat#msg", "WS")]
    assert {r.meta["kind"] for r in routes} == {"graphql", "ws"}
    assert not any(r.meta.get("unmounted") or r.meta.get("prefix_unverified") for r in routes)
    users = next(r for r in routes if r.path == "/graphql#users")
    assert users.extra_param_names == ["id"] and context.routes[id(users)].kind == "graphql"
    assert next(r for r in routes if r.path == "/ws/chat#msg").extra_param_names == ["text"]


def test_dto_properties_and_validators(tmp_path, js_mode):
    dto = ("import { IsString, IsInt, Min } from 'class-validator';\n"
           "export class Base { @IsString() name: string; }\n"
           "export class CreateDto extends Base {\n  @IsInt()\n  @Min(1)\n  age?: number;\n  note: string;\n}\n")
    files = _app("@Post(':id') a(@Body() dto: CreateDto, @Param('id') id: string, @Query() q: any,\n"
                 "    @Headers('x-k') k: string) {}", more="import { CreateDto } from './dto';\n")
    files["dto.ts"] = dto
    (r,) = _routes(tmp_path, files)
    assert sorted(r.extra_param_names) == ["age", "id", "name", "note", "x-k"]
    assert r.meta["dto"] == {"dto": {"age": ["IsInt", "Min"], "note": [], "name": ["IsString"]}}


def test_render_is_not_api_surface(tmp_path, js_mode):
    routes = _routes(tmp_path, _app("@Get() @Render('index') a() {}\n  @Get('b') b() {}"))
    assert {r.path: r.meta["api_surface"] for r in routes} == {"/users": False, "/users/b": True}


def test_decorator_named_like_nest_from_another_package_is_ignored(tmp_path, js_mode):
    files = {**_app(), "o.ts": "import { Controller, Get } from 'routing-controllers';\n"
             "@Controller('other')\nexport class O { @Get() a() {} }\n",
             "p.ts": "import { Controller } from '@nestjs/common';\nimport { Get } from 'routing-controllers';\n"
             "@Controller('p')\nexport class P { @Get() a() {} }\n"}
    assert _just(_routes(tmp_path, files)) == ["/users"]


def test_apply_decorators_is_expanded(tmp_path, js_mode):
    dec = _C + ("export class G {}\n"
                "export const Fetch = (p: string) => applyDecorators(UseGuards(G), Get(p));\n"
                "export function ApiController(p) { return applyDecorators(Controller(p)) }\n"
                "export const Plain = (p) => Get(p);\n")
    files = {"main.ts": _main(), "app.module.ts": _module("U", more="import { U } from './u';\n"), "d.ts": dec,
             "u.ts": _C + "import { Fetch, ApiController, Plain } from './d';\n@ApiController('users')\n"
             "export class U {\n  @Fetch('a') a() {}\n  @Plain('b') b() {}\n}\n"}
    model, routes, context = _scan(tmp_path, files)
    assert _paths(routes) == [("/users/a", "GET"), ("/users/b", "GET")]
    n = context.routes[id(next(r for r in routes if r.path == "/users/a"))]
    rel, fn = n.method
    f = model.ir[rel]
    found = decorators(model, rel, fn.decorators, f.function(f.top))
    assert [s for s, _ in found] == ["npm:@nestjs/common#UseGuards", "npm:@nestjs/common#Get"]


def test_decorators_names_first_party_and_unresolved(tmp_path, js_mode):
    model, _, _ = _scan(tmp_path, {"d.ts": "export function Roles() { return (t, k, d) => {} }\n",
                                   "u.ts": "import { Roles } from './d';\nexport class U {\n  @Roles() @nothing() a() {}\n}\n"})
    f = model.ir["u.ts"]
    (mid,) = f.classes[0].methods
    found = [s for s, _ in decorators(model, "u.ts", f.function(mid).decorators, f.function(f.top))]
    assert found[0].startswith("d.ts#") and found[1] == ""


# -- A: paths -------------------------------------------------------------------

def test_a_slashes_and_missing_paths(tmp_path, js_mode):
    files = {"main.ts": _main(), "app.module.ts": _module("E, S", more="import { E, S } from './u';\n"),
             "u.ts": _C + "@Controller()\nexport class E { @Get() a() {} @Get('z//') z() {} }\n"
             "@Controller('/a//b/')\nexport class S { @Get('//c') c() {} }\n"}
    assert _just(_routes(tmp_path, files)) == ["/", "/a//b/c", "/z/"]


def test_a_constant_and_unreadable_paths(tmp_path, js_mode):
    body = ("@Get(P + '/x') a() {}\n  @Get(`t/${P}`) b() {}\n  @Get(process.env.X) c() {}\n"
            "  @Get(R.items) d() {}\n  @Get([P, make()]) e() {}")
    routes = _routes(tmp_path, _app(body, more="const P = 'p';\nconst R = { items: 'items' };\n"))
    got = {(r.path, r.handler_name[-1]): bool(r.meta.get("path_dynamic")) for r in routes}
    assert got == {("/users/p/x", "a"): False, ("/users/t/p", "b"): False, ("/users/<dynamic>", "c"): True,
                   ("/users/items", "d"): False, ("/users/p", "e"): False, ("/users/<dynamic>", "e"): True}


def test_a_unreadable_controller_argument(tmp_path, js_mode):
    (r,) = _routes(tmp_path, _app(arg="makeOptions()"))
    assert r.path == "/<dynamic>" and r.meta["path_dynamic"]


# -- B: method decorators -------------------------------------------------------

def test_b_other_method_decorators(tmp_path, js_mode):
    body = ("@Search('s') s() {}\n  @Propfind('f') f() {}\n  @All('a') a() {}\n  @Sse('e') e() {}\n"
            "  @Sse('pe', { method: RequestMethod.POST }) pe() {}\n  @RequestMapping() d() {}\n"
            "  @RequestMapping({ path: 'r', method: RequestMethod.PUT }) r() {}\n"
            "  @RequestMapping({ path: 'u', method: M }) u() {}")
    routes = _routes(tmp_path, _app(body))
    got = {r.path: r.methods for r in routes}
    every = ["GET", "POST", "PUT", "PATCH", "DELETE"]
    assert got == {"/users/s": ["SEARCH"], "/users/f": ["PROPFIND"], "/users/a": every, "/users/e": ["GET"],
                   "/users/pe": ["POST"], "/users": ["GET"], "/users/r": ["PUT"], "/users/u": every}
    assert [r.path for r in routes if r.meta.get("method_dynamic")] == ["/users/u"]


def test_b_only_the_topmost_of_two_method_decorators_registers(tmp_path, js_mode):
    body = ("@Get('top')\n  @Post('bottom')\n  a() {}\n  @Both() b() {}")
    more = "const Both = () => applyDecorators(Get('first'), Delete('last'));\n"
    routes = _routes(tmp_path, _app(body, more=more))
    assert _paths(routes) == [("/users/last", "DELETE"), ("/users/top", "GET")]
    assert all(r.meta["decorator_conflict"] for r in routes)


# -- C: inheritance -------------------------------------------------------------

def test_c_fields_accessors_and_static_are_not_routes(tmp_path, js_mode):
    body = ("@Get() a = () => 1;\n  @Get('g') get g() { return 1 }\n  @Get('s') static s() {}\n  @Get('ok') ok() {}")
    assert _just(_routes(tmp_path, _app(body))) == ["/users/ok"]


def test_c_unreadable_base_is_noted_and_flagged(tmp_path, js_mode):
    files = _app()
    files["u.ts"] = _C + ("import { Lib } from 'routing-controllers';\n@Controller('users')\n"
                          "export class UsersController extends Lib {\n  @Get() a() {}\n}\n")
    model, routes, _ = _scan(tmp_path, files)
    assert routes[0].meta["base_unresolved"] and any("base class" in n for n in model.notes)


def test_c_mixin_base_from_a_factory(tmp_path, js_mode):
    files = _app()
    files["u.ts"] = _C + ("function Crud(name) {\n  class Host {\n    @Get('crud') all() {}\n  }\n  return Host;\n}\n"
                          "@Controller('users')\nexport class UsersController extends Crud('x') {}\n")
    assert _just(_routes(tmp_path, files)) == ["/users/crud"]


def test_c_subclass_without_controller_inherits_the_path(tmp_path, js_mode):
    files = _app()
    files["u.ts"] = _C + ("@Controller('base')\nclass Base { @Get() a() {} }\n"
                          "export class UsersController extends Base {}\n")
    (r,) = _routes(tmp_path, files)
    assert r.path == "/base" and not r.meta.get("unmounted")


# -- D: global prefix -----------------------------------------------------------

def test_d_exclude_strings_wildcards_and_unreadable(tmp_path, js_mode):
    body = "@Get() a() {}\n  @Get('health') h() {}\n  @Post('health') p() {}"
    routes = _routes(tmp_path, _app(body, setup="  app.setGlobalPrefix('api', { exclude: ['/users/health'] });\n"))
    got = {(r.path, r.methods[0]): bool(r.meta.get("prefix_unverified")) for r in routes}
    assert got == {("/api/users", "GET"): False, ("/users/health", "GET"): True, ("/users/health", "POST"): True}
    for i, exclude in enumerate(("['users/(.*)']", "[...list]", "list", "[{ path: 'users/:x', method: 0 }]")):
        routes = _routes(tmp_path / str(i), _app(body, setup=f"  app.setGlobalPrefix('api', {{ exclude: {exclude} }});\n"))
        assert all(r.meta.get("prefix_unverified") for r in routes), exclude
        assert all(r.path.startswith("/api/") for r in routes)


def test_d_conditional_dynamic_and_late_prefix(tmp_path, js_mode):
    cases = [("  if (process.env.A) { app.setGlobalPrefix('api') }\n", "/api/users"),
             ("  app.setGlobalPrefix(config.get('p'));\n", "/<dynamic>/users"),
             ("  app.setGlobalPrefix(process.env.P || 'api');\n", "/api/users"),
             ("  await app.listen(1);\n  app.setGlobalPrefix('api');\n", "/users"),
             ("  await app.init();\n  app.setGlobalPrefix('api');\n", "/users")]
    for i, (setup, want) in enumerate(cases):
        (r,) = _routes(tmp_path / str(i), _app(setup=setup))
        assert (r.path, bool(r.meta.get("prefix_unverified"))) == (want, True), setup


def test_d_prefix_set_in_a_helper(tmp_path, js_mode):
    files = _app(setup="  configure(app);\n")
    files["main.ts"] = "import { configure } from './setup';\n" + files["main.ts"]
    files["setup.ts"] = "export function configure(app) {\n  app.setGlobalPrefix('api');\n}\n"
    (r,) = _routes(tmp_path, files)
    assert r.path == "/api/users" and not r.meta.get("prefix_unverified")


def test_d_prefix_on_an_unknown_receiver_flags_every_route(tmp_path, js_mode):
    files = _app()
    files["setup.ts"] = "export function configure(app) {\n  app.setGlobalPrefix('api');\n}\n"
    (r,) = _routes(tmp_path, files)
    assert r.meta["prefix_unverified"]


def test_d_graphql_prefix_and_path(tmp_path, js_mode):
    r_ts = "import { Resolver, Query } from '@nestjs/graphql';\n@Resolver()\nexport class R { @Query() q() {} }\n"

    def scan(sub, call):
        files = {"main.ts": _main("  app.setGlobalPrefix('api');\n"), "r.ts": r_ts,
                 "app.module.ts": _module(imports=call, providers="R", more="import { R } from './r';\n"
                                          "import { GraphQLModule } from '@nestjs/graphql';\n")}
        (r,) = _routes(tmp_path / sub, files)
        return r.path, bool(r.meta.get("prefix_unverified") or r.meta.get("path_dynamic"))

    assert scan("a", "GraphQLModule.forRoot({ autoSchemaFile: true })") == ("/graphql#q", False)
    assert scan("b", "GraphQLModule.forRoot({ path: '/gql', useGlobalPrefix: true })") == ("/api/gql#q", False)
    assert scan("c", "GraphQLModule.forRootAsync({ useClass: Cfg })") == ("/graphql#q", True)
    assert scan("d", "GraphQLModule.forRootAsync({ useFactory: () => ({ path: '/g2' }) })") == ("/g2#q", False)


# -- E: versioning --------------------------------------------------------------

def test_e_version_metadata_is_ignored_without_enable(tmp_path, js_mode):
    (r,) = _routes(tmp_path, _app("@Version('2') @Get() a() {}", arg="{ path: 'users', version: '1' }"))
    assert r.path == "/users" and "version" not in r.meta


def test_e_default_version_prefix_and_other_types(tmp_path, js_mode):
    body = "@Get() a() {}\n  @Version('2') @Get('b') b() {}"

    def scan(sub, opts):
        return sorted((r.path, str(r.meta.get("version")), bool(r.meta.get("prefix_unverified")))
                      for r in _routes(tmp_path / sub, _app(body, setup=f"  app.enableVersioning({opts});\n")))

    assert scan("a", "{ type: VersioningType.URI, defaultVersion: ['1', '2'], prefix: 'rev' }") == [
        ("/rev1/users", "1", False), ("/rev2/users", "2", False), ("/rev2/users/b", "2", False)]
    assert scan("b", "{ prefix: false, defaultVersion: '1' }") == [
        ("/1/users", "1", False), ("/2/users/b", "2", False)]
    assert scan("c", "{ type: VersioningType.HEADER, header: 'v', defaultVersion: '7' }") == [
        ("/users", "7", False), ("/users/b", "2", False)]
    assert scan("d", "opts()") == [("/users", "None", True), ("/v2/users/b", "2", True)]


# -- F: RouterModule ------------------------------------------------------------

def test_f_unreadable_router_list(tmp_path, js_mode):
    files = _app()
    files["app.module.ts"] = _module("UsersController", imports="RouterModule.register(routes())",
                                     more="import { RouterModule } from '@nestjs/core';\n"
                                     "import { UsersController } from './u';\n")
    (r,) = _routes(tmp_path, files)
    assert r.meta["prefix_unverified"]


# -- G: reachability ------------------------------------------------------------

def test_g_global_is_not_reachable_and_providers_are_not_controllers(tmp_path, js_mode):
    files = _app()
    files["g.ts"] = _C + ("@Controller('g')\nexport class Gc { @Get() a() {} }\n"
                          "@Global()\n@Module({ controllers: [Gc] })\nexport class Gm {}\n")
    assert {r.path: bool(r.meta.get("unmounted")) for r in _routes(tmp_path, files)} == {
        "/users": False, "/g": True}


def test_g_lazy_modules_are_noted_and_two_for_root_list_once(tmp_path, js_mode):
    files = {"main.ts": _main(),
             "app.module.ts": _module(imports="B.forRoot(1), B.forRoot(2), C", more="import { B, C } from './m';\n"),
             "m.ts": _C + "import { LazyModuleLoader } from '@nestjs/core';\n"
             "@Controller('x')\nexport class X { @Get() a() {} }\n"
             "@Module({})\nexport class B { static forRoot(o) { return { module: B, controllers: [X] } } }\n"
             "@Module({})\nexport class C { constructor(private l: LazyModuleLoader) {} }\n"}
    model, routes, _ = _scan(tmp_path, files)
    assert _just(routes) == ["/x"] and any("lazy" in n.lower() for n in model.notes)


def test_g_controllers_handed_to_a_dynamic_module(tmp_path, js_mode):
    files = {"main.ts": _main(),
             "app.module.ts": _module(imports="B.register([X]), B.with({ extra: [Y] })",
                                      more="import { B, X, Y } from './m';\n"),
             "m.ts": _C + "@Controller('x')\nexport class X { @Get() a() {} }\n"
             "@Controller('y')\nexport class Y { @Get() a() {} }\n"
             "@Module({})\nexport class B {\n  static register(controllers) { return { module: B, controllers } }\n"
             "  static with(o) { return { module: B, controllers: [...o.extra] } }\n}\n"}
    assert {r.path: _flags(r, "unmounted", "router_unresolved") for r in _routes(tmp_path, files)} == {
        "/x": [], "/y": []}


# -- H: bootstrap ---------------------------------------------------------------

def test_h_contexts_microservices_and_test_apps_serve_nothing(tmp_path, js_mode):
    files = _app()
    files["worker.ts"] = ("import { NestFactory } from '@nestjs/core';\nimport { W } from './w';\n"
                          "async function run() {\n  await NestFactory.createApplicationContext(W);\n"
                          "  await NestFactory.createMicroservice(W, {});\n}\nrun();\n")
    files["w.ts"] = _C + ("import { MessagePattern, EventPattern } from '@nestjs/microservices';\n"
                          "@Controller('w')\nexport class Wc {\n  @Get() a() {}\n  @MessagePattern('a') m() {}\n"
                          "  @EventPattern('b') e() {}\n}\n@Module({ controllers: [Wc] })\nexport class W {}\n")
    files["test/app.e2e-spec.ts"] = ("import { NestFactory } from '@nestjs/core';\nimport { W } from '../w';\n"
                                     "NestFactory.create(W);\n")
    model, routes, context = _scan(tmp_path, files)
    assert {r.path: bool(r.meta.get("unmounted")) for r in routes} == {"/users": False, "/w": True}
    assert len(context.apps) == 1
    assert any(n.startswith("2 ") and "message" in n for n in model.notes)


def test_h_no_bootstrap_at_all_is_not_unmounted(tmp_path, js_mode):
    model, routes, _ = _scan(tmp_path, {"u.ts": _ctrl()})
    assert _flags(routes[0], "unmounted", "router_unresolved") == ["router_unresolved"]


# -- I: GraphQL and gateways ----------------------------------------------------

def test_i_resolver_not_in_providers_is_unmounted(tmp_path, js_mode):
    files = _app()
    files["r.ts"] = ("import { Resolver, Query } from '@nestjs/graphql';\n@Resolver()\n"
                     "export class R { @Query(() => String, { name: NAME }) q() {} }\n")
    r = next(r for r in _routes(tmp_path, files) if r.meta["kind"] == "graphql")
    assert r.path == "/graphql#<dynamic>" and r.meta["unmounted"] and r.meta["path_dynamic"]


def test_i_provider_objects_reach_resolvers(tmp_path, js_mode):
    files = {"main.ts": _main(),
             "app.module.ts": _module(providers="{ provide: 'T', useClass: R }, ...more()",
                                      more="import { R, S } from './r';\nconst more = () => [S];\n"),
             "r.ts": "import { Resolver, Query } from '@nestjs/graphql';\n@Resolver()\n"
             "export class R { @Query() a() {} }\n@Resolver()\nexport class S { @Query() b() {} }\n"}
    routes = _routes(tmp_path, files)
    assert [(r.path, _flags(r, "unmounted")) for r in sorted(routes, key=lambda r: r.path)] == [
        ("/graphql#a", []), ("/graphql#b", [])]


# -- J: parameters --------------------------------------------------------------

def test_j_parameter_names(tmp_path, js_mode):
    body = ("@Post() a(@Req() req, @Request() r2, @Ip() ip, @Session() s, @UploadedFiles() f, @RawBody() raw,\n"
            "    @UploadedFile('avatar') av, @HostParam('tenant') t, @Cookies('c') c, @SignedCookies('sc') sc,\n"
            "    @Query('q', ParseIntPipe) q: number) {\n    return req.body.fromReq;\n  }")
    more = "import { Cookies, SignedCookies } from '@nestjs/common';\n"
    (r,) = _routes(tmp_path, _app(body, more=more))
    assert sorted(r.extra_param_names) == ["avatar", "c", "fromReq", "q", "sc", "tenant"]


# -- K: frontends ---------------------------------------------------------------

def test_k_tsconfig_paths_never_lose_a_route(tmp_path, js_mode):
    files = {"tsconfig.json": '{"compilerOptions":{"baseUrl":".","paths":{"@app/*":["src/*"]}}}',
             "src/main.ts": _main(), "src/app.module.ts": _module("U, V", more="import { U } from '@app/u';\n"
                                                                  "import { V } from './v';\n"),
             "src/u.ts": _ctrl("U", "'u'"), "src/dec.ts": "export { Get } from '@nestjs/common';\n",
             "src/v.ts": "import { Controller } from '@nestjs/common';\nimport { Get } from '@app/dec';\n"
             "@Controller('v')\nexport class V { @Get('g') g() {} }\n"}
    routes = _routes(tmp_path, files)
    assert [r.path for r in sorted(routes, key=lambda r: r.path)] == ["/u", "/v/g"]
    got = {r.path: _flags(r, "unmounted", "router_unresolved", "decorator_unverified") for r in routes}
    if js_mode == "helper":
        assert got == {"/u": [], "/v/g": []}
    else:
        assert got == {"/u": ["router_unresolved"], "/v/g": ["decorator_unverified"]}


@pytest.mark.xfail(strict=True, reason="neither frontend lowers the values of a TypeScript enum")
def test_k_enum_paths(tmp_path, js_mode):
    (r,) = _routes(tmp_path, _app(arg="R.USERS", more="enum R { USERS = 'people' }\n"))
    assert r.path == "/people"


# -- L: speed -------------------------------------------------------------------

def test_l_three_thousand_routes(tmp_path, js_mode):
    base = _C + "export class Base {\n" + "".join(f"  @Get('b{i}') b{i}() {{}}\n" for i in range(5)) + "}\n"
    files = {"main.ts": _main("  app.setGlobalPrefix('api');\n  app.enableVersioning();\n"), "base.ts": base}
    imports = []
    for m in range(300):
        files[f"m{m}.ts"] = _C + "import { Base } from './base';\n" + (
            f"@Controller('c{m}')\nexport class C{m} extends Base {{\n"
            + "".join(f"  @Get('r{i}') r{i}(@Param('id') id: string) {{}}\n" for i in range(5))
            + f"}}\n@Module({{ controllers: [C{m}] }})\nexport class M{m} {{}}\n")
        imports.append(f"import {{ M{m} }} from './m{m}';\n")
    files["app.module.ts"] = _module(imports=", ".join(f"M{m}" for m in range(300)), more="".join(imports))
    _write(tmp_path, files)
    model = project.get_model(tmp_path)
    start = time.perf_counter()
    routes, _ = discover(model)
    took = time.perf_counter() - start
    assert len(routes) == 3000 and not any(r.meta.get("unmounted") for r in routes)
    assert took < 10, took


# -- what the guard rules build on ----------------------------------------------

def test_global_guards_and_whether_they_are_certain(tmp_path, js_mode):
    setup = ("  app.useGlobalGuards(new A());\n  if (process.env.G) app.useGlobalGuards(new B());\n"
             "  await app.listen(1);\n  app.useGlobalGuards(new C());\n")
    _, _, context = _scan(tmp_path, _app(setup=setup))
    (app,) = context.apps.values()
    assert [(e["callee"]["id"], ok) for _, e, _, ok in app.global_guards] == [
        ("A", True), ("B", False), ("C", False)]


def test_guards_of_composed_decorators_keep_source_order_and_arguments(tmp_path, js_mode):
    dec = _C + ("import { SetMetadata, createParamDecorator } from '@nestjs/common';\n"
                "export const Auth = (guard, ...roles) => applyDecorators(SetMetadata('roles', roles),"
                " UseGuards(guard));\n"
                "export const Public = SetMetadata('public', true);\n"
                "export const Who = createParamDecorator((d, c) => c);\n")
    files = _app("@Auth(RolesGuard, 'a', 'b') @Public @Who(1) @Get() a() {}",
                 more="import { Auth, Public, Who } from './d';\nimport { RolesGuard } from './g';\n")
    files.update({"d.ts": dec, "g.ts": "export class RolesGuard {}\n"})
    model, (r,), context = _scan(tmp_path, files)
    rel, fn = context.routes[id(r)].method
    f = model.ir[rel]
    found = decorators(model, rel, fn.decorators, f.function(f.top))
    assert [s.rpartition("#")[2] for s, _ in found][:4] == ["SetMetadata", "UseGuards", "SetMetadata",
                                                          "createParamDecorator"]
    assert [a["v"] for a in found[0][1]["args"][1]["items"]] == ["a", "b"]
    guard = found[1][1]["args"][0]
    assert guard["id"] == "RolesGuard"
    assert [o.kind for o in origins(model, found[1][1]["file"], guard, found[1][1]["scope"])] == ["class"]
    assert [a.get("v") for a in found[3][1]["args"]] == [1]
