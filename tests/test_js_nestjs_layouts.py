"""Layouts of NestJS projects and the routes each one serves. A route is written "METHOD path flags";
`*` stands for every method. Every layout runs on both frontends (js_mode)."""
import pytest

from test_js_routes_nestjs import _C, _app, _ctrl, _main, _module, _scan

_FLAGS = ("path_dynamic", "method_dynamic", "prefix_unverified", "router_unresolved", "unmounted",
          "base_unresolved", "decorator_unverified", "decorator_conflict")
_BOOT = "import { NestFactory } from '@nestjs/core';\nimport { AppModule } from './app.module';\n"
_GQL = "import { Resolver, Query, Mutation, Args, ResolveField } from '@nestjs/graphql';\n"
_WS = "import { WebSocketGateway, SubscribeMessage } from '@nestjs/websockets';\n"
_ROUTER = "import { RouterModule } from '@nestjs/core';\n"
_X = "@Controller('x')\nexport class X { @Get() a() {} }\n"


def _setup(code, body="@Get() a() {}", **kw):
    return _app(body, setup=code, **kw)


def _boot(text, **files):
    return {**_app(), "main.ts": _BOOT + text, **files}


def _root(module_text, imports="", **files):
    """AppModule written out; controllers in u.ts."""
    return {"main.ts": _main(), "u.ts": _ctrl(), "app.module.ts": _C + imports + module_text, **files}


def _m(body, imports="import { UsersController } from './u';\n", **files):
    return _root(body + "export class AppModule {}\n", imports, **files)


def _res(body, providers="R", more="", **files):
    return {"main.ts": _main(), "app.module.ts": _module(providers=providers, more="import { R } from './r';\n"),
            "r.ts": _GQL + more + "@Resolver()\nexport class R {\n  " + body + "\n}\n", **files}


def _ws(deco, body="@SubscribeMessage('m') m() {}", more=""):
    return {"main.ts": _main(), "app.module.ts": _module(providers="G", more="import { G } from './g';\n"),
            "g.ts": _WS + more + f"{deco}\nexport class G {{\n  {body}\n}}\n"}


def _routed(register, more=""):
    return {"main.ts": _main(), "app.module.ts": _module(
        imports=f"{register}, A", more=_ROUTER + "import { A } from './m';\n" + more),
        "m.ts": _C + "@Controller('a')\nexport class Ac { @Get() g() {} }\n@Module({ controllers: [Ac] })\n"
        "export class A {}\n"}


def _dec(definition, use="@D('p') a() {}", head="import { D } from './d';\n"):
    return {**_app(use, more=head), "d.ts": _C + definition}


def _other(imports_entry, module_body, more=""):
    """AppModule imports `imports_entry`; X lives in m.ts beside what `module_body` declares."""
    return {"main.ts": _main(), "app.module.ts": _module(imports=imports_entry, more="import { B, X } from './m';\n"
                                                          + more),
            "m.ts": _C + _X + module_body}


LAYOUTS = {
    # paths
    "empty_method_string": (_app("@Get('') a() {}"), ["GET /users"]),
    "root_controller_slash": (_app("@Get('/') a() {}", arg="'/'"), ["GET /"]),
    "wildcard_kept": (_app("@Get('files/*') a() {}"), ["GET /users/files/*"]),
    "empty_path_array": (_app("@Get([]) a() {}"), ["GET /users"]),
    "both_arrays_multiply": (_app("@Get(['a', 'b']) a() {}", arg="['x', 'y']"),
                             ["GET /x/a", "GET /x/b", "GET /y/a", "GET /y/b"]),
    "path_from_imported_const": (_app("@Get(P.one) a() {}", more="import { P } from './p';\n")
                                 | {"p.ts": "export const P = { one: 'o' };\n"}, ["GET /users/o"]),
    "path_from_let_reassigned": (_app("@Get(p) a() {}", more="let p = 'a';\nif (process.env.Q) p = 'b';\n"),
                                 ["GET /users/<dynamic> path_dynamic"]),
    "path_template_unknown": (_app("@Get(`v/${process.env.N}`) a() {}"), ["GET /users/<dynamic> path_dynamic"]),
    "path_ternary": (_app("@Get(process.env.N ? 'a' : 'b') a() {}"), ["GET /users/<dynamic> path_dynamic"]),
    "controller_object_const": (_app(arg="opts", more="const opts = { path: 'o', version: '1' };\n"), ["GET /o"]),
    "controller_object_spread": (_app(arg="{ ...base }", more="import { base } from 'pkg';\n"),
                                 ["GET /<dynamic> path_dynamic"]),
    "controller_object_no_path": (_app(arg="{ host: 'h.example.test' }"), ["GET /"]),
    "controller_without_call": ({**_app(), "u.ts": _C + "@Controller\nexport class UsersController { @Get('q') "
                                 "a() {} }\n"}, ["GET /q"]),
    "private_and_async": (_app("@Get('p') private async p() {}"), ["GET /users/p"]),
    "default_export_controller": ({"main.ts": _main(), "app.module.ts": _module("U", more="import U from './u';\n"),
                                   "u.ts": _C + "@Controller('d')\nexport default class U { @Get() a() {} }\n"},
                                  ["GET /d"]),
    "barrel_export_star": ({"main.ts": _main(), "app.module.ts": _module("U", more="import { U } from './c';\n"),
                            "c/index.ts": "export * from './u';\n", "c/u.ts": _ctrl("U", "'b'")}, ["GET /b"]),
    "namespace_import": ({"main.ts": _main(), "app.module.ts": _module("c.U", more="import * as c from './u';\n"),
                          "u.ts": _ctrl("U", "'ns'")}, ["GET /ns"]),
    "nest_namespace_decorators": ({**_app(), "u.ts": "import * as n from '@nestjs/common';\n@n.Controller('n')\n"
                                   "export class UsersController { @n.Get() a() {} }\n"}, ["GET /n"]),
    "renamed_import": ({**_app(), "u.ts": "import { Controller as C, Get as G } from '@nestjs/common';\n@C('r')\n"
                        "export class UsersController { @G() a() {} }\n"}, ["GET /r"]),
    "first_party_reexport": ({**_app(), "n.ts": "export { Controller, Get } from '@nestjs/common';\n",
                              "u.ts": "import { Controller, Get } from './n';\n@Controller('re')\n"
                              "export class UsersController { @Get() a() {} }\n"}, ["GET /re"]),
    "alias_const_of_get": (_app("@Read() a() {}", more="const Read = Get;\n"), ["GET /users"]),

    # method decorators, composed decorators
    "composed_const_value": (_app("@Public() @Listing a() {}", more="const Listing = applyDecorators(Get('l'));\n"),
                             ["GET /users/l"]),
    "composed_nested": (_dec("const In = (p) => applyDecorators(Get(p));\nexport const D = (p) => "
                             "applyDecorators(In(p));\n"), ["GET /users/p"]),
    "composed_block_body": (_dec("export function D(p) {\n  const g = 1;\n  return applyDecorators(Post(p));\n}\n"),
                            ["POST /users/p"]),
    "composed_two_returns": (_dec("export function D(p) {\n  if (p) return applyDecorators(Get(p));\n"
                                  "  return applyDecorators(Post());\n}\n"),
                             ["POST /users decorator_conflict"]),
    "composed_spread_unread": (_dec("export function D(p) {\n  const all = [];\n  all.push(Get(p));\n"
                                    "  return applyDecorators(...all);\n}\n"),
                               ["GET /users/<dynamic> path_dynamic decorator_unverified"]),
    "custom_decorator_calls_get_inside": (_dec("export function D(p) {\n  return (t, k, d) => { Get(p)(t, k, d) };\n"
                                               "}\n"),
                                          ["GET /users/<dynamic> path_dynamic decorator_unverified"]),
    "plain_custom_decorator_is_not_a_route": (_dec("import { SetMetadata } from '@nestjs/common';\n"
                                                   "export const D = (p) => SetMetadata('r', p);\n",
                                                   "@D('p') a() {}\n  @Get() b() {}"), ["GET /users"]),
    "factory_path_is_computed": (_dec("export const D = (p) => applyDecorators(Get(`x/${p}`));\n"),
                                 ["GET /users/x/p"]),
    "factory_argument_from_caller_file": (_dec("export const D = (p) => Get(p);\n", "@D(HERE) a() {}",
                                               "import { D } from './d';\nconst HERE = 'here';\n"),
                                          ["GET /users/here"]),
    "composed_controller_with_object": ({**_app(more="import { Api } from './d';\n"),
                                         "u.ts": _C + "import { Api } from './d';\n@Api('k')\n"
                                         "export class UsersController { @Get() a() {} }\n",
                                         "d.ts": _C + "export const Api = (p) => applyDecorators(Controller({ path: p, "
                                         "version: '1' }), UseGuards());\n"}, ["GET /k"]),
    "request_mapping_number": (_app("@RequestMapping({ path: 'n', method: 1 }) a() {}"), ["POST /users/n"]),
    "request_mapping_all": (_app("@RequestMapping({ method: RequestMethod.ALL }) a() {}"), ["* /users"]),
    "request_mapping_unread": (_app("@RequestMapping(opts()) a() {}"),
                               ["* /users/<dynamic> path_dynamic method_dynamic"]),
    "same_method_name_twice": (_app("@Get('one') a() {}\n  @Get('two') a() {}"), ["GET /users/two"]),
    "constructor_and_lifecycle": (_app("constructor() {}\n  onModuleInit() {}\n  @Get() a() {}"), ["GET /users"]),

    # inheritance
    "three_levels": ({**_app(), "u.ts": _C + "class A0 { @Get('a') a() {} }\nclass A1 extends A0 { @Get('b') b() {} }\n"
                      "@Controller('t')\nexport class UsersController extends A1 {}\n"}, ["GET /t/a", "GET /t/b"]),
    "override_with_new_path": ({**_app(), "u.ts": _C + "class A0 { @Get('a') a() {} }\n@Controller('t')\n"
                                "export class UsersController extends A0 { @Post('z') a() {} }\n"}, ["POST /t/z"]),
    "base_through_tsconfig_like_alias": ({**_app(), "u.ts": _C + "import { B } from '@/b';\n@Controller('t')\n"
                                          "export class UsersController extends B { @Get() a() {} }\n"},
                                         ["GET /t base_unresolved"]),
    "base_is_a_call_not_followed": ({**_app(), "u.ts": _C + "import { Crud } from 'some-crud';\n@Controller('t')\n"
                                     "export class UsersController extends Crud(U) { @Get() a() {} }\n"},
                                    ["GET /t base_unresolved"]),
    "abstract_generic_base": ({**_app(), "u.ts": _C + "export abstract class B<T> {\n  abstract find(): T;\n"
                               "  @Get(':id') one() {}\n}\n@Controller('g')\n"
                               "export class UsersController extends B<string> { find() { return '' } }\n"},
                              ["GET /g/:id"]),
    "base_registered_and_extended": ({"main.ts": _main(), "app.module.ts": _module(
        "B, S", more="import { B, S } from './u';\n"),
        "u.ts": _C + "@Controller('b')\nexport class B { @Get() a() {} }\n@Controller('s')\n"
        "export class S extends B {}\n"}, ["GET /b", "GET /s"]),
    "factory_controller_in_module": ({"main.ts": _main(), "app.module.ts": _module(
        "make('z')", more="import { make } from './u';\n"),
        "u.ts": _C + "export function make(name) {\n  @Controller('made')\n  class H { @Get() a() {} }\n"
        "  return H;\n}\n"}, ["GET /made"]),
    "factory_controller_computed_name": ({"main.ts": _main(), "app.module.ts": _module(
        "make('z')", more="import { make } from './u';\n"),
        "u.ts": _C + "export function make(name) {\n  @Controller(name)\n  class H { @Get() a() {} }\n"
        "  return H;\n}\n"}, ["GET /<dynamic> path_dynamic"]),

    # module graph
    "module_object_const": (_m("const meta = { controllers: [UsersController] };\n@Module(meta)\n"), ["GET /users"]),
    "module_object_spread": (_m("const meta = { controllers: [UsersController] };\n@Module({ ...meta })\n"),
                             ["GET /users"]),
    "controllers_const_pushed": (_m("const list = [];\nif (process.env.D) list.push(UsersController);\n"
                                    "@Module({ controllers: list })\n"), ["GET /users"]),
    "controllers_concat": (_m("@Module({ controllers: [].concat(UsersController) })\n"),
                           ["GET /users router_unresolved"]),
    "controllers_conditional_spread": (_m("@Module({ controllers: [...(process.env.D ? [UsersController] : [])] })\n"),
                                       ["GET /users"]),
    "controllers_and_spread": (_m("@Module({ controllers: [process.env.D && UsersController] })\n"), ["GET /users"]),
    "imports_cycle": (_other("B", "@Module({ imports: [forwardRef(() => C)] })\nexport class B {}\n"
                             "@Module({ imports: [forwardRef(() => B)], controllers: [X] })\nexport class C {}\n"),
                      ["GET /x"]),
    "register_async_object": (_other("B.registerAsync({ useFactory: () => 1 })",
                                     "@Module({})\nexport class B {\n  static registerAsync(o) {\n"
                                     "    const out = { module: B, controllers: [X] };\n    return out;\n  }\n}\n"),
                              ["GET /x"]),
    "static_delegates": (_other("B.forRoot()", "@Module({})\nexport class B {\n  static forRoot() { "
                                "return B.make() }\n  static make() { return { module: B, controllers: [X] } }\n}\n"),
                         ["GET /x"]),
    "static_two_returns": (_other("B.forRoot(1)", "@Module({})\nexport class B {\n  static forRoot(o) {\n"
                                  "    if (o) return { module: B, controllers: [X] };\n    return { module: B };\n"
                                  "  }\n}\n"), ["GET /x"]),
    "static_inherited": (_other("B.forRoot()", "class Base { static forRoot() { return { module: B, "
                                "controllers: [X] } } }\n@Module({})\nexport class B extends Base {}\n"), ["GET /x"]),
    "dynamic_module_literal": (_other("{ module: B, controllers: [X] }", "export class B {}\n"), ["GET /x"]),
    "dynamic_module_imports": (_other("B.forRoot()", "@Module({ controllers: [X] })\nexport class C {}\n"
                                      "@Module({})\nexport class B { static forRoot() { return { module: B, "
                                      "imports: [C] } } }\n"), ["GET /x"]),
    "module_from_helper": (_other("pick()", "@Module({ controllers: [X] })\nexport class B {}\n"
                                  "export function pick() { return B }\n", "import { pick } from './m';\n"),
                           ["GET /x"]),
    "modules_array_const_import": (_other("...mods", "@Module({ controllers: [X] })\nexport class B {}\n"
                                          "export const mods = [B];\n", "import { mods } from './m';\n"), ["GET /x"]),
    "import_by_object_values": (_other("...Object.values(all)", "@Module({ controllers: [X] })\nexport class B {}\n",
                                       "import * as all from './m';\n"), ["GET /x router_unresolved"]),
    "require_controller": (_m("@Module({ controllers: [require('./u').UsersController] })\n", ""), ["GET /users"]),
    "undecorated_root": ({"main.ts": _main(), "u.ts": _ctrl(),
                          "app.module.ts": "export class AppModule {}\n"}, ["GET /users unmounted"]),
    "composed_module_decorator": (_m("const Feature = () => applyDecorators(Module({ controllers: "
                                     "[UsersController] }));\n@Feature()\n"), ["GET /users"]),

    # bootstrap
    "promise_then": (_boot("NestFactory.create(AppModule).then((app) => { app.setGlobalPrefix('t'); "
                           "app.listen(1) });\n"), ["GET /t/users prefix_unverified"]),
    "let_then_assign": (_boot("async function b() {\n  let app;\n  app = await NestFactory.create(AppModule);\n"
                              "  app.setGlobalPrefix('v');\n}\nb();\n"), ["GET /v/users"]),
    "typed_fastify": (_boot("async function b() {\n  const app = await NestFactory.create<NestFastifyApplication>("
                            "AppModule, new FastifyAdapter());\n  app.setGlobalPrefix('f');\n}\nb();\n"),
                      ["GET /f/users"]),
    "class_bootstrap": (_boot("class S {\n  async start() {\n    this.app = await NestFactory.create(AppModule);\n"
                              "    this.app.setGlobalPrefix('c');\n  }\n}\nnew S().start();\n"),
                        ["GET /c/users prefix_unverified"]),
    "module_as_parameter": (_boot("async function b(m) {\n  await NestFactory.create(m);\n}\nb(AppModule);\n"),
                            ["GET /users"]),
    "module_unreadable": (_boot("async function b() {\n  await NestFactory.create(pick());\n}\nb();\n"),
                          ["GET /users router_unresolved"]),
    "create_via_require": ({**_app(), "main.ts": "const { NestFactory } = require('@nestjs/core');\n"
                            "const { AppModule } = require('./app.module');\nNestFactory.create(AppModule);\n"},
                           ["GET /users"]),
    "hybrid": (_setup("  app.connectMicroservice({});\n  await app.startAllMicroservices();\n"), ["GET /users"]),
    "two_prefix_calls": (_setup("  app.setGlobalPrefix('a');\n  app.setGlobalPrefix('b');\n"), ["GET /b/users"]),
    "prefix_in_try": (_setup("  try { app.setGlobalPrefix('api') } catch (e) {}\n"), ["GET /api/users"]),
    "prefix_in_loop": (_setup("  for (const p of ps) app.setGlobalPrefix(p);\n"),
                       ["GET /<dynamic>/users prefix_unverified"]),
    "prefix_and_and": (_setup("  process.env.P && app.setGlobalPrefix('api');\n"),
                       ["GET /api/users prefix_unverified"]),
    "prefix_const": (_setup("  const P = 'api';\n  app.setGlobalPrefix(P);\n"), ["GET /api/users"]),
    "prefix_empty": (_setup("  app.setGlobalPrefix('');\n"), ["GET /users"]),
    "prefix_exclude_other_route": (_setup("  app.setGlobalPrefix('api', { exclude: ['metrics'] });\n"),
                                   ["GET /api/users"]),
    "prefix_options_unread": (_setup("  app.setGlobalPrefix('api', opts());\n"), ["GET /api/users prefix_unverified"]),
    "exclude_is_case_and_slash_blind": (_setup("  app.setGlobalPrefix('api', { exclude: ['Users/'] });\n"),
                                        ["GET /users prefix_unverified"]),
    "setup_in_unresolved_helper": ({**_app(), "main.ts": "import { setup } from './s';\n" + _main("  setup(app);\n"),
                                    "s.ts": "export const setup = (a: any) => { a.setGlobalPrefix('s') };\n"},
                                   ["GET /s/users"]),

    "prefix_in_helper_called_conditionally": (
        {**_app(), "main.ts": "import { setup } from './s';\n" + _main("  if (process.env.S) setup(app);\n"),
         "s.ts": "export function setup(app) { app.setGlobalPrefix('s') }\n"}, ["GET /s/users prefix_unverified"]),
    "setup_chained": (_setup("  app.setGlobalPrefix('c').enableVersioning({ defaultVersion: '1' });\n"),
                      ["GET /c/v1/users"]),
    "exclude_unreadable_method": (_setup("  app.setGlobalPrefix('api', { exclude: [{ path: 'users', method: m }] });"
                                         "\n"), ["GET /api/users prefix_unverified"]),
    "self_spreading_constants": (_app("@Get() a() {}", arg="o", more="const o = { ...p };\nconst p = { ...o };\n"),
                                 ["GET /<dynamic> path_dynamic"]),

    "prefix_in_listen_callback": (_setup("  app.listen(1, () => { app.setGlobalPrefix('late') });\n"),
                                  ["GET /users prefix_unverified"]),

    # versioning
    "version_on_controller_array": (_setup("  app.enableVersioning();\n", arg="{ path: 'u', version: ['1', '2'] }"),
                                    ["GET /v1/u", "GET /v2/u"]),
    "version_none_anywhere": (_setup("  app.enableVersioning();\n"), ["GET /users"]),
    "version_neutral_controller": (_setup("  app.enableVersioning({ defaultVersion: '9' });\n",
                                          arg="{ path: 'u', version: VERSION_NEUTRAL }"), ["GET /u"]),
    "version_unreadable": (_setup("  app.enableVersioning();\n", "@Version(V()) @Get() a() {}"),
                           ["GET /v<dynamic>/users path_dynamic"]),
    "version_conditional": (_setup("  if (process.env.V) app.enableVersioning({ defaultVersion: '1' });\n"),
                            ["GET /v1/users prefix_unverified"]),
    "version_unknown_type": (_setup("  app.enableVersioning({ type: T, defaultVersion: '1' });\n"),
                             ["GET /v1/users prefix_unverified"]),

    # RouterModule
    "router_bare": (_routed("RouterModule.register([{ path: '/r/', module: A }])"), ["GET /r/a"]),
    "router_const": (_routed("RouterModule.register(routes)", "const routes = [{ path: 'r', module: A }];\n"),
                     ["GET /r/a"]),
    "router_two_paths": (_routed("RouterModule.register([{ path: 'r', module: A }, { path: 's', module: A }])"),
                         ["GET /r/a", "GET /s/a"]),
    "router_dynamic_path": (_routed("RouterModule.register([{ path: cfg.p, module: A }])"),
                            ["GET /a prefix_unverified"]),
    "router_unread_child": (_routed("RouterModule.register([{ path: 'r', module: A, children: kids() }])"),
                            ["GET /r/a prefix_unverified"]),
    "router_spread": (_routed("RouterModule.register([...list])"), ["GET /a prefix_unverified"]),

    # GraphQL and gateways
    "gql_named_in_options_only": (_res("@Query(() => String, { nullable: true }) thing() {}"), ["POST /graphql#thing"]),
    "gql_type_and_string": (_res("@Query('other') thing() {}"), ["POST /graphql#other"]),
    "gql_common_query_is_a_parameter": (_res("@Query() thing(@Args() a: any) {}\n  @ResolveField('f') f() {}"),
                                        ["POST /graphql#thing"]),
    "gql_inherited_from_factory": ({**_res("", more="import { base } from './b';\n"),
                                    "r.ts": _GQL + "function base(name) {\n  @Resolver({ isAbstract: true })\n"
                                    "  class H {\n    @Query(() => String, { name: `all${name}` }) all() {}\n  }\n"
                                    "  return H;\n}\n@Resolver()\nexport class R extends base('U') {}\n"},
                                   ["POST /graphql#<dynamic> path_dynamic"]),
    "gql_resolver_in_controllers_only": ({"main.ts": _main(), "app.module.ts": _module(
        "R", more="import { R } from './r';\n"), "r.ts": _GQL + "@Resolver()\nexport class R { @Query() q() {} }\n"},
        ["POST /graphql#q unmounted"]),
    "ws_port_only": (_ws("@WebSocketGateway(81)"), ["WS /ws#m"]),
    "ws_options_only": (_ws("@WebSocketGateway({ namespace: 'n', cors: true })"), ["WS /ws/n#m"]),
    "ws_options_unread": (_ws("@WebSocketGateway(8, opts())"), ["WS /ws/<dynamic>#m path_dynamic"]),
    "ws_namespace_dynamic": (_ws("@WebSocketGateway({ namespace: process.env.N })"),
                             ["WS /ws/<dynamic>#m path_dynamic"]),
    "ws_port_name": (_ws("@WebSocketGateway(PORT, { namespace: 'n' })"), ["WS /ws/n#m"]),

    # things that are not routes
    "plain_class_with_get_is_not_listed": ({**_app(), "z.ts": _C + "class Z { @Get() a() {} }\n"}, ["GET /users"]),
    "test_file_controller": ({**_app(), "u.spec.ts": _ctrl("T", "'t'")}, ["GET /users"]),
    "custom_class_decorator_listed_in_module": ({**_app(), "u.ts": _C + "import { Weird } from 'w';\n@Weird()\n"
                                                 "export class UsersController { @Get() a() {} }\n"},
                                                ["GET /<dynamic> path_dynamic decorator_unverified"]),
}


def _shown(r):
    method = "*" if len(r.methods) > 4 else ",".join(r.methods)
    return " ".join([method, r.path, *[f for f in _FLAGS if r.meta.get(f)]])


@pytest.mark.parametrize("name", list(LAYOUTS))
def test_layout(tmp_path, js_mode, name):
    files, expected = LAYOUTS[name]
    model, routes, context = _scan(tmp_path, files)
    assert sorted(map(_shown, routes)) == sorted(expected), model.notes
