"""NestJS discovery: nothing goes missing without a flag or a note. Every test runs on both frontends."""
import pytest

from checks.jsengine.routes_nestjs import decorators
from test_js_nestjs_layouts import _GQL, _ROUTER, _WS, _ws
from test_js_routes_nestjs import _C, _app, _ctrl, _main, _module, _scan

_FLAGS = ("path_dynamic", "method_dynamic", "prefix_unverified", "router_unresolved", "unmounted",
          "base_unresolved", "decorator_unverified", "decorator_conflict", "conditional")


def _shown(r):
    method = "*" if len(r.methods) > 4 else ",".join(r.methods)
    return " ".join([method, r.path, *[f for f in _FLAGS if r.meta.get(f)]])


def _check(tmp_path, files, expected):
    model, routes, context = _scan(tmp_path, files)
    assert sorted(map(_shown, routes)) == sorted(expected), model.notes
    return model, routes, context


def _noted(model, *parts):
    assert any(all(p in n for p in parts) for n in model.notes), model.notes


# -- 1: several top decorators on one class ----------------------------------------

_BOTH = ("import { Controller, Get } from '@nestjs/common';\nimport { Resolver, Query } from '@nestjs/graphql';\n"
         "import { SubscribeMessage, WebSocketGateway } from '@nestjs/websockets';\n")
_BODY = "export class H { @Get() g() {} @SubscribeMessage('m') m() {} }\n"


def _hybrid(decorators_, body=_BODY, controllers="H", providers="H"):
    return {"main.ts": _main(),
            "app.module.ts": _module(controllers, providers=providers, more="import { H } from './h';\n"),
            "h.ts": _BOTH + decorators_ + "\n" + body}


@pytest.mark.parametrize("decos", ["@WebSocketGateway()\n@Controller('h')", "@Controller('h')\n@WebSocketGateway()"])
def test_controller_and_gateway_on_one_class(tmp_path, js_mode, decos):
    _check(tmp_path, _hybrid(decos), ["GET /h", "WS /ws#m"])


def test_controller_and_resolver_on_one_class(tmp_path, js_mode):
    _check(tmp_path, _hybrid("@Resolver()\n@Controller('h')", "export class H { @Get() g() {} @Query() q() {} }\n"),
           ["GET /h", "POST /graphql#q"])


@pytest.mark.parametrize("controllers, providers, expected", [
    ("H", "", ["GET /h", "WS /ws#m unmounted"]), ("", "H", ["GET /h unmounted", "WS /ws#m"])])
def test_each_kind_of_a_class_is_reached_by_its_own_list(tmp_path, js_mode, controllers, providers, expected):
    _check(tmp_path, _hybrid("@Controller('h')\n@WebSocketGateway()", controllers=controllers,
                             providers=providers), expected)


# -- 2: package calls held in constants --------------------------------------------

_M = {"m.ts": _C + "import { X } from './x';\n@Module({ controllers: [X] })\nexport class M {}\n",
      "x.ts": _ctrl("X", "'x'", "@Get() a() {}")}


def _held(imports, more, **files):
    return {"main.ts": _main(), "app.module.ts": _module(imports=imports, more=more), **_M, **files}


def test_router_module_register_in_a_constant(tmp_path, js_mode):
    _check(tmp_path, _held("r, M", _ROUTER + "import { M } from './m';\n"
                           "const r = RouterModule.register([{ path: 'r', module: M }]);\n"), ["GET /r/x"])


def test_router_module_register_in_an_exported_constant(tmp_path, js_mode):
    held = _ROUTER + "import { M } from './m';\nexport const r = RouterModule.register([{ path: 'r', module: M }]);\n"
    _check(tmp_path, _held("r, M", "import { M } from './m';\nimport { r } from './r';\n", **{"r.ts": held}),
           ["GET /r/x"])


def test_forward_ref_in_a_constant(tmp_path, js_mode):
    _check(tmp_path, _held("U", "import { M } from './m';\nconst U = forwardRef(() => M);\n"), ["GET /x"])


def _gql(imports, more):
    return {"main.ts": _main(),
            "app.module.ts": _module(imports=imports, providers="R", more="import { R } from './r';\n"
                                     "import { GraphQLModule } from '@nestjs/graphql';\n" + more),
            "r.ts": _GQL + "@Resolver()\nexport class R { @Query() a() {} }\n"}


def test_graphql_module_in_a_constant(tmp_path, js_mode):
    _check(tmp_path, _gql("gql", "const gql = GraphQLModule.forRoot({ path: '/api/gql' });\n"),
           ["POST /api/gql#a"])


def test_unreadable_graphql_module_in_a_constant_is_flagged(tmp_path, js_mode):
    _check(tmp_path, _gql("gql", "const gql = GraphQLModule.forRoot(load());\n"),
           ["POST /graphql#a prefix_unverified"])


# -- 3: an unreadable gateway argument ----------------------------------------------

@pytest.mark.parametrize("arg, more", [
    ("opts()", ""),
    ("O", "import { O } from './o';\n"),
    ("config.gateway", "import { config } from './o';\n"),
    ("process.env.PORT", ""),
])
def test_one_unreadable_gateway_argument_is_flagged(tmp_path, js_mode, arg, more):
    files = {**_ws(f"@WebSocketGateway({arg})", more=more), "o.ts": "export const O = load();\n"
             "export const config = load();\n"}
    _check(tmp_path, files, ["WS /ws/<dynamic>#m path_dynamic"])


@pytest.mark.parametrize("arg, more", [("", ""), ("3001", ""), ("PORT", "const PORT = 3001;\n"),
                                       ("Number(process.env.P)", ""), ("parseInt(process.env.P, 10)", ""),
                                       ("base + 1", "const base = Number(process.env.P);\n")])
def test_a_port_alone_is_not_flagged(tmp_path, js_mode, arg, more):
    _check(tmp_path, _ws(f"@WebSocketGateway({arg})", more=more), ["WS /ws#m"])


def test_gateway_options_behind_a_tsconfig_alias(tmp_path, js_mode):
    files = {**_ws("@WebSocketGateway(O)", more="import { O } from '@app/o';\n"),
             "cfg/o.ts": "export const O = { namespace: 'chat' };\n",
             "tsconfig.json": '{"compilerOptions": {"paths": {"@app/*": ["./cfg/*"]}}}'}
    _, routes, _ = _scan(tmp_path, files)
    got = [_shown(r) for r in routes]
    assert got == ["WS /ws/chat#m"] or got == ["WS /ws/<dynamic>#m path_dynamic"]


# -- 4: a factory return that cannot be followed ------------------------------------

def _dec(definition, use="@R('p') a() {}"):
    return {**_app(use, more="import { R } from './d';\n"), "d.ts": _C + definition}


@pytest.mark.parametrize("definition, expected", [
    ("const Combined = applyDecorators(Get('z'));\nexport const R = (_?) => Combined;\n", ["GET /users/z"]),
    ("export function R(p) { const d = applyDecorators(Get(p)); return d; }\n", ["GET /users/p"]),
    ("export function R(p) { const d = Get(p); return d; }\n", ["GET /users/p"]),
    ("export const R = (p, o?) => o ? applyDecorators(Get(p)) : applyDecorators();\n", ["GET /users/p"]),
])
def test_a_factory_return_that_can_be_read_is_followed(tmp_path, js_mode, definition, expected):
    _check(tmp_path, _dec(definition), expected)


def test_a_helper_in_the_factory_closure_is_not_lost(tmp_path, js_mode):
    _, routes, _ = _scan(tmp_path, _dec("export function R(p) { const h = () => applyDecorators(Get(p));\n"
                                        "  return h(); }\n"))
    got = [_shown(r) for r in routes]
    assert got == ["GET /users/p"] or len(got) == 1 and "path_dynamic" in got[0]


_TABLE = "const M = { get: Get, post: Post };\n"
_BLIND = "* /users/<dynamic> path_dynamic method_dynamic decorator_unverified"


@pytest.mark.parametrize("definition, use", [
    (_TABLE + "export function R(p, m = 'get') { return applyDecorators(M[m](p)); }\n", "@R('p') a() {}"),
    (_TABLE + "export function R(p, m = 'get') { return M[m](p); }\n", "@R('p') a() {}"),
    (_TABLE + "export function R(p, m) { return (t, k, d) => { M[m](p)(t, k, d); }; }\n", "@R('p') a() {}"),
])
def test_a_factory_that_cannot_be_followed_gives_a_flagged_entry_and_a_note(tmp_path, js_mode, definition, use):
    model, _, _ = _check(tmp_path, _dec(definition, use), [_BLIND])
    _noted(model, "u.ts:", "UsersController.a", "cannot be resolved")


@pytest.mark.parametrize("definition", [
    "export function R(verb, p) { return applyDecorators(verb(p)); }\n",
    "export function R(verb, p) { return verb(p); }\n"])
def test_a_verb_passed_to_the_factory_is_followed(tmp_path, js_mode, definition):
    _check(tmp_path, _dec(definition, "@R(Get, 'p') a() {}"), ["GET /users/p"])
    bare = {**_app("@R(Get, 'p') a() {}", more="import { R } from './d';\n"), "d.ts": definition
            if "applyDecorators" not in definition else
            "import { applyDecorators } from '@nestjs/common';\n" + definition}
    _check(tmp_path / "bare", bare, ["GET /users/p"])


def test_an_unfollowed_factory_without_a_route_decorator_is_noted(tmp_path, js_mode):
    model, _, _ = _check(tmp_path, _dec("export function R(d) { return d; }\n"), [])
    _noted(model, "UsersController.a", "cannot be resolved")


def test_an_unfollowed_decorator_above_a_route_is_noted(tmp_path, js_mode):
    model, routes, _ = _scan(tmp_path, _dec("export function R(d) { return d; }\n", "@R(1) @Get('k') a() {}"))
    assert [_shown(r) for r in routes] == ["GET /users/k"]
    _noted(model, "UsersController.a", "cannot be resolved")


# -- 5: routes registered without a method decorator --------------------------------

def _x(text, extra=""):
    return {**_app(), "z.ts": text + extra}


@pytest.mark.parametrize("files, what", [
    ({**_app(), "app.module.ts": _module("UsersController", "R.forRoutes([])",
                                         more="import { UsersController } from './u';\n"
                                              "import { RouterModule as R } from 'nest-router';\n")},
     "RouterModule.forRoutes"),
    (_x("import { Get } from '@nestjs/common';\nimport { X } from './y';\n"
        "Get('z')(X.prototype, 'a', Object.getOwnPropertyDescriptor(X.prototype, 'a'));\n"), "by a direct call"),
    (_x("import { PATH_METADATA } from '@nestjs/common/constants';\nimport { X } from './y';\n"
        "Reflect.defineMetadata(PATH_METADATA, 'z', X.prototype.a);\n"), "Reflect.defineMetadata"),
    (_x("Reflect.defineMetadata('method', 0, X.prototype.a);\n"), "Reflect.defineMetadata"),
    (_x("import { Crud } from '@nestjsx/crud';\n@Crud({})\nexport class Z {}\n"), "@Crud"),
    (_x("import { Crud } from '@dataui/crud';\n@Crud({})\nexport class Z {}\n"), "@Crud"),
    ({**_app(), "main.ts": _main("  app.getHttpAdapter().get('/h', (q, s) => s.end());\n")}, "getHttpAdapter"),
    ({**_app(), "main.ts": _main("  const s = app.getHttpAdapter().getInstance();\n  s.post('/h', h);\n")},
     "getHttpAdapter"),
    ({**_app(), "main.ts": _main("  app.use('/x', (q, s) => s.end());\n")}, "app.use"),
    ({**_app(), "main.ts": _main("  app.getHttpServer().on('request', h);\n")}, "getHttpServer"),
])
def test_registration_without_decorators_is_noted(tmp_path, js_mode, files, what):
    model, _, _ = _check(tmp_path, files, ["GET /users"])
    _noted(model, what, "1 ", ".ts:", "which this scan does not")


def test_middleware_without_a_path_is_not_noted(tmp_path, js_mode):
    files = {**_app(), "main.ts": _main("  app.use(helmet());\n  app.get(Service);\n")}
    model, _, _ = _check(tmp_path, files, ["GET /users"])
    assert not any("does not list" in n for n in model.notes), model.notes


def test_assigning_controllers_after_the_literal_is_noted(tmp_path, js_mode):
    d = (_C + "import { X } from './x';\n@Module({})\nexport class D {\n  static register() {\n"
         "    const m: any = { module: D };\n    m.controllers = [X];\n    return m;\n  }\n}\n")
    model, _, _ = _scan(tmp_path, _held("D.register()", "import { D } from './d';\n", **{"d.ts": d}))
    _noted(model, "d.ts:", "controllers", "assigned")


# -- 6: notes name everything they are about ----------------------------------------

def _broken(n):
    classes = "".join(f"@Controller('c{i}')\nexport class C{i:02d} extends Gone {{ @Get() a() {{}} }}\n"
                      for i in range(n))
    return {"main.ts": _main(), "u.ts": _C + "import { Gone } from 'gone';\n" + classes,
            "app.module.ts": _module(", ".join(f"C{i:02d}" for i in range(n)), more="import { %s } from './u';\n"
                                     % ", ".join(f"C{i:02d}" for i in range(n)))}


@pytest.mark.parametrize("n", [7, 25])
def test_the_unreadable_base_note_names_every_class(tmp_path, js_mode, n):
    model, routes, _ = _scan(tmp_path, _broken(n))
    assert len(routes) == n and all(r.meta.get("base_unresolved") for r in routes)
    note = next(x for x in model.notes if "base class cannot be read" in x)
    assert all(f"C{i:02d}" in note for i in range(min(n, 20))), note
    assert ("5 more" in note) == (n == 25) and ("C20" in note) == False  # noqa: E712


def test_the_unreadable_decorator_note_names_every_method(tmp_path, js_mode):
    body = "@Weird() a() {}\n  @Weird() b() {}\n  @Weird() c() {}"
    model, _, _ = _scan(tmp_path, _app(body, more="import { Weird } from './gone';\n"))
    note = next(x for x in model.notes if "cannot be resolved" in x)
    assert all(f"UsersController.{m}" in note for m in "abc") and "u.ts:" in note


# -- 7: guards from a branch that may not run ----------------------------------------

_G = "import { G1 } from './g1';\nimport { G2 } from './g2';\n"


def _guards(tmp_path, definition, use="@Auth() @Get() a() {}"):
    files = {**_app(use, more="import { Auth } from './d';\n" + _G), "d.ts": _C + _G + definition,
             "g1.ts": "export class G1 { canActivate() { return true; } }\n",
             "g2.ts": "export class G2 { canActivate() { return true; } }\n"}
    model, routes, context = _scan(tmp_path, files)
    rel, fn = context.routes[id(routes[0])].method
    got = decorators(model, rel, fn.decorators, model.ir[rel].function(model.ir[rel].top))
    return [(s.rpartition("#")[2], bool(d.get("conditional"))) for s, d in got], got


@pytest.mark.parametrize("definition", [
    "export function Auth(p?) { if (p) return applyDecorators(); return applyDecorators(UseGuards(G1)); }\n",
    "export function Auth(p?) { if (p) return; return applyDecorators(UseGuards(G1)); }\n",
    "export function Auth(p?) { if (p) { return applyDecorators(UseGuards(G1)); } return (t, k, d) => d; }\n",
    "export function Auth(k?) { switch (k) { case 'a': return applyDecorators(UseGuards(G1));\n"
    " default: return applyDecorators(); } }\n",
    "export function Auth() { try { return applyDecorators(); } catch { return applyDecorators(UseGuards(G1)); } }\n",
    "export function Auth() { try { return applyDecorators(UseGuards(G1)); } catch { return applyDecorators(); } }\n",
    "export const Auth = (on?) => applyDecorators(on ? UseGuards(G1) : SetMetadata('p', 1));\n",
    "export const Auth = (on?) => on ? applyDecorators(UseGuards(G1)) : applyDecorators();\n",
    "export const Auth = (on?) => applyDecorators(on && UseGuards(G1));\n",
    "export const Auth = (on?) => applyDecorators(...(on ? [UseGuards(G1)] : []));\n",
    "export const Auth = (on?) => { const d = [SetMetadata('p', 1)]; if (on) d.push(UseGuards(G1));\n"
    " return applyDecorators(...d); };\n",
    "export const Auth = (on?) => { let g = SetMetadata('p', 1); if (on) g = UseGuards(G1);\n"
    " return applyDecorators(g); };\n",
    "export const Auth = (on?) => { let g; if (on) g = UseGuards(G1); return applyDecorators(g); };\n",
    "export const Auth = (on?) => applyDecorators(UseGuards(...(on ? [G1] : [])));\n",
    "export const Auth = (on?) => applyDecorators(UseGuards(on ? G1 : G2));\n",
    "export function Auth(on?) { if (on) return UseGuards(G1); return SetMetadata('p', 1); }\n",
    "export const Auth = (on?) => { const d = [UseGuards(G1)]; if (on) d.pop(); return applyDecorators(...d); };\n",
])
def test_a_guard_that_may_not_run_is_never_reported_as_plain(tmp_path, js_mode, definition):
    shown, _ = _guards(tmp_path, definition)
    assert ("UseGuards", False) not in shown


@pytest.mark.parametrize("definition, use", [
    ("export const Auth = () => applyDecorators(UseGuards(G1), SetMetadata('a', 1));\n", "@Auth() @Get() a() {}"),
    ("export function Auth() { const g = UseGuards(G1); return applyDecorators(g); }\n", "@Auth() @Get() a() {}"),
    ("export function Auth(p?) { if (p) { log(p); } return applyDecorators(UseGuards(G1)); }\n",
     "@Auth() @Get() a() {}"),
    ("export const Auth = (...g) => applyDecorators(UseGuards(...g));\n", "@Auth(G2, G1) @Get() a() {}"),
    ("export const Auth = applyDecorators(UseGuards(G1));\n", "@Auth @Get() a() {}"),
    ("", "@UseGuards(G1) @Get() a() {}"),
])
def test_a_guard_that_surely_runs_stays(tmp_path, js_mode, definition, use):
    shown, got = _guards(tmp_path, definition or "export const Auth = 1;\n", use)
    assert ("UseGuards", False) in shown, shown
    assert "may not run" in decorators.__doc__


# -- 8: ConditionalModule ------------------------------------------------------------

_COND = "import { ConditionalModule } from '@nestjs/config';\nimport { M } from './m';\n"


def test_conditional_module_imports_its_module_and_flags_it(tmp_path, js_mode):
    _check(tmp_path, _held("ConditionalModule.registerWhen(M, 'USE')", _COND), ["GET /x conditional"])


def test_conditional_module_in_a_constant(tmp_path, js_mode):
    _check(tmp_path, _held("C", _COND + "const C = ConditionalModule.registerWhen(M, 'USE');\n"),
           ["GET /x conditional"])


def test_a_module_also_imported_plainly_is_not_conditional(tmp_path, js_mode):
    _check(tmp_path, _held("ConditionalModule.registerWhen(M, 'USE'), M", _COND), ["GET /x"])
