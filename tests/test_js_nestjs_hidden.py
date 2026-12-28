"""NestJS discovery: factories that hide a route decorator, guards that may be left out, adapters held
in names, gateway ports and notes. Every test runs on both frontends."""
import pytest

from checks.jsengine.routes_nestjs import decorators
from test_js_nestjs_layouts import _ws
from test_js_nestjs_notes import _BLIND, _C, _check, _dec, _noted
from test_js_routes_nestjs import _app, _main, _module, _scan

# -- a route decorator a factory only reaches through its closure ------------------


@pytest.mark.parametrize("definition, use", [
    ("function mk(p) { return Get(p); }\nexport const R = (p) => { const dc = mk(p); return (t, k, d) => dc(t, k, d); };\n",
     "@R('p') a() {}"),
    ("function ap(p, t, k, d) { Get(p)(t, k, d); }\nexport function R(p) { return (t, k, d) => { ap(p, t, k, d); }; }\n",
     "@R('p') a() {}"),
    ("function compose(...ds) { return (t, k, d) => ds.forEach((x) => x(t, k, d)); }\n"
     "export const R = (p) => compose(Get(p));\n", "@R('p') a() {}"),
    ("export function R(verb, p) { return (t, k, d) => { const dc = verb(p); dc(t, k, d); }; }\n",
     "@R(Get, 'p') a() {}"),
    ("const M = { get: Get };\nexport function R(p, m = 'get') { return (t, k, d) => { const dc = M[m](p); "
     "dc(t, k, d); }; }\n", "@R('p') a() {}"),
])
def test_a_route_decorator_behind_a_closure_is_listed_flagged(tmp_path, js_mode, definition, use):
    model, _, _ = _check(tmp_path, _dec(definition, use), [_BLIND])
    _noted(model, "UsersController.a", "cannot be resolved")


def test_a_factory_of_guards_only_gets_no_route(tmp_path, js_mode):
    definition = ("function mk(g) { return UseGuards(g); }\nexport const R = (g) => { const dc = mk(g); "
                  "return (t, k, d) => dc(t, k, d); };\n")
    _check(tmp_path, _dec(definition, "@R(1) @Get('k') a() {}"), ["GET /users/k"])
    _check(tmp_path / "x", _dec(definition, "@R(1) a() {}"), [])


# -- guards that may be left out ---------------------------------------------------

_G = "import { G1 } from './g1';\nimport { G2 } from './g2';\n"
_GFILES = {"g1.ts": "export class G1 { canActivate() { return true; } }\n",
           "g2.ts": "export class G2 { canActivate() { return true; } }\n"}


def _used(tmp_path, pre, use, **files):
    """The `UseGuards` decorators of method `a`, as `decorators` gives them."""
    model, _, context = _scan(tmp_path, {**_app(use + " @Get() a() {}", more=_G + pre), **_GFILES, **files})
    route = next(iter(context.routes.values()))
    rel, fn = route.method
    found = decorators(model, rel, fn.decorators, model.ir[rel].function(model.ir[rel].top))
    return [(s.rpartition("#")[2], d.get("symbol_if_run", "").rpartition("#")[2]) for s, d in found
            if not s.endswith("#Get")]


_MAYBE = [("", "UseGuards")]
_SURE = [("UseGuards", "")]


@pytest.mark.parametrize("pre, use", [
    ("", "@UseGuards(...[process.env.A && G1].filter(Boolean))"),
    ("const gs = () => { if (process.env.A) return []; return [G1]; };\n", "@UseGuards(...gs())"),
    ("let gs: any[] = [];\nif (process.env.A) gs = [G1];\n", "@UseGuards(...gs)"),
    ("const gs = process.env.A ? [] : [G1];\n", "@UseGuards(...gs)"),
    ("", "@UseGuards(...[G2, process.env.A && G1])"),
    ("", "@UseGuards(process.env.A ? G1 : G2)"),
    ("", "@UseGuards(process.env.A && G1)"),
    ("const gg = process.env.A && G1;\n", "@UseGuards(gg)"),
    ("let gg = G1;\nif (process.env.A) gg = G2;\n", "@UseGuards(gg)"),
    ("const GS = [G1, G2];\nif (process.env.A) GS.push(G2);\n", "@UseGuards(...GS)"),
    ("const GS = [G1, G2];\nif (process.env.A) GS.pop();\n", "@UseGuards(...GS)"),
    ("const GS = [G1, G2];\nif (process.env.A) GS.length = 0;\n", "@UseGuards(...GS)"),
    ("const GS = [G1, G2];\nif (process.env.A) GS[0] = G2;\n", "@UseGuards(...GS)"),
    ("const GS = [G1, G2];\nconst other = GS;\nother.splice(0);\n", "@UseGuards(...GS)"),
    ("const GS = [G1, G2];\nif (process.env.A) delete GS[0];\n", "@UseGuards(...GS)"),
    ("const GS = [G1, G2];\nArray.prototype.splice.call(GS, 0);\n", "@UseGuards(...GS)"),
])
def test_a_guard_that_may_be_left_out_makes_the_decorator_conditional(tmp_path, js_mode, pre, use):
    assert _used(tmp_path, pre, use) == _MAYBE


@pytest.mark.parametrize("change", ["GS.push(G1);", "GS.length = 0;", "GS[0] = G1;", "GS.shift();"])
def test_a_guard_list_changed_in_another_file_is_not_certain(tmp_path, js_mode, change):
    files = {"gs.ts": _G + "export const GS = [G1, G2];\n",
             "other.ts": _G + "import { GS } from './gs';\nif (process.env.A) %s\n" % change}
    assert _used(tmp_path, "import { GS } from './gs';\n", "@UseGuards(...GS)", **files) == _MAYBE


@pytest.mark.parametrize("pre, use, files", [
    ("const GS = [G1, G2];\n", "@UseGuards(...GS)", {}),
    ("const GS = [G1, G2] as const;\nconst ALL = [...GS];\n", "@UseGuards(...ALL, G1)", {}),
    ("import { GS } from './gs';\n", "@UseGuards(...GS)", {"gs.ts": _G + "export const GS = [G1, G2];\n"}),
    ("const other = [G1];\nother.push(G2);\nconst GS = [G1];\n", "@UseGuards(...GS)", {}),
    ("", "@UseGuards(...[G1, G2])", {}),
    ("", "@UseGuards(G1, G2)", {}),
])
def test_a_constant_guard_list_stays_certain(tmp_path, js_mode, pre, use, files):
    assert _used(tmp_path, pre, use, **files) == _SURE


def test_guards_passed_to_a_factory_stay_certain(tmp_path, js_mode):
    definition = _C + _G + "export const Auth = (...gs) => applyDecorators(UseGuards(...gs));\n"
    assert _used(tmp_path, "import { Auth } from './d';\n", "@Auth(G1, G2)", **{"d.ts": definition}) == _SURE


# -- the HTTP adapter held in a name -----------------------------------------------

_SVC = ("import { Injectable } from '@nestjs/common';\nimport { HttpAdapterHost } from '@nestjs/core';\n"
        "@Injectable()\nexport class S {\n  constructor(private readonly adapterHost: HttpAdapterHost) {}\n"
        "  onModuleInit() { %s }\n}\n")


@pytest.mark.parametrize("files", [
    {"s.ts": _SVC % "const { httpAdapter } = this.adapterHost; httpAdapter.get('/h', f);"},
    {"s.ts": _SVC % "const { httpAdapter: server } = this.adapterHost; server.get('/h', f);"},
    {"s.ts": _SVC % "const a = this.adapterHost.httpAdapter; a.get('/h', f);"},
    {"s.ts": _SVC % "const a = this.adapterHost.httpAdapter; const b = a.getInstance(); b.get('/h', f);"},
    {"main.ts": _main("  const http = app.getHttpAdapter();\n  http.get('/h', f);\n")},
    {"main.ts": _main("  const instance = app.getHttpAdapter().getInstance();\n  instance.get('/h', f);\n")},
    {"main.ts": _main("  const { httpAdapter } = app.get(HttpAdapterHost);\n  httpAdapter.get('/h', f);\n")},
])
def test_a_registration_on_a_held_adapter_is_noted(tmp_path, js_mode, files):
    model, _, _ = _check(tmp_path, {**_app(), **files}, ["GET /users"])
    _noted(model, "1 route is registered with", ".get()", "which this scan does not list (first: ")


def test_another_destructured_name_is_no_adapter(tmp_path, js_mode):
    files = {**_app(), "s.ts": _SVC % "const { cache } = this.adapterHost; cache.get('/h', f);"}
    model, _, _ = _check(tmp_path, files, ["GET /users"])
    assert not any("does not list" in n for n in model.notes), model.notes


# -- gateway ports -----------------------------------------------------------------

@pytest.mark.parametrize("pre, arg", [
    ("", "Number(process.env.P) || 81"),
    ("", "+process.env.P ?? 81"),
    ("const PORT = Number(env.P) || 3001;\n", "PORT"),
    ("", "Number.parseInt(process.env.P, 10)"),
    ("", "parseInt(process.env.P) || 81"),
    ("const x = process.env.X;\n", "x ? 81 : 82"),
    ("", "process.env.P || 81"),
    ("", "process.env['P'] ?? 81"),
])
def test_a_port_is_not_read_as_options(tmp_path, js_mode, pre, arg):
    _check(tmp_path, _ws("@WebSocketGateway(%s)" % arg, more=pre), ["WS /ws#m"])


@pytest.mark.parametrize("arg", ["opts() || 81", "Number(process.env.P) || opts()", "x ? 81 : opts()",
                                 "process.env.P || { namespace: 'n' }", "makeOpts`x`", "process.env.P"])
def test_what_may_be_options_stays_flagged(tmp_path, js_mode, arg):
    _check(tmp_path, _ws("@WebSocketGateway(%s)" % arg), ["WS /ws/<dynamic>#m path_dynamic"])


# -- notes -------------------------------------------------------------------------

def _silent(model):
    assert not [n for n in model.notes if "NestJS" in n], model.notes


_E2E = ("import { Test } from '@nestjs/testing';\nimport * as request from 'supertest';\n"
        "import { AppModule } from './../src/app.module';\ndescribe('e2e', () => {\n  let app;\n"
        "  beforeEach(async () => {\n    const m = await Test.createTestingModule({ imports: [AppModule] }).compile();\n"
        "    app = m.createNestApplication();\n    app.use('/x', (q, s) => s.end());\n    await app.init();\n  });\n"
        "  it('/', () => request(app.getHttpServer()).get('/').expect(200));\n});\n")


def test_a_stock_cli_project_has_no_nest_note(tmp_path, js_mode):
    main = ("import { NestFactory } from '@nestjs/core';\nimport { ValidationPipe } from '@nestjs/common';\n"
            "import { DocumentBuilder, SwaggerModule } from '@nestjs/swagger';\nimport helmet from 'helmet';\n"
            "import * as cookieParser from 'cookie-parser';\nimport { AppModule } from './app.module';\n"
            "async function bootstrap() {\n  const app = await NestFactory.create(AppModule);\n"
            "  app.use(helmet());\n  app.use(cookieParser());\n  app.useGlobalPipes(new ValidationPipe());\n"
            "  const config = new DocumentBuilder().setTitle('a').build();\n"
            "  SwaggerModule.setup('api', app, SwaggerModule.createDocument(app, config));\n"
            "  await app.listen(process.env.PORT ?? 3000);\n}\nbootstrap();\n")
    files = {
        "src/main.ts": main,
        "src/app.module.ts": _module("AppController", providers="AppService",
                                     more="import { AppController } from './app.controller';\n"
                                          "import { AppService } from './app.service';\n"),
        "src/app.controller.ts": _C + "import { AppService } from './app.service';\n@Controller()\n"
                                      "export class AppController {\n  constructor(private readonly s: AppService) {}\n"
                                      "  @Get() getHello(): string { return this.s.getHello(); }\n}\n",
        "src/app.service.ts": "import { Injectable } from '@nestjs/common';\n@Injectable()\n"
                              "export class AppService { getHello(): string { return 'Hello World!'; } }\n",
        "test/app.e2e-spec.ts": _E2E}
    model, _, _ = _check(tmp_path, files, ["GET /", "GET /api"])
    _silent(model)


@pytest.mark.parametrize("setup", [
    "  app.getHttpServer().keepAliveTimeout = 65000;\n",
    "  const port = app.getHttpServer().address().port;\n",
    "  app.getHttpServer().close();\n",
    "  const server = app.getHttpServer();\n  server.keepAliveTimeout = 65000;\n  server.headersTimeout = 66000;\n",
    "  const server = await app.listen(3000);\n  app.getHttpServer().setTimeout(5000);\n",
])
def test_reading_or_setting_the_http_server_is_not_noted(tmp_path, js_mode, setup):
    model, _, _ = _check(tmp_path, {**_app(), "main.ts": _main(setup)}, ["GET /users"])
    _silent(model)


@pytest.mark.parametrize("setup", [
    "  app.getHttpServer().on('upgrade', h);\n",
    "  const server = app.getHttpServer();\n  server.on('request', h);\n",
    "  const server = app.getHttpServer();\n  server.keepAliveTimeout = 1;\n  attach(server);\n",
    "  new Server(app.getHttpServer());\n",
])
def test_handing_on_the_http_server_is_noted(tmp_path, js_mode, setup):
    model, _, _ = _check(tmp_path, {**_app(), "main.ts": _main(setup)}, ["GET /users"])
    _noted(model, "app.getHttpServer()", "does not list (first: main.ts:")


@pytest.mark.parametrize("files, sentence", [
    ({"main.ts": _main("  app.getHttpAdapter().get('/h', f);\n  app.getHttpAdapter().get('/i', f);\n")},
     "NestJS: 2 routes are registered with app.getHttpAdapter().get(), which this scan does not list "
     "(first: main.ts:"),
    ({"main.ts": _main("  app.use('/x', f);\n")},
     "NestJS: 1 handler is registered with app.use() and a path, which this scan does not list (first: main.ts:"),
    ({"z.ts": "Reflect.defineMetadata('method', 0, X.prototype.a);\n"},
     "NestJS: 1 route is registered with Reflect.defineMetadata(), which this scan does not list (first: z.ts:"),
])
def test_each_registration_note_is_one_sentence(tmp_path, js_mode, files, sentence):
    model, _, _ = _check(tmp_path, {**_app(), **files}, ["GET /users"])
    note = next(n for n in model.notes if "does not list" in n)
    assert note.startswith(sentence) and note.endswith(")."), note
