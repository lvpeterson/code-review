"""NestJS auth on the JS IR; every test runs on both frontends (js_mode)."""
import json
import time
from pathlib import Path

import pytest

from checks.jsengine import assumptions, auth, project
from checks.jsengine.auth_nestjs import never, resolve
from checks.jsengine.routes_nestjs import discover

P, U, K = "protected", "unprotected", "unknown"

_PKG = json.dumps({"name": "a", "dependencies": {k: "1" for k in (
    "@nestjs/common", "@nestjs/core", "@nestjs/graphql", "@nestjs/websockets", "@nestjs/passport", "@nestjs/jwt",
    "@nestjs/throttler", "@nestjs/config", "@nestjs/swagger", "@nestjs/platform-express", "passport",
    "passport-jwt", "passport-local", "passport-custom", "passport-headerapikey", "passport-http-bearer",
    "nest-keycloak-connect", "nest-access-control", "nest-casl", "@thallesp/nestjs-better-auth")}})

PRE = """import { Controller, Get, Post, Module, UseGuards, SetMetadata, Injectable, Inject, UnauthorizedException,
  ForbiddenException, applyDecorators } from '@nestjs/common';
import { NestFactory, APP_GUARD, Reflector } from '@nestjs/core';
import { Resolver, Query, GqlExecutionContext } from '@nestjs/graphql';
import { WebSocketGateway, SubscribeMessage } from '@nestjs/websockets';
import { AuthGuard, PassportStrategy, PassportModule } from '@nestjs/passport';
import { JwtService, JwtModule } from '@nestjs/jwt';
import { Strategy, ExtractJwt } from 'passport-jwt';
import { ThrottlerGuard } from '@nestjs/throttler';
const constants = { secret: 'k3y-k3y' };

@Injectable()
class TokenGuard {
  constructor(private readonly jwtService: JwtService) {}
  async canActivate(context) {
    const request = context.switchToHttp().getRequest();
    const token = this.extract(request);
    if (!token) { throw new UnauthorizedException(); }
    try {
      request['user'] = await this.jwtService.verifyAsync(token, { secret: constants.secret });
    } catch {
      throw new UnauthorizedException();
    }
    return true;
  }
  private extract(request) { return request.headers.authorization?.split(' ')[1]; }
}
"""

PUBLIC = """
export const IS_PUBLIC = 'isPublic';
export const Public = () => SetMetadata(IS_PUBLIC, true);
@Injectable()
class Skipping {
  constructor(private reflector: Reflector, private jwtService: JwtService) {}
  canActivate(context) {
    const isPublic = this.reflector.getAllAndOverride<boolean>(IS_PUBLIC, [context.getHandler(), context.getClass()]);
    if (isPublic) { return true; }
    const request = context.switchToHttp().getRequest();
    this.jwtService.verify(request.headers.authorization, { secret: constants.secret });
    return true;
  }
}
"""

STRATEGY = """
@Injectable()
class JwtStrategy extends PassportStrategy(Strategy) {
  constructor() {
    super({ jwtFromRequest: ExtractJwt.fromAuthHeaderAsBearerToken(), ignoreExpiration: false,
            secretOrKey: constants.secret });
  }
  async validate(payload) { return { id: payload.sub }; }
}
"""


def _app(more="", guards="", method="", body="@Get('a') a() {}", providers="", imports="", setup="",
         create="AppModule", module_more="", controller="@Controller()"):
    """One file: the guards of `more`, a controller `C`, its module and the bootstrap."""
    return PRE + more + f"""
{guards}
{controller}
class C {{
  {method}
  {body}
}}
{module_more}
@Module({{ controllers: [C], providers: [{providers}], imports: [{imports}] }})
class AppModule {{}}
async function bootstrap() {{
  const app = await NestFactory.create({create});
  {setup}
  await app.listen(3000);
}}
bootstrap();
"""


def _write(root: Path, files):
    if isinstance(files, str):
        files = {"main.ts": files}
    for rel, text in {"package.json": _PKG, **files}.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")


def _resolve(root: Path, files):
    _write(root, files)
    project.reset_cache()
    model = project.get_model(root)
    routes, ctx = discover(model)
    states = {r.path: resolve(model, r, ctx) for r in routes}
    return model, routes, ctx, states


def _states(root: Path, files):
    return {p: s.state for p, s in _resolve(root, files)[3].items()}


def _one(root: Path, files, path="/a"):
    return _resolve(root, files)[3][path]


def _is(root, files, want, path="/a"):
    got = _one(root, files, path)
    assert got.state == want, got.reasons


USE = "@UseGuards(TokenGuard)"


# -- the plan's list -------------------------------------------------------------

def test_use_guards_on_method_class_and_base(tmp_path, js_mode):
    src = _app(body=f"{USE} @Get('a') a() {{}}\n@Get('b') b() {{}}")
    assert _states(tmp_path / "m", src) == {"/a": P, "/b": U}
    assert _states(tmp_path / "c", _app(guards=USE)) == {"/a": P}
    base = f"{USE}\nclass Base {{}}\n"
    src = _app(more=base).replace("class C {", "class C extends Base {")
    assert _states(tmp_path / "b", src) == {"/a": P}


def test_overriding_method_does_not_inherit_guards(tmp_path, js_mode):
    base = f"class Base {{ {USE} @Get('a') a() {{}}\n {USE} @Get('b') b() {{}} }}\n"
    src = _app(more=base, body="@Get('a') a() { return super.a(); }").replace("class C {", "class C extends Base {")
    assert _states(tmp_path, src) == {"/a": U, "/b": P}


def test_app_guard_in_reachable_module_only(tmp_path, js_mode):
    guard = "{ provide: APP_GUARD, useClass: TokenGuard }"
    assert _states(tmp_path / "in", _app(providers=guard)) == {"/a": P}
    other = f"@Module({{ providers: [{guard}] }})\nclass Unused {{}}\n"
    assert _states(tmp_path / "out", _app(module_more=other)) == {"/a": U}
    feature = f"@Module({{ providers: [{guard}] }})\nclass Feature {{}}\n"
    assert _states(tmp_path / "f", _app(module_more=feature, imports="Feature")) == {"/a": P}


def test_app_guard_behind_a_condition_is_unknown(tmp_path, js_mode):
    guard = "{ provide: APP_GUARD, useClass: TokenGuard }"
    for name, providers in (("s", f"...(process.env.X ? [{guard}] : [])"), ("a", f"process.env.X && {guard}")):
        assert _states(tmp_path / name, _app(providers=providers)) == {"/a": K}
    feature = f"@Module({{ providers: [{guard}] }})\nclass Feature {{}}\n"
    assert _states(tmp_path / "i", _app(module_more=feature, imports="process.env.X ? Feature : C")) == {"/a": K}


def test_app_guard_in_for_root(tmp_path, js_mode):
    mod = """@Module({})
class Sec { static forRoot() { return { module: Sec, providers: [{ provide: APP_GUARD, useClass: TokenGuard }] }; } }
"""
    assert _states(tmp_path, _app(module_more=mod, imports="Sec.forRoot()")) == {"/a": P}


def test_use_factory_is_unknown(tmp_path, js_mode):
    opaque = "{ provide: APP_GUARD, useFactory: (s) => s.make(), inject: [] }"
    assert _states(tmp_path / "o", _app(providers=opaque)) == {"/a": K}
    maybe = "{ provide: APP_GUARD, useFactory: (j) => { if (j) { return new TokenGuard(j); } }, inject: [JwtService] }"
    assert _states(tmp_path / "m", _app(providers=maybe)) == {"/a": K}
    sure = "{ provide: APP_GUARD, useFactory: (j: JwtService) => new TokenGuard(j), inject: [JwtService] }"
    assert _states(tmp_path / "s", _app(providers=sure)) == {"/a": P}


def test_use_value_and_existing(tmp_path, js_mode):
    value = "{ provide: APP_GUARD, useValue: new TokenGuard(new JwtService()) }"
    assert _states(tmp_path / "v", _app(providers=value)) == {"/a": K}
    existing = "TokenGuard, { provide: APP_GUARD, useExisting: TokenGuard }"
    assert _states(tmp_path / "e", _app(providers=existing)) == {"/a": P}


def test_use_global_guards_unconditional_and_conditional(tmp_path, js_mode):
    on = "app.useGlobalGuards(new TokenGuard(app.get(JwtService)));"
    assert _states(tmp_path / "u", _app(setup=on)) == {"/a": P}
    assert _states(tmp_path / "c", _app(setup=f"if (process.env.X) {{ {on} }}")) == {"/a": K}
    assert _states(tmp_path / "t", _app(setup=f"try {{ {on} }} catch {{}}")) == {"/a": K}
    late = _app().replace("await app.listen(3000);", f"await app.listen(3000);\n  {on}")
    assert _states(tmp_path / "l", late) == {"/a": K}
    unused = _app(setup=f"const later = () => {{ {on} }};")
    assert _states(tmp_path / "n", unused) == {"/a": K}


def test_global_guards_on_resolvers_and_gateways(tmp_path, js_mode):
    more = """@Resolver()
class R { @Query() q() {} }
@WebSocketGateway()
class W { @SubscribeMessage('m') m() {} }
"""
    base = dict(more=more, providers="R, W")
    on = "app.useGlobalGuards(new TokenGuard(app.get(JwtService)));"
    assert _states(tmp_path / "g", _app(setup=on, **base)) == {"/a": P, "/graphql#q": K, "/ws#m": P}
    hybrid = on + " app.connectMicroservice({});"
    assert _states(tmp_path / "h", _app(setup=hybrid, **base))["/ws#m"] == K
    base["providers"] += ", { provide: APP_GUARD, useClass: TokenGuard }"
    assert _states(tmp_path / "a", _app(**base)) == {"/a": P, "/graphql#q": P, "/ws#m": P}


@pytest.mark.parametrize("decorators", ["set_metadata", "create_decorator", "apply"])
def test_public_decorator_marks_permit_all(tmp_path, js_mode, decorators):
    more = PUBLIC
    use = "@Public()"
    if decorators == "apply":
        more += "export const Open = () => applyDecorators(Public());\n"
        use = "@Open()"
    if decorators == "create_decorator":
        more = more.replace("export const IS_PUBLIC = 'isPublic';",
                            "export const IS_PUBLIC = Reflector.createDecorator();")
        more = more.replace("export const Public = () => SetMetadata(IS_PUBLIC, true);", "")
        use = "@IS_PUBLIC(true)"
    src = _app(more=more, body=f"{use} @Get('a') a() {{}}\n@Get('b') b() {{}}",
               providers="{ provide: APP_GUARD, useClass: Skipping }")
    _, routes, _, states = _resolve(tmp_path, src)
    assert {p: s.state for p, s in states.items()} == {"/a": U, "/b": P}
    assert {r.path: r.explicit_access for r in routes} == {"/a": "PermitAll", "/b": None}


def test_public_on_class_and_method_override(tmp_path, js_mode):
    src = _app(more=PUBLIC, guards="@Public() @UseGuards(Skipping)",
               body="@Get('a') a() {}\n@SetMetadata(IS_PUBLIC, false) @Get('b') b() {}")
    assert _states(tmp_path, src) == {"/a": U, "/b": P}


def test_set_metadata_false_is_not_public(tmp_path, js_mode):
    src = _app(more=PUBLIC, guards="@UseGuards(Skipping)", body="@SetMetadata(IS_PUBLIC, false) @Get('a') a() {}")
    _is(tmp_path, src, P)


ROLES = """
export const Roles = (...roles: string[]) => SetMetadata('roles', roles);
@Injectable()
class RolesGuard {
  constructor(private reflector: Reflector, private jwtService: JwtService) {}
  canActivate(context) {
    const roles = this.reflector.getAllAndOverride<string[]>('roles', [context.getHandler(), context.getClass()]);
    if (!roles) { return true; }
    const request = context.switchToHttp().getRequest();
    this.jwtService.verify(request.headers.authorization, { secret: constants.secret });
    return true;
  }
}
"""


def test_roles_guard_without_roles_does_not_protect(tmp_path, js_mode):
    src = _app(more=ROLES, body="@Get('a') a() {}\n@Roles('admin') @Get('b') b() {}",
               providers="{ provide: APP_GUARD, useClass: RolesGuard }")
    _, routes, _, states = _resolve(tmp_path, src)
    assert {p: s.state for p, s in states.items()} == {"/a": U, "/b": P}
    assert [r.explicit_access for r in routes] == [None, None]


def test_unresolved_decorator_makes_skip_unknown(tmp_path, js_mode):
    src = _app(more=PUBLIC + "import { Mystery } from './nowhere';\n", guards="@UseGuards(Skipping)",
               body="@Mystery() @Get('a') a() {}")
    _is(tmp_path, src, K)


def test_get_all_and_merge_absent_is_truthy(tmp_path, js_mode):
    more = ROLES.replace("getAllAndOverride<string[]>", "getAllAndMerge<string[]>")
    src = _app(more=more, guards="@UseGuards(RolesGuard)")
    _is(tmp_path, src, P)
    empty = more.replace("if (!roles) {", "if (!roles || roles.length === 0) {")
    _is(tmp_path / "e", _app(more=empty, guards="@UseGuards(RolesGuard)"), U)


JWT = "@UseGuards(AuthGuard('jwt'))"


def test_passport_jwt_guard(tmp_path, js_mode):
    _is(tmp_path / "m", _app(more=STRATEGY, method=JWT, providers="JwtStrategy"), P)
    _is(tmp_path / "c", _app(more=STRATEGY, guards=JWT, providers="JwtStrategy"), P)
    sub = "@Injectable() class JwtGuard extends AuthGuard('jwt') {}\n"
    _is(tmp_path / "s", _app(more=STRATEGY + sub, guards="@UseGuards(JwtGuard)", providers="JwtStrategy"), P)
    _is(tmp_path / "n", _app(more=STRATEGY, guards=JWT), K)
    _is(tmp_path / "x", _app(guards=JWT), K)


def test_passport_default_strategy_and_lists(tmp_path, js_mode):
    default = "PassportModule.register({ defaultStrategy: 'jwt' })"
    bare = "@UseGuards(AuthGuard())"
    _is(tmp_path / "d", _app(more=STRATEGY, guards=bare, providers="JwtStrategy", imports=default), P)
    _is(tmp_path / "n", _app(more=STRATEGY, guards=bare, providers="JwtStrategy"), K)
    for name, arg in (("a", "['jwt', 'anonymous']"), ("l", "['jwt', 'local']"), ("v", "which")):
        src = _app(more=STRATEGY, guards=f"@UseGuards(AuthGuard({arg}))", providers="JwtStrategy")
        _is(tmp_path / name, src, K)


def test_weak_jwt_strategy_is_unknown(tmp_path, js_mode):
    for name, (old, new) in enumerate((("ignoreExpiration: false", "ignoreExpiration: true"),
                                       ("secretOrKey: constants.secret", "secretOrKey: process.env.S"),
                                       ("secretOrKey: constants.secret", "secretOrKey: ''"))):
        _is(tmp_path / str(name), _app(more=STRATEGY.replace(old, new), guards=JWT, providers="JwtStrategy"), K)


def test_deciding_strategy_needs_a_validate_that_denies(tmp_path, js_mode, monkeypatch):
    monkeypatch.setattr(assumptions, "ASSUME_ENV_SECRETS", True)
    strat = """import { Strategy as Custom } from 'passport-custom';
@Injectable()
class KeyStrategy extends PassportStrategy(Custom, 'key') {
  async validate(req) { VALIDATE }
}
"""
    guard = "@UseGuards(AuthGuard('key'))"
    good = "if (req.headers['x-api-key'] !== process.env.API_KEY) { throw new UnauthorizedException(); } return { id: 1 };"
    _is(tmp_path / "g", _app(more=strat.replace("VALIDATE", good), guards=guard, providers="KeyStrategy"), P)
    for name, body in (("a", "return { id: 1 };"), ("s", "return this.users.find(req);"),
                       ("h", "if (!req) { throw new UnauthorizedException(); } return { id: req };")):
        _is(tmp_path / name, _app(more=strat.replace("VALIDATE", body), guards=guard, providers="KeyStrategy"), K)


def _jwt_guard(members):
    return STRATEGY + f"@Injectable() class JwtGuard extends AuthGuard('jwt') {{ {members} }}\n"


def _guarded(members):
    return _app(more=_jwt_guard(members), guards="@UseGuards(JwtGuard)", providers="JwtStrategy")


def test_optional_jwt_guard_is_unknown(tmp_path, js_mode):
    _is(tmp_path / "o", _guarded("handleRequest(err, user) { return user; }"), K)
    _is(tmp_path / "n", _guarded("handleRequest(err, user) { if (err) { throw err; } return user || null; }"), K)
    good = "handleRequest(err, user) { if (err || !user) { throw err || new UnauthorizedException(); } return user; }"
    _is(tmp_path / "g", _guarded(good), P)
    _is(tmp_path / "s", _guarded("handleRequest(err, user, info, c) { return super.handleRequest(err, user, info, c); }"),
        P)


def test_can_activate_override_without_super_is_unknown(tmp_path, js_mode):
    _is(tmp_path / "n", _guarded("canActivate(context) { return true; }"), K)
    _is(tmp_path / "o", _guarded("canActivate(context) { if (x) { return true; } return super.canActivate(context); }"),
        K)
    _is(tmp_path / "s", _guarded("canActivate(context) { return super.canActivate(context); }"), P)
    _is(tmp_path / "a", _guarded("async canActivate(c) { await super.canActivate(c); return true; }"), P)
    _is(tmp_path / "w", _guarded("async canActivate(c) { super.canActivate(c); return true; }"), K)


def test_global_jwt_guard_with_public(tmp_path, js_mode):
    members = """constructor(private reflector: Reflector) { super(); }
  canActivate(context) {
    const isPublic = this.reflector.getAllAndOverride<boolean>('isPublic', [context.getHandler(), context.getClass()]);
    if (isPublic) { return true; }
    return super.canActivate(context);
  }"""
    src = _app(more=_jwt_guard(members), providers="JwtStrategy, { provide: APP_GUARD, useClass: JwtGuard }",
               body="@SetMetadata('isPublic', true) @Get('a') a() {}\n@Get('b') b() {}")
    _, routes, _, states = _resolve(tmp_path, src)
    assert {p: s.state for p, s in states.items()} == {"/a": U, "/b": P}
    assert [r.explicit_access for r in routes] == ["PermitAll", None]


def test_gql_get_request(tmp_path, js_mode):
    members = "getRequest(context) { const ctx = GqlExecutionContext.create(context); return ctx.getContext().req; }"
    _is(tmp_path / "g", _guarded(members), P)
    _is(tmp_path / "f", _guarded("getRequest(context) { return { headers: { authorization: 'x' } }; }"), K)


_DOCS = {
    "constants.ts": "export const jwtConstants = { secret: 'not-for-production' };\n",
    "public.ts": "import { SetMetadata } from '@nestjs/common';\nexport const IS_PUBLIC_KEY = 'isPublic';\n"
                 "export const Public = () => SetMetadata(IS_PUBLIC_KEY, true);\n",
    "auth.guard.ts": """import { CanActivate, ExecutionContext, Injectable, UnauthorizedException } from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';
import { Reflector } from '@nestjs/core';
import { Request } from 'express';
import { jwtConstants } from './constants';
import { IS_PUBLIC_KEY } from './public';

@Injectable()
export class AuthGuard implements CanActivate {
  constructor(private jwtService: JwtService, private reflector: Reflector) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const isPublic = this.reflector.getAllAndOverride<boolean>(IS_PUBLIC_KEY, [
      context.getHandler(),
      context.getClass(),
    ]);
    if (isPublic) {
      return true;
    }
    const request = context.switchToHttp().getRequest();
    const token = this.extractTokenFromHeader(request);
    if (!token) {
      throw new UnauthorizedException();
    }
    try {
      const payload = await this.jwtService.verifyAsync(token, { secret: jwtConstants.secret });
      request['user'] = payload;
    } catch {
      throw new UnauthorizedException();
    }
    return true;
  }

  private extractTokenFromHeader(request: Request): string | undefined {
    const [type, token] = request.headers.authorization?.split(' ') ?? [];
    return type === 'Bearer' ? token : undefined;
  }
}
""",
    "users.controller.ts": """import { Controller, Get } from '@nestjs/common';
import { Public } from './public';
@Controller()
export class UsersController {
  @Get('a') a() {}
  @Public() @Get('b') b() {}
}
""",
    "auth.module.ts": """import { Module } from '@nestjs/common';
import { APP_GUARD } from '@nestjs/core';
import { JwtModule } from '@nestjs/jwt';
import { jwtConstants } from './constants';
import { AuthGuard } from './auth.guard';
@Module({
  imports: [JwtModule.register({ global: true, secret: jwtConstants.secret, signOptions: { expiresIn: '60s' } })],
  providers: [{ provide: APP_GUARD, useClass: AuthGuard }],
})
export class AuthModule {}
""",
    "main.ts": """import { Module } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import { AuthModule } from './auth.module';
import { UsersController } from './users.controller';
@Module({ imports: [AuthModule], controllers: [UsersController] })
class AppModule {}
async function bootstrap() { const app = await NestFactory.create(AppModule); await app.listen(3000); }
bootstrap();
""",
}


def test_documented_global_jwt_guard(tmp_path, js_mode):
    _, routes, _, states = _resolve(tmp_path, _DOCS)
    assert {p: s.state for p, s in states.items()} == {"/a": P, "/b": U}, states["/a"].reasons
    assert {r.path: r.explicit_access for r in routes} == {"/a": None, "/b": "PermitAll"}


def test_guard_held_in_a_constant_and_made_by_hand(tmp_path, js_mode):
    more = "const Jwt = AuthGuard('jwt');\n"
    _is(tmp_path / "c", _app(more=STRATEGY + more, guards="@UseGuards(Jwt)", providers="JwtStrategy"), P)
    setup = "const j = app.get(JwtService); app.useGlobalGuards(new TokenGuard(j));"
    _is(tmp_path / "h", _app(setup=setup), P)


def test_anonymous_strategy_is_unknown(tmp_path, js_mode):
    _is(tmp_path, _app(more=STRATEGY, guards="@UseGuards(AuthGuard('anonymous'))", providers="JwtStrategy"), K)


def test_custom_guard_verify_in_try_protects(tmp_path, js_mode):
    _is(tmp_path, _app(method=USE), P)


@pytest.mark.parametrize("old,new", [
    ("request['user'] = await", "request['user'] = "),
    ("this.jwtService.verifyAsync(", "this.jwtService.decode("),
    ("{ secret: constants.secret }", "{ secret: constants.secret, ignoreExpiration: true }"),
    ("{ secret: constants.secret }", "{ secret: process.env.S }"),
    ("{ secret: constants.secret }", "{ secret: request.query.s }"),
    ("{ secret: constants.secret }", "{}"),
    ("throw new UnauthorizedException();\n    }\n    return true;", "return true;\n    }\n    return true;"),
    ("import { JwtService, JwtModule } from '@nestjs/jwt';", "import { JwtService, JwtModule } from './fake';"),
])
def test_jwt_service_verification(tmp_path, js_mode, old, new):
    src = _app(method=USE)
    assert old in src
    _is(tmp_path, src.replace(old, new), K)


def test_jwt_module_secret(tmp_path, js_mode):
    src = _app(method=USE, imports="JwtModule.register({ secret: 'abc' })").replace(
        ", { secret: constants.secret })", ")")
    _is(tmp_path / "s", src, P)
    _is(tmp_path / "n", src.replace("secret: 'abc'", "signOptions: {}"), K)
    _is(tmp_path / "o", src.replace("secret: 'abc'", "secret: 'abc', verifyOptions: { algorithms: ['none'] }"), K)
    _is(tmp_path / "p", src.replace("secret: 'abc'", "secretOrKeyProvider: pick"), K)
    factory = "JwtModule.registerAsync({ useFactory: () => ({ secret: 'abc' }) })"
    _is(tmp_path / "f", src.replace("JwtModule.register({ secret: 'abc' })", factory), P)


def test_provider_that_replaces_jwt_service(tmp_path, js_mode):
    _is(tmp_path, _app(method=USE, providers="{ provide: JwtService, useValue: {} }"), K)


def test_guard_that_returns_service_result_is_unknown(tmp_path, js_mode):
    guard = """@Injectable() class G { constructor(private svc: Svc) {}
  canActivate(context) { return this.svc.check(context.switchToHttp().getRequest()); } }
"""
    _is(tmp_path, _app(more=guard, method="@UseGuards(G)"), K)


def test_server_state_guard_needs_the_switch(tmp_path, js_mode, monkeypatch):
    guard = "@Injectable() class G { canActivate(c) { return !!c.switchToHttp().getRequest().session.userId; } }\n"
    src = _app(more=guard, method="@UseGuards(G)")
    _is(tmp_path, src, K)
    monkeypatch.setattr(assumptions, "TRUST_SERVER_STATE", True)
    _is(tmp_path, src, P)


def test_argument_forms_of_the_request(tmp_path, js_mode):
    for name, expr in enumerate(("context.getArgByIndex(0)", "context.getArgs()[0]",
                                 "GqlExecutionContext.create(context).getContext().req")):
        src = _app(method=USE).replace("context.switchToHttp().getRequest()", expr)
        _is(tmp_path / str(name), src, P)


def test_fallback_header_written_by_middleware_is_unknown(tmp_path, js_mode):
    for name, write in enumerate(("req.headers.authorization = 'Bearer x';",
                                  "req.headers['authorization'] ||= process.env.T;",
                                  "Object.assign(req.headers, extra);")):
        setup = f"app.use((req, res, next) => {{ {write} next(); }});"
        _is(tmp_path / str(name), _app(method=USE, setup=setup), K)


def test_always_true_guard_is_reported_as_never_denies(tmp_path, js_mode):
    guard = "@Injectable() class AuthG { canActivate(c) { console.log(c); return true; } }\n"
    model, routes, ctx, states = _resolve(tmp_path, _app(more=guard, method="@UseGuards(AuthG)"))
    assert states["/a"].state == U
    assert [(n[0], n[2]) for n in never(model, ctx)] == [("main.ts", "AuthG.canActivate")]


def test_throttler_guard_is_not_auth(tmp_path, js_mode):
    _is(tmp_path / "t", _app(method="@UseGuards(ThrottlerGuard)"), U)
    _is(tmp_path / "o", _app(providers="{ provide: APP_GUARD, useClass: ThrottlerGuard }"), U)


@pytest.mark.parametrize("spec,name", [("nest-keycloak-connect", "AuthGuard"), ("nest-access-control", "ACGuard"),
                                       ("@thallesp/nestjs-better-auth", "AuthGuard"), ("nest-casl", "AccessGuard")])
def test_package_guards_are_unknown(tmp_path, js_mode, spec, name):
    src = _app(more=f"import {{ {name} as G }} from '{spec}';\n", method="@UseGuards(G)")
    got = _one(tmp_path, src)
    assert got.state == K and spec in got.source


def test_conditional_and_changed_guard_lists(tmp_path, js_mode):
    _is(tmp_path / "c", _app(method="@UseGuards(...(process.env.X ? [TokenGuard] : []))"), K)
    more = "const G = [TokenGuard];\nfunction trim(l) { l.pop(); }\ntrim(G);\n"
    _is(tmp_path / "p", _app(more=more, method="@UseGuards(...G)"), K)
    _is(tmp_path / "f", _app(more="const G = [TokenGuard];\n", method="@UseGuards(...G)"), P)


def test_flags_need_a_method_guard(tmp_path, js_mode):
    src = _app(guards=USE).replace("class C {", "class C extends Unreadable {")
    _is(tmp_path / "c", src, K)
    src = _app(method=USE).replace("class C {", "class C extends Unreadable {")
    _is(tmp_path / "m", src, P)


def test_consumer_middleware_makes_unprotected_unknown(tmp_path, js_mode):
    more = """@Injectable() class Check { use(req, res, next) { if (!req.headers.x) { return res.status(401).end(); }
  next(); } }
@Injectable() class Log { use(req, res, next) { console.log(req.url); next(); } }
"""
    def src(mw, **kw):
        return _app(more=more, **kw).replace(
            "class AppModule {}", f"class AppModule {{ configure(consumer) {{ consumer.apply({mw}).forRoutes('*'); }} }}")

    _is(tmp_path / "c", src("Check"), K)
    _is(tmp_path / "l", src("Log"), U)
    _is(tmp_path / "p", src("Check", method=USE), P)


def test_app_use_on_express(tmp_path, js_mode):
    mw = "import { expressjwt } from 'express-jwt';\n"
    setup = "app.use(expressjwt({ secret: 'abc', algorithms: ['HS256'] }));"
    _is(tmp_path / "p", _app(more=mw, setup=setup), P)
    _is(tmp_path / "f", _app(more=mw, setup=setup, create="AppModule, new FastifyAdapter()"), K)
    _is(tmp_path / "c", _app(more=mw, setup=f"if (x) {{ {setup} }}"), K)


def test_route_in_two_apps_takes_weakest(tmp_path, js_mode):
    two = """async function second() { const other = await NestFactory.create(AppModule); await other.listen(1); }
second();
"""
    on = "app.useGlobalGuards(new TokenGuard(app.get(JwtService)));"
    _is(tmp_path, _app(setup=on) + two, U)


def test_unmounted_controller_is_at_best_unknown_from_globals(tmp_path, js_mode):
    loose = "@Controller('z') class Z { @Get('a') a() {} @UseGuards(TokenGuard) @Get('b') b() {} }\n"
    src = _app(more=loose, providers="{ provide: APP_GUARD, useClass: TokenGuard }")
    states = _states(tmp_path, src)
    assert states["/z/a"] == K and states["/z/b"] == P


def test_falsy_results_and_verified_results_refuse(tmp_path, js_mode):
    body = REQ + f"if (!t) {{ return false; }} try {{ {V}; return true; }} catch {{ return 0; }}"
    _is(tmp_path / "f", _guard(body), P)
    _is(tmp_path / "r", _guard(REQ + f"return {V};"), P)
    body = REQ + "return this.jwtService.verifyAsync(t, { secret: constants.secret });"
    _is(tmp_path / "p", _guard(body), P)


def test_two_use_guards_add_up(tmp_path, js_mode):
    _is(tmp_path, _app(method="@UseGuards(ThrottlerGuard) @UseGuards(TokenGuard)"), P)


def test_metadata_targets_and_the_topmost_value(tmp_path, js_mode):
    method_only = SKIP.replace("[context.getHandler(), context.getClass()]", "[context.getHandler()]")
    src = _guard(method_only.replace("TEST", "v"), after="@SetMetadata('isPublic', true) @UseGuards(G)",
                 controller="@SetMetadata('isPublic', true)\n@Controller()")
    src = src.replace("@SetMetadata('isPublic', true) @UseGuards(G)", "@UseGuards(G)")
    _is(tmp_path / "h", src, P)
    top = "@SetMetadata('isPublic', false) @SetMetadata('isPublic', true)"
    _is(tmp_path / "t", _skip("v", top), P)


def test_create_decorator_without_a_value_is_truthy(tmp_path, js_mode):
    more = PUBLIC.replace("export const IS_PUBLIC = 'isPublic';", "export const IS_PUBLIC = Reflector.createDecorator();")
    more = more.replace("export const Public = () => SetMetadata(IS_PUBLIC, true);", "")
    _, routes, _, states = _resolve(tmp_path, _app(more=more, guards="@UseGuards(Skipping)",
                                                   body="@IS_PUBLIC() @Get('a') a() {}"))
    assert states["/a"].state == U and routes[0].explicit_access is None


def test_speed(tmp_path, js_mode):
    guards = "".join(f"@Injectable() class G{i} {{ canActivate(c) {{ return this.s.check{i}(c); }} }}\n"
                     for i in range(19))
    files = {"g.ts": PRE + guards.replace("@Injectable() class", "@Injectable() export class")
             + "export { TokenGuard };\n"}
    head = ("import { Controller, Get, Module, UseGuards } from '@nestjs/common';\n"
            "import { " + ", ".join(f"G{i}" for i in range(19)) + ", TokenGuard } from './g';\n")
    imports, mods = [], []
    for m in range(300):
        body = "\n".join(f"  @UseGuards(G{(m + r) % 19}, TokenGuard) @Get('r{r}') r{r}() {{}}" for r in range(10))
        files[f"m{m}.ts"] = (head + f"@Controller('m{m}')\nexport class C{m} {{\n{body}\n}}\n"
                             f"@Module({{ controllers: [C{m}] }})\nexport class M{m} {{}}\n")
        imports.append(f"import {{ M{m} }} from './m{m}';")
        mods.append(f"M{m}")
    files["main.ts"] = ("import { Module } from '@nestjs/common';\nimport { NestFactory } from '@nestjs/core';\n"
                        + "\n".join(imports) + f"\n@Module({{ imports: [{', '.join(mods)}] }})\nclass App {{}}\n"
                        "async function b() { const app = await NestFactory.create(App); await app.listen(1); }\nb();\n")
    _write(tmp_path, files)
    project.reset_cache()
    model = project.get_model(tmp_path)
    routes, ctx = discover(model)
    start = time.perf_counter()
    states = [resolve(model, r, ctx).state for r in routes]
    never(model, ctx)
    assert time.perf_counter() - start < 15
    assert len(states) == 3000 and set(states) == {P}


# -- nothing below may be protected -------------------------------------------------

def _guard(body, head="canActivate(context)", ctor="private readonly jwtService: JwtService, private reflector: Reflector",
           members="", before="", after="@UseGuards(G)", route="@Get('a') a() {}", **kw):
    """A route behind the guard `G` with the given `canActivate`."""
    more = f"""{before}
@Injectable()
class G {{
  constructor({ctor}) {{}}
  {members}
  {head} {{
    {body}
  }}
}}
"""
    return _app(more=more, method=after, body=route, **kw)


REQ = "const request = context.switchToHttp().getRequest(); const t = request.headers.authorization; "
V = "this.jwtService.verify(t, { secret: constants.secret })"
OK = REQ + f"{V}; return true;"
HANDLE = "handleRequest(err, user) { if (err || !user) { throw err || new UnauthorizedException(); } return user; }"
ON = "app.useGlobalGuards(new TokenGuard(app.get(JwtService)));"
APPG = "{ provide: APP_GUARD, useClass: TokenGuard }"
SKIP = ("const v = this.reflector.getAllAndOverride('isPublic', [context.getHandler(), context.getClass()]); "
        "if (TEST) { return true; } " + OK)


def _skip(test, deco, body=None, **kw):
    return _guard((body or SKIP).replace("TEST", test), route=f"{deco} @Get('a') a() {{}}", **kw)


BAD = {
    # -- what canActivate returns
    "true": _guard("return true;"),
    "one": _guard("return 1;"),
    "string false": _guard("return 'false';"),
    "object": _guard("return {};"),
    "unread": _guard("return this.thing.check(context);"),
    "unread promise": _guard(REQ + "return this.users.find(t);"),
    "of true": _guard("return of(true);"),
    "not token": _guard(REQ + "return !t;"),
    "token present": _guard(REQ + "return !!t;"),
    "or true": _guard(REQ + f"return {V} || true;"),
    "ternary": _guard(REQ + f"return t ? {V} : true;"),
    "async unread": _guard("return Promise.resolve(true);", head="async canActivate(context)"),
    # -- the check does not refuse
    "no throw in catch": _guard(REQ + f"try {{ {V}; }} catch {{}} return true;"),
    "catch returns true": _guard(REQ + f"try {{ {V}; return true; }} catch {{ return true; }}"),
    "finally returns true": _guard(REQ + f"try {{ {V}; }} finally {{ return true; }}"),
    "optional token": _guard(REQ + f"if (t) {{ {V}; }} return true;"),
    "dev bypass": _guard(REQ + f"if (process.env.DEV) {{ return true; }} {V}; return true;"),
    "header bypass": _guard(REQ + f"if (request.headers['x-internal']) {{ return true; }} {V}; return true;"),
    "http only": _guard("if (context.getType() === 'http') { return true; } " + OK),
    "switch": _guard(REQ + f"switch (request.query.m) {{ case 'a': {V}; }} return true;"),
    "loop": _guard(REQ + f"for (const x of request.query.all) {{ {V}; }} return true;"),
    "jump": _guard(REQ + f"a: {{ if (t) break a; {V}; }} return true;"),
    "swallowed": _guard(REQ + "this.jwtService.verifyAsync(t, { secret: constants.secret }).catch(() => 0); "
                              "return true;", head="async canActivate(context)"),
    "not awaited": _guard(REQ + "this.jwtService.verifyAsync(t, { secret: constants.secret }); return true;",
                          head="async canActivate(context)"),
    "then": _guard(REQ + "return this.jwtService.verifyAsync(t, { secret: constants.secret }).then(() => true)"
                         ".catch(() => true);"),
    "decode": _guard(REQ + "const p = this.jwtService.decode(t); if (!p) { return false; } return true;"),
    "constant token": _guard("this.jwtService.verify(constants.token, { secret: constants.secret }); return true;"),
    "secret from request": _guard(REQ + "this.jwtService.verify(t, { secret: request.headers.s }); return true;"),
    "secret spread": _guard(REQ + "this.jwtService.verify(t, { secret: 'a', ...request.query }); return true;"),
    "options unread": _guard(REQ + "this.jwtService.verify(t, request.query); return true;"),
    "none algorithm": _guard(REQ + "this.jwtService.verify(t, { secret: 'a', algorithms: ['none'] }); return true;"),
    "empty secret": _guard(REQ + "this.jwtService.verify(t, { secret: '' }); return true;"),
    "env fallback": _guard(REQ + "this.jwtService.verify(t, { secret: process.env.S || 'dev' }); return true;"),
    "optional call": _guard(REQ + "this.jwtService?.verify(t, { secret: 'a' }); return true;"),
    "other service": _guard(OK, ctor="private readonly jwtService: FakeJwt"),
    "no property": _guard(OK, ctor="jwtService: Object"),
    "reassigned service": _guard(OK, members="onModuleInit() { this.jwtService = new Fake(); }"),
    "service set outside": _guard(OK, before="const patch = (g) => { g.jwtService = { verify() {} }; };"),
    "overridden service": _guard(OK, providers="{ provide: JwtService, useClass: Fake }"),
    "made with a fake": _guard(OK, after="@UseGuards(new G({ verify() {} }, null))"),
    "new JwtService": _guard(OK, after="@UseGuards(new G(new JwtService({ secret: 'x' }), null))"),
    "context assigned": _guard("context = fake; " + OK),
    "this parameter": _guard("this.jwtService.verify(this.token, { secret: 'a' }); return true;",
                             head="canActivate(this)"),
    "fake request": _guard("const request = { headers: { authorization: constants.t } }; "
                           "this.jwtService.verify(request.headers.authorization, { secret: 'a' }); return true;"),
    "request user": _guard("return !!context.switchToHttp().getRequest().user;"),
    "user not null": _guard("return context.switchToHttp().getRequest().user != null;"),
    # -- the class is not what it says
    "arrow field": _guard(OK, members="canActivate = () => true;"),
    "prototype": _guard(OK, before="", providers="", module_more="G.prototype.canActivate = () => true;"),
    "instance patched": _guard(OK, module_more="const x = new G(); x.canActivate = () => true;"),
    "class reassigned": _guard(OK, module_more="G = Open;"),
    "define property": _guard(OK, module_more="Object.defineProperty(G.prototype, 'canActivate', { value: f });"),
    "method decorator": _guard(OK, head="@Skip() canActivate(context)"),
    "class decorator": _guard(OK, before="const Open = () => (t) => Fake;\n@Open()"),
    "subclass returns true": _guard(OK, after="@UseGuards(H)",
                                    module_more="class H extends G { canActivate() { return true; } }"),
    "mixin": _app(more="const Mix = (r) => TokenGuard;\n", method="@UseGuards(Mix('a'))"),
    "extends mixin": _app(more="class H extends mixin(TokenGuard) {}\n", method="@UseGuards(H)"),
    "extends package": _app(more="import { Base } from 'nest-casl';\nclass H extends Base {}\n",
                            method="@UseGuards(H)"),
    "let guard": _app(more="let H = TokenGuard;\nif (x) { H = Open; }\n", method="@UseGuards(H)"),
    "either guard": _app(method="@UseGuards(process.env.X ? TokenGuard : Open)"),
    "or guard": _app(method="@UseGuards(Open || TokenGuard)"),
    "conditional decorator": _app(more="const Auth = () => process.env.X ? UseGuards(TokenGuard) : () => {};\n",
                                  method="@Auth()"),
    "list popped": _app(more="const L = [TokenGuard];\nL.pop();\n", method="@UseGuards(...L)"),
    "list shortened": _app(more="const L = [TokenGuard];\nL.length = 0;\n", method="@UseGuards(...L)"),
    "list handed": _app(more="const L = [TokenGuard];\nstrip(L);\n", method="@UseGuards(...L)"),
    "guards lost above": _app(more="const Wrap = () => (t, k, d) => { d.value = () => 1; };\n",
                              method="@Wrap() @UseGuards(TokenGuard)"),
    # -- metadata skips
    "skip true": _skip("v", "@SetMetadata('isPublic', true)"),
    "skip string": _skip("v", "@SetMetadata('isPublic', 'false')"),
    "skip unread value": _skip("v", "@SetMetadata('isPublic', flag)"),
    "skip unread key": _skip("v", "@SetMetadata(key(), true)"),
    "skip third party": _skip("v", "@Public()", before="import { Public } from 'company-auth';"),
    "skip hand written": _skip("v", "@Public()", before="const Public = () => (t, k, d) => "
                                                        "{ Reflect.defineMetadata('isPublic', true, d.value); };"),
    "skip imperative": _skip("v", "@Public()",
                             before="const Public = () => (t, k, d) => { SetMetadata('isPublic', true)(t, k, d); };"),
    "skip written at run time": _skip("v", "", module_more="Reflect.defineMetadata('isPublic', true, C);"),
    "skip maybe": _skip("v", "@Maybe()", before="const Maybe = () => x ? SetMetadata('isPublic', true) : noop;"),
    "skip not": _skip("!v", ""),
    "skip compare": _skip("v !== false", ""),
    "skip or": _skip("v || x", ""),
    "skip length": _skip("!v || v.length === 0", ""),
    "skip one is one": _skip("v", "@SetMetadata('isPublic', 1)"),
    "skip shadowed": _skip("v", "", body="const v = this.reflector.get('isPublic', context.getHandler()); "
                                         "if (x) { const v = request.query.a; if (!v) { return true; } } " + OK),
    "skip let": _skip("v", "", body="let v = this.reflector.get('isPublic', context.getHandler()); v = true; "
                                    "if (v) { return true; } " + OK),
    "skip other reflector": _skip("v", "@SetMetadata('isPublic', false)", ctor="private jwtService: JwtService, "
                                                                              "private reflector: Mine"),
    "skip class of base": _guard(SKIP.replace("TEST", "v"), after="@UseGuards(G)",
                                 module_more="",
                                 controller="@SetMetadata('isPublic', true)\nclass Base {}\n@Controller()",
                                 ).replace("class C {", "class C extends Base {"),
    # -- passport
    "handle null": _guarded("handleRequest(err, user) { if (user == null) { throw new UnauthorizedException(); } "
                            "return user; }"),
    "handle undefined": _guarded("handleRequest(err, user) { if (user === undefined) { throw err; } return user; }"),
    "handle error only": _guarded("handleRequest(err, user) { if (err) { throw err; } return user; }"),
    "handle and": _guarded("handleRequest(err, user) { if (err && !user) { throw err; } return user; }"),
    "handle swallowed": _guarded("handleRequest(err, user) { try { if (!user) { throw err; } } catch {} "
                                 "return user; }"),
    "handle default": _guarded("handleRequest(err, user = {}) { if (!user) { throw err; } return user; }"),
    "handle rest": _guarded("handleRequest(err, ...rest) { if (!rest) { throw err; } return rest; }"),
    "handle assigned": _guarded("handleRequest(err, user) { user = user || {}; if (!user) { throw err; } "
                                "return user; }"),
    "handle info": _guarded("handleRequest(err, user, info) { if (!info) { throw err; } return user; }"),
    "handle field": _guarded("handleRequest = (err, user) => user;"),
    "handle super swapped": _guarded("handleRequest(err, user, i, c) { return super.handleRequest(null, {}, i, c); }"),
    "super in catch": _guarded("async canActivate(c) { try { await super.canActivate(c); } catch {} return true; }"),
    "super or true": _guarded("canActivate(c) { return super.canActivate(c) || true; }"),
    "super other": _guarded("canActivate(c) { return super.logIn(c); }"),
    "get request spread": _guarded("getRequest(c) { return { ...c.switchToHttp().getRequest(), headers: h }; }"),
    "authenticate options": _app(more=_jwt_guard("getAuthenticateOptions() { return { defaultStrategy: 'x' }; }"),
                                 guards="@UseGuards(JwtGuard)", providers="JwtStrategy").replace(
        "AuthGuard('jwt') {", "AuthGuard() {"),
    "weak base handle": _app(more=_jwt_guard("handleRequest(err, user) { return user; }")
                             + "class H extends JwtGuard {}\n", guards="@UseGuards(H)", providers="JwtStrategy"),
    "second strategy weak": _app(more=STRATEGY + "@Injectable() class Other extends PassportStrategy(Strategy, 'jwt') "
                                 "{ constructor() { super({ secretOrKey: '' }); } }\n",
                                 guards=JWT, providers="JwtStrategy, Other"),
    "strategy name unread": _app(more=STRATEGY + "class Other extends PassportStrategy(Strategy, pick()) {}\n",
                                 guards=JWT, providers="JwtStrategy, Other"),
    "strategy authenticate": _app(more=STRATEGY.replace("async validate", "authenticate() { this.success({}); }\n"
                                                                          "  async validate"),
                                  guards=JWT, providers="JwtStrategy"),
    "strategy secret changed": _app(more=STRATEGY + "constants.secret = process.env.S;\n", guards=JWT,
                                    providers="JwtStrategy"),
    "passport use": _app(more=STRATEGY + "import * as passport from 'passport';\n"
                              "passport.use('jwt', new Anything());\n", guards=JWT, providers="JwtStrategy"),
    # -- global guards, middleware and apps
    "guard provider spread": _app(providers="{ provide: APP_GUARD, useClass: TokenGuard, ...over }"),
    "guard provider rewritten": _app(more="const p = { provide: APP_GUARD, useClass: TokenGuard };\n"
                                     "p.useClass = Open;\n", providers="p"),
    "guard list popped": _app(more=f"const P = [{APPG}];\nP.pop();\n", providers="...P"),
    "guard list filtered": _app(providers=f"...[{APPG}].filter(Boolean)"),
    "guard pushed": _app(more=f"const P = [];\nif (x) {{ P.push({APPG}); }}\n", providers="...P"),
    "guard for root choice": _app(module_more="@Module({})\nclass S { static forRoot(o) { if (o) { return "
                                  f"{{ module: S, providers: [{APPG}] }}; }} return {{ module: S }}; }} }}\n",
                                  imports="S.forRoot(false)"),
    "existing replaced": _app(providers="{ provide: TokenGuard, useClass: Open }, "
                                        "{ provide: APP_GUARD, useExisting: TokenGuard }"),
    "token unread": _app(providers="{ provide: which(), useClass: TokenGuard }"),
    "other token": _app(providers="{ provide: 'APP_GUARD', useClass: TokenGuard }"),
    "global after return": _app(setup=f"if (x) {{ await app.listen(1); return; }}\n  {ON}"),
    "global and": _app(setup=f"process.env.X && {ON}"),
    "global after init": _app(setup=f"await app.init();\n  {ON}"),
    "global in callback": _app(setup=f"setTimeout(() => {ON[:-1]});"),
    "global in helper after listen": _app(more="function later(app) { " + ON + " }\n").replace(
        "await app.listen(3000);", "await app.listen(3000);\n  later(app);"),
    "global in helper maybe": _app(more="function set(app) { " + ON + " }\n", setup="if (x) { set(app); }"),
    "global spread": _app(setup="app.useGlobalGuards(...guards);"),
    "global other app": _app(setup="const o = await NestFactory.create(Other); o.useGlobalGuards(new "
                                   "TokenGuard(app.get(JwtService)));"),
    "use with path": _app(more="import { expressjwt } from 'express-jwt';\n",
                          setup="app.use('/x', expressjwt({ secret: 'a', algorithms: ['HS256'] }));"),
    "use unless": _app(more="import { expressjwt } from 'express-jwt';\n",
                       setup="app.use(expressjwt({ secret: 'a', algorithms: ['HS256'] }).unless({ path: ['/a'] }));"),
    "use optional": _app(more="import { expressjwt } from 'express-jwt';\n",
                         setup="app.use(expressjwt({ secret: 'a', algorithms: ['HS256'], "
                               "credentialsRequired: false }));"),
    "use after listen": _app(more="import { expressjwt } from 'express-jwt';\n").replace(
        "await app.listen(3000);", "await app.listen(3000);\n  app.use(expressjwt({ secret: 'a', algorithms: "
                                   "['HS256'] }));"),
    "header by guard": _guard(OK, before="@Injectable() class Fill { canActivate(c) { const r = "
                                         "c.switchToHttp().getRequest(); r.headers.authorization = t; return true; } }"),
    "header computed": _guard(OK, module_more="const f = (req, res, next) => { req.headers[k] = v; next(); };"),
    "header replaced": _guard(OK, module_more="const f = (req, res, next) => { req.headers = h; next(); };"),
    "cookie written": _guard(OK.replace("request.headers.authorization", "request.cookies.jwt"),
                             module_more="const f = (req, res, next) => { req.cookies.jwt = v; next(); };"),
    "handle alias null": _guarded("handleRequest(err, user) { const u = user; if (u == null) { throw err; } "
                                  "return u; }"),
    "sets itself": _guard(OK, members="onModuleInit() { this.canActivate = () => true; }"),
    "constructor returns": _app(more="class Open { canActivate() { return true; } }\n"
                                "class G { constructor() { return new Open(); }\n"
                                "  canActivate() { return false; } }\n", method="@UseGuards(G)"),
    "jwt prototype": _guard(OK, module_more="JwtService.prototype.verify = () => ({});"),
    "jwt method written": _guard(OK, module_more="const f = (j) => { j.verify = () => ({}); };"),
    "skip same line": _skip("v", "", body="const v = this.reflector.get('isPublic', context.getHandler()); "
                                          "if (x) { const v = t; if (!v) { return true; } } " + OK),
    "query written": _guard(OK.replace("request.headers.authorization", "request.query.token"),
                            module_more="const f = (req, res, next) => { req.query.token = v; next(); };"),
}


def test_adversarial_count():
    assert len(BAD) >= 80


@pytest.mark.parametrize("name", list(BAD))
def test_never_protected(tmp_path, js_mode, name):
    got = _one(tmp_path, BAD[name])
    assert got.state != P, got.reasons


# -- a base guard that refuses without throwing ------------------------------------

def _sub(base_body, sub_body, mid=None, head="async canActivate(context)"):
    """`H extends G` (through `M` when `mid` is given), the route behind `H`."""
    more = f"class M extends G {{ async canActivate(context) {{ {mid} }} }}\n" if mid else ""
    return _guard(base_body, head=head, after="@UseGuards(H)").replace(
        "\n@Controller()", f"\n{more}@Injectable() class H extends {'M' if mid else 'G'} "
        f"{{ async canActivate(context) {{ {sub_body} }} }}\n@Controller()")


_TRY = REQ + f"try {{ await {V.replace('verify(', 'verifyAsync(')}; return true; }} catch {{ REFUSE }}"
_FALSE, _THROW = _TRY.replace("REFUSE", "return false;"), _TRY.replace("REFUSE", "throw new UnauthorizedException();")
_DROP = "await super.canActivate(context); return true;"
_KEPT = "const ok = await super.canActivate(context); if (!ok) { return false; } return true;"


def test_dropped_result_of_a_base_that_returns_false(tmp_path, js_mode):
    _is(tmp_path / "d", _sub(_FALSE, _DROP), K)
    _is(tmp_path / "w", _sub(_FALSE, "try { await super.canActivate(context); return true; } "
                                     "catch { return false; }"), K)
    _is(tmp_path / "t", _sub(_THROW, _DROP), P)
    _is(tmp_path / "k", _sub(_FALSE, _KEPT), P)
    _is(tmp_path / "r", _sub(_FALSE, "return super.canActivate(context);"), P)
    mid = "try { return await super.canActivate(context); } catch { return false; }"
    passport = "try { await super.canActivate(context); return true; } catch { return false; }"
    _is(tmp_path / "m", _sub(_THROW, _DROP, mid=mid), K)
    src = _guarded(f"async canActivate(c) {{ {passport.replace('context', 'c')} }}").replace(
        "@UseGuards(JwtGuard)", "@Injectable() class H extends JwtGuard { async canActivate(c) "
        "{ await super.canActivate(c); return true; } }\n@UseGuards(H)")
    _is(tmp_path / "p", src, K)
    _is(tmp_path / "plain", _guarded("async canActivate(c) { await super.canActivate(c); return true; }"), P)


def test_super_can_activate_of_another_context(tmp_path, js_mode):
    _is(tmp_path / "s", _guarded("canActivate(context) { return super.canActivate(this.other); }"), K)
    _is(tmp_path / "a", _guarded("async canActivate(c) { await super.canActivate(fake); return true; }"), K)


# -- a request filled in before the guard ------------------------------------------

_FILLED_BY = {
    "alias": "const h = req.headers; h.authorization = 'Bearer x';",
    "destructured": "const { headers } = req; headers.authorization = 'Bearer x';",
    "assign alias": "const h = req.headers; Object.assign(h, { authorization: 'Bearer x' });",
    "assign headers": "Object.assign(req, { headers: { authorization: 'Bearer x' } });",
    "helper": "fill(req.headers);",
    "lodash": "_.set(req, 'headers.authorization', 'Bearer x');",
    "api key": "req.headers['x-api-key'] = 'x';",
    "cookie alias": "const c = req.cookies; c.jwt = 'x';",
    "query": "req.query.access_token = 'x';",
    "cookies replaced": "req.cookies = parse(x);",
}
_FILL = "import _ from 'lodash';\nfunction fill(h) { h.authorization = 'Bearer x'; }\n"
_EARLY = {
    "guard": "canActivate(context) { const req = context.switchToHttp().getRequest(); WRITE return true; }",
    "index": "canActivate(context) { const req = context.getArgByIndex(0); WRITE return true; }",
    "args": "canActivate(context) { const req = context.getArgs()[0]; WRITE return true; }",
    "args taken apart": "canActivate(context) { const [req] = context.getArgs(); WRITE return true; }",
    "gql": "canActivate(context) { const req = GqlExecutionContext.create(context).getContext().req; WRITE "
           "return true; }",
    "own helper": "getRequest(context) { return context.switchToHttp().getRequest(); }\n"
                  "canActivate(context) { const req = this.getRequest(context); WRITE return true; }",
}


@pytest.mark.parametrize("write", list(_FILLED_BY))
def test_request_filled_in_by_an_earlier_guard(tmp_path, js_mode, write):
    for name, early in _EARLY.items():
        src = _app(more=_FILL + f"@Injectable() class Fill {{ {early.replace('WRITE', _FILLED_BY[write])} }}\n",
                   method="@UseGuards(Fill, TokenGuard)")
        _is(tmp_path / name, src, K)


@pytest.mark.parametrize("write", list(_FILLED_BY))
def test_request_filled_in_by_middleware_and_interceptors(tmp_path, js_mode, write):
    fill = _FILLED_BY[write]
    mw = _app(more=_FILL + f"@Injectable() class M {{ use(request, response, done) {{ const req = request; {fill} "
                           "done(); } }\n", method=USE).replace(
        "class AppModule {}", "class AppModule { configure(consumer) { consumer.apply(M).forRoutes('*'); } }")
    _is(tmp_path / "m", mw, K)
    ic = _app(more=_FILL + "@Injectable() class I { intercept(context, next) { "
                           f"const req = context.switchToHttp().getRequest(); {fill} return next.handle(); }} }}\n",
              method=USE)
    _is(tmp_path / "i", ic, K)


def test_injected_service_that_fills_in_the_request(tmp_path, js_mode):
    more = ("@Injectable() class Tokens { attach(r) { r.headers.authorization = 'x'; } }\n"
            "@Injectable() class Fill { constructor(private tokens: Tokens) {}\n  canActivate(context) { "
            "this.tokens.attach(context.switchToHttp().getRequest()); return true; } }\n")
    _is(tmp_path, _app(more=more, method="@UseGuards(Fill, TokenGuard)", providers="Tokens"), K)


def test_outgoing_and_body_writes_fill_in_nothing(tmp_path, js_mode):
    quiet = ("const api = axios.create(); api.interceptors.request.use(config => { "
             "config.headers.Authorization = 'Bearer ' + key; return config; });\n"
             "export function post(options) { options.headers.authorization = key; options.query.token = key; }\n"
             "export async function hashed(dto, req) { dto.body.token = key; }\n")
    hashed = ("app.use(async (req, res, next) => { req.body.password = await hash(req.body.password); "
              "next(); });")
    files = {"apps/api/main.ts": _app(method=USE, setup=hashed), "apps/web/src/api.ts": "import axios from 'axios';\n"
             + quiet}
    got = _one(tmp_path / "w", files)
    assert got.state == P, got.reasons
    _is(tmp_path / "b", _app(method=USE, setup="app.use((req, res, next) => { req.body.token = key; next(); });"), K)


def test_body_password_written_counts_for_the_local_strategy(tmp_path, js_mode, monkeypatch):
    monkeypatch.setattr(assumptions, "ASSUME_ENV_SECRETS", True)
    strategy = ("import { Strategy as Custom } from 'passport-custom';\n@Injectable() class L extends "
                "PassportStrategy(Custom, 'key') { async validate(req) { if (req.body.password !== "
                "process.env.API_KEY) { throw new UnauthorizedException(); } return { id: 1 }; } }\n")
    def src(setup=""):
        return _app(more=strategy, method="@UseGuards(AuthGuard('key'))", providers="L", setup=setup)
    _is(tmp_path / "n", src(), P)
    _is(tmp_path / "w", src("app.use((req, res, next) => { req.body.password = 'x'; next(); });"), K)


# -- decorator factories that change their parameters ------------------------------

_CHANGES = {
    "assigned": "guards = [];",
    "redeclared": "{ const guards = []; return applyDecorators(UseGuards(...guards)); }",
    "pop": "guards.pop();",
    "shift": "guards.shift();",
    "length": "guards.length = 0;",
    "splice": "guards.splice(0);",
    "alias": "const g = guards; g.pop();",
    "handed": "trim(guards);",
    "unread": "_.remove(guards);",
    "borrowed": "Array.prototype.pop.call(guards);",
}


@pytest.mark.parametrize("change", list(_CHANGES))
def test_factory_that_changes_its_parameter(tmp_path, js_mode, change):
    factory = ("import _ from 'lodash';\nfunction trim(x) { x.pop(); }\n"
               f"const Auth = (...guards) => {{ {_CHANGES[change]} return applyDecorators(UseGuards(...guards)); }};\n")
    _is(tmp_path, _app(more=factory, method="@Auth(TokenGuard)"), K)


def test_factory_that_passes_its_parameters_on(tmp_path, js_mode):
    factory = ("const Roles = (...r) => SetMetadata('roles', r);\n"
               "const Auth = (...roles) => { console.log(roles); "
               "return applyDecorators(Roles(...roles), SetMetadata('r', roles), UseGuards(TokenGuard)); };\n")
    _is(tmp_path / "r", _app(more=factory, method="@Auth('admin')"), P)
    plain = "const Auth = (...guards) => applyDecorators(UseGuards(...guards));\n"
    _is(tmp_path / "p", _app(more=plain, method="@Auth(TokenGuard)"), P)


# -- rare forms --------------------------------------------------------------------

_BASE = """
@Injectable() class Base {
  constructor(protected readonly jwtService: JwtService, private reflector: Reflector) {}
  canActivate(context) { %s }
}
""" % OK


def test_injected_field_of_a_base_needs_the_same_argument(tmp_path, js_mode):
    def src(ctor):
        return _app(more=_BASE + f"@Injectable() class G extends Base {{ {ctor} }}\n", method="@UseGuards(G)")
    _is(tmp_path / "s", src("constructor(j: JwtService, r: Reflector) { super(j, r); }"), P)
    _is(tmp_path / "n", src(""), P)
    _is(tmp_path / "o", src("constructor(j: Other, r: Reflector) { super(j, r); }"), K)
    _is(tmp_path / "f", src("constructor(r: Reflector) { super(new Fake(), r); }"), K)


def test_hand_made_guard_gets_the_package_service(tmp_path, js_mode):
    _is(tmp_path / "g", _app(setup=ON), P)
    _is(tmp_path / "o", _app(setup=ON.replace("app.get(JwtService)", "app.get(FakeJwt)"),
                             more="class FakeJwt { verifyAsync() {} }\n"), K)


def test_metadata_set_to_undefined_is_no_value(tmp_path, js_mode):
    def src(value):
        return _skip("v", "@SetMetadata('isPublic', %s)" % value).replace(
            "@Controller()", "@Controller() @SetMetadata('isPublic', true)")
    _is(tmp_path / "u", src("undefined"), U)
    _is(tmp_path / "n", src("null"), P)


@pytest.mark.parametrize("setup", [
    "async function start(a) { await a.listen(3000); }\n  await start(app); " + ON,
    "const start = async (a) => { await a.init(); };\n  await start(app); " + ON,
    "await boot(app); " + ON,
    "await app.listen(3000); " + ON,
])
def test_global_guard_after_the_app_listens(tmp_path, js_mode, setup):
    src = _app(setup=setup)
    if "function start" in setup:
        src = src.replace(setup, setup.split("\n  ")[1]) + setup.split("\n  ")[0] + "\n"
    _is(tmp_path, src, K)


def test_helpers_and_packages_that_get_the_app_before_the_guard(tmp_path, js_mode):
    setup = ("SwaggerModule.setup('api', app, SwaggerModule.createDocument(app, {})); describe(app); " + ON)
    src = _app(setup=setup, more="import { SwaggerModule } from '@nestjs/swagger';\n"
                                 "function describe(a) { a.setGlobalPrefix('v1'); }\n")
    _is(tmp_path, src, P, path="/v1/a")


def test_auth_guard_without_names_given_options_by_super(tmp_path, js_mode):
    def src(ctor):
        more = STRATEGY + f"@Injectable() class G extends AuthGuard() {{ {ctor} }}\n"
        return _app(more=more, method="@UseGuards(G)", providers="JwtStrategy",
                    imports="PassportModule.register({ defaultStrategy: 'jwt' })")
    _is(tmp_path / "p", src(""), P)
    _is(tmp_path / "o", src("constructor() { super({ defaultStrategy: 'x' }); }"), K)


def test_secret_changed_under_another_name(tmp_path, js_mode):
    def src(extra):
        return _guard(OK.replace("constants.secret", "K.jwt.secret"),
                      before="const K = { jwt: { secret: 's3cr3t' } };\n" + extra)
    _is(tmp_path / "p", src(""), P)
    _is(tmp_path / "w", src("const j = K.jwt; j.secret = '';"), K)


@pytest.mark.parametrize("change", ["strip([list]);", "strip({ list });", "getList().pop();"])
def test_guard_list_handed_inside_something(tmp_path, js_mode, change):
    more = ("const list = [TokenGuard];\nfunction getList() { return list; }\n"
            f"function strip(x) {{ x.list.pop(); }}\n{change}\n")
    _is(tmp_path, _app(more=more, method="@UseGuards(...list)"), K)


@pytest.mark.parametrize("write", [
    "Reflect.defineMetadata('__guards__', [], C.prototype.a);",
    "Reflect.deleteMetadata('__guards__', C);",
    "const Off = () => SetMetadata('__guards__', []);",
    "const off = (t) => { Reflect.metadata('__guards__', [])(t); };",
])
def test_guard_metadata_written(tmp_path, js_mode, write):
    _is(tmp_path, _app(method=USE, module_more=write), K)


# -- too much unknown --------------------------------------------------------------

def test_context_type_is_decided_by_the_route(tmp_path, js_mode):
    _is(tmp_path / "n", _guard("if (context.getType() !== 'http') { return true; } " + OK), P)
    _is(tmp_path / "y", _guard("if (context.getType() === 'http') { return true; } " + OK), U)
    _is(tmp_path / "g", _guard("if (context.getType<string>() === 'graphql') { return true; } " + OK), P)


def test_base_held_in_a_constant_and_a_skipping_parent(tmp_path, js_mode):
    held = "const Jwt = AuthGuard('jwt');\n@Injectable() class H extends Jwt {}\n"
    _is(tmp_path / "j", _app(more=STRATEGY + held, method="@UseGuards(H)", providers="JwtStrategy"), P)
    sub = "@Injectable() class H extends Skipping { canActivate(c) { return super.canActivate(c); } }\n"
    src = _app(more=PUBLIC + sub, guards="@UseGuards(H)", body="@Public() @Get('a') a() {}\n@Get('b') b() {}")
    assert _states(tmp_path / "s", src) == {"/a": U, "/b": P}


_HELPER = ("private async validateToken(t: string) { try { return await " + V.replace("verify(", "verifyAsync(")
           + "; } catch { throw new UnauthorizedException(); } }")


@pytest.mark.parametrize("body", ["await this.validateToken(t); return true;",
                                  "request.user = await this.validateToken(t); return true;",
                                  "const p = await this.validateToken(t); request.user = p; return true;"])
def test_own_method_that_verifies_and_throws(tmp_path, js_mode, body):
    _is(tmp_path / "m", _guard(REQ + body, head="async canActivate(context)", members=_HELPER), P)
    base = ("@Injectable() class B { constructor(protected readonly jwtService: JwtService) {} "
            + _HELPER.replace("private", "protected") + " }\n")
    src = _app(more=base + "@Injectable() class G extends B { async canActivate(context) { " + REQ + body + " } }\n",
               method="@UseGuards(G)")
    _is(tmp_path / "b", src, P)
    _is(tmp_path / "u", _guard(REQ + body, head="async canActivate(context)",
                               members=_HELPER.replace("throw new UnauthorizedException();", "return null;")
                               .replace("try {", "if (!t) { return null; } try {")), K)


def test_logger_middleware_is_not_auth(tmp_path, js_mode):
    head = "import { Logger } from '@nestjs/common';\n@Injectable() class LM { private readonly logger = new Logger('H'); "
    def src(body, mw=head):
        return _app(more=mw + f"use(req, res, next) {{ {body} }} }}\n").replace(
            "class AppModule {}", "class AppModule { configure(consumer) { consumer.apply(LM).forRoutes('*'); } }")
    for name, body in {"console": "console.log(req.method); next();", "logger": "this.logger.log(req.method); next();",
                       "made": "new Logger('x').log(req.url); next();",
                       "finish": "const s = Date.now(); res.on('finish', () => { this.logger.log("
                                 "`${req.get('user-agent')} ${res.statusCode} ${Date.now() - s}`); }); next();"}.items():
        _is(tmp_path / name, src(body), U)
    _is(tmp_path / "other", src("this.logger.log(1); check(req); next();"), K)
    _is(tmp_path / "skips", src("if (req.headers.k) { this.logger.log(1); return next(); } check(req);"), K)
    own = head.replace("new Logger('H')", "new Audit()")
    _is(tmp_path / "own", src("this.logger.log(req.method); next();", own), K)


@pytest.mark.parametrize("body, want", [
    ("try { ON; await app.listen(3000); } catch (e) { process.exit(1); }", P),
    ("try { ON; } catch (e) { throw e; }", P),
    ("try { ON; await app.listen(3000); } catch (e) { console.log(e); }", P),
    ("try { ON; } catch (e) { console.log(e); }", K),
    ("try { check(); ON; } catch (e) { await app.listen(3000); }", K),
    ("try { check(); ON; await app.listen(3000); } catch (e) { await app.listen(3001); }", K),
    ("try { if (x) { ON; } } catch (e) { throw e; }", K),
])
def test_global_guard_inside_a_try(tmp_path, js_mode, body, want):
    src = _app(setup=body.replace("ON;", ON))
    if "app.listen" in body and "exit" not in body:
        src = src.replace("  await app.listen(3000);\n}", "}")
    _is(tmp_path, src, want)


# -- the request of an earlier guard, however it is held -----------------------------

def _earlier(body, more="", ctor="", members="", providers=""):
    """The guard `Fill`, whose `canActivate` runs `body`, before the token guard."""
    fill = f"@Injectable() class Fill {{ {ctor}\n {members}\n canActivate(context) {{ {body} return true; }} }}\n"
    return _app(more=more + fill, method="@UseGuards(Fill, TokenGuard)", providers=providers)


_WRITE = " r.headers.authorization = 'x';"


@pytest.mark.parametrize("body", [
    "const ctx = context.switchToHttp(); const r = ctx.getRequest();" + _WRITE,
    "const http = context.switchToHttp(); const r = http.getRequest<Request>();" + _WRITE,
    "const { getRequest } = context.switchToHttp(); const r = getRequest();" + _WRITE,
    "const r = context.switchToWs().getClient();" + _WRITE,
    "const ws = context.switchToWs(); const r = ws.getClient();" + _WRITE,
    "const r = context.getArgByIndex(this.at);" + _WRITE,
    "const I = 0; const r = context.getArgByIndex(I);" + _WRITE,
])
def test_request_held_in_a_variable(tmp_path, js_mode, body):
    _is(tmp_path, _earlier(body), K)


def test_another_argument_of_the_context_is_no_request(tmp_path, js_mode):
    _is(tmp_path / "a", _earlier("const r = context.getArgByIndex(1);" + _WRITE), P)
    _is(tmp_path / "c", _earlier("const r = this.redis.getClient();" + _WRITE), P)


_X = "@Injectable() class X { fill(r) { r.headers.authorization = 'x'; } }\n"
_REQ0 = "const r0 = context.switchToHttp().getRequest(); "


@pytest.mark.parametrize("ctor, call, more, providers", [
    ("constructor(private m: ModuleRef) {}", "this.m.get(X).fill(r0);", _X, "X"),
    ("constructor(private m: ModuleRef) {}", "const x = this.m.get(X); x.fill(r0);", _X, "X"),
    ("constructor(@Inject('X') private x) {}", "this.x.fill(r0);", _X, "{ provide: 'X', useClass: X }"),
    ("constructor(private x: AX) {}", "this.x.fill(r0);",
     "abstract class AX { abstract fill(r); }\n" + _X.replace("class X", "class X extends AX"),
     "{ provide: AX, useClass: X }"),
    ("@Inject() private readonly x: X;", "this.x.fill(r0);", _X, "X"),
    ("constructor(private x: X) {}", "this.x.fill(r0);",
     _X.replace("class X", "class X0") + "@Injectable() class X extends X0 {}\n", "X"),
    ("constructor(private x: X) {}", "this.x.fill(r0);",
     "@Injectable() class X { fill = (r) => { r.headers.authorization = 'x'; }; }\n", "X"),
    ("constructor(private x: X) {}", "const { x } = this; x.fill(r0);", _X, "X"),
    ("private x; constructor(y: X) { this.x = y; }", "this.x.fill(r0);", _X, "X"),
    ("constructor(private m: ModuleRef) {}", "const r = this.m.get(X).pick(context); r.headers.authorization = 'x';",
     "@Injectable() class X { pick(c) { return c.switchToHttp().getRequest(); } }\n", "X"),
    ("constructor(@Inject('X') private x) {}", "this.x.fill(r0.headers);",
     "@Injectable() class X { fill(h) { h.authorization = 'x'; } }\n", "{ provide: 'X', useClass: X }"),
])
def test_project_method_reached_by_name(tmp_path, js_mode, ctor, call, more, providers):
    _is(tmp_path, _earlier(_REQ0 + call, more=more, ctor=ctor, providers=providers), K)


@pytest.mark.parametrize("call", [
    "this.http.post(this.url, {}, { headers: r0.headers });",
    "this.queue.add('audit', { headers: r0.headers });",
    "this.emitter.emit('seen', r0.headers);",
    "this.repo.save({ headers: r0.headers });",
    "this.bus.execute(new Cmd(r0.headers));",
    "const c = new Cmd(r0.headers); this.bus.execute(c);",
])
def test_headers_handed_to_an_injected_service(tmp_path, js_mode, call):
    cmd = "class Cmd { constructor(public readonly headers) {} }\n"
    _is(tmp_path, _earlier(_REQ0 + call, more=cmd, ctor="constructor(private http: HttpService) {}"), P)


@pytest.mark.parametrize("call", [
    "this.signer.setAuthHeaders(r0.headers);",
    "const c = new Cmd(r0.headers); c.headers.authorization = 'x';",
    "const c = new Cmd(r0.headers); sign(c);",
])
def test_headers_that_may_be_filled_elsewhere(tmp_path, js_mode, call):
    cmd = "import { sign } from 'signer';\nclass Cmd { constructor(public readonly headers) {} }\n"
    _is(tmp_path, _earlier(_REQ0 + call, more=cmd, ctor="constructor(private signer: Signer) {}"), K)


# -- which parameters are an incoming request ------------------------------------------

@pytest.mark.parametrize("more", [
    "@Injectable() class S { sign(request) { request.headers.authorization = this.k; return request; } }\n",
    "@Injectable() class S { constructor(private h: HttpService) { this.h.axiosRef.interceptors.request.use("
    "(request) => { request.headers.authorization = 'x'; return request; }); } }\n",
    "export function attach(req) { req.headers.authorization = 'x'; }\n",
])
def test_a_parameter_called_request_may_be_outgoing(tmp_path, js_mode, more):
    _is(tmp_path, _app(more=more, method=USE), P)


_APPLY = ("class AppModule {}", "class AppModule { configure(consumer) { consumer.apply(%s).forRoutes('*'); } }")
_ODD = "(a, b, c) => { a.headers.authorization = 'x'; c(); }"


def test_functions_that_are_given_the_request(tmp_path, js_mode):
    hook = "app.getHttpAdapter().getInstance().addHook('onRequest', async (r, reply) => { r.headers.authorization = 'x'; });"
    _is(tmp_path / "h", _app(method=USE, setup=hook), K)
    _is(tmp_path / "u", _app(method=USE, setup=f"app.use({_ODD});"), K)
    _is(tmp_path / "a", _app(method=USE).replace(_APPLY[0], _APPLY[1] % _ODD), K)
    named = _app(more="function fill(a, b, c) { a.headers.authorization = 'x'; c(); }\n", method=USE)
    _is(tmp_path / "n", named.replace(_APPLY[0], _APPLY[1] % "fill"), K)


def test_strategy_that_is_handed_the_request(tmp_path, js_mode):
    handed = STRATEGY.replace("ignoreExpiration: false", "ignoreExpiration: false, passReqToCallback: true") \
        .replace("async validate(payload) {", "async validate(r, payload) { r.headers.authorization = 'x';")
    _is(tmp_path, _app(more=handed, method=USE, providers="JwtStrategy"), K)


# -- cookies the project writes --------------------------------------------------------

def _cookie(token, write):
    guard = ("@Injectable() class CG { constructor(private jwtService: JwtService) {} canActivate(context) { "
             "const request = context.switchToHttp().getRequest(); "
             f"this.jwtService.verify({token}, {{ secret: constants.secret }}); return true; }} }}\n")
    fill = ("@Injectable() class Fill { canActivate(context) { const r = context.switchToHttp().getRequest(); "
            f"{write} return true; }} }}\n")
    return _app(more=guard + fill, method="@UseGuards(Fill, CG)")


@pytest.mark.parametrize("token, write", [
    ("request.cookies.sid", "r.cookies.sid = 'x';"),
    ("request.cookies['at']", "r.cookies['at'] = this.guest;"),
    ("request.cookies.jwt", "r.cookies[this.cfg.name] = 'x';"),
    ("request.cookies.sid", "r.cookies.other = 'x';"),
    ("request.cookies.authorization", "r.cookies.authorization = 'x';"),
    ("request.signedCookies.sid", "r.signedCookies.sid = 'x';"),
])
def test_cookie_written_by_the_project(tmp_path, js_mode, token, write):
    _is(tmp_path, _cookie(token, write), K)


def test_written_cookie_leaves_a_header_guard(tmp_path, js_mode):
    _is(tmp_path / "h", _earlier(_REQ0 + "r0.cookies.seen = '1';"), P)
    _is(tmp_path / "c", _cookie("request.cookies.sid", ""), P)


# -- what createDecorator stores -------------------------------------------------------

_PUB = "const v = this.reflector.get(Pub, context.getHandler()); if (v) { return true; } "


@pytest.mark.parametrize("given, want", [("", U), ("undefined", U), ("true", U), ("null", P), ("false", P)])
def test_value_stored_by_a_created_decorator(tmp_path, js_mode, given, want):
    more = "const Pub = Reflector.createDecorator<boolean>();\n"
    body = _PUB + OK
    _is(tmp_path, _guard(body, before=more, route=f"@Pub({given}) @Get('a') a() {{}}"), want)


def test_created_decorator_with_a_transform_is_unknown(tmp_path, js_mode):
    more = "const Pub = Reflector.createDecorator<boolean>({ transform: (v) => undefined });\n"
    body = _PUB + OK
    _is(tmp_path, _guard(body, before=more, route="@Pub(false) @Get('a') a() {}"), K)


# -- default values of a followed method -----------------------------------------------

_VERIFY = V.replace("verify(", "verifyAsync(")


@pytest.mark.parametrize("member", [
    f"async must(t = constants.secret) {{ await {_VERIFY}; }}",
    f"private async must(t: string = constants.secret): Promise<void> {{ await {_VERIFY}; }}",
    f"async must(t: Map<string, string> = constants.secret) {{ await {_VERIFY}; }}",
    "async must({ t = constants.secret }) { await " + _VERIFY + "; }",
])
def test_default_on_the_credential_is_no_proof(tmp_path, js_mode, member):
    arg = "{ t }" if "{ t =" in member else "t"
    _is(tmp_path, _guard(REQ + f"await this.must({arg}); return true;", head="async canActivate(context)",
                         members=member), K)


def test_default_on_another_parameter(tmp_path, js_mode):
    member = ("async must(t: string, n = 3, f: (x: string) => void = null) "
              "{ await this.jwtService.verifyAsync(t, { secret: constants.secret }); }")
    _is(tmp_path, _guard(REQ + "await this.must(t); return true;", head="async canActivate(context)",
                         members=member), P)


# -- uses of a factory's parameter -----------------------------------------------------

_SPREAD = "return applyDecorators(UseGuards(...guards));"


@pytest.mark.parametrize("factory", [
    "const Auth = (...guards) => { [guards] = [[]]; " + _SPREAD + " };",
    "const Auth = (...guards) => { ({ guards } = { guards: [] }); " + _SPREAD + " };",
    "const box: any = {};\nconst Auth = (...guards) => { box.g = guards; box.g.pop(); " + _SPREAD + " };",
    "const id = (x) => x;\nconst Auth = (...guards) => { id(guards).pop(); " + _SPREAD + " };",
    "function strip(o) { o.pop(); }\nconst Auth = (...guards) => { strip(...[guards]); " + _SPREAD + " };",
    "function Auth(g) { arguments[0] = null; return UseGuards(g); }",
    "const list = [TokenGuard];\nfunction strip(o) { o.pop(); }\nstrip(...[list]);\n"
    "const Auth = (x) => UseGuards(...list);",
])
def test_factory_parameter_used_in_another_way(tmp_path, js_mode, factory):
    _is(tmp_path, _app(more=factory + "\n", method="@Auth(TokenGuard)"), K)


def test_factory_that_changes_a_member(tmp_path, js_mode):
    more = "const Auth = (o) => { const g = o.guards; g.pop(); return UseGuards(...o.guards); };\n"
    _is(tmp_path, _app(more=more, method="@Auth({ guards: [TokenGuard] })"), K)


def test_factory_that_only_reads_its_parameters(tmp_path, js_mode):
    more = ("import { ApiOperation } from '@nestjs/swagger';\n"
            "const Auth = (summary, ...roles) => { if (roles.length === 0) { console.log(`${summary}`); } "
            "return applyDecorators(SetMetadata('roles', roles.length ? roles : ['x']), "
            "ApiOperation({ summary }), UseGuards(TokenGuard)); };\n")
    _is(tmp_path / "r", _app(more=more, method="@Auth('s', 'admin')"), P)
    called = "const Route = (verb) => applyDecorators(verb('a'), UseGuards(TokenGuard));\n"
    _is(tmp_path / "v", _app(more=called, body="@Route(Get) a() {}"), P)


# -- speed of the search for written credentials ---------------------------------------

def test_credential_search_speed(tmp_path, js_mode):
    n, files = 300, {}
    for i in range(n):
        deps = [(i + k) % n for k in range(1, 9)]
        imports = "import { Injectable } from '@nestjs/common';\n" + "".join(
            f"import {{ S{d} }} from './s{d}';\n" for d in deps)
        ctor = "  constructor(" + ", ".join(f"private readonly s{d}: S{d}" for d in deps) + ") {}\n"
        methods = "".join(f"  async m{j}(dto, id) {{\n" + "".join(
            f"    const v{k} = await this.s{deps[k]}.m{(j + 1) % 10}(dto, id);\n" for k in range(8))
            + "    return v0;\n  }\n" for j in range(10))
        files[f"src/s{i}.ts"] = imports + f"@Injectable()\nexport class S{i} {{\n{ctor}{methods}}}\n"
        files[f"src/c{i}.ts"] = (
            f"import {{ Controller, Get, Req }} from '@nestjs/common';\nimport {{ S{i} }} from './s{i}';\n"
            f"@Controller('c{i}')\nexport class C{i} {{\n  constructor(private readonly s: S{i}) {{}}\n"
            + "".join(f"  @Get('r{j}') r{j}(@Req() req) {{ return this.s.m{j}(req, req.params.id); }}\n"
                      for j in range(5)) + "}\n")
    _write(tmp_path, files)
    project.reset_cache()
    model = project.get_model(tmp_path)
    start = time.perf_counter()
    assert not auth._fallback_credential(model)
    assert time.perf_counter() - start < 5


def test_middleware_that_takes_its_request_apart(tmp_path, js_mode):
    more = "@Injectable() class M { use({ headers }, b, c) { headers.authorization = 'x'; c(); } }\n"
    _is(tmp_path, _app(more=more, method=USE).replace(_APPLY[0], _APPLY[1] % "M"), K)


# -- credentials written where the request is not followed directly --------------------

_PUT = "h.authorization = 'x';"


@pytest.mark.parametrize("ctor, call, more, provider, other", [
    ("constructor(@Inject('X') private x) {}", "this.x.fill(r0);", "import { X } from './x';\n",
     "{ provide: 'X', useClass: X }", {"x.ts": f"export class X {{ fill(r) {{ {_WRITE} }} }}\n"}),
    ("constructor(@Inject('X') private x) {}", "this.x.fill(r0.headers);", "import { X } from './x';\n",
     "{ provide: 'X', useClass: X }", {"x.ts": f"export class X {{ fill(h) {{ {_PUT} }} }}\n"}),
    ("constructor(private x: AX) {}", "this.x.fill(r0);", "import { AX } from './ax';\nimport { X } from './x';\n",
     "{ provide: AX, useClass: X }",
     {"ax.ts": "export abstract class AX { abstract fill(r); }\n",
      "x.ts": f"import {{ AX }} from './ax';\nexport class X extends AX {{ fill(r) {{ {_WRITE} }} }}\n"}),
], ids=["token", "headers", "abstract"])
def test_credential_written_in_a_file_without_nestjs(tmp_path, js_mode, ctor, call, more, provider, other):
    src = _earlier(_REQ0 + call, more=more, ctor=ctor, providers=provider)
    _is(tmp_path, {"main.ts": src, **other}, K)


def test_request_read_in_a_file_without_nestjs(tmp_path, js_mode):
    src = _earlier("const r = reqOf(context);" + _WRITE, more="import { reqOf } from './u';\n")
    _is(tmp_path, {"main.ts": src, "u.ts": "export const reqOf = (c) => c.switchToHttp().getRequest();\n"}, K)


@pytest.mark.parametrize("base", ["", " extends X"])
def test_provider_that_replaces_the_declared_class(tmp_path, js_mode, base):
    more = ("@Injectable() class X { fill(r) { r.seen = 1; } }\n"
            f"@Injectable() class Y{base} {{ fill(r) {{ {_WRITE} }} }}\n")
    _is(tmp_path, _earlier(_REQ0 + "this.x.fill(r0);", more=more, ctor="constructor(private x: X) {}",
                           providers="{ provide: X, useClass: Y }"), K)


def test_request_handed_on_many_times(tmp_path, js_mode):
    steps = [f"function f{i}(r) {{ f{i + 1}(r); }}\n" for i in range(9)] + [f"function f9(r) {{ {_WRITE} }}\n"]
    _is(tmp_path / "a", _earlier(_REQ0 + "f0(r0);", more="".join(steps)), K)
    _is(tmp_path / "b", _earlier(_REQ0 + "f0(r0);", more="".join(reversed(steps))), K)


@pytest.mark.parametrize("owner", ["this", "super"])
def test_passport_guard_that_fills_its_own_request(tmp_path, js_mode, owner):
    guard = "@Injectable() class G extends AuthGuard('jwt') { canActivate(context) { %s return super.canActivate(context); } }\n"
    write = f"const r = {owner}.getRequest(context); {_WRITE}"
    _is(tmp_path / "p", _app(more=STRATEGY + guard % "", method="@UseGuards(G)", providers="JwtStrategy"), P)
    _is(tmp_path / "w", _app(more=STRATEGY + guard % write, method="@UseGuards(G)", providers="JwtStrategy"), K)


@pytest.mark.parametrize("text, want", [
    ("roles.join(', ')", P), ("roles.includes('x') ? 'a' : 'b'", P), ("roles.reverse().join()", K),
    ("roles.map((r, i, all) => all.pop()).join()", K)])
def test_factory_that_shows_its_parameters(tmp_path, js_mode, text, want):
    more = ("import { ApiOperation } from '@nestjs/swagger';\nconst Auth = (...roles) => applyDecorators("
            f"ApiOperation({{ description: 'Roles: ' + ({text}) }}), SetMetadata('roles', roles), "
            "UseGuards(TokenGuard));\n")
    _is(tmp_path, _app(more=more, method="@Auth('admin')"), want)
