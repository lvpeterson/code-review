"""A secret read from the ConfigService of @nestjs/config is an environment variable; every test runs
on both frontends."""
import pytest

import test_js_auth_nestjs as nest
from checks.jsengine import assumptions

P, U, K = "protected", "unprotected", "unknown"
_IMPORT = "import { ConfigService, ConfigModule } from '@nestjs/config';\n"


def _both(tmp_path, monkeypatch, src, off, on):
    for value, want in ((False, off), (True, on)):
        monkeypatch.setattr(assumptions, "ASSUME_ENV_SECRETS", value)
        got = nest._one(tmp_path / str(value), src)
        assert got.state == want, (value, got.reasons)
        if value is False and on == P:
            assert assumptions.ENV_REASON in " ".join(got.reasons), got.reasons


def _guard(secret, imported=_IMPORT, ctor="private readonly config: ConfigService", more="", **parts):
    src = nest._app(body=f"{nest.USE} @Get('a') a() {{}}", more=more, **parts)
    src = src.replace("private readonly jwtService: JwtService", f"private readonly jwtService: JwtService, {ctor}")
    return imported + src.replace("{ secret: constants.secret }", "{ secret: %s }" % secret)


_READS = ["this.config.get('JWT_SECRET')", "this.config.get<string>('JWT_SECRET')",
          "this.config.getOrThrow('JWT_SECRET')", "this.config.getOrThrow<string>('JWT_SECRET')",
          "this.config.get('JWT_SECRET', 'dev-secret')", "this.config.get('JWT_SECRET', constants.secret)"]


@pytest.mark.parametrize("secret", _READS)
def test_secret_in_the_guard(tmp_path, monkeypatch, js_mode, secret):
    _both(tmp_path, monkeypatch, _guard(secret), K, P)


@pytest.mark.parametrize("secret", [
    "this.config.get('jwt.secret')", "this.config.get(constants.name)", "this.config.get()",
    "this.config.get('JWT_SECRET', () => 'x')", "this.config.read('JWT_SECRET')",
])
def test_reads_that_are_not_taken(tmp_path, monkeypatch, js_mode, secret):
    _both(tmp_path, monkeypatch, _guard(secret), K, K)


def test_a_class_of_the_project_with_the_name(tmp_path, monkeypatch, js_mode):
    own = "@Injectable()\nclass ConfigService { get(name) { return ''; } getOrThrow(name) { return ''; } }\n"
    src = _guard("this.config.get('JWT_SECRET')", imported="", more="").replace("@Injectable()\nclass TokenGuard",
                                                                              own + "@Injectable()\nclass TokenGuard")
    _both(tmp_path, monkeypatch, src, K, K)


@pytest.mark.parametrize("more,providers", [
    ("class Fake { get() { return ''; } }\n", "{ provide: ConfigService, useClass: Fake }"),
    ("ConfigService.prototype.get = () => '';\n", ""),
])
def test_a_replaced_service(tmp_path, monkeypatch, js_mode, more, providers):
    _both(tmp_path, monkeypatch, _guard("this.config.get('JWT_SECRET')", more=more, providers=providers), K, K)


def _module(factory, inject="[ConfigService]"):
    src = nest._app(body=f"{nest.USE} @Get('a') a() {{}}",
                    imports=f"JwtModule.registerAsync({{ inject: {inject}, useFactory: {factory} }})")
    return _IMPORT + src.replace(", { secret: constants.secret }", "")


@pytest.mark.parametrize("factory", [
    "(c: ConfigService) => ({ secret: c.get('JWT_SECRET') })",
    "async (c) => ({ secret: c.get<string>('JWT_SECRET'), signOptions: { expiresIn: '1h' } })",
    "(c) => { return { secret: c.getOrThrow('JWT_SECRET') }; }",
])
def test_secret_of_the_module_factory(tmp_path, monkeypatch, js_mode, factory):
    _both(tmp_path, monkeypatch, _module(factory), K, P)


@pytest.mark.parametrize("factory,inject", [
    ("(c) => ({ secret: c.get('JWT_SECRET') })", "[Other]"),
    ("(o, c) => ({ secret: c.get('JWT_SECRET') })", "[ConfigService]"),
])
def test_a_factory_that_is_given_something_else(tmp_path, monkeypatch, js_mode, factory, inject):
    _both(tmp_path, monkeypatch, _module(factory, inject), K, K)


def _strategy(secret):
    strategy = ("@Injectable() class JwtStrategy extends PassportStrategy(Strategy) {\n"
                "  constructor(config: ConfigService) {\n"
                "    super({ jwtFromRequest: ExtractJwt.fromAuthHeaderAsBearerToken(), secretOrKey: %s });\n"
                "  }\n  validate(payload) { return payload; }\n}\n" % secret)
    return _IMPORT + nest._app(body="@UseGuards(AuthGuard('jwt')) @Get('a') a() {}", more=strategy,
                               providers="JwtStrategy")


@pytest.mark.parametrize("secret", ["config.get('JWT_SECRET')", "config.get<string>('JWT_SECRET')",
                                    "config.getOrThrow('JWT_SECRET')"])
def test_secret_of_the_strategy(tmp_path, monkeypatch, js_mode, secret):
    _both(tmp_path, monkeypatch, _strategy(secret), K, P)


def test_key_compared_in_the_guard(tmp_path, monkeypatch, js_mode):
    guard = ("@Injectable() class Key {\n  constructor(private config: ConfigService) {}\n"
             "  canActivate(context) { const r = context.switchToHttp().getRequest();\n"
             "    return r.headers['x-api-key'] === this.config.get('API_KEY'); }\n}\n")
    src = _IMPORT + nest._app(body="@UseGuards(Key) @Get('a') a() {}", more=guard)
    _both(tmp_path, monkeypatch, src, K, P)


@pytest.mark.parametrize("imported,ctor", [
    ("import { ConfigService } from './config.service';\n", "private readonly config: ConfigService"),
    (_IMPORT, "@Inject('CFG') private readonly config: ConfigService"),
])
def test_another_service_under_the_name(tmp_path, monkeypatch, js_mode, imported, ctor):
    src = _guard("this.config.get('JWT_SECRET')", imported=imported, ctor=ctor)
    own = "export class ConfigService { get(name) { return ''; } }\n"
    _both(tmp_path, monkeypatch, {"main.ts": src, "config.service.ts": own}, K, K)
