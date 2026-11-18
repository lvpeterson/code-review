"""Three-state auth resolution and JS-AUTHZ-001/002; every test runs on both frontends (js_mode)."""
from pathlib import Path

from checks.jsengine import auth, project, routes_express, routes_hono, rules_auth
from core.allowlist import apply_allowlist
from core.models import ScanResult

_EXP = "const express = require('express');\nconst app = express();\n"
_AUTHFN = ("function requireAuth(req, res, next) {\n"
           "  if (!req.headers.authorization) { return res.status(401).json({ error: 'no' }) }\n"
           "  next()\n}\n")
_H = "const h = (req, res) => res.json({});\n"
_HONO = "import { Hono } from 'hono'\nimport { jwt } from 'hono/jwt'\nconst app = new Hono()\n"


def _w(root: Path, files: dict) -> None:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")


def _run(tmp_path, files, hono=False):
    _w(tmp_path, files)
    model = project.get_model(tmp_path)
    routes, events = (routes_hono if hono else routes_express).discover(model)
    findings = rules_auth.check(model, routes, events)
    return {r.path: r.meta["auth"] for r in routes}, findings, routes


def _states(tmp_path, files, hono=False):
    return {p: a["state"] for p, a in _run(tmp_path, files, hono)[0].items()}


def test_route_level_passport_is_protected(tmp_path, js_mode):
    auths, _, routes = _run(tmp_path, {"app.js": _EXP + "const passport = require('passport');\n" + _H +
                                       "app.get('/me', passport.authenticate('jwt'), h);\n"})
    assert auths["/me"]["state"] == "protected"
    assert "passport.authenticate" in auths["/me"]["source"]
    assert routes[0].auth_decorators == ["passport.authenticate(...)"]


def test_global_use_before_routes_protects(tmp_path, js_mode):
    assert _states(tmp_path, {"app.js": _EXP + _AUTHFN + _H +
                              "app.use(requireAuth);\napp.get('/a', h);\n"}) == {"/a": "protected"}


def test_use_after_route_does_not_protect(tmp_path, js_mode):
    auths, _, _ = _run(tmp_path, {"app.js": _EXP + _AUTHFN + _H +
                                  "app.get('/a', h);\napp.use(requireAuth);\n"})
    assert auths["/a"]["state"] == "unprotected"
    assert any("after" in r for r in auths["/a"]["reasons"])


def test_prefix_use_only_covers_prefix(tmp_path, js_mode):
    st = _states(tmp_path, {"app.js": _EXP + _AUTHFN + _H + "app.use('/admin', requireAuth);\n"
                            "app.get('/admin/x', h);\napp.get('/administrator', h);\napp.get('/public', h);\n"
                            "app.get('/ADMIN/y', h);\n"})
    assert st == {"/admin/x": "protected", "/administrator": "unprotected", "/public": "unprotected",
                  "/ADMIN/y": "protected"}


def test_cross_file_use_order_is_unknown(tmp_path, js_mode):
    auths, findings, _ = _run(tmp_path, {
        "app.js": _EXP + "module.exports = app;\n",
        "auth.js": "const app = require('./app');\n" + _AUTHFN + "app.use(requireAuth);\n",
        "routes.js": "const app = require('./app');\n" + _H + "app.get('/a', h);\n",
    })
    assert auths["/a"]["state"] == "unknown"
    assert any("auth registered in auth.js but call order versus routes.js is unknown" in r
               for r in auths["/a"]["reasons"])
    f = [x for x in findings if x.check_id == "JS-AUTHZ-001"]
    assert len(f) == 1 and f[0].confidence == "REVIEW"


def test_unknown_npm_middleware_is_unknown(tmp_path, js_mode):
    auths, findings, _ = _run(tmp_path, {"app.js": _EXP + "import { guard } from '@internal/auth';\n" + _H +
                                         "app.get('/a', guard(), h);\n"})
    assert auths["/a"]["state"] == "unknown"
    assert "not in the auth tables" in " ".join(auths["/a"]["reasons"])
    f = [x for x in findings if x.check_id == "JS-AUTHZ-001"]
    assert len(f) == 1 and f[0].confidence == "REVIEW" and f[0].severity == "medium"


def test_cors_and_json_middleware_are_not_auth(tmp_path, js_mode):
    st = _states(tmp_path, {"app.js": _EXP + "const cors = require('cors');\n" + _H +
                            "app.use(cors());\napp.use(express.json());\napp.get('/a', h);\n"})
    assert st == {"/a": "unprotected"}


def test_never_denies_middleware_reported(tmp_path, js_mode):
    src = _EXP + "function requireAuth(req, res, next) { next() }\n" + _H + \
        "app.use(requireAuth);\napp.get('/a', h);\napp.get('/b', h);\n"
    auths, findings, _ = _run(tmp_path, {"app.js": src})
    assert {p: a["state"] for p, a in auths.items()} == {"/a": "unprotected", "/b": "unprotected"}
    f2 = [x for x in findings if x.check_id == "JS-AUTHZ-002"]
    assert len(f2) == 1 and f2[0].line == 3 and f2[0].severity == "high"


def test_hono_jwt_on_star_protects(tmp_path, js_mode):
    st = _states(tmp_path, {"app.ts": _HONO + "app.use('/api/*', jwt({ secret: 's' }))\n"
                            "app.get('/api/x', (c) => c.json({}))\napp.get('/health', (c) => c.json({}))\n"},
                 hono=True)
    assert st == {"/api/x": "protected", "/health": "unprotected"}


def test_hono_basepath_inherits_parent_use(tmp_path, js_mode):
    st = _states(tmp_path, {"app.ts": _HONO + "app.use('/v1/*', jwt({ secret: 's' }))\n"
                            "const v1 = app.basePath('/v1')\nv1.get('/x', (c) => c.json({}))\n"}, hono=True)
    assert st == {"/v1/x": "protected"}


def test_method_origin_middleware_is_unknown(tmp_path, js_mode):
    src = _EXP + "const { expressjwt: jwt } = require('express-jwt');\n" + _H + \
        "app.use(jwt({ secret: 's' }).unless({ path: ['/a'] }));\napp.get('/a', h);\n"
    assert _states(tmp_path, {"app.js": src}) == {"/a": "unknown"}


def test_dynamic_path_with_prefixed_auth_is_unknown(tmp_path, js_mode):
    src = _EXP + _AUTHFN + _H + "app.use('/admin', requireAuth);\napp.get(somePath, h);\n"
    assert list(_states(tmp_path, {"app.js": src}).values()) == ["unknown"]


def test_unmounted_router_is_unknown_unless_route_level_auth(tmp_path, js_mode):
    src = ("const { Router } = require('express');\nconst passport = require('passport');\n" + _H +
           "const r = Router();\nr.get('/solo', h);\nr.get('/safe', passport.authenticate('jwt'), h);\n")
    assert _states(tmp_path, {"r.js": src}) == {"/solo": "unknown", "/safe": "protected"}


def test_mounted_router_inherits_app_use_before_mount(tmp_path, js_mode):
    st = _states(tmp_path, {
        "api.js": "const { Router } = require('express');\nconst r = Router();\n" + _H +
                  "r.get('/x', h);\nmodule.exports = r;\n",
        "app.js": _EXP + _AUTHFN + "const api = require('./api');\napp.use('/api', requireAuth, api);\n",
    })
    assert st == {"/api/x": "protected"}


def test_error_handler_is_not_protection(tmp_path, js_mode):
    src = _EXP + "function onErr(err, req, res, next) { res.status(401).json({}) }\n" + _H + \
        "app.use(onErr);\napp.get('/a', h);\n"
    assert _states(tmp_path, {"app.js": src}) == {"/a": "unprotected"}


def test_degraded_findings_are_review(tmp_path, js_mode):
    _w(tmp_path, {"app.js": _EXP + "function requireAuth(req, res, next) { next() }\n" + _H +
                  "app.use(requireAuth);\napp.get('/a', h);\n"})
    model = project.get_model(tmp_path)
    if js_mode == "degraded":
        assert model.degraded
    routes, events = routes_express.discover(model)
    model.degraded = "forced"  # every JS-AUTHZ finding on a degraded model is REVIEW
    findings = rules_auth.check(model, routes, events)
    assert {f.check_id for f in findings} == {"JS-AUTHZ-001", "JS-AUTHZ-002"}
    assert all(f.confidence == "REVIEW" for f in findings)


def test_allow_path_suppresses_js_authz_case_insensitively(tmp_path, js_mode):
    _, findings, routes = _run(tmp_path, {"app.js": _EXP + _H + "app.get('/health', h);\n"})
    assert [f.check_id for f in findings] == ["JS-AUTHZ-001"]
    result = ScanResult(language="javascript", framework="express", routes=routes, findings=findings)
    apply_allowlist([result], ["/Health"])
    assert result.findings == []


def test_classify_tables_and_first_party(tmp_path, js_mode):
    _w(tmp_path, {"app.js": _EXP + _AUTHFN + "const cors = require('cors');\n" + _H +
                  "app.use(cors(), requireAuth);\napp.get('/a', h);\n"})
    model = project.get_model(tmp_path)
    _, events = routes_express.discover(model)
    use = next(e for evs in events.values() for e in evs if e.kind == "use")
    assert [auth.classify(model, use.file, a, use.fn)[0] for a in use.args] == ["not_auth", "protective"]
