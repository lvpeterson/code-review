"""Next.js route discovery on the JS IR; every test runs on both frontends (js_mode)."""
from pathlib import Path

from checks.jsengine import project
from checks.jsengine.routes_nextjs import discover

GET = "export async function GET(request) {\n  return Response.json({});\n}\n"
API = "export default function handler(req, res) {\n  res.status(200).json({});\n}\n"
PAGE = "export default function Page() {\n  return <h1>hello</h1>;\n}\n"
ALL = ["GET", "POST", "PUT", "PATCH", "DELETE"]
NEXT = {"package.json": '{"name": "web", "dependencies": {"next": "15.0.0"}}'}


def _run(tmp_path: Path, files: dict):
    project.reset_cache()
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    model = project.get_model(tmp_path)
    routes, context = discover(model)
    return routes, context, model


def _routes(tmp_path, files):
    return _run(tmp_path, files)[0]


def _table(routes):
    return sorted((r.path, ",".join(r.methods)) for r in routes)


def _by_path(routes):
    return {r.path: r for r in routes}


def _notes(model, part):
    return [n for n in model.notes if part in n]


# -- the cases of the old analyzer's tests ----------------------------------------

def test_app_router_dynamic_segment_and_multiple_methods(tmp_path, js_mode):
    routes, context, _ = _run(tmp_path, {
        "app/api/users/[id]/route.ts": "export async function GET(request, { params }) {\n  return Response.json({});\n}\n\n"
                                       "export async function DELETE(request, { params }) {\n  return Response.json({});\n}\n",
    })
    assert _table(routes) == [("/api/users/:id", "DELETE"), ("/api/users/:id", "GET")]
    get = next(r for r in routes if r.methods == ["GET"])
    assert get.meta["framework"] == "nextjs" and get.meta["kind"] == "app_route" and get.meta["api_surface"] is True
    assert get.meta["handler_fid"] and get.source_file == "app/api/users/[id]/route.ts"
    assert (get.source_start_line, get.source_end_line, get.line) == (1, 3, 1)
    kept = context.routes[id(get)]
    assert kept.kind == "app_route" and kept.app_root == "" and kept.handler.fn.id == get.meta["handler_fid"]
    assert context.roots == [""]


def test_app_router_route_group_is_stripped_from_path(tmp_path, js_mode):
    assert _routes(tmp_path, {"app/(dashboard)/api/files/route.ts": GET})[0].path == "/api/files"


def test_app_router_catch_all_segment(tmp_path, js_mode):
    routes = _by_path(_routes(tmp_path, {"app/api/files/[...slug]/route.ts": GET,
                                         "app/api/opt/[[...rest]]/route.ts": GET}))
    assert set(routes) == {"/api/files/:slug", "/api/opt/:rest"}
    assert all(r.meta["catch_all"] for r in routes.values())


def test_app_router_search_params_captured_as_extra_param(tmp_path, js_mode):
    routes = _routes(tmp_path, {"app/api/orders/route.ts":
                                "export async function GET(request) {\n"
                                "  const userId = request.nextUrl.searchParams.get('userId');\n"
                                "  return Response.json({});\n}\n"})
    assert routes[0].extra_param_names == ["userId"]


def test_app_router_route_with_known_auth_call_is_found(tmp_path, js_mode):
    routes = _routes(tmp_path, {"app/api/orders/route.ts":
                                "export async function GET(request) {\n"
                                "  const session = await getServerSession();\n  return Response.json({});\n}\n"})
    assert _table(routes) == [("/api/orders", "GET")]


def test_pages_router_dynamic_segment_and_method_sniffing(tmp_path, js_mode):
    routes = _routes(tmp_path, {"pages/api/legacy/[userId].js":
                                "export default function handler(req, res) {\n"
                                "  if (req.method === 'GET') {\n    res.status(200).json({});\n"
                                "  } else if ('POST' == req.method) {\n    res.status(201).json({});\n  }\n}\n"})
    assert _table(routes) == [("/api/legacy/:userId", "GET,POST")]
    assert routes[0].meta["kind"] == "pages_api" and routes[0].meta["api_surface"] is True


def test_pages_router_index_file_does_not_append_index_to_path(tmp_path, js_mode):
    assert _table(_routes(tmp_path, {"pages/api/users/index.js": API})) == [("/api/users", ",".join(ALL))]


def test_app_and_pages_router_coexist_without_cross_contamination(tmp_path, js_mode):
    routes = _routes(tmp_path, {"app/api/orders/route.ts": GET, "pages/api/legacy.js": API})
    assert {r.path for r in routes} == {"/api/orders", "/api/legacy"}


# -- paths and roots ---------------------------------------------------------------

def test_hyphenated_and_slot_segments(tmp_path, js_mode):
    routes = _routes(tmp_path, {"app/@modal/user-list/[user-id]/route.ts": GET})
    assert [r.path for r in routes] == ["/user-list/:user-id"]


def test_private_and_intercepting_segments(tmp_path, js_mode):
    routes = _by_path(_routes(tmp_path, {
        "app/_lib/route.ts": GET,
        "app/_parts/page.tsx": PAGE,
        "app/%5Fstatus/route.ts": GET,
        "app/feed/(.)photo/page.tsx": PAGE,
        "app/feed/(..)(..)other/route.ts": GET,
    }))
    assert set(routes) == {"/_status", "/feed/other"}
    assert routes["/feed/other"].meta["app_root_unverified"]
    assert "app_root_unverified" not in routes["/_status"].meta


def test_src_dir_and_monorepo_roots(tmp_path, js_mode):
    routes, context, _ = _run(tmp_path, {
        "package.json": '{"name": "mono", "workspaces": ["apps/*"]}',
        "apps/web/package.json": '{"name": "web", "dependencies": {"next": "15.0.0"}}',
        "apps/web/src/app/api/a/route.ts": GET,
        "apps/docs/next.config.js": "module.exports = {};\n",
        "apps/docs/pages/api/b.ts": API,
        "apps/api/package.json": '{"name": "api", "dependencies": {"express": "4"}}',
    })
    assert sorted(context.roots) == ["apps/docs", "apps/web"]
    assert {r.path for r in routes} == {"/api/a", "/api/b"}
    assert not any("app_root_unverified" in r.meta for r in routes)
    assert sorted(context.routes[id(r)].app_root for r in routes) == ["apps/docs", "apps/web"]


def test_app_and_src_app_both_present(tmp_path, js_mode):
    routes = _by_path(_routes(tmp_path, {
        "app/api/a/route.ts": GET, "src/app/api/b/route.ts": GET,
        "pages/api/c.ts": API, "src/pages/api/d.ts": API,
    }))
    assert set(routes) == {"/api/a", "/api/b", "/api/c", "/api/d"}
    assert sorted(p for p, r in routes.items() if r.meta.get("app_root_unverified")) == ["/api/b", "/api/d"]


def test_route_outside_any_root_is_listed_unverified(tmp_path, js_mode):
    routes, _, model = _run(tmp_path, {
        "package.json": '{"name": "mono"}',
        "web/package.json": '{"dependencies": {"next": "15.0.0"}}',
        "other/app/api/x/route.ts": GET,
        "other/pages/api/y.ts": API,
        "other/app/z/page.tsx": PAGE,
    })
    assert {r.path for r in routes} == {"/api/x", "/api/y"}
    assert all(r.meta["app_root_unverified"] for r in routes)
    assert _notes(model, "outside every Next.js app") and "other/app/z/page.tsx:1" in _notes(model, "outside")[0]


def test_api_folder_in_app_is_ordinary_and_route_beside_page_lists_both(tmp_path, js_mode):
    routes = _routes(tmp_path, {"app/x/route.ts": GET, "app/x/page.tsx": PAGE, "app/api/route.ts": GET})
    assert sorted((r.path, r.meta["kind"]) for r in routes) == [
        ("/api", "app_route"), ("/x", "app_route"), ("/x", "page")]


def test_page_extensions_from_config(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        **NEXT,
        "next.config.js": "module.exports = { pageExtensions: ['page.tsx', 'ts'] };\n",
        "app/a/page.page.tsx": PAGE,
        "app/b/page.tsx": PAGE,
        "app/c/route.ts": GET,
        "app/d/route.js": GET,
        "pages/x.page.tsx": PAGE,
        "pages/y.tsx": PAGE,
        "pages/api/z.ts": API,
    })
    assert sorted(r.path for r in routes) == ["/a", "/api/z", "/c", "/x"]
    assert not any("app_root_unverified" in r.meta for r in routes)


def test_page_extensions_not_literal(tmp_path, js_mode):
    routes, _, model = _run(tmp_path, {
        **NEXT,
        "next.config.js": "module.exports = { pageExtensions: makeExtensions() };\n",
        "app/a/route.ts": GET,
        "app/b/route.api.ts": GET,
        "pages/api/c.api.ts": API,
    })
    assert {r.path for r in routes} == {"/a", "/b", "/api/c.api"}
    assert all(r.meta["app_root_unverified"] for r in routes)
    assert len(_notes(model, "pageExtensions")) == 1


# -- app router handlers ------------------------------------------------------------

def test_head_and_options_are_listed_only_when_exported(tmp_path, js_mode):
    routes = _routes(tmp_path, {"app/a/route.ts": GET,
                                "app/b/route.ts": "export const runtime = 'edge';\n" + GET.replace("GET", "OPTIONS")})
    assert _table(routes) == [("/a", "GET"), ("/b", "OPTIONS")]


def test_reexported_and_renamed_methods(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "lib/h.ts": "export async function handler(req) { return Response.json({}); }\n"
                    "export async function PUT(req) { return Response.json({}); }\n",
        "lib/more.ts": "export const PATCH = async (req) => Response.json({});\n",
        "app/a/route.ts": "import { handler } from '../../lib/h';\nexport { handler as GET, handler as POST };\n",
        "app/b/route.ts": "export { PUT } from '../../lib/h';\n",
        "app/c/route.ts": "export * from '../../lib/more';\n",
        "app/d/route.js": "const h = async () => new Response('x');\nmodule.exports = { GET: h };\n"
                          "exports.POST = async () => new Response('y');\n",
    })
    assert _table(routes) == [("/a", "GET"), ("/a", "POST"), ("/b", "PUT"), ("/c", "PATCH"),
                              ("/d", "GET"), ("/d", "POST")]
    by = {(r.path, r.methods[0]): r for r in routes}
    assert by[("/a", "GET")].source_file == "lib/h.ts" and by[("/b", "PUT")].source_file == "lib/h.ts"
    assert by[("/c", "PATCH")].source_file == "lib/more.ts"
    assert not any("handler_unresolved" in r.meta for r in routes if r.path != "/d")


def test_commonjs_route_file(tmp_path, js_mode):
    routes = _routes(tmp_path, {"app/d/route.js": "const h = async () => new Response('x');\n"
                                                  "exports.GET = h;\n"
                                                  "exports.POST = async () => new Response('y');\n"})
    assert _table(routes) == [("/d", "GET"), ("/d", "POST")]
    assert not any("handler_unresolved" in r.meta for r in routes)


def test_destructured_handlers_export(tmp_path, js_mode):
    routes = _routes(tmp_path, {"app/api/auth/[...nextauth]/route.ts":
                                "import NextAuth from 'next-auth';\n"
                                "const handlers = NextAuth({});\n"
                                "export const { GET, POST } = handlers;\n"})
    assert _table(routes) == [("/api/auth/:nextauth", "GET"), ("/api/auth/:nextauth", "POST")]
    assert all(r.meta["handler_unresolved"] and r.meta["handler_fid"] is None for r in routes)


def test_wrapped_handler_is_resolved(tmp_path, js_mode):
    routes = _routes(tmp_path, {"app/a/route.ts":
                                "import { withThing } from 'lib';\n"
                                "export const POST = withThing(async (request) => {\n"
                                "  return Response.json({});\n});\n"})
    assert routes[0].source_start_line == 2 and routes[0].meta["handler_fid"]
    assert "handler_unresolved" not in routes[0].meta


def test_exports_that_cannot_be_listed_are_noted(tmp_path, js_mode):
    routes, _, model = _run(tmp_path, {
        "app/a/route.ts": "export * from 'some-package';\n" + GET,
        "app/b/route.js": "const m = pick();\nexports[m] = async () => new Response('x');\n",
        "app/c/route.js": "module.exports = makeHandlers();\n",
    })
    assert _table(routes) == [("/a", "GET")]
    note = _notes(model, "HTTP methods")
    assert len(note) == 1 and "3 route files" in note[0] and "app/a/route.ts:1" in note[0]


def test_too_deep_route_file_is_listed_or_noted(tmp_path, js_mode):
    deep = "export async function GET() { return " + "[" * 6000 + "]" * 6000 + " }\n"
    routes, _, model = _run(tmp_path, {"app/a/route.ts": deep})
    assert routes or _notes(model, "app/a/route.ts")


def test_files_the_scan_does_not_read_are_noted(tmp_path, js_mode):
    routes, _, model = _run(tmp_path, {**NEXT, "app/api/build/route.ts": GET, "app/target/page.tsx": PAGE,
                                       "build/server/x.js": "1;\n"})
    assert routes == []
    note = [n for n in _notes(model, "were not read") if "app/" in n]
    assert len(note) == 1 and "2 files" in note[0] and "app/api/build/route.ts:1" in note[0]


def test_metadata_files_are_noted(tmp_path, js_mode):
    _, _, model = _run(tmp_path, {**NEXT, "app/sitemap.ts": "export default function s() { return []; }\n"})
    assert "app/sitemap.ts:1" in _notes(model, "metadata")[0]


def test_commonjs_method_written_under_a_condition_is_listed(tmp_path, js_mode):
    routes = _routes(tmp_path, {"app/a/route.js": "if (x) { exports.GET = async () => new Response('a'); }\n"
                                                  "else { exports.GET = async () => new Response('b'); }\n"})
    assert _table(routes) == [("/a", "GET")] and routes[0].meta["handler_unresolved"]


def test_handler_exported_through_an_import_is_resolved(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "lib/h.ts": "export default function handler(req, res) {\n  if (req.method === 'PUT') res.end();\n}\n",
        "pages/api/a.ts": "import h from '../../lib/h';\nexport default h;\n",
    })
    assert _table(routes) == [("/api/a", "PUT")] and routes[0].source_file == "lib/h.ts"


# -- pages API ------------------------------------------------------------------------

def test_pages_api_export_shapes(tmp_path, js_mode):
    fn = "function handler(req, res) { res.json({}); }\n"
    routes = _routes(tmp_path, {
        "pages/api/a.js": fn + "export default handler;\n",
        "pages/api/b.js": fn + "export { handler as default };\n",
        "pages/api/c.js": fn + "module.exports = handler;\n",
        "pages/api/d.js": fn + "exports.default = handler;\n",
        "pages/api/e.js": "module.exports = function (req, res) { res.json({}); };\n",
        "pages/api/f.ts": "export { default } from '../../lib/h';\n",
        "lib/h.ts": API,
        "pages/api/g.ts": "export default makeHandler();\n",
    })
    assert sorted(r.path for r in routes) == ["/api/" + x for x in "abcdefg"]
    assert [r.path for r in routes if r.meta.get("handler_unresolved")] == ["/api/g"]


def test_pages_api_switch_methods_and_tsx(tmp_path, js_mode):
    routes = _routes(tmp_path, {"pages/api/a.tsx":
                                "export default async function handler(req, res) {\n"
                                "  switch (req.method) {\n    case 'PUT':\n      return res.json({});\n"
                                "    case 'DELETE':\n      return res.json({});\n"
                                "    default:\n      return res.status(405).end(`no ${req.method}`);\n  }\n}\n"})
    assert _table(routes) == [("/api/a", "PUT,DELETE")]


def test_method_comparison_in_a_helper_does_not_count(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "lib/m.ts": "export function only(req) { return req.method === 'GET'; }\n",
        "pages/api/a.ts": "import { only } from '../../lib/m';\n"
                          "export default function handler(req, res) {\n  if (only(req)) res.json({});\n}\n",
    })
    assert _table(routes) == [("/api/a", ",".join(ALL))]


def test_method_used_in_another_way_keeps_every_method(tmp_path, js_mode):
    def handler(body):
        return "export default function handler(req, res) {\n" + body + "}\n"

    routes = _routes(tmp_path, {
        "pages/api/a.js": handler("  if (req.method === 'GET') return res.end();\n"
                                  "  if (['PUT'].includes(req.method)) return res.end();\n"),
        "pages/api/b.js": handler("  const { method } = req;\n  if (req.method === 'GET') return res.end();\n"
                                  "  if (method === 'DELETE') drop();\n"),
        "pages/api/c.js": handler("  if (req.method !== 'GET' && req.method !== 'PUT') return res.end();\n"
                                  "  if (req.method === 'GET') return res.end();\n"),
        "pages/api/d.js": handler("  if (req['method'] === 'GET') return res.end();\n"
                                  "  if (req.method === OTHER) drop();\n"),
    })
    assert {tuple(r.methods) for r in routes} == {tuple(ALL)}


# -- config ---------------------------------------------------------------------------

def test_base_path_literal_and_dynamic(tmp_path, js_mode):
    configs = {
        "next.config.js": "module.exports = { basePath: '/docs' };\n",
        "next.config.mjs": "const nextConfig = { basePath: '/docs' };\nexport default nextConfig;\n",
        "next.config.ts": "import type { NextConfig } from 'next';\nconst c: NextConfig = { basePath: '/docs' };\n"
                          "export default c;\n",
    }
    wrapped = [
        "const withA = require('@next/bundle-analyzer')({});\nmodule.exports = withA({ basePath: '/docs' });\n",
        "module.exports = () => { const c = { basePath: '/docs' }; return c; };\n",
        "const c = {};\nc.basePath = '/docs';\nmodule.exports = c;\n",
        "const base = { basePath: '/docs' };\nmodule.exports = { ...base, reactStrictMode: true };\n",
    ]
    for i, (name, text) in enumerate(list(configs.items()) + [("next.config.js", w) for w in wrapped]):
        routes = _routes(tmp_path / str(i), {name: text, "app/a/route.ts": GET, "pages/api/b.ts": API})
        assert sorted(r.path for r in routes) == ["/docs/a", "/docs/api/b"], text
        assert not any("prefix_unverified" in r.meta for r in routes), text


def test_base_path_that_cannot_be_read_is_flagged(tmp_path, js_mode):
    for i, text in enumerate([
        "module.exports = { basePath: process.env.BASE };\n",
        "module.exports = require('some-shared-config');\n",
        "const shared = require('pkg');\nmodule.exports = { ...shared };\n",
        "module.exports = process.env.X ? { basePath: '/x' } : {};\n",
        "const c = {};\nc[key()] = '/x';\nmodule.exports = c;\n",
        "const c = {};\nObject.assign(c, other());\nmodule.exports = c;\n",
    ]):
        routes = _routes(tmp_path / str(i), {"next.config.js": text, "app/a/route.ts": GET})
        assert [r.meta.get("prefix_unverified") for r in routes] == [True], text


def test_base_path_written_later_or_from_an_imported_config(tmp_path, js_mode):
    for i, text in enumerate([
        "const c = {};\nif (y) { c.basePath = '/b'; }\nmodule.exports = c;\n",
        "const c = {};\nsetup(c);\nmodule.exports = c;\n",
    ]):
        routes = _routes(tmp_path / str(i), {"next.config.js": text, "app/a/route.ts": GET})
        assert [r.meta.get("prefix_unverified") for r in routes] == [True], text
    routes = _routes(tmp_path / "imported", {
        "next.config.mjs": "import base from './base.mjs';\nexport default base;\n",
        "base.mjs": "export default { basePath: '/imp' };\n", "app/a/route.ts": GET})
    assert [(r.path, "prefix_unverified" in r.meta) for r in routes] == [("/imp/a", False)]


def test_config_without_base_path_is_not_flagged(tmp_path, js_mode):
    for i, text in enumerate([
        "module.exports = { reactStrictMode: true, async redirects() { return []; } };\n",
        "const { withS } = require('s');\nconst c = { images: {} };\nmodule.exports = withS(c, { org: 'o' });\n",
        "module.exports = { i18n: undefined, async rewrites() { return []; } };\n",
    ]):
        routes, _, model = _run(tmp_path / str(i), {"next.config.js": text, "app/a/route.ts": GET})
        assert [(r.path, "prefix_unverified" in r.meta) for r in routes] == [("/a", False)], text
        assert not _notes(model, "rewrites"), text


def test_rewrites_and_i18n(tmp_path, js_mode):
    files = {"app/api/a/route.ts": GET, "app/b/route.ts": GET}
    literal = ("module.exports = { async rewrites() { return [\n"
               "  { source: '/old/:p*', destination: '/api/:p*' },\n"
               "  { source: '/x', destination: 'https://elsewhere.invalid/b' },\n] } };\n")
    routes, _, model = _run(tmp_path / "1", {"next.config.js": literal, **files})
    assert {r.path: "prefix_unverified" in r.meta for r in routes} == {"/api/a": True, "/b": False}
    routes, _, model = _run(tmp_path / "2", {
        "next.config.js": "module.exports = { rewrites: () => loadRewrites() };\n", **files})
    assert not any("prefix_unverified" in r.meta for r in routes)
    assert len(_notes(model, "rewrites")) == 1
    routes = _routes(tmp_path / "3", {
        "next.config.js": "module.exports = { i18n: { locales: ['en', 'fr'], defaultLocale: 'en' } };\n", **files})
    assert all(r.meta["prefix_unverified"] for r in routes)


# -- pages ----------------------------------------------------------------------------

def test_pages_listed_and_static_pages_marked(tmp_path, js_mode):
    routes = _by_path(_routes(tmp_path, {
        "app/page.tsx": PAGE,
        "app/client/page.tsx": "'use client';\nexport default function P() { fetch('/x'); return <b/>; }\n",
        "app/data/page.tsx": "import { db } from '../../lib/db';\n"
                             "export default async function P() { await db.user.deleteMany(); return <b/>; }\n",
        "app/wrapped/page.tsx": "import { connect } from 'x';\nfunction P() { return <b/>; }\n"
                                "export default connect(P);\n",
        "app/meta/page.tsx": "import { db } from '../../lib/db';\n"
                             "export async function generateMetadata() { await db.user.deleteMany(); return {}; }\n"
                             + PAGE,
        "lib/db.ts": "export const db = make();\n",
        "pages/home.tsx": PAGE,
        "pages/ssr.tsx": "import { db } from '../lib/db';\n"
                         "export async function getServerSideProps(ctx) { await db.user.deleteMany(); return {}; }\n"
                         + PAGE,
        "pages/initial.tsx": "import { db } from '../lib/db';\nfunction P() { return <b/>; }\n"
                             "P.getInitialProps = async () => db.user.findMany();\nexport default P;\n",
        "pages/_app.tsx": PAGE, "pages/_document.tsx": PAGE, "pages/_error.tsx": PAGE,
        "pages/404.tsx": PAGE, "pages/500.tsx": PAGE, "pages/posts/404.tsx": PAGE,
    }))
    assert sorted(routes) == ["/", "/client", "/data", "/home", "/initial", "/meta", "/posts/404", "/ssr", "/wrapped"]
    assert all(r.meta["page"] and r.methods == ["GET"] and r.meta["api_surface"] is False and r.meta["kind"] == "page"
               for r in routes.values())
    static = {p for p, r in routes.items() if r.meta.get("static_page")}
    assert static == {"/", "/client", "/home", "/posts/404"}
    assert routes["/ssr"].source_start_line == 2 and routes["/ssr"].handler_name == "getServerSideProps"


def test_page_that_only_returns_markup_is_static(tmp_path, js_mode):
    routes = _routes(tmp_path, {"app/page.tsx": PAGE, "pages/a.tsx": PAGE})
    assert [r.meta.get("static_page") for r in routes] == [True, True]


# -- server actions --------------------------------------------------------------------

def test_server_action_file_and_inline_and_jsx(tmp_path, js_mode):
    routes, context, _ = _run(tmp_path, {
        "lib/actions.ts": "// actions\n'use server';\n"
                          "export async function save(id, data) { return 1; }\n"
                          "export const remove = async (id) => 2;\n",
        "lib/inline.ts": "export async function send(formData) {\n  \"use server\";\n  return 1;\n}\n",
        "app/x/page.tsx": "export default function P() {\n"
                          "  return <form action={async (formData) => {\n    'use server';\n  }}></form>;\n}\n",
    })
    actions = _by_path([r for r in routes if r.meta["kind"] == "action"])
    assert set(actions) == {"/@action/save", "/@action/remove", "/@action/send", "/@action/inline-L2"}
    assert all(r.methods == ["POST"] and r.meta["api_surface"] is True for r in actions.values())
    assert actions["/@action/save"].extra_param_names == ["id", "data"]
    assert actions["/@action/inline-L2"].extra_param_names == ["formData"]
    assert context.routes[id(actions["/@action/send"])].kind == "action"


def test_use_server_counts_only_as_a_directive(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "a.ts": "import x from 'x';\n'use client';\nconst a = 1;\n'use server';\nexport async function f() {}\n",
        "b.ts": "export async function g() {\n  const a = 1;\n  'use server';\n}\n",
        "c.ts": "export const s = 'use server';\n",
    })
    assert routes == []


def test_server_action_exports_of_every_kind(tmp_path, js_mode):
    routes = _by_path(_routes(tmp_path, {
        "lib/other.ts": "export async function fromOther(a) {}\nexport async function starred(b) {}\n",
        "actions.ts": "'use server';\nimport { action } from 'safe';\n"
                      "export const save = action(schema, async (d) => 1);\n"
                      "export const LIMIT = 10;\n"
                      "export { fromOther } from './lib/other';\n"
                      "export default async function () {}\n",
        "more.js": "'use server';\nexport * from './lib/other';\n",
    }))
    assert set(routes) >= {"/@action/save", "/@action/LIMIT", "/@action/fromOther", "/@action/starred",
                           "/@action/inline-L6"}
    assert routes["/@action/save"].extra_param_names == ["d"]
    assert routes["/@action/LIMIT"].meta["handler_unresolved"]


def test_action_passed_as_an_argument(tmp_path, js_mode):
    routes = _routes(tmp_path, {"a.ts": "register(async (x) => {\n  'use server';\n});\n"
                                        "export const w = wrap(async () => { 'use server'; });\n"})
    assert sorted(r.path for r in routes) == ["/@action/inline-L1", "/@action/inline-L4"]


def test_use_server_text_that_gives_no_action_is_noted(tmp_path, js_mode):
    _, _, model = _run(tmp_path, {"a.ts": "const a = 1;\n'use server';\nexport async function f() {}\n"})
    assert "a.ts:2" in _notes(model, "'use server'")[0]


# -- test files -------------------------------------------------------------------------

def test_unloaded_test_files_are_skipped_and_counted(tmp_path, js_mode):
    routes, _, model = _run(tmp_path, {
        "app/a/route.ts": GET,
        "app/a/__tests__/route.ts": GET,
        "pages/api/x.test.ts": API,
        "lib/a.spec.ts": "'use server';\nexport async function f() {}\n",
    })
    assert [r.path for r in routes] == ["/a"]
    assert _notes(model, "test files") == ["3 Next.js routes in test files are not listed"]


def test_page_extensions_the_scan_does_not_read_are_noted(tmp_path, js_mode):
    _, _, model = _run(tmp_path, {**NEXT, "next.config.js": "module.exports = { pageExtensions: ['tsx', 'mdx'] };\n",
                                  "app/a/page.tsx": PAGE})
    assert "next.config.js:1" in _notes(model, ".mdx")[0]


# -- methods of a Pages API handler -----------------------------------------------------

def _pages_handler(body, head=""):
    return head + "export default async function handler(req, res) {\n" + body + "\n}\n"


def _methods_of(tmp_path, sources):
    files = {f"pages/api/{name}.js": text for name, text in sources.items()}
    return {r.path[5:]: ",".join(r.methods) for r in _routes(tmp_path, files)}


def test_plain_method_branches_stay_narrow(tmp_path, js_mode):
    got = _methods_of(tmp_path, {
        "a": _pages_handler("  if (req.method === 'GET') { res.json(await read()); }\n"
                            "  else if (req.method === 'POST') { await write(req.body); res.end(); }\n"
                            "  else { res.setHeader('Allow', ['GET', 'POST']); res.status(405).end(); }"),
        "b": _pages_handler("  const { id } = req.query;\n  switch (req.method) {\n"
                            "    case 'GET': return res.json(await read(id));\n"
                            "    case 'POST':\n      await write(id);\n      break;\n"
                            "    default:\n      return res.status(405).end(`no ${req.method}`);\n  }"),
        "c": _pages_handler("  if (req.method === 'GET' || req.method === 'POST') { return run(req); }\n"
                            "  res.status(405).end();"),
        "d": _pages_handler("  if (req.method == 'GET') {\n    return res.json(await read());\n  }\n"
                            "  return res.status(405).json({ error: 'Method not allowed' });"),
        "e": _pages_handler("  switch (req.method) {\n    case 'GET': res.json(await read()); break;\n"
                            "    case 'POST': await write(); res.end(); break;\n  }"),
    })
    assert got == {name: "GET,POST" if name != "d" else "GET" for name in "abcde"}


def test_work_outside_the_method_branches_keeps_every_method(tmp_path, js_mode):
    every, with_head, with_options = ",".join(ALL), ",".join(ALL + ["HEAD"]), ",".join(ALL + ["OPTIONS"])
    got = _methods_of(tmp_path, {
        "options": _pages_handler("  if (req.method === 'OPTIONS') return res.status(200).end();\n"
                                  "  await db.remove(req.body);\n  res.end();"),
        "head": _pages_handler("  if (req.method === 'HEAD') return res.end();\n  await db.remove(req.body);"),
        "get": _pages_handler("  if (req.method === 'GET') return res.json(1);\n  await db.remove(req.body.id);"),
        "else": _pages_handler("  if (req.method === 'GET') { res.end(); } else { await db.remove(); res.end(); }"),
        "default": _pages_handler("  switch (req.method) {\n    case 'GET': return res.end();\n"
                                  "    default: await db.remove(); res.end();\n  }"),
        "falls": _pages_handler("  switch (req.method) {\n    default:\n    case 'GET': res.json(await read());\n  }"),
        "ternary": _pages_handler("  const x = req.method === 'GET' ? await read() : await write(req.body);\n"
                                  "  res.json(x);"),
        "and": _pages_handler("  if (req.method === 'GET' && req.query.x) return res.end();\n"
                              "  res.status(405).end();"),
        "run": _pages_handler("  if (req.method === 'GET') return res.end();\n  return run(req, res);"),
        "argument": _pages_handler("  if (req.method === 'GET') return res.end();\n  res.json(await db.all());"),
        "declared": _pages_handler("  const done = await db.remove(req.body);\n"
                                   "  if (req.method === 'GET') return res.json(done);"),
        "finish": _pages_handler("  res.on('finish', () => db.log(req.body));\n"
                                 "  if (req.method === 'GET') return res.end();"),
        "revalidate": _pages_handler("  res.revalidate('/a');\n  if (req.method === 'GET') return res.end();"),
        "callback": _pages_handler("  res.end(() => db.remove(req.body));\n"
                                   "  if (req.method === 'GET') return;"),
        "unlisted": _pages_handler("  if (req.method === 'PROPFIND') { await db.all(); }\n"
                                   "  else if (req.method === 'GET') { res.end(); }"),
        "assigned": _pages_handler("  cache.body = req.body;\n  if (req.method === 'GET') return res.end();"),
        "tried": _pages_handler("  try {\n    if (req.method === 'GET') return res.end();\n  } finally {\n"
                                "    await db.remove();\n  }"),
        "test": _pages_handler("  if (await check(req)) return res.end();\n"
                               "  if (req.method === 'GET') return res.end();"),
        "default_param": "export default function handler(req, res, x = db.remove()) {\n"
                         "  if (req.method === 'GET') return res.end();\n}\n",
        "pattern": "export default function handler({ method, body }, res) {\n"
                   "  if (method === 'OPTIONS') return res.end();\n  db.remove(body);\n}\n",
        "wrapped": "import cors from 'x';\nasync function handler(req, res) {\n"
                   "  if (req.method === 'GET') return res.end();\n}\nexport default cors(handler);\n",
    })
    assert got == {name: {"head": with_head, "options": with_options, "pattern": with_options}.get(name, every)
                   for name in got}
    assert len(got) == 21


# -- pages/api.ts ------------------------------------------------------------------------

def test_api_file_at_the_pages_root_is_an_api_route(tmp_path, js_mode):
    for i, name in enumerate(["pages/api.ts", "src/pages/api.tsx"]):
        routes = _routes(tmp_path / str(i), {**NEXT, name: API})
        assert [(r.path, r.meta["kind"], r.methods) for r in routes] == [("/api", "pages_api", ALL)], name
    routes = _routes(tmp_path / "outside", {"package.json": '{"name": "a"}',
                                            "web/package.json": NEXT["package.json"], "other/pages/api.ts": API})
    assert [(r.path, r.meta["kind"], r.meta["app_root_unverified"]) for r in routes] == [("/api", "pages_api", True)]


# -- a config that is changed after it is written -----------------------------------------

def test_config_changed_by_a_call_is_not_literal(tmp_path, js_mode):
    for i, text in enumerate([
        "const c = {};\nconst d = patch(c);\nmodule.exports = c;\n",
        "const c = {};\nc.set('basePath', '/b');\nmodule.exports = c;\n",
        "const c = { basePath: '/a' };\ntweak(c.basePath);\nmodule.exports = c;\n",
        "const c = {};\nconst d = patch({ config: c });\nmodule.exports = c;\n",
        "module.exports = {};\npatch(module.exports);\n",
    ]):
        routes = _routes(tmp_path / str(i), {"next.config.js": text, "app/a/route.ts": GET})
        assert [r.meta.get("prefix_unverified") for r in routes] == [True], text


def test_page_extensions_changed_by_a_call_are_not_literal(tmp_path, js_mode):
    for i, text in enumerate([
        "const c = { pageExtensions: ['ts'] };\nc.pageExtensions.push('dev.ts');\nmodule.exports = c;\n",
        "const c = { pageExtensions: ['ts'] };\nconst n = c.pageExtensions.push('dev.ts');\nmodule.exports = c;\n",
        "const c = { pageExtensions: ['ts'] };\nadd(c.pageExtensions);\nmodule.exports = c;\n",
        "const c = { pageExtensions: ['ts'] };\nconst { pageExtensions } = c;\npageExtensions.push('dev.ts');\n"
        "module.exports = c;\n",
        "const c = { pageExtensions: ['ts'] };\nconst exts = c.pageExtensions;\nexts.push('dev.ts');\n"
        "module.exports = c;\n",
        "const exts = ['ts'];\nexts.push('dev.ts');\nmodule.exports = { pageExtensions: exts };\n",
    ]):
        routes, _, model = _run(tmp_path / str(i), {"next.config.js": text, "app/a/route.ts": GET,
                                                    "app/b/route.dev.ts": GET})
        assert {r.path: r.meta.get("app_root_unverified") for r in routes}.get("/b") is True, text
        assert _notes(model, "pageExtensions"), text
        assert not any("prefix_unverified" in r.meta for r in routes), text


def test_rewrites_changed_by_a_call_are_noted(tmp_path, js_mode):
    text = "const c = { rewrites: () => [] };\nadd(c.rewrites);\nmodule.exports = c;\n"
    _, _, model = _run(tmp_path, {"next.config.js": text, "app/a/route.ts": GET})
    assert len(_notes(model, "rewrites")) == 1


def test_config_handed_to_its_wrapper_stays_literal(tmp_path, js_mode):
    for i, text in enumerate([
        "const c = { basePath: '/docs' };\nconst d = withA(c);\nmodule.exports = d;\n",
        "const c = { basePath: '/docs' };\nmodule.exports = withA(withB(c, { x: 1 }), { y: 2 });\n",
        "require('dotenv').config();\nconst c = { basePath: '/docs' };\nconsole.log('built');\nmodule.exports = c;\n",
    ]):
        routes, _, model = _run(tmp_path / str(i), {"next.config.js": text, "app/a/route.ts": GET})
        assert [(r.path, "prefix_unverified" in r.meta) for r in routes] == [("/docs/a", False)], text
        assert not _notes(model, "pageExtensions") and not _notes(model, "rewrites"), text


def test_object_assign_on_another_object_leaves_the_config_literal(tmp_path, js_mode):
    text = "const env = load();\nObject.assign(env, { a: 1 });\nmodule.exports = { basePath: '/docs' };\n"
    routes = _routes(tmp_path, {"next.config.js": text, "app/a/route.ts": GET})
    assert [(r.path, "prefix_unverified" in r.meta) for r in routes] == [("/docs/a", False)]


# -- pages with exports that cannot be listed -----------------------------------------------

def test_page_with_an_unreadable_export_is_not_static(tmp_path, js_mode):
    for i, name in enumerate(["pages/a.tsx", "app/a/page.tsx"]):
        for j, head in enumerate(["export * from 'pkg';\n", "'use client';\nexport * from 'pkg';\n"]):
            routes, _, model = _run(tmp_path / f"{i}{j}", {name: head + PAGE})
            assert [r.meta.get("static_page") for r in routes] == [None], (name, head)
            assert _notes(model, "page files with exports")[0].endswith(f"{name}:{j + 1})")


# -- overloads ------------------------------------------------------------------------------

def test_overload_declarations_are_not_the_handler(tmp_path, js_mode):
    routes = _by_path(_routes(tmp_path, {
        "app/a/route.ts": "export function GET(a: string): Response;\n"
                          "export function GET(a: any) { return Response.json({}); }\n",
        "app/b/route.ts": "import { h } from '../../lib/h';\nexport const GET = h;\n",
        "lib/h.ts": "export function h(a: string): Response;\nexport function h(a: number): Response;\n"
                    "export function h(a: any) { return Response.json({}); }\n",
        "pages/api/c.ts": "export default function handler(req: A, res: B): void;\n"
                          "export default function handler(req: any, res: any) {\n"
                          "  if (req.method === 'PUT') res.end();\n}\n",
        "actions.ts": "'use server';\nexport async function save(a: string): Promise<void>;\n"
                      "export async function save(a: any) {}\n",
    }))
    assert not any("handler_unresolved" in r.meta for r in routes.values())
    assert {p: r.source_start_line for p, r in routes.items()} == \
        {"/a": 2, "/b": 3, "/api/c": 2, "/@action/save": 3}
    assert routes["/api/c"].methods == ["PUT"]


# -- slots and unread action files ------------------------------------------------------------

def test_slot_default_that_makes_calls_is_noted(tmp_path, js_mode):
    data = "export default async function D() {\n  const d = await db.all();\n  return <p/>;\n}\n"
    routes, _, model = _run(tmp_path, {
        "app/x/page.tsx": PAGE, "app/x/@s/default.tsx": data, "app/x/@t/y/default.tsx": data,
        "app/x/@u/default.tsx": PAGE, "app/z/default.tsx": data, "app/_p/@s/default.tsx": data,
    })
    assert [r.path for r in routes] == ["/x"]
    notes = _notes(model, "parallel route")
    assert len(notes) == 1 and notes[0].startswith("2 ") and "app/x/@s/default.tsx:1" in notes[0]


def test_unread_use_server_file_is_noted(tmp_path, js_mode):
    _, _, model = _run(tmp_path, {
        **NEXT,
        "lib/build/a.ts": "// generated\n'use server';\nexport async function f() {}\n",
        "app/out/actions.ts": "\"use server\"\nexport async function g() {}\n",
        "lib/build/plain.ts": "export const x = 'use server';\n",
    })
    notes = _notes(model, "'use server' files that were not read")
    assert len(notes) == 1 and notes[0].startswith("2 ") and "app/out/actions.ts:1" in notes[0]


# -- names ------------------------------------------------------------------------------------

def test_computed_method_name_is_dynamic(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "a.ts": "export const o = {\n  async ['f' + x](a) {\n    'use server';\n  },\n};\n",
        "b.ts": "export class A {\n  static async ['g'](a) {\n    'use server';\n  }\n}\n",
    })
    assert [r.path for r in routes] == ["/@action/<dynamic>"] * 2
    assert [r.handler_name for r in routes] == ["<dynamic>"] * 2


# -- speed --------------------------------------------------------------------------------------

class _Counted(list):
    """A list that adds up how many items were asked of it."""

    def __init__(self, items, seen):
        super().__init__(items)
        self.seen = seen

    def __iter__(self):
        self.seen[0] += len(self)
        return super().__iter__()


def _action_items(tmp_path, n, kind):
    body = {
        "declared": lambda i: f"export async function f{i}(x) {{ await db.x(x); }}\n",
        "listed": lambda i: f"async function f{i}(x) {{}}\nexport {{ f{i} }};\n",
        "commonjs": lambda i: f"exports.f{i} = async function (x) {{}};\n",
        "from": lambda i: f"export {{ f{i} }} from './impl';\n",
        "star": lambda i: "export * from './impl';\n" if not i else "",
    }[kind]
    files = {"a.js": "'use server';\n" + "".join(body(i) for i in range(n))}
    if kind in ("from", "star"):
        files["impl.js"] = "".join(f"export async function f{i}(x) {{}}\n" for i in range(n))
    project.reset_cache()
    tmp_path.mkdir()
    for rel, text in files.items():
        (tmp_path / rel).write_text(text, encoding="utf-8")
    model = project.get_model(tmp_path)
    seen = [0]
    for f in model.ir.values():
        f.imports, f.exports = _Counted(f.imports, seen), _Counted(f.exports, seen)
        f.functions = _Counted(f.functions, seen)
        top = f.function(f.top)
        top.body = _Counted(top.body, seen)
    routes, _ = discover(model)
    assert len(routes) == n
    return seen[0]


def test_server_action_discovery_is_linear_in_the_exports(tmp_path, js_mode):
    for kind in ("declared", "listed", "commonjs", "from", "star"):
        small = _action_items(tmp_path / (kind + "1"), 40, kind)
        large = _action_items(tmp_path / (kind + "2"), 160, kind)
        assert large <= 6 * small, (kind, small, large)


# -- further conditions -----------------------------------------------------------------------

def test_initial_props_of_a_re_exported_page(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "pages/a.tsx": "export { default } from '../lib/P';\n",
        "lib/P.tsx": "function P() { return <b/>; }\nP.getInitialProps = async () => db.all();\nexport default P;\n",
    })
    assert [r.meta.get("static_page") for r in routes] == [None]


def test_viewport_that_does_work_is_not_static(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "app/page.tsx": "export async function generateViewport() { await db.user.deleteMany(); return {}; }\n" + PAGE})
    assert [r.meta.get("static_page") for r in routes] == [None]


def test_rewrite_destination_with_parameters(tmp_path, js_mode):
    for i, (destination, flagged) in enumerate([
        ("/api/:x", {"/api/a", "/api/:id"}), ("/api/a", {"/api/a", "/api/:id"}), ("/b/a", set()),
    ]):
        text = f"module.exports = {{ rewrites() {{ return [{{ source: '/s', destination: '{destination}' }}]; }} }};\n"
        routes = _routes(tmp_path / str(i), {"next.config.js": text, "app/api/a/route.ts": GET,
                                             "app/api/[id]/route.ts": GET})
        assert {r.path for r in routes if "prefix_unverified" in r.meta} == flagged, destination


def test_base_path_that_is_off_is_not_flagged(tmp_path, js_mode):
    for i, value in enumerate(["false", "null", "undefined"]):
        routes = _routes(tmp_path / str(i), {"next.config.js": f"module.exports = {{ basePath: {value} }};\n",
                                             "app/a/route.ts": GET})
        assert [(r.path, "prefix_unverified" in r.meta) for r in routes] == [("/a", False)], value


def test_export_that_is_open_to_change_is_unresolved(tmp_path, js_mode):
    routes = _routes(tmp_path, {"app/a/route.js": "exports.GET = async () => 1;\npatch(exports);\n"})
    assert [r.meta.get("handler_unresolved") for r in routes] == [True]


def test_escaped_or_late_directive_is_not_one(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "a.ts": "'use\\x20server';\nexport async function f() {}\n",
        "b.ts": "import x from 'x';\n'use server';\nexport async function f() {}\n",
    })
    assert routes == []


def test_exported_action_with_its_own_directive_is_listed_once(tmp_path, js_mode):
    routes = _routes(tmp_path, {"a.ts": "'use server';\nexport async function f() {\n  'use server';\n}\n"})
    assert [r.path for r in routes] == ["/@action/f"]


def test_named_function_in_a_jsx_attribute_is_inline(tmp_path, js_mode):
    routes = _routes(tmp_path, {"app/x/page.tsx":
                                "export default function P() {\n"
                                "  return <form action={async function save() {\n    'use server';\n  }}></form>;\n}\n"})
    assert sorted(r.path for r in routes) == ["/@action/inline-L2", "/x"]


def test_method_compared_in_an_inner_function_is_listed(tmp_path, js_mode):
    got = _methods_of(tmp_path, {"a": _pages_handler(
        "  const preflight = () => req.method === 'OPTIONS';\n  if (preflight()) return res.end();\n"
        "  await db.remove(req.body);")})
    assert got == {"a": ",".join(ALL + ["OPTIONS"])}


def test_file_nested_too_deeply_is_noted(tmp_path, js_mode):
    _, _, model = _run(tmp_path, {**NEXT, "lib/a.js": "const x = " + "[" * 3000 + "]" * 3000 + ";\n"})
    assert "lib/a.js:1" in _notes(model, "server actions in them")[0]


def test_config_in_a_test_directory_makes_no_app(tmp_path, js_mode):
    _, context, _ = _run(tmp_path, {**NEXT, "__tests__/next.config.js": "module.exports = {};\n",
                                    "build/next.config.js": "module.exports = {};\n", "app/a/route.ts": GET})
    assert context.roots == [""]
