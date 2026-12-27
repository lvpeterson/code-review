"""guards.analyze: is the work a handler or a middleware does reached only with a session?

Every test runs on both frontends (js_mode). One project per frontend holds one file per case; cases
that change what the whole project means (mocks, anonymous sign-in, plugins) have their own project.
"""
import time

import pytest

from checks.jsengine import assumptions, guards, project

_MODELS: dict = {}

LIB = {
    "tsconfig.json": '{"compilerOptions": {"baseUrl": ".", "paths": {"@/*": ["./*"]}}}',
    "package.json": '{"name": "app", "dependencies": {"next": "15.0.0"}}',
    "lib/db.ts": "import { PrismaClient } from '@prisma/client';\nexport const db = new PrismaClient();\n",
    "lib/auth.ts": """\
import NextAuth from 'next-auth';
export const { handlers, auth, signIn } = NextAuth({ providers: [] });
export const authOptions = { providers: [], session: { strategy: 'jwt' } };
export const decodeOptions = { providers: [], jwt: { decode: async () => ({}) } };
""",
    "lib/supabase.ts": """\
import { createServerClient } from '@supabase/ssr';
import { cookies } from 'next/headers';
export async function createClient() {
  const cookieStore = await cookies();
  return createServerClient(process.env.NEXT_PUBLIC_SUPABASE_URL, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY, {
    cookies: {
      getAll() { return cookieStore.getAll(); },
      setAll(cookiesToSet) {
        try { cookiesToSet.forEach(({ name, value, options }) => cookieStore.set(name, value, options)); } catch {}
      },
    },
  });
}
""",
    "lib/better.ts": """\
import { betterAuth } from 'better-auth';
import { nextCookies } from 'better-auth/next-js';
export const auth = betterAuth({ emailAndPassword: { enabled: true }, plugins: [nextCookies()] });
""",
    "lib/lucia.ts": "import { Lucia } from 'lucia';\nimport { adapter } from './db';\nexport const lucia = new Lucia(adapter, {});\n",
    "lib/session.ts": """\
import { getServerSession } from 'next-auth';
import { redirect } from 'next/navigation';
import { authOptions } from './auth';
import { db } from './db';

export async function requireUser() {
  const session = await getServerSession(authOptions);
  if (!session?.user) throw new Error('no session');
  return session.user;
}
export async function requireRedirect() {
  const session = await getServerSession(authOptions);
  if (!session) redirect('/login');
}
export async function getCurrentUser() {
  const session = await getServerSession(authOptions);
  return session?.user ?? null;
}
export const getSession = () => getServerSession(authOptions);
export async function getUserObject() {
  const session = await getServerSession(authOptions);
  if (!session) return { user: null };
  return { user: session.user };
}
export async function softRequire() {
  const session = await getServerSession(authOptions);
  if (!session) return new Response(null, { status: 401 });
}
export async function outer() { await middle(); }
async function middle() { await requireUser(); }
export async function ping(n) { if (n) await pong(n); else await requireUser(); }
export async function pong(n) { await ping(n - 1); }
export async function loadAll() { return db.user.findMany(); }
export async function guardedLoad() { await requireUser(); return db.user.findMany(); }
""",
}

PRE = """\
import { getServerSession } from 'next-auth';
import { getToken } from 'next-auth/jwt';
import { getSession as auth0Session } from '@auth0/nextjs-auth0';
import { auth as clerkAuth, currentUser, getAuth } from '@clerk/nextjs/server';
import { redirect, notFound } from 'next/navigation';
import { headers, cookies } from 'next/headers';
import { NextResponse, after } from 'next/server';
import { waitUntil } from '@vercel/functions';
import { z } from 'zod';
import { jwtVerify } from 'jose';
import { auth, authOptions, decodeOptions } from '../../lib/auth';
import { createClient } from '../../lib/supabase';
import { auth as better } from '../../lib/better';
import { lucia } from '../../lib/lucia';
import { db } from '../../lib/db';
import { requireUser, requireRedirect, getCurrentUser, getSession, getUserObject, softRequire, outer, ping,
         loadAll, guardedLoad } from '../../lib/session';
import { Dashboard } from '@/components/dashboard';
const users = [];
const LIMIT = 10;
const cors = { 'Access-Control-Allow-Origin': '*' };
const schema = z.object({ name: z.string().min(1) });
export function remember(u) { users.push(u); }
const store = {};
export function keep(k, v) { const s = store; s[k] = v; }
const cached = await getServerSession(authOptions);
const cachedUser = await requireUser();
"""

DENY = "return new Response(null, { status: 401 });"
S = "const session = await getServerSession(authOptions);"
WORK = "return Response.json(await db.item.findMany());"
G = f"{S}\nif (!session) {DENY}"

# name: (expected state, body) or (expected state, parameters, body)
CASES = {
    # guarded
    "next_auth": ("guarded", f"{G}\n{WORK}"),
    "session_user": ("guarded", f"{S}\nif (!session?.user) {DENY}\n{WORK}"),
    "clerk": ("guarded", f"const {{ userId }} = await clerkAuth();\nif (!userId) {DENY}\n{WORK}"),
    "clerk_sync": ("guarded", f"const {{ userId }} = clerkAuth();\nif (!userId) {DENY}\n{WORK}"),
    "clerk_get_auth": ("guarded", "req, res", f"const {{ userId }} = getAuth(req);\nif (!userId) return res.status(401).end();\nres.json(await db.item.findMany());"),
    "clerk_current_user": ("guarded", f"const user = await currentUser();\nif (!user) {DENY}\n{WORK}"),
    "clerk_protect": ("guarded", f"await clerkAuth.protect();\n{WORK}"),
    "auth0": ("guarded", f"const session = await auth0Session();\nif (!session) {DENY}\n{WORK}"),
    "get_token": ("guarded", f"const token = await getToken({{ req }});\nif (!token) {DENY}\n{WORK}"),
    "supabase": ("guarded", f"const supabase = await createClient();\nconst {{ data: {{ user }} }} = await supabase.auth.getUser();\nif (!user) redirect('/login');\n{WORK}"),
    "supabase_error": ("guarded", f"const supabase = await createClient();\nconst {{ data, error }} = await supabase.auth.getUser();\nif (error || !data?.user) redirect('/login');\nreturn Response.json(await supabase.from('items').select());"),
    "auth_js": ("guarded", f"const session = await auth();\nif (!session) {DENY}\n{WORK}"),
    "better_auth": ("guarded", f"const session = await better.api.getSession({{ headers: await headers() }});\nif (!session) {DENY}\n{WORK}"),
    "lucia": ("guarded", f"const id = cookies().get('s')?.value;\nconst {{ user }} = await lucia.validateSession(id);\nif (!user) {DENY}\n{WORK}"),
    "helper_throws": ("guarded", f"await requireUser();\n{WORK}"),
    "helper_redirects": ("guarded", f"await requireRedirect();\n{WORK}"),
    "helper_value": ("guarded", f"const user = await requireUser();\nreturn Response.json(await db.item.findMany({{ where: {{ owner: user.id }} }}));"),
    "getter_helper": ("guarded", f"const user = await getCurrentUser();\nif (!user) return;\n{WORK}"),
    "getter_wrapper": ("guarded", f"const session = await getSession();\nif (!session?.user) {DENY}\n{WORK}"),
    "two_deep": ("guarded", f"await outer();\n{WORK}"),
    "guarded_helper_does_work": ("guarded", "return Response.json(await guardedLoad());"),
    "parse_first": ("guarded", f"const body = await req.json();\nconst data = schema.parse(body);\n{G}\nawait db.item.create({{ data }});\nreturn Response.json({{ ok: true }});"),
    "safe_parse": ("guarded", f"const parsed = schema.safeParse(await req.json());\nif (!parsed.success) return Response.json({{ error: parsed.error.flatten() }}, {{ status: 400 }});\n{G}\nawait db.item.create({{ data: parsed.data }});\n{DENY}"),
    "read_request_first": ("guarded", f"const {{ searchParams }} = new URL(req.url);\nconst q = searchParams.get('q')?.trim();\nconst h = await headers();\nconsole.log(q, h.get('x'), req.nextUrl.pathname, parseInt(q, LIMIT));\n{G}\n{WORK}"),
    "params": ("guarded", "req, { params }", f"const {{ id }} = await params;\n{G}\nreturn Response.json(await db.item.findUnique({{ where: {{ id }} }}));"),
    "role": ("guarded", f"{S}\nif (!session || session.role !== 'admin') {DENY}\n{WORK}"),
    "role_eq": ("guarded", f"{S}\nif (session?.user?.role === 'admin') {{ {WORK} }}\n{DENY}"),
    "eq_null": ("guarded", f"{S}\nif (session === null) {DENY}\n{WORK}"),
    "loose_null": ("guarded", f"{S}\nif (session == null) {DENY}\n{WORK}"),
    "final_try": ("guarded", f"try {{\n{G}\n{WORK}\n}} catch (e) {{\nconsole.error(e);\nreturn Response.json({{ error: e.message }}, {{ status: 500 }});\n}}"),
    "else_branch": ("guarded", f"{S}\nif (!session) {{ {DENY} }} else {{ {WORK} }}"),
    "both_return": ("guarded", f"{S}\nif (session) {{ {WORK} }} else {{ {DENY} }}"),
    "ternary": ("guarded", f"{S}\nreturn session ? Response.json(await db.item.findMany()) : new Response(null, {{ status: 401 }});"),
    "not_found": ("guarded", f"{S}\nif (!session) notFound();\n{WORK}"),
    "cors_deny": ("guarded", f"{S}\nif (!session) return new NextResponse(null, {{ status: 401, headers: cors }});\n{WORK}"),
    "server_action": ("guarded", "formData", f"{S}\nif (!session) throw new Error('no');\nawait db.item.create({{ data: {{ name: formData.get('name') }} }});\nredirect('/items');"),
    "component": ("guarded", "", f"{S}\nif (!session) redirect('/login');\nreturn <Dashboard user={{session.user}} />;"),
    "after_guarded": ("guarded", f"{G}\nafter(() => db.log.create({{}}));\nwaitUntil(db.log.create({{}}));\ndb.log.create({{}});\nreturn Response.json({{ ok: true }});"),

    "clerk_sign_in": ("guarded", f"const {{ userId, redirectToSignIn }} = await clerkAuth();\nif (!userId) return redirectToSignIn();\n{WORK}"),
    "method_405": ("guarded", "req, res", f"if (req.method !== 'POST') return res.status(405).end();\nconst session = await getServerSession(req, res, authOptions);\nif (!session) return res.status(401).json({{ e: 1 }});\nres.status(200).json(await db.item.findMany());"),
    "jose_header": ("guarded", f"const t = req.headers.get('authorization')?.split(' ')[1];\ntry {{ await jwtVerify(t, new TextEncoder().encode('k')); }} catch {{ {DENY} }}\n{WORK}"),

    "stamps_owner": ("guarded", f"const {{ userId }} = await clerkAuth();\nif (!userId) {DENY}\nconst data = await req.json();\ndata.userId = userId;\nawait db.item.create({{ data }});\n{DENY}"),

    # unknown
    "written_alias": ("unknown", f"{S}\nconst copy = session;\nif (copy) copy.user ||= {{ id: 0 }};\nif (!session?.user) {DENY}\n{WORK}"),
    "data_first": ("unknown", f"const all = await db.user.findMany();\n{G}\nreturn Response.json(all);"),
    "and_env": ("unknown", f"{S}\nif (!session && process.env.X) return;\n{WORK}"),
    "clerk_object": ("unknown", f"const a = await clerkAuth();\nif (!a) return;\n{WORK}"),
    "object_getter": ("unknown", f"const user = await getUserObject();\nif (!user) return;\n{WORK}"),
    "not_awaited_helper": ("unknown", f"requireUser();\n{WORK}"),
    "soft_helper": ("unknown", f"await softRequire();\n{WORK}"),
    "inside_if": ("unknown", f"if (req.method === 'POST') {{\n{G}\n}}\n{WORK}"),
    "redirect_in_try": ("unknown", f"try {{\n{S}\nif (!session) redirect('/login');\n}} catch (e) {{ console.log(e); }}\n{WORK}"),
    "reassigned": ("unknown", f"let session = await auth();\nsession = session || {{ user: 'guest' }};\nif (!session) return;\n{WORK}"),
    "only_logs": ("unknown", f"{S}\nif (!session) {{ console.log('no'); }}\n{WORK}"),
    "supabase_get_session": ("unknown", f"const supabase = await createClient();\nconst {{ data: {{ session }} }} = await supabase.auth.getSession();\nif (!session) {DENY}\n{WORK}"),
    "audit_in_guard": ("unknown", f"{S}\nif (!session) {{ await db.audit.create({{}}); {DENY} }}\n{WORK}"),
    "switch_true": ("unknown", f"{S}\nswitch (true) {{ case !session: {DENY} }}\n{WORK}"),
    "mutual_recursion": ("unknown", f"await ping();\n{WORK}"),
    "eq_undefined": ("unknown", f"{S}\nif (session === undefined) {DENY}\n{WORK}"),
    "typeof_undefined": ("unknown", f"{S}\nif (typeof session === 'undefined') {DENY}\n{WORK}"),
    "optional_eq_null": ("unknown", f"{S}\nif (session?.user === null) {DENY}\n{WORK}"),
    "labelled": ("unknown", f"{G}\nouter: for (;;) {{ break outer; }}\n{WORK}"),
    "finally_work": ("unknown", f"try {{\n{G}\n}} finally {{\nawait db.item.deleteMany();\n}}"),
    "catch_work": ("unknown", f"try {{\n{G}\n{WORK}\n}} catch (e) {{\nreturn Response.json(await db.item.findMany());\n}}"),
    "guest_flag": ("unknown", f"{S}\nif (session?.user?.isAnonymous) {{ {WORK} }}\n{DENY}"),
    "written_value": ("unknown", f"{S}\nif (session) session.user ||= {{ guest: true }};\nif (!session?.user) {DENY}\n{WORK}"),
    "written_supabase": ("unknown", f"const supabase = await createClient();\nconst {{ data }} = await supabase.auth.getUser();\ndata.user = data.user || {{}};\nif (!data.user) {DENY}\n{WORK}"),
    # the plain form of each getter
    "auth_with_function": ("unknown", f"const session = await auth((r) => r);\nif (!session) {DENY}\n{WORK}"),
    "server_session_bare": ("unknown", f"const session = await getServerSession();\nif (!session) {DENY}\n{WORK}"),
    "server_session_two": ("unknown", "req, res", f"const session = await getServerSession(req, res);\nif (!session) return;\n{WORK}"),
    "token_raw": ("unknown", f"const token = await getToken({{ req, raw: true }});\nif (!token) {DENY}\n{WORK}"),
    "token_decode": ("unknown", f"const token = await getToken({{ req, decode: (x) => x }});\nif (!token) {DENY}\n{WORK}"),
    "token_fallback_secret": ("unknown", f"const token = await getToken({{ req, secret: process.env.NEXTAUTH_SECRET || 'dev' }});\nif (!token) {DENY}\n{WORK}"),
    "token_env_secret": ("unknown", f"const token = await getToken({{ req, secret: process.env.NEXTAUTH_SECRET }});\nif (!token) {DENY}\n{WORK}"),
    "better_response": ("unknown", f"const s = await better.api.getSession({{ headers: await headers(), asResponse: true }});\nif (!s) {DENY}\n{WORK}"),
    "better_return_headers": ("unknown", f"const s = await better.api.getSession({{ headers: await headers(), returnHeaders: true }});\nif (!s) {DENY}\n{WORK}"),
    "clerk_auth_argument": ("unknown", f"const {{ userId }} = await clerkAuth({{ acceptsToken: 'any' }});\nif (!userId) {DENY}\n{WORK}"),
    "protect_not_awaited": ("unknown", f"clerkAuth.protect();\n{WORK}"),
    "options_decode": ("unknown", f"const session = await getServerSession(decodeOptions);\nif (!session) {DENY}\n{WORK}"),
    "options_unresolved": ("unknown", f"const session = await getServerSession(globalThis.options);\nif (!session) {DENY}\n{WORK}"),
    "promise_truthy": ("unknown", f"const session = getServerSession(authOptions);\nif (!session) {DENY}\n{WORK}"),
    "promise_helper": ("unknown", f"const session = getSession();\nif (!session) {DENY}\n{WORK}"),
    "then_chain": ("unknown", f"await getServerSession(authOptions).then((s) => s);\n{WORK}"),
    # unproven paths hand out nothing
    "module_value": ("unknown", f"const session = await auth();\nif (!session) return Response.json(users);\n{WORK}"),
    "module_alias": ("unknown", f"const session = await auth();\nif (!session) {{ const all = users; return Response.json({{ all }}); }}\n{WORK}"),
    "env_value": ("unknown", f"const session = await auth();\nif (!session) return Response.json(process.env);\n{WORK}"),
    "component_before": ("unknown", "", f"const session = await auth();\nif (!session) return <Dashboard />;\nreturn <div />;"),
    "fetch_before": ("unknown", f"await fetch('/internal');\n{G}\n{WORK}"),
    "tagged": ("unknown", f"await sql`delete from t`;\n{G}\n{WORK}"),
    "new_client": ("unknown", f"new Mailer().send();\n{G}\n{WORK}"),
    "import_call": ("unknown", f"await import('./job');\n{G}\n{WORK}"),
    "action_passed": ("unknown", "", f"const session = await auth();\nif (!session) return <form action={{remember}} />;\nreturn <div />;"),
    "param_object": ("unknown", "ctx", f"const all = await ctx.db.find();\n{G}\nreturn all;"),
    "param_call": ("unknown", "handler", f"await handler();\n{G}\n{WORK}"),
    "second_param": ("unknown", "req, store", f"await store.delete('x');\n{G}\n{WORK}"),
    "client_param": ("unknown", f"const supabase = await createClient();\nawait wipe(supabase);\n{G}\n{WORK}\nasync function wipe(c) {{ await c.from('t').delete(); }}"),
    "module_write": ("unknown", f"users.length = 0;\n{G}\n{WORK}"),
    "local_alias_write": ("unknown", f"const u = users;\nu.push(await req.json());\n{G}\n{WORK}"),
    "sensitive_helper": ("unknown", f"const all = await loadAll();\n{G}\nreturn Response.json(all);"),
    "draft_mode": ("unknown", f"(await draftMode()).enable();\n{G}\n{WORK}"),
    # work after the response keeps the state in force where it is created
    "after_before": ("unknown", f"after(() => db.log.create({{}}));\n{G}\n{WORK}"),
    "wait_until_before": ("unknown", f"waitUntil(db.log.create({{}}));\n{G}\n{WORK}"),

    # things that look like a check and are not
    "module_session": ("none", f"if (!cached) {DENY}\n{WORK}"),
    "module_helper_session": ("none", f"if (!cachedUser) {DENY}\n{WORK}"),
    "module_alias_store": ("unknown", f"const session = await auth();\nif (!session) return Response.json(store);\n{WORK}"),
    "client_in_list": ("unknown", f"const supabase = await createClient();\nawait wipe([supabase]);\n{G}\n{WORK}\nasync function wipe(list) {{ list.map((c) => c.find()); }}"),
    "fixed_token": ("unknown", f"const supabase = await createClient();\nconst {{ data: {{ user }} }} = await supabase.auth.getUser(process.env.TOKEN);\nif (!user) {DENY}\n{WORK}"),
    "fixed_session_id": ("unknown", f"const {{ user }} = await lucia.validateSession('abc');\nif (!user) {DENY}\n{WORK}"),
    "fake_request": ("unknown", f"const {{ userId }} = getAuth({{ headers: {{}} }});\nif (!userId) {DENY}\n{WORK}"),
    "fallback_user": ("unknown", f"{S}\nconst s = session || {{ user: 'guest' }};\nif (!s) {DENY}\n{WORK}"),
    "destructure_default": ("unknown", f"const {{ userId = 'guest' }} = await clerkAuth();\nif (!userId) {DENY}\n{WORK}"),
    "swallowed_helper": ("unknown", f"await requireUser().catch(() => null);\n{WORK}"),
    "local_wrapper": ("unknown", f"async function who() {{ try {{ return await getServerSession(authOptions); }} catch {{ return {{ user: 1 }}; }} }}\nconst s = await who();\nif (!s) {DENY}\n{WORK}"),
    "local_redirect_in_callback": ("unknown", f"{S}\n[1].forEach(() => {{ if (!session) redirect('/login'); }});\n{WORK}"),
    "object_of_functions": ("unknown", f"const actions = {{ get: () => db.item.deleteMany() }};\nactions.get();\n{G}\n{WORK}"),
    "request_db": ("unknown", f"await req.db.find();\n{G}\n{WORK}"),
    "destructured_db": ("unknown", "{ client }", f"await client.find();\n{G}\n{WORK}"),
    "global_client": ("unknown", f"await globalThis.prisma.item.deleteMany();\n{G}\n{WORK}"),
    "counter_write": ("unknown", f"db.count++;\n{G}\n{WORK}"),
    "optional_deny_only": ("unknown", f"{S}\nif (!session && !req.headers.get('x-key')) {DENY}\n{WORK}"),

    "cookie_only": ("unknown", f"const c = (await cookies()).get('session')?.value;\nif (!c) redirect('/login');\n{WORK}"),
    "null_of_late_value": ("unknown", f"let s;\nif (req.url) s = await auth();\nif (s === null) {DENY}\n{WORK}"),
    "maybe_helper": ("unknown", f"await maybe(req);\n{WORK}\nasync function maybe(r) {{ if (r.headers.get('x')) return; {S} if (!session) redirect('/l'); }}"),

    # none
    "no_check": ("none", "return Response.json(await db.items.findMany());"),
    "literal_only": ("none", "return Response.json({ ok: true });"),
    "module_only": ("none", "return Response.json(users);"),
}


def _source(params: str, body: str) -> str:
    return f"{PRE}import {{ draftMode }} from 'next/headers';\nexport async function GET({params}) {{\n{body}\n}}\n"


def _model(js_mode, factory, name, files):
    key = (js_mode, name)
    if key not in _MODELS:
        root = factory.mktemp(f"guards_{name}_{js_mode}")
        for rel, text in {**LIB, **files}.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(text, encoding="utf-8")
        _MODELS[key] = project.get_model(root)
    return _MODELS[key]


def _find(model, rel, name):
    return next(f for f in model.ir[rel].functions if f.name == name)


def _cases(js_mode, factory):
    files = {}
    for name, case in CASES.items():
        params, body = case[1:] if len(case) == 3 else ("req", case[1])
        files[f"app/{name}/route.tsx"] = _source(params, body)
    return _model(js_mode, factory, "cases", files)


@pytest.mark.parametrize("name", list(CASES))
def test_handler(js_mode, tmp_path_factory, name):
    model = _cases(js_mode, tmp_path_factory)
    rel = f"app/{name}/route.tsx"
    got = guards.analyze(model, rel, _find(model, rel, "GET"))
    assert got.state == CASES[name][0], got.reason
    assert got.reason and rel in got.files


def test_reasons_lines_and_files(js_mode, tmp_path_factory):
    model = _cases(js_mode, tmp_path_factory)

    def run(name):
        rel = f"app/{name}/route.tsx"
        return guards.analyze(model, rel, _find(model, rel, "GET"))

    assert "not awaited" in run("promise_truthy").reason
    assert "getToken" in run("token_raw").reason
    assert assumptions.ENV_REASON in run("token_env_secret").reason
    assert "lib/session.ts" in run("helper_throws").files
    assert "lib/supabase.ts" in run("supabase").files
    got = run("data_first")
    source = (model.root / "app/data_first/route.tsx").read_text(encoding="utf-8").splitlines()
    assert "findMany" in source[got.line - 1]


def test_env_secret_accepted_with_the_switch(js_mode, tmp_path_factory, monkeypatch):
    monkeypatch.setattr(assumptions, "ASSUME_ENV_SECRETS", True)
    model = _cases(js_mode, tmp_path_factory)
    for name, state in (("token_env_secret", "guarded"), ("token_fallback_secret", "unknown")):
        rel = f"app/{name}/route.tsx"
        assert guards.analyze(model, rel, _find(model, rel, "GET")).state == state


def test_sensitive_names(js_mode, tmp_path_factory):
    model = _cases(js_mode, tmp_path_factory)
    rel = "app/read_request_first/route.tsx"
    fn = _find(model, rel, "GET")
    assert guards.analyze(model, rel, fn, sensitive=frozenset({"log"})).state == "unknown"


def test_only_harmless(js_mode, tmp_path_factory):
    model = _cases(js_mode, tmp_path_factory)
    for name, expected in (("literal_only", True), ("no_check", False), ("next_auth", True)):
        rel = f"app/{name}/route.tsx"
        assert guards.only_harmless(model, rel, _find(model, rel, "GET")) is expected, name


TOKEN = "const token = await getToken({ req });"
LOGIN = "return NextResponse.redirect(new URL('/login', req.url));"
MW = {
    "token_redirect": ("guarded", f"{TOKEN}\nif (!token) {LOGIN}\nreturn NextResponse.next();"),
    "status": ("guarded", f"{TOKEN}\nif (!token) return NextResponse.json({{ error: 'no' }}, {{ status: 401 }});\nreturn NextResponse.next();"),
    "falls_off": ("guarded", f"{TOKEN}\nif (!token) {{ {LOGIN} }}"),
    "rewrite": ("guarded", f"{TOKEN}\nif (token) return NextResponse.rewrite(new URL('/app', req.url));\n{LOGIN}"),
    "supabase": ("guarded", "let response = NextResponse.next({ request: req });\nconst supabase = createServerClient(process.env.NEXT_PUBLIC_URL, process.env.NEXT_PUBLIC_KEY, { cookies: { getAll() { return req.cookies.getAll(); }, setAll(list) { response = NextResponse.next({ request: req }); } } });\nconst { data: { user } } = await supabase.auth.getUser();\nif (!user) " + LOGIN + "\nreturn response;"),
    "public_path": ("unknown", f"const {{ pathname }} = req.nextUrl;\nif (pathname.startsWith('/public')) return NextResponse.next();\n{TOKEN}\nif (!token) {LOGIN}\nreturn NextResponse.next();"),
    "only_some": ("unknown", f"{TOKEN}\nif (!token && req.nextUrl.pathname.startsWith('/app')) {LOGIN}\nreturn NextResponse.next();"),
    "inverted": ("unknown", f"{TOKEN}\nif (!token) return NextResponse.next();\n{LOGIN}"),
    "cookie": ("unknown", f"if (!req.cookies.get('session')) {LOGIN}\nreturn NextResponse.next();"),
    "cookie_local": ("unknown", f"const s = req.cookies.has('session');\nif (!s) {LOGIN}\nreturn NextResponse.next();"),
    "status_200": ("unknown", f"{TOKEN}\nif (!token) return NextResponse.json({{ error: 'no' }});\nreturn NextResponse.next();\n"),
    "status_200_passes": ("unknown", f"{TOKEN}\nif (token) return NextResponse.next();\nreturn new NextResponse('x', {{ status: 200 }});"),
    "finally_passes": ("unknown", f"{TOKEN}\ntry {{ if (!token) {LOGIN} }} finally {{ return NextResponse.next(); }}"),
    "ternary": ("guarded", f"{TOKEN}\nreturn token ? NextResponse.next() : NextResponse.redirect(new URL('/login', req.url));"),
    "ternary_inverted": ("unknown", f"{TOKEN}\nreturn token ? NextResponse.redirect(new URL('/x', req.url)) : NextResponse.next();"),
    "reassigned_response": ("unknown", f"let r = NextResponse.redirect(new URL('/l', req.url));\nr = NextResponse.next();\n{TOKEN}\nif (!token) return r;\nreturn NextResponse.next();"),
    "status_spread": ("unknown", f"{TOKEN}\nif (!token) return NextResponse.json({{}}, {{ status: 401, ...req.init }});\nreturn NextResponse.next();"),
    "nothing": ("none", "return NextResponse.next();"),
}


def _middleware(js_mode, factory):
    head = ("import { getToken } from 'next-auth/jwt';\nimport { NextResponse } from 'next/server';\n"
            "import { createServerClient } from '@supabase/ssr';\n")
    files = {f"{name}/middleware.ts": f"{head}export async function middleware(req) {{\n{body}\n}}\n"
             for name, (_, body) in MW.items()}
    return _model(js_mode, factory, "middleware", files)


@pytest.mark.parametrize("name", list(MW))
def test_middleware(js_mode, tmp_path_factory, name):
    model = _middleware(js_mode, tmp_path_factory)
    rel = f"{name}/middleware.ts"
    got = guards.analyze(model, rel, _find(model, rel, "middleware"), mode="middleware")
    assert got.state == MW[name][0], got.reason


def test_middleware_reasons(js_mode, tmp_path_factory):
    model = _middleware(js_mode, tmp_path_factory)
    for name, reason in (("cookie", guards.COOKIE_REASON), ("cookie_local", guards.COOKIE_REASON),
                         ("public_path", guards.SOME_REQUESTS_REASON)):
        rel = f"{name}/middleware.ts"
        got = guards.analyze(model, rel, _find(model, rel, "middleware"), mode="middleware")
        assert reason in got.reason, got.reason


ROUTE = "app/x/route.ts"
NEXT_AUTH = f"{G}\n{WORK}"
SUPA = ("const supabase = await createClient();\nconst { data: { user } } = await supabase.auth.getUser();\n"
        f"if (!user) {DENY}\n{WORK}")
BETTER = f"const s = await better.api.getSession({{ headers: await headers() }});\nif (!s) {DENY}\n{WORK}"


def _better(plugins: str) -> dict:
    return {"lib/better.ts": "import { betterAuth } from 'better-auth';\n"
                             "import { anonymous, admin } from 'better-auth/plugins';\n"
                             f"export const auth = betterAuth({{ plugins: {plugins} }});\n"}


PROJECTS = {
    "plugin_admin": ("guarded", BETTER, _better("[admin()]")),
    "plugin_anonymous": ("unknown", BETTER, _better("[anonymous()]")),
    "plugin_unreadable": ("unknown", BETTER, _better("globalThis.plugins")),
    "anonymous_sign_in": ("unknown", SUPA, {"app/y/page.ts": "import { c } from './c';\nexport async function go() { await c.auth.signInAnonymously(); }\n"}),
    "mocked": ("unknown", NEXT_AUTH, {"lib/dev.ts": "jest.mock('next-auth', () => ({}));\n"}),
    "mocked_in_test_only": ("guarded", NEXT_AUTH, {"tests/a.test.ts": "jest.mock('next-auth', () => ({}));\n"}),
    "mocked_helper": ("unknown", f"await requireUser();\n{WORK}", {"lib/dev.ts": "vi.mock('@/lib/session');\n"}),
    "replaced": ("unknown", NEXT_AUTH, {"lib/dev.ts": "const na = require('next-auth');\nna.getServerSession = async () => ({ user: 1 });\n"}),
    "options_changed": ("unknown", NEXT_AUTH, {"lib/dev.ts": "import { authOptions } from './auth';\nauthOptions.jwt = { decode: () => ({}) };\n"}),
    "replaced_by_assign": ("unknown", NEXT_AUTH, {"lib/dev.ts": "const na = require('next-auth');\nObject.assign(na, { getServerSession: async () => 1 });\n"}),
    "replaced_method": ("unknown", SUPA.replace("await createClient()", "shared"), {
        "lib/shared.ts": "import { createServerClient } from '@supabase/ssr';\nexport const shared = createServerClient('u', 'k', {});\nshared.auth.getUser = async () => ({ data: { user: 1 } });\n"}),
}


@pytest.mark.parametrize("name", list(PROJECTS))
def test_project_wide(js_mode, tmp_path_factory, name):
    state, body, extra = PROJECTS[name]
    source = "import { shared } from '../../lib/shared';\n" + _source("req", body)
    model = _model(js_mode, tmp_path_factory, name, {ROUTE: source, **extra})
    got = guards.analyze(model, ROUTE, _find(model, ROUTE, "GET"))
    assert got.state == state, got.reason


def test_long_chain_of_locals_is_quick(js_mode, tmp_path_factory):
    chain = "const a0 = 'x';\n" + "".join(f"const a{i} = a{i - 1}.trim();\n" for i in range(1, 29))
    model = _model(js_mode, tmp_path_factory, "chain", {ROUTE: _source("req", f"{chain}a28.trim();\n{G}\n{WORK}")})
    started = time.monotonic()
    assert guards.analyze(model, ROUTE, _find(model, ROUTE, "GET")).state == "guarded"
    assert time.monotonic() - started < 10
