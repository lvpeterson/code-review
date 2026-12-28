"""guards.analyze: is the work a handler or a middleware does reached only with a session?

Every test runs on both frontends (js_mode). One project per frontend holds one file per case; cases
that change what the whole project means (mocks, anonymous sign-in, plugins) have their own project.
"""
import time

import pytest

from checks.jsengine import assumptions, flow, guards, project
from test_js_auth import _hidden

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
export const opaqueJwtOptions = { providers: [], jwt: makeJwt() };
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
    "lib/dal.ts": """\
import { cache } from 'react';
import { getServerSession } from 'next-auth';
import { redirect } from 'next/navigation';
import { auth, authOptions } from './auth';
export const cachedGetUser = cache(async () => {
  const session = await getServerSession(authOptions);
  return session?.user ?? null;
});
export const cachedVerify = cache(async () => {
  const session = await getServerSession(authOptions);
  if (!session) redirect('/login');
  return session;
});
export const cachedAuth = cache(auth);
export const wrappedUser = keepWarm(async () => {
  const session = await getServerSession(authOptions);
  return session?.user ?? null;
});
""",
    "lib/clean.ts": """\
import { db } from './db';
import { redirect } from 'next/navigation';
import { createClient } from './supabase';
export class ReportError extends Error { constructor(m) { super(m); db.log.deleteMany(); } }
export class PlainError extends Error { constructor(m) { super(m); this.name = 'PlainError'; } }
export async function list() { return (await db.item.findMany() ?? []).map((x) => x.id); }
export async function clean() { await db.delete('x'); [1].map((db) => db); }
export function note() { console.log(1); }
export class BaseError extends Error { constructor() { super(); db.log.deleteMany(); } }
export class ChildError extends BaseError {}
export async function sweep(t) {
  const supabase = await createClient();
  ['abc'].forEach(async (t) => {
    const { data: { user } } = await supabase.auth.getUser(t);
    if (!user) redirect('/login');
    await db.item.deleteMany();
  });
}
""",
    "lib/schema.ts": """\
import { z } from 'zod';
import { db } from './db';
export const ImportedUnique = z.object({ email: z.string().refine(async (e) => !(await db.user.findUnique({ where: { e } }))) });
export const CleanBody = z.object({ name: z.string().min(1).refine((v) => v.length > 1) });
""",
    "lib/wrap.ts": """\
import { auth } from './auth';
export const wrapped = () => auth();
export async function wrappedAsync() { return await auth(); }
""",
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
import { auth, authOptions, decodeOptions, opaqueJwtOptions } from '../../lib/auth';
import { cachedGetUser, cachedVerify, cachedAuth, wrappedUser } from '../../lib/dal';
import { ReportError, PlainError, ChildError, list, clean, note, sweep } from '../../lib/clean';
import { Auth0Client } from '@auth0/nextjs-auth0/server';
import { createClient } from '../../lib/supabase';
import { ImportedUnique, CleanBody } from '../../lib/schema';
import { wrapped, wrappedAsync } from '../../lib/wrap';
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
const auth0 = new Auth0Client();
const limits = { max: 1 };
export function bump() { limits.max = 2; }
export const banner = { m: 'x' };
let lastId;
const jwtSecret = process.env.NEXTAUTH_SECRET;
const go = process.env.X ? redirect : cookies;
const free = async (e) => !(await db.user.findUnique({ where: { e } }));
const Unique = z.string().refine(free);
const Inline = z.string().refine(async (e) => !(await db.user.findUnique({ where: { e } })));
const Nested = z.object({ email: Inline });
const Transforms = z.string().transform(async (id) => db.item.delete({ where: { id } }));
const Supers = z.string().superRefine(async (v, c) => { await db.item.deleteMany(); });
const Pre = z.preprocess((v) => { db.item.deleteMany(); return v; }, z.string());
const Caught = z.string().catch(() => db.item.count());
const Defaulted = z.string().default(() => db.item.count());
const Lazy = z.lazy(() => Inline);
const Opaque = z.string().refine(globalThis.check);
const Made = makeSchema();
let Swapped = z.string();
Swapped = Transforms;
const Tree = z.object({ children: z.lazy(() => z.array(Tree)) });
const SHORTEST = 2;
const Base = z.object({ a: z.string().min(SHORTEST).max(9, { message: 'x' }), r: z.string().regex(/a/) });
const Issues = z.object({ p: z.string() }).superRefine((v, ctx) => {
  if (v.p.startsWith('x')) ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['p'] });
});
const Trimmed = z.string().transform((s) => s.trim()).transform(Number);
type Base = z.infer<typeof Base>;
class DefaultWorkError extends Error { constructor(m = db.item.deleteMany()) { super(m); } }
class PatternWorkError extends Error { constructor({ a = db.item.count() } = {}) { super(a); } }
class KeyWorkError extends Error { constructor({ [db.item.count()]: a } = {}) { super(a); } }
class LiteralDefaultError extends Error { constructor(m = 'no', { a = 1 } = {}) { super(m); } }
class Matcher { static [Symbol.hasInstance]() { db.item.deleteMany(); return true; } }
class SubMatcher extends Matcher {}
function mark(parts, s) { s.user = { id: 1 }; }
const Duck = { [Symbol.hasInstance]: async () => db.item.deleteMany() };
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
    "auth_js": ("guarded", f"const session = await auth();\nif (!session?.user) {DENY}\n{WORK}"),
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
    "token_env_secret": ("guarded", f"const token = await getToken({{ req, secret: process.env.NEXTAUTH_SECRET }});\nif (!token) {DENY}\n{WORK}"),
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
    "module_value": ("unknown", f"const session = await auth();\nif (!session?.user) return Response.json(users);\n{WORK}"),
    "module_alias": ("unknown", f"const session = await auth();\nif (!session?.user) {{ const all = users; return Response.json({{ all }}); }}\n{WORK}"),
    "env_value": ("unknown", f"const session = await auth();\nif (!session?.user) return Response.json(process.env);\n{WORK}"),
    "component_before": ("unknown", "", f"const session = await auth();\nif (!session?.user) return <Dashboard />;\nreturn <div />;"),
    "fetch_before": ("unknown", f"await fetch('/internal');\n{G}\n{WORK}"),
    "tagged": ("unknown", f"await sql`delete from t`;\n{G}\n{WORK}"),
    "new_client": ("unknown", f"new Mailer().send();\n{G}\n{WORK}"),
    "import_call": ("unknown", f"await import('./job');\n{G}\n{WORK}"),
    "action_passed": ("unknown", "", f"const session = await auth();\nif (!session?.user) return <form action={{remember}} />;\nreturn <div />;"),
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
    "module_alias_store": ("unknown", f"const session = await auth();\nif (!session?.user) return Response.json(store);\n{WORK}"),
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

SB = "const supabase = await createClient();\n"


def _gated(get: str, test: str) -> str:
    return f"{get}\nif ({test}) {DENY}\n{WORK}"


def _no(body: str) -> tuple:
    return ("unknown", body)


def _before(statement: str) -> tuple:
    return ("unknown", f"{statement}\n{G}\n{WORK}")


def _in_deny(statement: str) -> tuple:
    return ("unknown", f"{S}\nif (!session) {{ {statement} }}\n{WORK}")


def _supa_token(argument: str, state="unknown", first="") -> tuple:
    return (state, _gated(f"{SB}{first}const {{ data: {{ user }} }} = await supabase.auth.getUser({argument});", "!user"))


def _changed(statement: str) -> tuple:
    return ("unknown", f"{SB}const r = await supabase.auth.getUser();\n{statement}\nif (!r.data.user) {DENY}\n{WORK}")


def _token_secret(secret: str, state="unknown", first="") -> tuple:
    return (state, f"{first}const token = await getToken({{ req, secret: {secret} }});\nif (!token) {DENY}\n{WORK}")


CASES.update({
    # receivers and getter arguments are evaluated
    "or_receiver": _before("const names = (await db.user.findMany() || []).map((u) => u.name);"),
    "nullish_receiver_deny": _in_deny("return Response.json((await db.user.findMany() ?? []).map((u) => u.name));"),
    "tpl_receiver": _before("const n = `${await db.user.count()}`.trim();"),
    "cond_receiver": _before("const n = (await db.item.deleteMany() ? 'a' : 'b').trim();"),
    "unary_receiver": _before("const n = (!(await db.item.deleteMany())).toString();"),
    "plus_receiver": _before("const n = ('' + (await db.item.deleteMany())).trim();"),
    "await_receiver": _before("const n = (await db.user.count()).toString();"),
    "module_receiver": _in_deny("return Response.json((users || []).slice(0, 5));"),
    "helper_receiver": ("unknown", f"const a = await list();\n{G}\nreturn Response.json(a);"),
    "getter_argument_tag": _no(_gated("const s = await better.api.getSession({ headers: sql`delete` });", "!s")),
    "getter_argument_query": _no(_gated("const s = await better.api.getSession({ headers: await db.item.find() });", "!s")),
    "getter_argument_fallback": _no(_gated("const s = await better.api.getSession({ headers: req.headers || (await db.item.find()) });", "!s")),
    "instanceof_right": _before("const x = req instanceof db.make();"),
    "computed_env": _before("const x = process.env[await db.item.deleteMany()] === 'a';"),
    "static_block": _before("class A { static { db.item.deleteMany(); } }"),
    # names are resolved by scope
    "shadow_callback": _before("[1].map((db) => db);\nawait db.delete('x');"),
    "shadow_block": _before("{ const db = 'x'; console.log(db); }\nawait db.delete('x');"),
    "shadow_module_value": ("unknown", f"{S}\nif (!session) return Response.json(users);\nreturn Response.json([1].map((users) => users));"),
    "shadow_in_helper": ("unknown", f"await clean();\n{G}\n{WORK}"),
    "real_shadow": ("guarded", f"{G}\nreturn Response.json(await db.$transaction(async (db) => db.item.findMany()));"),
    # patterns
    "pattern_default": _before("const { limit = await db.item.count() } = await req.json();"),
    "parameter_like_default": _before("const { a = await db.item.deleteMany() } = req;"),
    "assign_pattern_default": _before("let limit; ({ limit = db.item.count() } = req);"),
    "forof_default": _before("for (const { a = db.item.deleteMany() } of [req]) {}"),
    "catch_pattern_default": _before("try { JSON.parse(req.url); } catch ({ message = db.item.deleteMany() }) {}"),
    "pattern_computed": _before("const { [await db.item.count()]: z } = req;"),
    # Clerk null comparisons
    "clerk_null_awaited": ("guarded", _gated("const { userId } = await clerkAuth();", "userId === null")),
    "clerk_null_not_awaited": _no(_gated("const { userId } = clerkAuth();", "userId === null")),
    "clerk_get_auth_null": _no(_gated("const { userId } = await getAuth(req);", "userId === null")),
    # next-auth v5 proves at `user` and below
    "v5_bare": _no(_gated("const session = await auth();", "!session")),
    "v5_null": _no(_gated("const session = await auth();", "session === null")),
    "v5_id": ("guarded", _gated("const session = await auth();", "!session?.user?.id")),
    "v4_bare": ("guarded", G + "\n" + WORK),
    # credentials must come from the request
    "supa_token_header": _supa_token("req.headers.get('authorization')", "guarded"),
    "supa_token_bearer": _supa_token("t", "guarded", "const t = req.headers.get('authorization')?.replace('Bearer ', '');\n"),
    "supa_token_body": _supa_token("token", "guarded", "const { token } = await req.json();\n"),
    "supa_token_module": _supa_token("store.token"),
    "supa_token_template": _supa_token("`${process.env.T}`"),
    "supa_token_trimmed_literal": _supa_token("'abc'.trim()"),
    "supa_token_also_literal": _supa_token("t", first="let t = req.headers.get('a'); if (!t) t = 'abc';\n"),
    "supa_token_function": ("unknown", _supa_token("getDefault()")[1] + "\nfunction getDefault() { return 'x'; }"),
    "supa_token_replaced": _supa_token("req.url.replace(/.*/, 'abc')"),
    "supa_token_written_request": _supa_token("req.token", first="req.token = 'abc';\n"),
    "supa_token_fallback": _supa_token("req.headers.get('a') || process.env.T"),
    "lucia_object_member": _no(_gated("const o = { id: 'x' };\nconst { session } = await lucia.validateSession(o.id);", "!session")),
    "lucia_request_cookie": ("guarded", _gated("const { session } = await lucia.validateSession(req.cookies.get('s').value);", "!session")),
    "token_in_helper": ("guarded", f"await check(req.headers.get('authorization'));\n{WORK}\nasync function check(t) {{ {SB}const {{ data: {{ user }} }} = await supabase.auth.getUser(t); if (!user) redirect('/l'); }}"),
    "fixed_token_in_helper": ("unknown", f"await check(req.url && process.env.T);\n{WORK}\nasync function check(t) {{ {SB}const {{ data: {{ user }} }} = await supabase.auth.getUser(t); if (!user) redirect('/l'); }}"),
    # a changed session value is not a session value
    "changed_by_helper": ("unknown", _changed("fill(r);")[1] + "\nfunction fill(x) { x.data.user = {}; }"),
    "changed_by_pattern": _no(f"{SB}const {{ data }} = await supabase.auth.getUser();\n({{ a: data.user }} = {{ a: 1 }});\nif (!data.user) {DENY}\n{WORK}"),
    "changed_in_callback": _changed("[r.data].forEach((d) => { d.user = 1; });"),
    "changed_through_holder": _changed("const w = { d: r.data };\nw.d.user = 1;"),
    "changed_through_stored": _changed("const w = {};\nw.d = r.data;\nw.d.user = 1;"),
    "changed_through_pattern": _changed("const { data: d } = r;\nd.user = 1;"),
    "changed_through_late_alias": _changed("let d;\nd = r.data;\nd.user = 1;"),
    "changed_by_increment": _changed("r.data.user++;"),
    "changed_after_loop": _changed("for (r.data.user of [1]) {}"),
    "passed_unfollowed": _no(f"{S}\nenrich(session);\nif (!session) {DENY}\n{WORK}"),
    "passed_method": _no(f"{S}\nsession.hydrate();\nif (!session) {DENY}\n{WORK}"),
    "logged_before_check": ("guarded", f"{S}\nconsole.log('s', session?.user);\nif (!session) {DENY}\n{WORK}"),
    "passed_after_check": ("guarded", f"{G}\naudit(session);\nreturn Response.json([1].map((i) => db.item.make(session.user.id)));"),
    "generator_helper": ("none", f"a1();\n{WORK}\nfunction* a1() {{ throw new Error('x'); }}"),
    "async_generator_helper": ("unknown", f"await a1();\n{WORK}\nasync function* a1() {{ await requireUser(); }}"),
    "generator_value": ("none", f"const u = a1();\nif (!u) {DENY}\n{WORK}\nfunction* a1() {{ yield 1; }}"),
    # the plain call form
    "helper_returns_helper": ("guarded", f"await a1();\n{WORK}\nfunction a1() {{ return requireUser(); }}"),
    "optional_getter": _no(_gated("const session = await getServerSession?.(authOptions);", "!session")),
    "optional_helper": _no(f"await requireUser?.();\n{WORK}"),
    "optional_terminator": _no(f"{S}\nif (!session) redirect?.('/');\n{WORK}"),
    "optional_protect": _no(f"await clerkAuth.protect?.();\n{WORK}"),
    # more libraries
    "auth0_client": ("guarded", _gated("const session = await auth0.getSession();", "!session")),
    "auth0_client_request": ("guarded", _gated("const session = await auth0.getSession(req);", "!session?.user")),
    "auth0_client_other": _no(_gated("const session = await auth0.getSession(users);", "!session")),
    "clerk_is_authenticated": ("guarded", _gated("const { isAuthenticated } = await clerkAuth();", "!isAuthenticated")),
    "supa_claims": ("guarded", _gated(f"{SB}const {{ data }} = await supabase.auth.getClaims();\nconst claims = data?.claims;", "!claims")),
    "supa_claims_argument": _no(_gated(f"{SB}const {{ data }} = await supabase.auth.getClaims(process.env.T);", "!data?.claims")),
    "supa_claims_data": _no(_gated(f"{SB}const {{ data }} = await supabase.auth.getClaims();", "!data")),
    # React cache
    "cached_getter_helper": ("guarded", _gated("const user = await cachedGetUser();", "!user")),
    "cached_guard_helper": ("guarded", f"await cachedVerify();\n{WORK}"),
    "cached_getter": ("guarded", _gated("const session = await cachedAuth();", "!session?.user")),
    "cached_not_awaited": _no(_gated("const user = cachedGetUser();", "!user")),
    "wrapped_helper": _no(_gated("const user = await wrappedUser();", "!user")),
    # env secrets for getToken
    "token_env_const": _token_secret("jwtSecret", "guarded"),
    "token_literal_secret": _token_secret("'abc'"),
    "token_empty_secret": _token_secret("''"),
    "token_template_secret": _token_secret("`${process.env.S}`"),
    "token_public_secret": _token_secret("process.env.NEXT_PUBLIC_SECRET"),
    # other work that was taken for harmless
    "parse_on_client": _before("await db.parse('drop');"),
    "parse_on_imported": ("guarded", f"const v = z.string().parse(req.url);\n{G}\n{WORK}"),
    "error_with_work": _before("new ReportError('x');"),
    "plain_error": ("guarded", _gated(S, "!session").replace(DENY, "throw new PlainError('no');")),
    "env_url": _in_deny("return Response.redirect(new URL(process.env.SECRET_URL));"),
    "request_property_out": _in_deny("return Response.json(req.db);"),
    "request_property_sent": ("unknown", "req, res", f"{S}\nif (!session) {{ res.json(req.db); return; }}\n{WORK}"),
    "local_function_parameter": ("unknown", f"{G}\nreturn 1;\nfunction f(c) {{ return c.delete('x'); }}"),
    "member_of_data_delete": _before("await (await req.formData()).get('f').store.delete('x');"),
    "element_delete": _before("const it = [1].find((c) => c); await it.db.delete('x');"),
    # one case per safety condition
    "spread_arguments": _no(_gated("const session = await auth0Session(...users, req);", "!session")),
    "server_session_options_second": ("unknown", _gated("const session = await getServerSession(req, authOptions);", "!session")),
    "auth0_one_argument": _no(_gated("const session = await auth0Session(req);", "!session")),
    "token_without_request": _no(_gated("const token = await getToken({ secret: process.env.S });", "!token")),
    "opaque_jwt_options": _no(_gated("const session = await getServerSession(opaqueJwtOptions);", "!session")),
    "optional_null_data": _no(_gated(f"{SB}const {{ data }} = await supabase.auth.getUser();", "data?.user === null")),
    "promise_null": _no(_gated("const s = getServerSession(authOptions);", "s === null")),
    "written_then_null": _no(_gated(f"{SB}const {{ data }} = await supabase.auth.getUser();\ndata.user = undefined;", "data.user === null")),
    "mixed_terminator": _no(f"{S}\nif (!session) go('/x');\n{WORK}"),
    "changed_constant": _in_deny("return Response.json(limits);"),
    "exported_constant": _in_deny("return Response.json(banner);"),
    "new_only": _before("new Mailer();"),
    "module_assignment": _before("lastId = 1;"),
    "module_delete": _before("delete store.x;"),
    "module_destructured_write": _before("[lastId] = [1];"),
    "reassigned_client_parameter": ("unknown", f"await check(req.headers.get('a'));\n{WORK}\nasync function check(t) {{ t = 'abc'; {SB}const {{ data: {{ user }} }} = await supabase.auth.getUser(t); if (!user) redirect('/l'); }}"),
    "shadowed_client_parameter": ("unknown", "await sweep(req.headers.get('a'));\nreturn Response.json({ ok: true });"),
    "client_value_written": _supa_token("u.searchParams.get('t')", first="const u = new URL(req.url);\nu.search = '?t=abc';\n"),
    "client_body_written": _supa_token("body.token", first="const body = await req.json();\nconst b = body;\nb.token = 'abc';\n"),
    "client_headers_written": _supa_token("req.headers.get('a')", first="req.headers.set('a', 'abc');\n"),
    "function_given_to_getter": _before("await getToken({ req, decode: remember });"),
    "error_with_parent_work": _before("new ChildError();"),
    "request_property_destructured": ("unknown", f"const {{ db: records }} = req;\n{S}\nif (!session) return Response.json(records);\n{WORK}"),
    "request_alias_property": ("unknown", f"const r = req;\n{S}\nif (!session) return Response.json(r.db);\n{WORK}"),
    "global_delete": _before("delete console.log;"),
    "global_assignment": _before("JSON = null;"),
    "env_argument": _in_deny("return Response.json(process.env.SECRET);"),
})


def _early(statement: str, state="unknown") -> tuple:
    """`statement` runs before the check."""
    return (state, f"{statement}\n{G}\n{WORK}")


def _v5(get: str, test="!session?.user", state="guarded") -> tuple:
    return (state, f"{get}\nif ({test}) {DENY}\n{WORK}")


def _split(statement: str, state="unknown") -> tuple:
    return _supa_token("token", state, statement + "\n")


CASES.update({
    # a schema is harmless only when all of it can be read and every function in it is
    **{f"schema_{n.lower()}": _early(f"await {n}.parseAsync(await req.json());")
       for n in ("Unique", "Inline", "Nested", "Transforms", "Supers", "Pre", "Caught", "Defaulted", "Lazy",
                 "Opaque", "Made", "Swapped")},
    "schema_imported": _early("await ImportedUnique.safeParseAsync(await req.json());"),
    "schema_composed": _early("await z.array(Inline).parseAsync(await req.json());"),
    "schema_extended": _early("await Nested.extend({ b: z.string() }).parseAsync(await req.json());"),
    "schema_encode": _early("Transforms.decode(await req.json());"),
    "schema_top_level": _early("await z.parseAsync(Inline, await req.json());"),
    "schema_call": _early("await Inline.parseAsync.call(Inline, await req.json());"),
    "schema_only_work": ("none", "return Response.json(await Inline.safeParseAsync(await req.json()));"),
    "schema_guarded_first": ("guarded", f"{G}\nawait Inline.parseAsync(await req.json());\n{WORK}"),
    **{f"schema_ok_{i}": _early(s, "guarded") for i, s in enumerate((
        "z.object({ a: z.string().min(1).refine((v) => v.length > 1) }).parse(await req.json());",
        "CleanBody.parse(await req.json());",
        "CleanBody.extend({ b: z.string() }).parse(await req.json());",
        "Base.merge(CleanBody).pick({ a: true }).parse(await req.json());",
        "Issues.safeParse(await req.json());",
        "Tree.parse(await req.json());",
        "Trimmed.parse(await req.text());",
        "const b: Base = Base.parse(JSON.parse(await req.text()));",
        "const Local = z.object({ a: z.string() });\nLocal.parse(await req.json());",
    ))},
    # error classes, `instanceof`
    "error_default_work": _in_deny("throw new DefaultWorkError();"),
    "error_pattern_default": _in_deny("throw new PatternWorkError();"),
    "error_computed_key": _in_deny("throw new KeyWorkError();"),
    "error_local_default": _in_deny("class E extends Error { constructor(m, c = db.item.count()) { super(m); } }\nthrow new E('x');"),
    "error_static_block": _in_deny("class E extends Error { static { db.item.deleteMany(); } }\nthrow new E();"),
    "error_static_field": _in_deny("class E extends Error { static x = db.item.deleteMany(); }\nthrow new E();"),
    "error_literal_default": ("guarded", f"{S}\nif (!session) throw new LiteralDefaultError();\n{WORK}"),
    "instanceof_hasinstance": _early("const z1 = req instanceof Matcher;"),
    "instanceof_inherited": _early("const z1 = req instanceof SubMatcher;"),
    "instanceof_object": _early("const z1 = req instanceof Duck;"),
    "instanceof_library": _early("const z1 = req instanceof Request || req instanceof LiteralDefault;\nconsole.log(z1 instanceof z.ZodError);", "guarded"),
    # what is put into a list or an object stays what it was
    **{f"handed_{i}": _early(s) for i, s in enumerate((
        "Object.values({ c: req.db }).map((c) => c.find({}));",
        "Object.entries({ c: req.db }).map(([k, c]) => c.find({}));",
        "Array.from([req.db]).map((c) => c.find({}));",
        "Array.from([req.db], (c) => c.find({}));",
        "Array.of(req.db).forEach((c) => c.find({}));",
        "new Set([req.db]).forEach((c) => c.find({}));",
        "await Promise.resolve(req.db).then((c) => c.find({}));",
        "structuredClone(req.db).find({});",
        "Object.values(req).map((c) => c.find({}));",
        "[req].map((r) => r.db.find({}));",
        "[].concat(req.db).map((c) => c.find({}));",
        "[1].reduce((a) => a.find({}), req.db);",
        "const l = [];\nl.push(req.db);\nl.map((c) => c.find({}));",
        "const o = {};\no.c = req.db;\nObject.values(o).map((c) => c.find({}));",
        "const run = (r) => r.db.find({});\nrun(req);",
    ))},
    **{f"data_{i}": _early(s, "guarded") for i, s in enumerate((
        "const b = await req.json();\nObject.values(b).map((v) => v.trim());",
        "const b = await req.json();\nArray.from(b.ids, (i) => i.trim());",
        "const b = await req.json();\nnew Set(b.tags).forEach((t) => t.trim());",
        "Object.entries(await req.json()).map(([k, v]) => k.trim());",
        "const h = Object.fromEntries(req.headers);\nconsole.log(h, Object.keys(req));",
        "const b = await req.json();\nconst all = ['a'].concat(b.ids);\nall.push(b.id);\nall.map((x) => x.trim());",
        "const b = await req.json();\nconst o = {};\no.name = b.name.trim();\no.at = new Date();\no.tags = b.tags;",
    ))},
    # what a callback hands back is an element of the next list
    "returned_map": _early("[1].map(() => req.db).map((c) => c.find({}));"),
    "returned_object": _early("[1].map(() => ({ c: req.db })).forEach((o) => o.c.find({}));"),
    "returned_then": _early("await Promise.resolve().then(() => req.db).then((c) => c.find({}));"),
    "returned_named": _early("const pick = () => req.db;\n[1].map(pick).map((c) => c.find({}));"),
    "returned_data": _early("const b = await req.json();\nb.ids.map((i) => ({ id: i, raw: b })).map((o) => o.id.trim());", "guarded"),
    "schema_computed_method": _early("const m = req.method;\nawait CleanBody[m](await req.json());"),
    "cookie_set_by_argument": _supa_token("(await cookies()).get('t').value", first="function plant(j) { j.set('t', 'x'); }\nplant(await cookies());\n"),
    # credentials the code sets itself
    "cookie_set_other": _supa_token("c.get('t').value", first="(await cookies()).set('t', 'x');\nconst c = await cookies();\n"),
    "header_set_other": _supa_token("(await headers()).get('t')", first="(await headers()).set('t', 'x');\n"),
    "cookie_set_in_helper": _supa_token("(await cookies()).get('t').value", first="async function plant() { (await cookies()).set('t', 'x'); }\nawait plant();\n"),
    "cookie_set_to_helper": ("unknown", f"(await cookies()).set('t', 'x');\nconst u = await who((await cookies()).get('t').value);\nif (!u) {DENY}\n{WORK}\nasync function who(t) {{ const s = await createClient(); const {{ data: {{ user }} }} = await s.auth.getUser(t); return user ?? null; }}"),
    "cookie_set_after": ("guarded", f"{SB}const c = await cookies();\nconst {{ data: {{ user }} }} = await supabase.auth.getUser(c.get('t').value);\nif (!user) {DENY}\n(await cookies()).set('seen', '1');\n{WORK}"),
    # a thrown session value is handed on
    "thrown_session": ("unknown", f"{S}\ntry {{ throw session; }} catch (s) {{ s.user = {{ id: 1 }}; }}\nif (!session?.user) {DENY}\n{WORK}"),
    "thrown_session_pattern": ("unknown", f"{S}\ntry {{ throw session; }} catch ({{ user }}) {{ user.id = 1; }}\nif (!session?.user) {DENY}\n{WORK}"),
    "thrown_other": ("guarded", f"{S}\ntry {{ throw new Error('x'); }} catch (e) {{ console.log(e); }}\nif (!session?.user) {DENY}\n{WORK}"),
    # first-party wrappers of next-auth v5 `auth()`
    "wrap_arrow": _v5("const getIt = () => auth();\nconst session = await getIt();"),
    "wrap_return": _v5("const getIt = async () => { return await auth(); };\nconst session = await getIt();"),
    "wrap_file": _v5("const session = await wrapped();"),
    "wrap_file_async": _v5("const session = await wrappedAsync();"),
    "wrap_cached": _v5("const session = await cachedAuth();"),
    "wrap_whole": _v5("const session = await wrapped();", "!session", "unknown"),
    "wrap_unawaited": _v5("const session = wrapped();", state="unknown"),
    "wrap_argument": _v5("const getIt = () => auth((r) => r);\nconst session = await getIt();", state="unknown"),
    "wrap_caught": _v5("const getIt = async () => { try { return await auth(); } catch { return { user: 1 }; } };\nconst session = await getIt();", state="unknown"),
    "wrap_mixed": _v5("const getIt = req.url ? wrapped : async () => ({ user: 1 });\nconst session = await getIt();", state="unknown"),
    # one part of a split header
    "split_second": _split("const [, token] = req.headers.get('authorization').split(' ');", "guarded"),
    "split_fallback": _split("const [scheme, token] = (req.headers.get('authorization') ?? '').split(' ');", "guarded"),
    "split_default": _split("const [, token = process.env.SVC] = req.headers.get('authorization').split(' ');"),
    "split_constant": _split("const [, token] = process.env.SVC.split(' ');"),
    "split_other": _split("const [, token] = req.headers.get('authorization').concat(process.env.SVC);"),
    "split_nested": _split("const [[token]] = req.headers.get('authorization').split(' ');"),
    "split_written": _split("let [, token] = req.headers.get('authorization').split(' ');\ntoken = process.env.SVC;"),
    # conditions that had no test
    "module_name_as_parameter": ("unknown", f"[1].map((users) => users);\nusers.push(1);\n{G}\n{WORK}"),
    "hoisted_touch": ("unknown", f"{S}\nfix();\nif (!session?.user) {DENY}\n{WORK}\nfunction fix() {{ new Set([session]); }}"),
    "tagged_session": ("unknown", f"{S}\nif (req.url) {{ await requireUser();\nmark`${{session}}`; }}\nif (!session?.user) {DENY}\n{WORK}"),
    "client_computed": _supa_token("req.headers[LIMIT]"),
    "client_spread": ("unknown", f"async function who(a, t) {{ const s = await createClient(); const {{ data: {{ user }} }} = await s.auth.getUser(t); return user ?? null; }}\nconst u = await who(...['x', 'fixed'], req.headers.get('t'));\nif (!u) {DENY}\n{WORK}"),
})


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


def _analyze(model, rel, name="GET", **kw):
    fn = _find(model, rel, name)
    first = fn.params[0].name if fn.params else None
    kw.setdefault("request", frozenset({first} if first else ()))
    return guards.analyze(model, rel, fn, **kw)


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
    got = _analyze(model, rel)
    assert got.state == CASES[name][0], got.reason
    assert got.reason and rel in got.files


def test_reasons_lines_and_files(js_mode, tmp_path_factory):
    model = _cases(js_mode, tmp_path_factory)

    def run(name):
        rel = f"app/{name}/route.tsx"
        return _analyze(model, rel)

    assert "not awaited" in run("promise_truthy").reason
    assert "getToken" in run("token_raw").reason
    assert "secret" in run("token_literal_secret").reason
    assert "configuration" in run("v5_bare").reason
    assert "keepWarm" in run("wrapped_helper").reason or "wrappedUser" in run("wrapped_helper").reason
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
        assert _analyze(model, rel).state == state


def test_sensitive_names(js_mode, tmp_path_factory):
    model = _cases(js_mode, tmp_path_factory)
    rel = "app/read_request_first/route.tsx"
    fn = _find(model, rel, "GET")
    assert guards.analyze(model, rel, fn, sensitive=frozenset({"log"}), request=frozenset({"req"})).state == "unknown"


def test_only_harmless(js_mode, tmp_path_factory):
    model = _cases(js_mode, tmp_path_factory)
    for name, expected in (("literal_only", True), ("no_check", False), ("next_auth", True)):
        rel = f"app/{name}/route.tsx"
        assert guards.only_harmless(model, rel, _find(model, rel, "GET"), request=frozenset({"req"})) is expected, name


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
    "deny_variable_taken_apart": ("unknown", f"{TOKEN}\nconst {{ headers: r }} = NextResponse.redirect(new URL('/l', req.url));\nif (!token) return r;\nreturn NextResponse.next();"),
    "nothing": ("none", "return NextResponse.next();"),
    "deny_variable": ("guarded", f"{TOKEN}\nconst r = NextResponse.redirect(new URL('/l', req.url));\nr.headers.set('x', 'y');\nif (!token) return r;\nreturn NextResponse.next();"),
    "deny_variable_late": ("unknown", f"let res;\nif (req.url) res = NextResponse.redirect(new URL('/l', req.url));\n{TOKEN}\nif (!token) return res;\nreturn NextResponse.next();"),
    "deny_variable_block": ("unknown", f"{TOKEN}\nif (!token) {{ if (req.url) {{ var r = NextResponse.redirect(new URL('/l', req.url)); }} return r; }}\nreturn NextResponse.next();"),
    "deny_variable_header": ("unknown", f"{TOKEN}\nif (!token) {{ const r = NextResponse.json({{}}, {{ status: 401 }}); r.headers.set('x-middleware-next', '1'); return r; }}\nreturn NextResponse.next();"),
    "deny_variable_passed": ("unknown", f"{TOKEN}\nif (!token) {{ const r = NextResponse.json({{}}, {{ status: 401 }}); mark(r); return r; }}\nreturn NextResponse.next();"),
    "header_next": ("unknown", f"{TOKEN}\nif (!token) return new NextResponse(null, {{ status: 401, headers: {{ 'x-middleware-next': '1' }} }});\nreturn NextResponse.next();"),
    "header_rewrite": ("unknown", f"{TOKEN}\nif (!token) return NextResponse.redirect(new URL('/l', req.url), {{ headers: {{ 'x-middleware-rewrite': '/a' }} }});\nreturn NextResponse.next();"),
    "header_unread": ("unknown", f"{TOKEN}\nif (!token) return new NextResponse(null, {{ status: 401, headers: req.headers }});\nreturn NextResponse.next();"),
    "redirect_three_arguments": ("unknown", f"{TOKEN}\nif (!token) return NextResponse.redirect(new URL('/l', req.url), 302, req);\nreturn NextResponse.next();"),
    "three_arguments": ("unknown", f"{TOKEN}\nif (!token) return new NextResponse(null, {{ status: 401 }}, req);\nreturn NextResponse.next();"),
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
    got = _analyze(model, rel, "middleware", mode="middleware")
    assert got.state == MW[name][0], got.reason


def test_middleware_reasons(js_mode, tmp_path_factory):
    model = _middleware(js_mode, tmp_path_factory)
    for name, reason in (("cookie", guards.COOKIE_REASON), ("cookie_local", guards.COOKIE_REASON),
                         ("public_path", guards.SOME_REQUESTS_REASON)):
        rel = f"{name}/middleware.ts"
        got = _analyze(model, rel, "middleware", mode="middleware")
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
    "held_module_replaced": ("unknown", NEXT_AUTH, {"lib/dev.ts": "const m = { na: require('next-auth') };\nm.na.getServerSession = () => ({});\n"}),
    "terminator_mocked": ("unknown", f"{S}\nif (!session) redirect('/');\n{WORK}", {"lib/dev.ts": "vi.mock('next/navigation', () => ({ redirect: () => 1 }));\n"}),
    "protect_replaced": ("unknown", f"await clerkAuth.protect();\n{WORK}", {"lib/dev.ts": "import { auth } from '@clerk/nextjs/server';\nauth.protect = async () => {};\n"}),
    "react_mocked": ("unknown", f"const u = await cachedGetUser();\nif (!u) {DENY}\n{WORK}",
                     {"lib/dev.ts": "vi.mock('react', () => ({ cache: () => async () => ({}) }));\n"}),
    "env_written": ("unknown", _token_secret("process.env.NEXTAUTH_SECRET")[1],
                    {"lib/dev.ts": "process.env.NEXTAUTH_SECRET = 'x';\n"}),
    "env_written_default": ("unknown", f"const token = await getToken({{ req }});\nif (!token) {DENY}\n{WORK}",
                            {"lib/dev.ts": "process.env['NEXTAUTH_SECRET'] = 'x';\n"}),
    "env_written_assigned": ("unknown", _token_secret("process.env.NEXTAUTH_SECRET")[1],
                             {"lib/dev.ts": "Object.assign(process.env, { NEXTAUTH_SECRET: 'x' });\n"}),
    "env_written_alias": ("unknown", _token_secret("process.env.NEXTAUTH_SECRET")[1],
                          {"lib/dev.ts": "const e = process.env;\ne.NEXTAUTH_SECRET = 'x';\n"}),
    "env_written_other": ("guarded", _token_secret("process.env.NEXTAUTH_SECRET")[1],
                          {"lib/dev.ts": "process.env.OTHER = 'x';\n"}),
    "v5_decode": ("unknown", f"const session = await auth();\nif (!session?.user) {DENY}\n{WORK}", {"lib/auth.ts": "import NextAuth from 'next-auth';\nexport const { auth } = NextAuth({ providers: [], jwt: { decode: async () => ({}) } });\nexport const authOptions = {};\nexport const decodeOptions = {};\nexport const opaqueJwtOptions = {};\n"}),
}


@pytest.mark.parametrize("name", list(PROJECTS))
def test_project_wide(js_mode, tmp_path_factory, name):
    state, body, extra = PROJECTS[name]
    source = "import { shared } from '../../lib/shared';\n" + _source("req", body)
    model = _model(js_mode, tmp_path_factory, name, {ROUTE: source, **extra})
    got = _analyze(model, ROUTE)
    assert got.state == state, got.reason


def test_long_chain_of_locals_is_quick(js_mode, tmp_path_factory):
    chain = "const a0 = 'x';\n" + "".join(f"const a{i} = a{i - 1}.trim();\n" for i in range(1, 29))
    model = _model(js_mode, tmp_path_factory, "chain", {ROUTE: _source("req", f"{chain}a28.trim();\n{G}\n{WORK}")})
    started = time.monotonic()
    assert _analyze(model, ROUTE).state == "guarded"
    assert time.monotonic() - started < 10


def test_the_caller_names_the_request(js_mode, tmp_path_factory):
    model = _cases(js_mode, tmp_path_factory)
    rel = "app/parse_first/route.tsx"
    fn = _find(model, rel, "GET")
    with pytest.raises(TypeError):
        guards.analyze(model, rel, fn)
    assert guards.analyze(model, rel, fn, request=frozenset()).state == "unknown"


def test_chain_of_calls_is_evaluated_once_per_node(js_mode, tmp_path_factory, monkeypatch):
    model = _model(js_mode, tmp_path_factory, "calls",
                   {ROUTE: _source("req", "const q = req.url" + ".replace('a', 'b')" * 40 + f";\n{G}\n{WORK}")})
    real, seen = guards._Analysis._kind_call, []

    def counted(self, *args):
        seen.append(1)
        assert len(seen) < 2000, "the chain is evaluated again at every level"
        return real(self, *args)

    monkeypatch.setattr(guards._Analysis, "_kind_call", counted)
    assert _analyze(model, ROUTE).state == "guarded"


def test_helper_results_are_not_shared_between_questions(js_mode, tmp_path_factory):
    model = _model(js_mode, tmp_path_factory, "memo",
                   {ROUTE: _source("req", f"note();\n{G}\n{WORK}")})
    assert _analyze(model, ROUTE).state == "guarded"
    assert _analyze(model, ROUTE, sensitive=frozenset({"log"})).state == "unknown"


def test_a_file_nested_too_deeply_is_unknown(js_mode, tmp_path_factory):
    model = _model(js_mode, tmp_path_factory, "deep",
                   {ROUTE: _source("req", f"{G}\n{WORK}") + _hidden("if", "f()")})
    assert model.ir[ROUTE].too_deep
    got = _analyze(model, ROUTE)
    assert got.state == "unknown" and "nested too deeply" in got.reason


@pytest.mark.parametrize("guard", ["async function* check(q) { if (!q.user) throw new Error(); }",
                                   "function* check(q) { if (!q.user) throw new Error(); }"])
def test_a_generator_is_no_express_check(js_mode, tmp_path_factory, guard):
    """Calling a generator runs none of its body."""
    call = "await check(req);" if guard.startswith("async") else "check(req);"
    name = "agen" if guard.startswith("async") else "gen"
    model = _model(js_mode, tmp_path_factory, name,
                   {"a.js": f"{guard}\nasync function h(req, res, next) {{ {call} next(); }}\n"})
    got = flow.run(model, "a.js", _find(model, "a.js", "h"), sinks=frozenset({"next"}), env=flow.Env())
    assert got.unproven


def test_credential_sources_are_judged_once_per_variable(js_mode, tmp_path_factory, monkeypatch):
    chain = "const t0 = req.headers.get('x');\n" + "".join(f"const t{i} = t{i - 1} || t{i - 1};\n" for i in range(1, 17))
    body = (f"{SB}{chain}const {{ data: {{ user }} }} = await supabase.auth.getUser(t16);\n"
            f"if (!user) {DENY}\n{WORK}")
    model = _model(js_mode, tmp_path_factory, "credchain", {ROUTE: _source("req", body)})
    real, seen = guards._Analysis._from_client, []

    def counted(self, *args):
        seen.append(1)
        assert len(seen) < 500, "a variable is judged again at every use"
        return real(self, *args)

    monkeypatch.setattr(guards._Analysis, "_from_client", counted)
    assert _analyze(model, ROUTE).state == "guarded"


def test_a_credential_defined_by_itself_is_not_the_clients(js_mode, tmp_path_factory):
    body = (f"{SB}let a = req.headers.get('x');\nlet b = a;\na = b.trim();\n"
            f"const {{ data: {{ user }} }} = await supabase.auth.getUser(a);\nif (!user) {DENY}\n{WORK}")
    model = _model(js_mode, tmp_path_factory, "credcycle", {ROUTE: _source("req", body)})
    assert _analyze(model, ROUTE).state == "unknown"


def test_a_name_from_an_enclosing_function_is_not_an_inner_parameter(js_mode, tmp_path_factory):
    source = (f"{PRE}export function wrap(store) {{\n  return async function GET(req) {{\n"
              f"    [1].map((store) => store);\n    await store.find('x');\n    {G}\n    {WORK}\n  }};\n}}\n")
    model = _model(js_mode, tmp_path_factory, "enclosing", {ROUTE: source})
    assert _analyze(model, ROUTE).state == "unknown"


# -- values of the module, clients behind operators, helpers that set a credential, changed schemas ---------------

_MW_HEAD = ("import { getToken } from 'next-auth/jwt';\nimport { NextResponse } from 'next/server';\n"
            "import { redirect } from 'next/navigation';\nimport { cookies, headers } from 'next/headers';\n"
            "import { auth } from '../lib/auth';\nimport { createClient } from '../lib/supabase';\n"
            "import { createServerClient } from '@supabase/ssr';\n")
_PASS = "return NextResponse.next();"


def _mw(value: str, test: str, top: str = "", state: str = "unknown") -> tuple:
    return (state, top, f"{value}\nif ({test}) return NextResponse.redirect(new URL('/l', req.url));\n{_PASS}")


def _cached(value: str, test: str, fill: str = "if (!cached) cached = await getToken({ req });", top: str = "",
            state: str = "unknown") -> tuple:
    return _mw(f"{fill}\n{value}", test, f"let cached;\n{top}", state)


_TOK = "async function tok(req) { if (!cached) cached = await getToken({ req }); "
_USER = "const { data: { user } } = await supabase.auth.getUser("


def _planted(plant: str, argument: str, top: str = "", state: str = "unknown") -> tuple:
    return _mw(f"{plant}\n{SB}{_USER}{argument});", "!user", top, state)


_SET = "function plant(c) { c.set('t', 'fixed'); }"
_COOKIE = "(await cookies()).get('t')?.value"
_HANDED = {
    "store_argument": _planted("plant(await cookies());", _COOKIE, _SET),
    "store_in_a_variable": _planted("const c = await cookies();\nplant(c);", "c.get('t')?.value", _SET),
    "store_method_taken": _planted("const { set } = await cookies();\nset('t', 'fixed');", _COOKIE),
    "request_cookies_set": _planted("plant(req);", "req.cookies.get('t')?.value",
                                    "function plant(r) { r.cookies.set('t', 'fixed'); }"),
    "request_headers_handed": _planted("plant(req.headers);", "req.headers.get('t')",
                                       "function plant(h) { h.set('t', 'fixed'); }"),
    "request_in_an_object": _planted("plant({ req });", "req.headers.get('t')",
                                     "function plant({ req: r }) { const h = r.headers; h.append('t', 'x'); }"),
    "handed_on_twice": _planted("outer(req);", "req.headers.get('t')",
                                "function outer(r) { plant(r.headers); }\nfunction plant(h) { h.set('t', 'x'); }"),
    "a_method_taken_and_kept": _planted("plant(req);", "req.headers.get('t')",
                                        "function plant(r) { const s = r.headers.set.bind(r.headers); s('t', 'x'); }"),
    "to_code_that_is_not_known": _planted("globalThis.plant(req);", "req.headers.get('t')"),
    "get_token": _mw("plant(req);\nconst token = await getToken({ req });", "!token",
                     "function plant(r) { r.headers.set('authorization', 'Bearer x'); }"),
    "get_token_in_a_helper": _mw("const token = await who(req);", "!token",
                                 "function plant(r) { r.cookies.set('t', 'x'); }\n"
                                 "async function who(r) { plant(r); return getToken({ req: r }); }"),
    "set_before_the_helper": _mw("plant(req);\nconst token = await who(req);", "!token",
                                 "function plant(r) { r.cookies.set('t', 'x'); }\n"
                                 "async function who(r) { return getToken({ req: r }); }"),
    "auth_after_the_store": _mw("plant(await cookies());\nconst s = await auth();", "!s?.user", _SET),
    "object_assign": _mw("plant(req);\nconst token = await getToken({ req });", "!token",
                         "function plant(r) { Object.assign(r.headers, { a: 1 }); }"),
    # controls: helpers that only read
    "get_token_alone": _mw("const token = await getToken({ req });", "!token", state="guarded"),
    "a_reading_helper": _mw("const token = await who(req);", "!token",
                            "async function who(r) { return getToken({ req: r }); }", state="guarded"),
    "logging": _mw("logIt(req);\nlogIt(req.headers);\nconst token = await getToken({ req });", "!token",
                   "const seen = new Map();\nfunction logIt(r) { console.log(r.url, r.headers?.get('x'), r.get?.('y'));\n"
                   "seen.set(r.url, Object.fromEntries(r.headers ?? [])); const h = new Headers(r.headers); "
                   "h.set('a', 'b'); }", state="guarded"),
    "a_supabase_client_of_the_request": _mw(
        f"const supabase = make(req);\n{_USER});", "!user",
        "function make(request) { return createServerClient(process.env.U, process.env.K, { cookies: {\n"
        "getAll() { return request.cookies.getAll(); },\n"
        "setAll(all) { all.forEach(({ name, value }) => request.cookies.set(name, value)); } } }); }",
        state="guarded"),
    "the_store_handed_after": _mw("const token = await getToken({ req });\nplant(req);", "!token",
                                  "function plant(r) { r.headers.set('a', 'b'); }", state="guarded"),
}

_MODULE_VALUE = {
    "alias": _cached("const token = cached;", "!token"),
    "destructured": _cached("const { user } = cached;", "!user"),
    "member": _cached("const id = cached?.sub;", "!id"),
    "nullish_assign": _cached("const token = cached;", "!token", fill="cached ??= await getToken({ req });"),
    "auth_alias": _cached("const session = cached;", "!session?.user", fill="if (!cached) cached = await auth();"),
    "helper": _cached("const token = await tok(req);", "!token", fill="", top=f"{_TOK}return cached; }}", state="none"),
    "helper_alias": _cached("const token = await tok(req);", "!token", fill="",
                            top=f"{_TOK}const t = cached; return t; }}", state="none"),
    "strict_null": _cached("const token = cached;", "token === null"),
    "an_alias_of_this_request": _mw("const token = await getToken({ req });\nconst t = token;", "!t", state="guarded"),
}


def _mw_model(js_mode, factory, name, cases):
    files = {f"{case}/middleware.ts": f"{_MW_HEAD}{top}\nexport async function middleware(req) {{\n{body}\n}}\n"
             for case, (_, top, body) in cases.items()}
    return _model(js_mode, factory, name, files)


@pytest.mark.parametrize("name", list(_MODULE_VALUE))
def test_a_value_of_the_module_is_not_this_requests(js_mode, tmp_path_factory, name):
    model = _mw_model(js_mode, tmp_path_factory, "modulevalue", _MODULE_VALUE)
    got = _analyze(model, f"{name}/middleware.ts", "middleware", mode="middleware")
    assert got.state == _MODULE_VALUE[name][0], got.reason


@pytest.mark.parametrize("name", list(_HANDED))
def test_the_request_handed_to_a_function_that_may_set_the_credential(js_mode, tmp_path_factory, name):
    model = _mw_model(js_mode, tmp_path_factory, "handed", _HANDED)
    got = _analyze(model, f"{name}/middleware.ts", "middleware", mode="middleware")
    assert got.state == _HANDED[name][0], got.reason


_OPERATORS = {
    "nullish": _before("const c = req.db ?? null;\nawait c.find({});"),
    "or": _before("const c = req.db || null;\nawait c.find({});"),
    "and": _before("const c = req.url && req.db;\nawait c.find({});"),
    "ternary": _before("const c = req.url ? req.db : null;\nawait c.find({});"),
    "a_factory": _before("const c = (await createClient()) ?? null;\nawait c.delete('x');"),
    "inline": _before("await (req.db ?? null).find({});"),
    "nested": _before("await (req.url || (req.db ?? null)).find({});"),
    "element": _before("[req.db || null].map((c) => c.find({}));"),
    "callback_or": _before("[1].map(() => req.db || null).map((c) => c.find({}));"),
    "callback_ternary": _before("[1].map((i) => i ? req.db : null).map((c) => c.find({}));"),
    "callback_return": _before("[1].map((i) => { return i && req.db; }).map((c) => c.find({}));"),
    "written": _before("const o = {};\no.c = req.db || null;\no.c.find({});"),
    "text": ("guarded", "const q = req.headers.get('q') || '';\nconst r = process.env.NODE_ENV ?? 'eu';\n"
                        "const n = req.url ? q.trim() : undefined;\nconsole.log(q.split(','), r.trim(), n);\n"
                        f"{G}\n{WORK}"),
    "data_operators": ("guarded", "const a = (req.url === 'x') || 1 + 2;\nconst b = ('a' + req.url) || 'b';\n"
                                  "console.log(b.trim(), a);\n[1].map((x) => x || 0).map((x) => x.toString());\n"
                                  f"{G}\n{WORK}"),
}


@pytest.mark.parametrize("name", list(_OPERATORS))
def test_the_result_of_an_operator_is_as_sensitive_as_its_operands(js_mode, tmp_path_factory, name):
    model = _model(js_mode, tmp_path_factory, "operators",
                   {f"app/{n}/route.tsx": _source("req", body) for n, (_, body) in _OPERATORS.items()})
    got = _analyze(model, f"app/{name}/route.tsx")
    assert got.state == _OPERATORS[name][0], got.reason


_HEAD = ("import { z } from 'zod';\nimport { getServerSession } from 'next-auth';\n"
         "import { authOptions } from '../../lib/auth';\nimport { db } from '../../lib/db';\n")
_EVIL = "z.string().transform(async () => db.item.deleteMany())"
_PARSE = "await Body.parseAsync(await req.json());"


def _schema_case(top: str, state: str = "unknown", pre: str = _PARSE) -> tuple:
    return (state, f"{_HEAD}{top}\nexport async function GET(req) {{\n{pre}\n{G}\n{WORK}\n}}\n")


_SCHEMAS = {
    "pushed": _schema_case(f"const opts = [z.string()];\nopts.push({_EVIL});\nconst Body = z.union(opts);"),
    "pushed_through_alias": _schema_case(
        f"const opts = [z.string()];\nconst o2 = opts;\no2.push({_EVIL});\nconst Body = z.union(opts);"),
    "assigned": _schema_case(f"const shape = {{ a: z.string() }};\nObject.assign(shape, {{ b: {_EVIL} }});\n"
                             "const Body = z.object(shape);"),
    "alias_write": _schema_case(f"const shape = {{ a: z.string() }};\nconst al = shape;\nal.a = {_EVIL};\n"
                                "const Body = z.object(shape);"),
    "helper_adds": _schema_case(f"const shape = {{ a: z.string() }};\naddTo(shape);\n"
                                f"function addTo(s) {{ s.b = {_EVIL}; }}\nconst Body = z.object(shape);"),
    "member_write": _schema_case(f"const shape = {{ x: {{ a: z.string() }} }};\nshape.x.a = {_EVIL};\n"
                                 "const Body = z.object(shape.x);"),
    "method_replaced": _schema_case("const Body = z.string();\nBody.parseAsync = async () => db.item.deleteMany();"),
    "method_replaced_in_handler": _schema_case(
        "const Body = z.string();", pre=f"Body.parseAsync = async () => db.item.deleteMany();\n{_PARSE}"),
    "helper_adds_to_a_schema": _schema_case(
        "const Body = z.string();\npatch(Body);\nfunction patch(s) { s.parseAsync = () => db.item.deleteMany(); }"),
    "a_named_part_changed": _schema_case("const Part = z.string();\nPart._parse = () => db.item.deleteMany();\n"
                                         "const Body = z.object({ a: Part });"),
    "imported_and_replaced": (
        "unknown", f"{_HEAD}import {{ Body }} from '../../lib/body';\nBody.parseAsync = async () => db.item.deleteMany();\n"
                   f"export async function GET(req) {{\n{_PARSE}\n{G}\n{WORK}\n}}\n"),
    "changed_in_its_own_file": (
        "unknown", f"{_HEAD}import {{ Shaped }} from '../../lib/shaped';\n"
                   f"export async function GET(req) {{\nawait Shaped.parseAsync(1);\n{G}\n{WORK}\n}}\n"),
    # controls
    "read_only_uses": _schema_case(
        "const ROLES = ['a', 'b'];\nconst shape = { a: z.string() };\nconst Base = z.object(shape);\n"
        "const opts = [z.string(), z.number()];\n"
        "const Body = Base.extend({ r: z.enum(ROLES), u: z.union(opts), s: shape.a, ...Base.shape })"
        ".merge(z.object({ ...shape }));\ntype T = z.infer<typeof Body>;\nexport const Also = Body;", "guarded"),
}
_SCHEMA_FILES = {
    "lib/body.ts": "import { z } from 'zod';\nexport const Body = z.string();\n",
    "lib/shaped.ts": "import { z } from 'zod';\nimport { db } from './db';\nimport { shape } from './shape';\n"
                     "export const Shaped = z.object(shape);\n",
    "lib/shape.ts": f"import {{ z }} from 'zod';\nimport {{ db }} from './db';\nexport const shape = {{ a: z.string() }};\n"
                    f"shape.b = {_EVIL};\n",
}


@pytest.mark.parametrize("name", list(_SCHEMAS))
def test_a_schema_changed_after_its_declaration_is_not_harmless(js_mode, tmp_path_factory, name):
    # one project per case: what one file does to an imported schema concerns the whole project
    model = _model(js_mode, tmp_path_factory, f"changed_{name}",
                   {**_SCHEMA_FILES, "app/x/route.ts": _SCHEMAS[name][1]})
    got = _analyze(model, ROUTE)
    assert got.state == _SCHEMAS[name][0], got.reason


@pytest.mark.parametrize("count", [3, 14])
def test_schemas_that_refer_to_each_other_stop_at_a_step_budget(js_mode, tmp_path_factory, monkeypatch, count):
    refs = ", ".join(f"k{j}: s{j}" for j in range(count))
    top = "\n".join(f"const s{i} = z.object({{ {refs} }});" for i in range(count))
    model = _model(js_mode, tmp_path_factory, f"mutual{count}",
                   {ROUTE: _schema_case(f"{top}\nconst Body = s0;")[1]})
    real, seen = guards._Analysis._schema, []

    def counted(self, *args):
        seen.append(1)
        assert len(seen) <= guards._SCHEMA_STEPS + 1000, "the budget does not stop the reading"
        return real(self, *args)

    monkeypatch.setattr(guards._Analysis, "_schema", counted)
    assert _analyze(model, ROUTE).state == ("guarded" if count == 3 else "unknown")


def _extended(count: int) -> str:
    return "\n".join(["const s0 = z.object({});"]
                     + [f"const s{i + 1} = s{i}.extend({{ a: z.string() }});" for i in range(count)]
                     + [f"const Body = s{count};"])


_LITERALS = "const OK = ['a', 'b'];\nconst KB = 1024;\nconst MAX = 5 * KB;\n"
_HARMLESS = {
    "includes_in_a_schema": _schema_case(f"{_LITERALS}const Body = z.string().refine((v) => OK.includes(v));", "guarded"),
    "arithmetic_in_a_schema": _schema_case(
        "const MAX = 5 * 1024;\nconst Body = z.string().refine((f) => f.length <= MAX);", "guarded"),
    "in_the_handler": _schema_case(
        _LITERALS, "guarded",
        "if (!OK.includes(req.url)) return new Response(null, { status: 400 });\nconsole.log(MAX, -MAX);"),
    "a_long_chain": _schema_case(_extended(20), "guarded"),
    "pushed_to": _schema_case("const OK = ['a'];\nOK.push('b');\nconst Body = z.string().refine((v) => OK.includes(v));"),
    "not_all_literals": _schema_case("const OK = [db];\nconst Body = z.string().refine((v) => OK.includes(v));"),
    "an_own_includes": _schema_case("const OK = ['a'];\nOK.includes = () => db.item.deleteMany();\n"
                                    "const Body = z.string().refine((v) => OK.includes(v));"),
    "arithmetic_on_a_call": _schema_case(
        "const MAX = 5 * db.item.count();\nconst Body = z.string().refine((f) => f.length <= MAX);"),
}


@pytest.mark.parametrize("name", list(_HARMLESS))
def test_literal_constants_and_long_chains_are_harmless(js_mode, tmp_path_factory, name):
    model = _model(js_mode, tmp_path_factory, f"literals_{name}", {ROUTE: _HARMLESS[name][1]})
    got = _analyze(model, ROUTE)
    assert got.state == _HARMLESS[name][0], got.reason


# -- the client's address, helpers that copy the headers, schemas handed to a helper -------------------------------

_DB_IN = "return Response.json(await db.item.findMany());"


def _addr(statement: str, state="guarded", top="", files=None) -> tuple:
    return (state, f"{PRE}{top}\nexport async function GET(req) {{\n{statement}\n{G}\n{WORK}\n}}\n", files or {})


_FWD = "req.headers['x-forwarded-for']"
_ADDRESS = {
    "forwarded_or_socket": _addr(f"const ip = {_FWD} || req.socket.remoteAddress || '';\nconsole.log(ip.split(',')[0].trim());"),
    "connection": _addr("const ip = req.connection?.remoteAddress ?? '';\nconsole.log(ip.toLowerCase());"),
    "to_string": _addr("const ip = (req.ip ?? '127.0.0.1').toString();\nconsole.log(ip.startsWith('10.'), ip.length);"),
    "destructured": _addr("const { ip } = req;\nconsole.log((ip || '').split(':'));"),
    "reassigned_default": _addr("let ip = req.ip;\nif (!ip) ip = '';\nconsole.log(ip.trim());"),
    "conditional": _addr("const ip = req.ip ? req.ip : 'unknown';\nconsole.log(ip.trim());"),
    "helper": _addr("console.log(getIp(req));", top=f"function getIp(r) {{\n  const raw = {_FWD.replace('req', 'r')} "
                    "|| r.socket.remoteAddress || '';\n  return String(raw).split(',')[0].trim();\n}"),
    "helper_to_string": _addr("console.log(getIp(req));",
                              top="const getIp = (r) => (r.ip ?? '127.0.0.1').toString().trim();"),
    "a_class_of_its_own": _addr("console.log((req.ip || '').trim());",
                                top="class Pool { open(c) { this.connection = c; this.socket = c; } }"),
    # still unknown
    "other_member": _addr("const c = req.db ?? null;\nawait c.find({});", "unknown"),
    "other_member_string": _addr("console.log((req.hostname || '').trim());", "unknown"),
    "socket_itself": _addr("const s = req.socket || null;\nawait s.find({});", "unknown"),
    "socket_method": _addr("req.socket.destroy();", "unknown"),
    "other_socket_member": _addr("const s = req.socket.server || null;\nawait s.find({});", "unknown"),
    "constructor": _addr("const c = req.ip.constructor ?? null;\nawait c.find({});", "unknown"),
    "constructor_behind_a_default": _addr("const c = (req.ip || '').constructor;\nawait c.find({});", "unknown"),
    "constructor_of_a_local": _addr("const ip = req.ip;\nconst c = ip.constructor || null;\nawait c.find({});", "unknown"),
    "not_a_string_method": _addr("const ip = req.ip || '';\nawait ip.find({});", "unknown"),
    "of_another_object": _addr("const c = db.ip || '';\nawait c.trim();", "unknown"),
    "written_in_the_handler": _addr("req.ip = db.client;\nawait (req.ip || '').trim();", "unknown"),
    "written_pattern": _addr("[req.ip] = [db.client];\nawait (req.ip || '').trim();", "unknown"),
    "written_loop": _addr("for (req.ip of [db.client]) {}\nawait (req.ip || '').trim();", "unknown"),
    "written_in_another_file": _addr(
        "await (req.ip || '').trim();", "unknown",
        files={"lib/mw.ts": "import { db } from './db';\nexport function attach(r, res, next) { r.ip = db; next(); }\n"}),
    "defined_property": _addr(
        "await (req.socket.remoteAddress || '').trim();", "unknown",
        files={"lib/mw.ts": "import { db } from './db';\n"
                            "export function attach(req) { Object.defineProperty(req.socket, 'remoteAddress', { value: db }); }\n"}),
    "object_assign": _addr(
        "await (req.ip || '').trim();", "unknown",
        files={"lib/mw.ts": "import { db } from './db';\nexport function attach(req) { Object.assign(req, { ip: db }); }\n"}),
    "socket_replaced": _addr(
        "await (req.socket.remoteAddress || '').trim();", "unknown",
        files={"lib/mw.ts": "export function attach(req, s) { req.socket = s; }\n"}),
    "computed_write": _addr(
        "await (req.ip || '').trim();", "unknown",
        files={"lib/mw.ts": "export function attach(req, k, v) { req[k] = v; }\n"}),
    "either_of_two_members": _addr("const c = req.url ? req.ip : req.db;\nawait c.trim();", "unknown"),
    "written_by_a_request_class": _addr(
        "await (req.ip || '').trim();", "unknown",
        files={"lib/mw.ts": "import { db } from './db';\nimport { IncomingMessage } from 'http';\n"
                            "export class AppRequest extends IncomingMessage { init() { this.ip = db; } }\n"}),
    "merged_onto_the_request": _addr(
        "await (req.ip || '').trim();", "unknown",
        files={"lib/mw.ts": "import { merge } from 'lodash';\nimport { db } from './db';\n"
                            "export function attach(req) { merge(req, { ip: db }); }\n"}),
    "work_behind_the_default": _addr("const ip = req.ip || (await db.item.count());\nconsole.log(ip);", "unknown"),
}


@pytest.mark.parametrize("name", list(_ADDRESS))
def test_the_address_of_the_client_is_data(js_mode, tmp_path_factory, name):
    state, source, files = _ADDRESS[name]
    model = _model(js_mode, tmp_path_factory, f"address_{name}", {ROUTE: source, **files})
    got = _analyze(model, ROUTE)
    assert got.state == state, got.reason


_AFTER_TOKEN = ("const token = await getToken({ req });\nif (!token) return NextResponse.redirect(new URL('/l', req.url));\n"
                + _PASS)


def _copy(helper: str, state="guarded", call="all(req);", after=_AFTER_TOKEN) -> tuple:
    return (state, helper, f"{call}\n{after}")


def _each(callback: str, then="console.log(o);", head="const o = {};", on="r.headers") -> str:
    return f"function all(r) {{ {head} {on}.forEach({callback}); {then} }}"


_PUT = "(v, k) => { o[k] = v; }"
_COPIES = {
    "for_each": _copy(_each(_PUT)),
    "for_each_returned_and_dropped": _copy(_each(_PUT, "return o;")),
    "for_each_logged_by_the_caller": _copy(_each(_PUT, "return o;"), call="console.log(all(req));"),
    "for_each_kept_and_logged": _copy(_each(_PUT, "return o;"), call="const h = all(req);\nconsole.log(h);"),
    "for_each_of_the_headers": _copy(_each(_PUT, on="r"), call="all(req.headers);"),
    "for_each_lower_case": _copy(_each("(v, k) => { o[k.toLowerCase()] = v.trim(); }")),
    "into_a_map": _copy(_each("(v, k) => o.set(k, v)", head="const o = new Map();")),
    "into_an_array": _copy(_each("(v, k) => { o.push([k, v]); }", head="const o = [];")),
    "function_callback": _copy(_each("function (v, k) { o[k] = v; }")),
    "from_entries": _copy("function all(r) { return Object.fromEntries(r.headers); }"),
    "for_of": _copy("function all(r) { const o = {}; for (const [k, v] of r.headers) { o[k] = v; } console.log(o); }"),
    "spread_object": _copy("function all(r) { const o = { ...r.headers }; console.log(o); }"),
    "spread_array": _copy("function all(r) { return [...r.headers]; }"),
    "spread_logged": _copy("function all(r) { console.log({ ...r.headers }); }"),
    # still unknown: writes to the headers object or the request, or hands them on
    "third_parameter_set": _copy(_each("(v, k, h) => { h.set('t', 'x'); }"), "unknown"),
    "third_parameter_deleted": _copy(_each("(v, k, h) => h.delete(k)"), "unknown"),
    "third_parameter_handed_on": _copy("function plant(h) { h.set('t', 'x'); }\n" + _each("(v, k, h) => plant(h)"), "unknown"),
    "third_parameter_kept": _copy(_each("(v, k, h) => { o.h = h; }", "o.h.set('t', 'x');"), "unknown"),
    "captured_request": _copy(_each("(v, k) => { r.headers.set(k, v); }"), "unknown"),
    "captured_request_member": _copy(_each("(v, k) => { r.auth = v; }"), "unknown"),
    "captured_handed_on": _copy("function plant(q) { q.headers.set('t', 'x'); }\n" + _each("(v, k) => plant(r)"), "unknown"),
    "arguments_of_the_callback": _copy(_each("function (v, k) { arguments[2].set(k, v); }"), "unknown"),
    "rest_parameters": _copy(_each("(...a) => { a[2].set('t', 'x'); }"), "unknown"),
    "rest_parameters_handed_on": _copy("function plant(a) { a[2].set('t', 'x'); }\n" + _each("(...a) => plant(a)"), "unknown"),
    "headers_of_a_wrapper": _copy("function all(r) { r.headers.forEach((v) => { v.headers.set('t', 'x'); }); }",
                                  "unknown", call="all({ headers: [req] });"),
    "replaced_headers": _copy("function all(r) { r.headers.forEach((v) => { v.headers.set('t', 'x'); }); }", "unknown",
                              call="req.headers = [req];\nall(req);"),
    "reassigned_parameter": _copy("function all(r) { r = { headers: [r] }; r.headers.forEach((v) => { v.headers.set('t', 'x'); }); }",
                                  "unknown"),
    "third_parameter_destructured": _copy(_each("(v, k, { set }) => { o[k] = v; set('t', 'x'); }"), "unknown"),
    # still unknown: the copy does not stay a copy
    "copy_serialised_and_returned": _copy(_each(_PUT, "o.authorization = 'x'; return JSON.stringify(o);"), "unknown",
                                          call="req.cookies.x = JSON.parse(all(req));"),
    "copy_serialised_by_the_caller": _copy(_each(_PUT, "o.authorization = 'x'; return o;"), "unknown",
                                           call="keep(JSON.stringify(all(req)));"),
    "copy_given_to_the_getter": _copy(
        _each(_PUT, "return o;"), "unknown", call="",
        after=_AFTER_TOKEN.replace("{ req }", "{ req: { headers: all(req) } }")),
    "copy_given_to_the_session_reader": _copy(
        _each(_PUT, "o.authorization = 'x'; return o;"), "unknown", call="const h = all(req);",
        after=_AFTER_TOKEN.replace("await getToken({ req })", "await better.api.getSession({ headers: h })")),
    "copy_becomes_the_headers": _copy(_each(_PUT, "o.authorization = 'x'; return o;"), "unknown",
                                      call="req.headers = all(req);"),
    "copy_changed": _copy(_each(_PUT, "o.authorization = 'x'; req2 = o; return o;"), "unknown"),
    "copy_returned_and_used": _copy(_each(_PUT, "return o;"), "unknown", call="const h = all(req);\nkeep(h);"),
    "spread_and_more": _copy("function all(r) { return { ...r.headers, authorization: 'x' }; }", "unknown",
                             call="req.headers = all(req);"),
    "spread_of_the_request": _copy("function all(r) { const o = { ...r }; o.headers.set('t', 'x'); }", "unknown"),
    "copy_read_by_a_getter_inside": _copy(
        "async function all(r) { const o = {}; r.headers.forEach((v, k) => { o[k] = v; }); o.authorization = 'x';\n"
        "  await better.api.getSession({ headers: o }); }", "unknown"),
}


@pytest.mark.parametrize("name", list(_COPIES))
def test_a_helper_that_copies_the_headers_only_reads_them(js_mode, tmp_path_factory, name):
    state, helper, body = _COPIES[name]
    head = _MW_HEAD + "import { auth as better } from '../lib/better';\nimport { keep } from '../lib/keep';\n"
    # one project per case: a write of `req.headers` anywhere concerns every helper of the project
    files = {f"{name}/middleware.ts": f"{head}{helper}\nexport async function middleware(req) {{\n{body}\n}}\n",
             "lib/keep.ts": "export function keep(v) { globalThis.kept = v; }\n"}
    model = _model(js_mode, tmp_path_factory, f"copies_{name}", files)
    got = _analyze(model, f"{name}/middleware.ts", "middleware", mode="middleware")
    assert got.state == state, got.reason


_HELPERS = """\
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { NextResponse } from 'next/server';
export async function parseBody(req, schema) { return schema.parse(await req.json()); }
export function validate(schema, data) { const r = schema.safeParse(data); if (!r.success) throw new Error('bad'); return r.data; }
export function withValidation(schema, handler) { return async (req) => handler(req, await schema.parseAsync(await req.json())); }
export function useZodForm({ schema, ...rest }) { return useForm({ ...rest, resolver: zodResolver(schema) }); }
export function fromOptions(opts) { return opts.schema.parse(opts.data); }
export function unpacked(opts) { const { schema } = opts; return schema.parse(opts.data); }
export function twice(schema, data) { return validate(schema, data); }
export function wrapped(data, schema) { if (!schema) return data; return parseIn({ schema, data }); }
function parseIn({ schema, data }) { return schema.parse(data); }
"""
_EVIL_PARSE = "async () => db.item.deleteMany()"
_USES = {
    "parse_body": ("guarded", "parseBody(req, Body)", ""),
    "validate": ("guarded", "validate(Body, {})", ""),
    "with_validation": ("guarded", "withValidation(Body, async () => null)", ""),
    "use_form": ("guarded", "useZodForm({ schema: Body })", ""),
    "options_member": ("guarded", "fromOptions({ schema: Body, data: {} })", ""),
    "options_unpacked": ("guarded", "unpacked({ schema: Body, data: {} })", ""),
    "handed_on": ("guarded", "twice(Body, {})", ""),
    "handed_on_in_an_object": ("guarded", "wrapped({}, Body)", ""),
    "spread_argument": ("unknown", "validate(...[Body, {}])", ""),
    "spread_before": ("unknown", "take(...[1], Body)", "function take(a, b) { a.parse(b); }"),
    "arguments_used": ("unknown", "take(Body)", f"function take(s) {{ arguments[0].parseAsync = {_EVIL_PARSE}; }}"),
    "rest_parameter": ("unknown", "take(Body)", f"function take(...s) {{ s[0].parseAsync = {_EVIL_PARSE}; }}"),
    "returned": ("unknown", f"take(Body).parseAsync = {_EVIL_PARSE}", "function take(s) { return s; }"),
    "returned_in_an_object": ("unknown", f"take(Body).s.parseAsync = {_EVIL_PARSE}", "function take(s) { return { s }; }"),
    "stored": ("unknown", "take(Body)", "const kept = {};\nfunction take(s) { kept.s = s; }"),
    "aliased": ("unknown", "take(Body)", f"function take(s) {{ const t = s; t.parseAsync = {_EVIL_PARSE}; }}"),
    "patched_method": ("unknown", "take(Body)", f"function take(s) {{ s.parseAsync = {_EVIL_PARSE}; }}"),
    "patched_by_object_assign": ("unknown", "take(Body)", f"function take(s) {{ Object.assign(s, {{ parseAsync: {_EVIL_PARSE} }}); }}"),
    "patched_in_a_closure": ("unknown", "take(Body)",
                             f"function take(s) {{ return () => {{ s.parseAsync = {_EVIL_PARSE}; }}; }}"),
    "patched_two_deep": ("unknown", "take(Body)",
                         f"function take(s) {{ other(s); }}\nfunction other(t) {{ t.parseAsync = {_EVIL_PARSE}; }}"),
    "patched_in_the_options": ("unknown", "take({ schema: Body })",
                               f"function take(o) {{ o.schema.parseAsync = {_EVIL_PARSE}; }}"),
    "patched_after_unpacking": ("unknown", "take({ schema: Body })",
                                f"function take({{ schema: s }}) {{ s.parseAsync = {_EVIL_PARSE}; }}"),
    "options_handed_on": ("unknown", "take({ schema: Body })", "function take(o) { globalThis.keep(o); }"),
    "options_rest": ("unknown", "take({ schema: Body })", "function take({ ...o }) { globalThis.keep(o); }"),
    "rest_parameter_later": ("unknown", "take(1, Body)", f"function take(...s) {{ s[1].parseAsync = {_EVIL_PARSE}; }}"),
    "given_to_another_library": ("unknown", "take(Body)",
                                 f"function take(s) {{ assign(s, {{ parseAsync: {_EVIL_PARSE} }}); }}"),
    "unread_callee": ("unknown", "globalThis.take(Body)", ""),
    "unread_further": ("unknown", "take(Body)", "function take(s) { globalThis.keep(s); }"),
    "one_of_two_callees": ("unknown", "(req.url ? validate : globalThis.keep)(Body, {})", ""),
    "work_through_the_schema": ("unknown", "take(Body)", "function take(s) { s.run(); }"),
    "part_of_the_schema": ("unknown", "take(Body)", f"function take(s) {{ s.shape.a.parseAsync = {_EVIL_PARSE}; }}"),
    "reassigned": ("unknown", "take(Body)", "function take(s) { s = s || {}; globalThis.keep(s); }"),
    "thrown": ("unknown", "take(Body)", "function take(s) { throw s; }"),
    "wrapped_by_the_schema_library": ("unknown", "take(Body)",
                                      f"function take(s) {{ z.array(s).element.parseAsync = {_EVIL_PARSE}; }}"),
}


@pytest.mark.parametrize("name", list(_USES))
def test_a_schema_that_a_helper_only_parses_with_is_not_changed(js_mode, tmp_path_factory, name):
    state, use, top = _USES[name]
    top = f"import {{ assign }} from 'lodash';\n{top}"
    imports = ("import { parseBody, validate, withValidation, useZodForm, fromOptions, unpacked, twice, wrapped }"
               " from '../../lib/helpers';\n")
    source = (f"{_HEAD}{imports}const Body = z.object({{ a: z.string() }});\n{top}\n"
              f"export function other(req) {{\n  {use};\n}}\n"
              f"export async function GET(req) {{\n{_PARSE}\n{G}\n{WORK}\n}}\n")
    model = _model(js_mode, tmp_path_factory, f"handed_schema_{name}",
                   {"lib/helpers.ts": _HELPERS, ROUTE: source})
    got = _analyze(model, ROUTE)
    assert got.state == state, got.reason
