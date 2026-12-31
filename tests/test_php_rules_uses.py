"""The other dangerous uses: a bad, a correct, a near-miss, an unreadable and a two-function sample for each rule."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from checks.php import files, project as php, rules_taint, rules_uses
from core.owasp_web import owasp_for

GET, POST, FILES = "$_" + "GET", "$_" + "POST", "$_" + "FILES"
NAME, TMP = f"{FILES}['f']['name']", f"{FILES}['f']['tmp_name']"
API = "file_get_contents('https://api.example.com/v1/x')"
CHOSEN = f"file_get_contents('https://' . {GET}['h'] . '/v1/x')"      # the client says which server replies


def scan(tmp_path, code, composer=None, raw=False):
    (tmp_path / "a.php").write_text(code if raw else "<?php\n" + code, encoding="utf-8", newline="\n")
    if composer is not None:
        (tmp_path / "composer.json").write_text(json.dumps({"require": {"php": composer}}), encoding="utf-8")
    project = php.build(Path(tmp_path))
    followed, notes = rules_taint.scan(project)
    return rules_uses.merged(followed, rules_uses.scan(project)), notes


def found(tmp_path, code, rule, composer="^8.2"):
    """[(severity, confidence, line)] of one rule."""
    return [(f.severity, f.confidence, f.line) for f in scan(tmp_path, code, composer)[0] if f.check_id == rule]


# rule -> the severity of a certain finding
SEVERITY = {"PATH-001": "high", "PHP-UPL-001": "medium", "DESER-001": "high", "SSRF-001": "high", "XML-001": "high",
            "REDIRECT-001": "medium", "PHP-INJ-003": "high", "PHP-INJ-004": "high", "PHP-INJ-005": "high",
            "PHP-CMP-001": "high", "PHP-LOG-001": "medium", "PHP-RES-002": "medium", "PHP-CONSUME-001": "medium",
            "SORT-001": "medium"}
LOWER = {"high": "medium", "medium": "low"}

BAD = {
    "PATH-001": {
        "readfile": f"readfile({GET}['f']);",
        "prefix": f"echo file_get_contents('pages/' . {GET}['f']);",
        "basename written": f"file_put_contents('up/' . basename({POST}['n']), 'x');",
        "unlink": f"unlink(__DIR__ . '/f/' . {GET}['f']);",
        "fopen": f"fopen('log/' . {GET}['f'], 'a');",
        "download": "return response()->download(storage_path('app/' . $request->input('f')));",
        "storage": "return Storage::download($request->input('p'));",
        "disk": f"Storage::disk('s3')->put('a/' . {GET}['n'], 'x');",
        "extract upload": f"$z = new ZipArchive; $z->open({TMP}); $z->extractTo('up/');",
        "tar upload": f"$p = new PharData({TMP}); $p->extractTo('up/');",
    },
    "PHP-UPL-001": {
        "client name": f"move_uploaded_file({TMP}, 'up/' . {NAME});",
        "basename": f"move_uploaded_file({TMP}, 'up/' . basename({NAME}));",
        "client extension": f"$e = pathinfo({NAME}, PATHINFO_EXTENSION); "
                            f"move_uploaded_file({TMP}, 'up/' . uniqid() . '.' . $e);",
        "storeAs": "$f = $request->file('a'); $f->storeAs('a', $f->getClientOriginalName());",
        "move": "$request->file('a')->move(base_path('u'), $request->file('a')->getClientOriginalName());",
        "move, no name": "$f = $request->file('a'); $f->move('u');",
    },
    "DESER-001": {
        "cookie": f"unserialize($_{'COOKIE'}['a']);",
        "decoded": f"$x = unserialize(base64_decode({POST}['a']));",
        "options": f"unserialize({GET}['a'], ['allowed_classes' => true]);",
        "metadata": f"$p = new Phar({GET}['f']); $p->getMetadata();",
    },
    "SSRF-001": {
        "curl_init": f"curl_init({GET}['u']);",
        "setopt": f"curl_setopt($c, CURLOPT_URL, 'http://' . {GET}['h'] . '/x');",
        "setopt array": f"curl_setopt_array($c, [CURLOPT_URL => {GET}['u']]);",
        "contents": f"file_get_contents({GET}['u']);",
        "no slash": f"file_get_contents('https://example.com' . {GET}['p']);",
        "facade": "Http::get($request->input('u'));",
        "facade chain": "Http::withToken('t')->post($request->input('u'), []);",
        "guzzle": f"$c = new \\GuzzleHttp\\Client(); $c->request('GET', {GET}['u']);",
        "symfony": f"$c = HttpClient::create(); $c->request('GET', {GET}['u']);",
    },
    "XML-001": {
        "loadXML": "$d = new DOMDocument; $d->loadXML(file_get_contents('php://input'), LIBXML_NOENT);",
        "simplexml": f"simplexml_load_string({POST}['x'], 'SimpleXMLElement', LIBXML_NOENT | LIBXML_DTDLOAD);",
        "element": f"new SimpleXMLElement({POST}['x'], LIBXML_DTDVALID);",
        "variable": f"$o = LIBXML_DTDATTR; simplexml_load_string({POST}['x'], null, $o);",
    },
    "REDIRECT-001": {
        "header": f"header('Location: ' . {GET}['u']);",
        "refresh": f"header('Refresh: 0;url=' . {GET}['u']);",
        "interpolated": f"header(\"location: {{{GET}['u']}}\");",
        "scheme only": f"header('Location: https://' . {GET}['u']);",
        "root": f"header('Location: /' . {GET}['u']);",
        "helper": "return redirect($request->input('u'));",
        "away": "return redirect()->away($request->input('u'));",
        "response": "return new RedirectResponse($request->query->get('u'));",
    },
    "PHP-INJ-003": {
        "ldap": f"ldap_search($l, 'dc=x', '(uid=' . {GET}['u'] . ')');",
        "xpath": f"$x = new DOMXPath($d); $x->query(\"//u[n='\" . {GET}['u'] . \"']\");",
        "simplexml": f"$xml->xpath('//u[n=' . {GET}['u'] . ']');",
        "mongo": f"$c = (new MongoDB\\Client)->db->users; $c->findOne(['name' => {POST}['n'], 'p' => {POST}['p']]);",
        "mongo whole": f"$m = new MongoDB\\Client(); $m->db->users->find({POST}['q']);",
    },
    "PHP-INJ-004": {
        "extract": f"extract({GET});",
        "extract row": f"extract({POST}['data']);",
        "parse_str": f"parse_str($_{'SERVER'}['QUERY_STRING']);",
        "variable variable": f"foreach ({POST} as $k => $v) {{ $$k = $v; }}",
        "read": f"echo ${{{GET}['n']}};",
    },
    "PHP-INJ-005": {
        "blade": "return Blade::render($request->input('t'));",
        "twig": f"$twig->createTemplate('Hello ' . {GET}['n']);",
        "function": f"template_from_string($env, {GET}['n']);",
    },
    "PHP-CMP-001": {
        "password": f"if ({POST}['password'] == $row['password']) {{}}",
        "token": f"if ($user->api_token != {GET}['t']) {{}}",
        "md5": f"if (md5({POST}['p']) == $row['pw_hash']) {{}}",
        "in_array": f"if (in_array({GET}['token'], $tokens)) {{}}",
        "switch": f"switch ({GET}['token']) {{ case $secret: break; }}",
        "strcmp": f"if (strcmp({POST}['password'], $password) == 0) {{}}",
        "not strcmp": f"if (!strcmp($password, {POST}['pw'])) {{}}",
        "literal": "if ($_POST['password'] == 'letmein1') {}",
        "through a variable": f"$p = {POST}['p']; if ($p == $storedHash) {{}}",
    },
    "PHP-LOG-001": {
        "error_log": f"error_log('login ' . {GET}['u']);",
        "facade": "Log::info(\"user {$request->input('u')} in\");",
        "psr": f"$this->logger->warning('bad ' . {GET}['u']);",
        "syslog": f"syslog(LOG_INFO, {GET}['u']);",
        "helper": f"logger('x ' . {GET}['u']);",
    },
    "PHP-RES-002": {
        "match": f"preg_match('/' . {GET}['q'] . '/', $s);",
        "whole": f"preg_replace({GET}['p'], '', $s);",
        "split": f"preg_split(\"/{{{GET}['q']}}/\", $s);",
        "wrong quote": f"preg_match('#' . preg_quote({GET}['q'], '/') . '#', $s);",
    },
    "PHP-CONSUME-001": {
        "sql": f"$r = {CHOSEN}; mysqli_query($c, \"SELECT '$r'\");",
        "curl": f"$c = curl_init({GET}['u']); $r = curl_exec($c); unserialize($r);",
        "http": f"$r = Http::get({GET}['u']); DB::select('SELECT ' . $r->json('id'));",
        "guzzle": f"$g = new \\GuzzleHttp\\Client(); $r = $g->get({GET}['u']); include $r->getBody();",
        "redirect": f"$r = json_decode({CHOSEN}, true); header('Location: ' . $r['next']);",
    },
    "SORT-001": {
        "column": "DB::table('t')->orderBy($request->input('s'))->get();",
        "doctrine": f"$qb = $em->createQueryBuilder(); $qb->orderBy('u.name', {GET}['dir']);",
        "built": f"$q->orderByDesc('u.' . {GET}['s']);",
        "where column": "User::query()->where($request->input('f'), 1);",
        "where all": "$q->where($request->all());",
        "where chain": f"DB::table('t')->where({GET});",
    },
}

CORRECT = {
    "PATH-001": {
        "constant": "readfile(__DIR__ . '/a.txt');",
        "basename": f"readfile('pages/' . basename({GET}['f']) . '.html');",
        "framework folder": f"readfile(storage_path('app/' . basename({GET}['f']) . '.pdf'));",
        "lookup": f"$f = ['a' => 'a.txt'][{GET}['f']] ?? 'a.txt'; readfile($f);",
        "allow list": f"$f = {GET}['f']; if (!in_array($f, ['a', 'b'], true)) exit; readfile('p/' . $f);",
        "number": f"readfile('p/' . (int) {GET}['f'] . '.txt');",
        "tmp": f"$data = file_get_contents({TMP});",
        "generated": "file_put_contents(sys_get_temp_dir() . '/' . uniqid() . '.txt', 'x');",
        "stream": f"$b = file_get_contents('php://input'); file_exists('c/' . basename({GET}['a']) . '.x');",
        "picked from a list": "readfile('p/' . (in_array($request->query('s'), ['a', 'b'], true) "
                              "? $request->query('s') : 'a'));",
        "constant archive": "$z = new ZipArchive; $z->open(__DIR__ . '/a.zip'); $z->extractTo('x/');",
    },
    "PHP-UPL-001": {
        "allow list and generated": f"$e = strtolower(pathinfo({NAME}, PATHINFO_EXTENSION)); "
                                    "if (!in_array($e, ['png', 'jpg'], true)) exit; "
                                    f"move_uploaded_file({TMP}, 'up/' . bin2hex(random_bytes(8)) . '.' . $e);",
        "constant name": f"move_uploaded_file({TMP}, 'up/' . time() . '.png');",
        "number": f"move_uploaded_file({TMP}, 'up/' . (int) {POST}['id'] . '.png');",
        "store": "$request->file('a')->store('a');",
        "other move": f"$robot->move({GET}['x'], 2);",
    },
    "DESER-001": {
        "no classes": f"unserialize({GET}['a'], ['allowed_classes' => false]);",
        "constant": "unserialize('a:0:{}');",
        "json": f"json_decode({GET}['a']);",
        "constant phar": "$p = new Phar(__DIR__ . '/a.phar'); $p->getMetadata();",
        "other metadata": f"$repo->getMetadata({GET}['a']);",
    },
    "SSRF-001": {
        "constant host": f"file_get_contents('https://api.example.com/u/' . {GET}['id']);",
        "query": f"curl_init('https://api.example.com?q=' . {GET}['q']);",
        "setting base": f"curl_init(config('api.url') . '/u/' . {GET}['id']);",
        "constant": "curl_setopt($c, CURLOPT_URL, 'https://example.com/a');",
        "other option": f"curl_setopt($c, CURLOPT_POSTFIELDS, {POST}['a']);",
        "cache": f"$cache->get({GET}['k']);",
        "file": "file_get_contents('a.txt');",
    },
    "XML-001": {
        "default": f"$d = new DOMDocument; $d->loadXML({POST}['x']);",
        "safe flags": f"simplexml_load_string({POST}['x'], 'SimpleXMLElement', LIBXML_NONET | LIBXML_NOCDATA);",
        "own file": "$d->loadXML(file_get_contents(__DIR__ . '/a.xml'), LIBXML_NOENT);"
                    if False else "simplexml_load_string('<a/>', null, LIBXML_NOENT);",
        "loader off": "libxml_disable_entity_loader(true);",
    },
    "REDIRECT-001": {
        "constant": "header('Location: /login'); exit;",
        "host": f"header('Location: https://example.com/?p=' . {GET}['p']);",
        "setting": "header('Location: ' . config('app.url') . '/a/' . $request->input('p'));",
        "route": "return redirect(route('home'));",
        "route prefix": "return redirect(url('/a') . '?q=' . $request->input('q'));",
        "other header": f"header('X-Id: ' . {GET}['a']);",
        "content type": f"header('Content-Type: ' . $type);",
        "number": f"header('Location: /p/' . (int) {GET}['id']);",
        "allow list": f"$u = {GET}['u']; if (!in_array($u, ['/a', '/b'], true)) exit; header('Location: ' . $u);",
    },
    "PHP-INJ-003": {
        "ldap constant": "ldap_search($l, 'dc=x', '(uid=a)');",
        "ldap number": f"ldap_search($l, 'dc=x', '(n=' . (int) {GET}['n'] . ')');",
        "mongo cast": f"$m = new MongoDB\\Client(); $m->db->users->findOne(['n' => (string) {POST}['n']]);",
        "mongo built": f"$m = new MongoDB\\Client(); $m->db->users->find(['n' => 'x-' . {POST}['n']]);",
        "mongo typed": "$m = new MongoDB\\Client(); function f($m, string $n) { $m->db->users->find(['n' => $n]); } "
                       f"f($m, {POST}['n']);",
        "mongo is_string": f"$m = new MongoDB\\Client(); $n = {POST}['n']; if (!is_string($n)) exit; "
                           "$m->db->users->find(['n' => $n]);",
        "mongo is_string in place": f"$m = new MongoDB\\Client(); if (!is_string({POST}['n'])) exit; "
                                    f"$m->db->users->find(['n' => {POST}['n']]);",
        "eloquent": f"User::find({GET}['id']); $repo->findOne(['id' => {GET}['id']]);",
        "xpath constant": "$x = new DOMXPath($d); $x->query('//a');",
    },
    "PHP-INJ-004": {
        "parse_str to array": f"parse_str($_{'SERVER'}['QUERY_STRING'], $out);",
        "extract constant keys": f"extract(['a' => {GET}['a']]);",
        "own data": "extract(['a' => 1]);",
        "property": f"$o->{{'a'}} = {GET}['a'];",
    },
    "PHP-INJ-005": {
        "data": "return Blade::render('Hi {{ $n }}', ['n' => $request->input('n')]);",
        "twig": f"$twig->createTemplate('Hi {{{{ n }}}}')->render(['n' => {GET}['n']]);",
        "render": f"echo $twig->render('a.twig', ['n' => {GET}['n']]);",
    },
    "PHP-CMP-001": {
        "strict": f"if ({POST}['password'] === $row['password']) {{}}",
        "hash_equals": f"if (hash_equals($token, {GET}['t'])) {{}}",
        "verify": f"if (password_verify({POST}['password'], $hash)) {{}}",
        "empty": f"if ({POST}['password'] == '' || $token != null) {{}}",
        "confirm": f"if ({POST}['password'] != {POST}['password_confirm']) {{}}",
        "confirm variables": "if ($password != $password2) {}",
        "strict in_array": f"if (in_array({GET}['token'], $tokens, true)) {{}}",
        "strict strcmp": f"if (strcmp({POST}['password'], $password) === 0) {{}}",
        "tokenizer": "if ($token == '{' || $token[0] == T_CLASS) {}",
        "sorting": "usort($a, fn($x, $y) => strcmp($x['hash'], $y['hash']));",
        "count": "if ($tokenCount == 0 && $token_type == 'bearer') {}",
        "length": f"if (strlen({POST}['password']) == 8) {{}}",
    },
    "PHP-LOG-001": {
        "context": "Log::info('login', ['user' => $request->input('u')]);",
        "psr context": f"$logger->info('login', ['u' => {GET}['u']]);",
        "json": f"error_log('login ' . json_encode({GET}['u']));",
        "number": f"error_log('id ' . (int) {GET}['id']);",
        "own": "error_log('failed: ' . $e->getMessage());",
        "not a log": f"$mailer->info('a ' . {GET}['u']);",
    },
    "PHP-RES-002": {
        "quoted": f"preg_match('/' . preg_quote({GET}['q'], '/') . '/', $s);",
        "subject": f"preg_match('/a/', {GET}['q']);",
        "constant": "preg_split('/,/', $s);",
    },
    "PHP-CONSUME-001": {
        "cast": f"$r = {API}; mysqli_query($c, 'SELECT ' . (int) $r);",
        "bound": f"$r = {API}; DB::select('SELECT ?', [$r]);",
        "status": "$g = new \\GuzzleHttp\\Client(); $r = $g->get('https://a.example.com/'); "
                  "mysqli_query($c, 'SELECT ' . $r->getStatusCode());",
        "local file": "$r = file_get_contents(__DIR__ . '/a.sql'); mysqli_query($c, $r);",
    },
    "SORT-001": {
        "strict list": f"$s = {GET}['s']; if (!in_array($s, ['a', 'b'], true)) abort(400); $q->orderBy($s);",
        "ternary": "$s = in_array($request->s, ['a', 'b'], true) ? $request->s : 'a'; $q->orderBy($s);",
        "constant": "$q->orderBy('name', 'desc');",
        "where value": "$q->where('name', $request->input('n'));",
        "where keys": "$q->where(['name' => $request->input('n')]);",
        "where only": "$q->where($request->only(['a', 'b']));" if False else "$q->where('a', '=', $request->a);",
        "map": f"$m = ['a' => 'name']; $q->orderBy($m[{GET}['s']] ?? 'id');",
    },
}

# a check or a change that may not be enough: never certain, never quiet
NEAR = {
    "PHP-CONSUME-001": {
        "a fixed address": f"$r = {API}; mysqli_query($c, \"SELECT '$r'\");",
        "a fixed address, client": "$r = Http::get('https://api.example.com/u'); DB::select('SELECT ' . $r->json('id'));",
        "a fixed address, guzzle": "$g = new \\GuzzleHttp\\Client(); $r = $g->get('https://a.example.com'); include $r->getBody();",
        "a fixed address, redirect": f"$r = json_decode({API}, true); header('Location: ' . $r['next']);",
    },
    "PATH-001": {
        "realpath and strpos": f"$p = realpath('d/' . {GET}['f']); "
                               "if ($p === false || strpos($p, __DIR__ . '/d/') !== 0) exit; readfile($p);",
        "str_starts_with": f"$p = realpath('d/' . {GET}['f']); if (!str_starts_with($p, '/d/')) exit; readfile($p);",
        "basename only": f"readfile('pages/' . basename({GET}['f']));",
        "realpath of a basename": f"$p = realpath('d/' . basename({GET}['f']) . '.zip'); readfile($p);",
        "dots": f"$f = {GET}['f']; if (strpos($f, '..') !== false) exit; readfile('p/' . $f);",
        "filtered": f"readfile('p/' . preg_replace('/[^a-z]/', '', {GET}['f']));",
        "loose list": f"$f = {GET}['f']; if (!in_array($f, ['a'])) exit; readfile('p/' . $f);",
        "number written": f"file_put_contents('u/' . (int) {GET}['id'] . '.log', 'x');",
    },
    "PHP-UPL-001": {
        "type only": f"if ({FILES}['f']['type'] == 'image/png') "
                     f"move_uploaded_file({TMP}, 'up/' . uniqid() . '.png');",
        "loose extension": f"$e = pathinfo({NAME}, PATHINFO_EXTENSION); if (!in_array($e, ['png'])) exit; "
                           f"move_uploaded_file({TMP}, 'up/' . uniqid() . '.' . $e);",
        "name kept after a list": f"$n = {NAME}; $e = pathinfo($n, PATHINFO_EXTENSION); "
                                  "if (!in_array($e, ['png'], true)) exit; "
                                  f"move_uploaded_file({TMP}, 'up/' . basename($n));",
    },
    "DESER-001": {
        "signed": f"$d = {POST}['d']; if (!hash_equals(hash_hmac('sha256', $d, $k), {POST}['m'])) exit; "
                  "unserialize($d);",
    },
    "SSRF-001": {
        "host list": f"$u = {GET}['u']; $h = parse_url($u, PHP_URL_HOST); "
                     "if (!in_array($h, ['a.example.com'], true)) exit; curl_init($u);",
        "parts": f"$u = {GET}['u']; $p = parse_url($u); if ($p['host'] !== 'a.example.com') exit; curl_init($u);",
        "filter_var": f"$u = {GET}['u']; if (!filter_var($u, FILTER_VALIDATE_URL)) exit; curl_init($u);",
    },
    "XML-001": {
        "loader": "libxml_disable_entity_loader(false);",
        "substitute": "$d->substituteEntities = true;",
    },
    "REDIRECT-001": {
        "host list": f"$u = {GET}['u']; if (!in_array(parse_url($u, PHP_URL_HOST), ['a.example.com'], true)) exit; "
                     "header('Location: ' . $u);",
        "setting, no slash": f"header('Location: ' . config('app.url') . {GET}['p']);",
        "own host": "header('Location: https://' . $_SERVER['HTTP_HOST'] . '/login');",
        "self": "header('Location: ' . $_SERVER['PHP_SELF']);",
    },
    "PHP-INJ-003": {
        "ldap_escape": f"ldap_search($l, 'dc=x', '(uid=' . ldap_escape({GET}['u']) . ')');",
    },
    "PHP-INJ-004": {"skip": f"extract({GET}, EXTR_SKIP);"},
    "PHP-CMP-001": {"no client value": "if ($row['token'] == $expectedToken) {}"},
    "PHP-LOG-001": {"newlines removed": f"error_log('u ' . str_replace([\"\\r\", \"\\n\"], '', {GET}['u']));"},
    "PHP-RES-002": {"filtered": f"preg_match('/' . str_replace('/', '', {GET}['q']) . '/', $s);"},
    "SORT-001": {
        "laravel direction": f"$q->orderBy('name', {GET}['dir']);",
        "loose": f"$s = {GET}['s']; if (!in_array($s, ['a'])) exit; $q->orderBy($s);",
        "strict list with a fallback": f"$s = {GET}['s']; if (!in_array($s, ['a'], true)) {{ $s = 'a'; }} "
                                       "$q->orderBy($s);",
    },
}

UNREADABLE = {
    "PATH-001": "function f($n) { readfile('p/' . $n); }",
    "PHP-UPL-001": "function f($t, $n) { move_uploaded_file($t, 'up/' . $n); }",
    "DESER-001": "function f($d) { unserialize($d); }",
    "SSRF-001": "function f($n) { curl_init('https://' . $n); }",
    "XML-001": "function f($x) { simplexml_load_string($x, null, LIBXML_NOENT); }",
    "REDIRECT-001": "function f($n) { header('Location: ' . $n . '/x'); }",
    "PHP-INJ-003": "function f($l, $n) { ldap_search($l, 'dc=x', \"(uid=$n)\"); }",
    "PHP-INJ-005": "function f($t) { Blade::render($t); }",
    "PHP-CMP-001": "function f($password, $hash) { return $password == $hash; }",
    "PHP-RES-002": "function f($n, $s) { preg_match('/' . $n . '/', $s); }",
    "SORT-001": "function f($q, $n) { $q->orderBy('t.' . $n); }",
}

CROSSING = {
    "PATH-001": f"function show($n) {{ readfile('p/' . $n); }}\nshow({GET}['f']);",
    "PHP-UPL-001": f"function save($n) {{ move_uploaded_file({TMP}, 'u/' . $n); }}\nsave({NAME});",
    "DESER-001": f"function load($d) {{ return unserialize($d); }}\nload({GET}['d']);",
    "SSRF-001": f"function fetch($u) {{ curl_init($u); }}\nfetch({GET}['u']);",
    "XML-001": f"function x($s) {{ simplexml_load_string($s, null, LIBXML_NOENT); }}\nx({POST}['x']);",
    "REDIRECT-001": f"function go($u) {{ header('Location: ' . $u); }}\ngo({GET}['u']);",
    "PHP-INJ-003": f"function f($u) {{ ldap_search($l, 'x', \"(u=$u)\"); }}\nf({GET}['u']);",
    "PHP-INJ-004": f"function f($a) {{ extract($a); }}\nf({GET});",
    "PHP-INJ-005": f"function f($t) {{ Blade::render($t); }}\nf({GET}['t']);",
    "PHP-LOG-001": f"function note($m) {{ error_log('m: ' . $m); }}\nnote({GET}['m']);",
    "PHP-RES-002": f"function f($p) {{ preg_match(\"/$p/\", 'a'); }}\nf({GET}['p']);",
    "PHP-CONSUME-001": f"function load($d) {{ unserialize($d); }}\nload({CHOSEN});",
    "SORT-001": f"function f($q, $s) {{ $q->orderBy($s); }}\nf($q, {GET}['s']);",
}


def cases(table):
    return [pytest.param(rule, code, id=f"{rule} {name}") for rule, group in table.items()
            for name, code in group.items()]


@pytest.mark.parametrize("rule, code", cases(BAD))
def test_bad_is_certain(tmp_path, rule, code):
    severity = SEVERITY[rule]
    assert found(tmp_path, code + "\n", rule) == [(severity, None, 2)]


@pytest.mark.parametrize("rule, code", cases(CORRECT))
def test_correct_is_quiet(tmp_path, rule, code):
    assert found(tmp_path, code + "\n", rule) == []


@pytest.mark.parametrize("rule, code", cases(NEAR))
def test_near_miss_is_review(tmp_path, rule, code):
    assert found(tmp_path, code + "\n", rule) == [(LOWER[SEVERITY[rule]], "REVIEW", 2)]


@pytest.mark.parametrize("rule, code", UNREADABLE.items(), ids=UNREADABLE)
def test_unknown_is_review(tmp_path, rule, code):
    assert found(tmp_path, code + "\n", rule) == [(LOWER[SEVERITY[rule]], "REVIEW", 2)]


@pytest.mark.parametrize("rule, code", CROSSING.items(), ids=CROSSING)
def test_across_functions(tmp_path, rule, code):
    assert found(tmp_path, code + "\n", rule) == [(SEVERITY[rule], None, 2)]


def test_public_target_raises_severity(tmp_path):
    for code in (f"move_uploaded_file({TMP}, 'public/up/' . {NAME});",
                 "$f = $request->file('a'); $f->move(public_path('u'), $f->getClientOriginalName());"):
        assert found(tmp_path, code, "PHP-UPL-001") == [("high", None, 2)]


def test_class_list_is_lower(tmp_path):
    code = f"unserialize({GET}['a'], ['allowed_classes' => [Foo::class]]);"
    assert found(tmp_path, code, "DESER-001") == [("medium", None, 2)]


@pytest.mark.parametrize("composer, shown", [("^7.4", True), ("^8.2", False), (">=7.2", True), ("7.* || 8.*", True),
                                             (None, True), (">=8.0", False)])
def test_phar_paths_by_version(tmp_path, composer, shown):
    code = f"file_exists({GET}['f']);"
    assert found(tmp_path, code, "DESER-001", composer) == ([("medium", "REVIEW", 2)] if shown else [])


@pytest.mark.parametrize("wanted, below", [
    ("^7.4", True), ("~7.4.3", True), (">=7.2", True), (">=7.2 <8.0", True), ("7.* || 8.*", True), ("7.4.*", True),
    ("^5.6|^7.0", True), ("7.2 - 8.1", True), ("<8.1", True), ("v7.4.0", True), ("^8.2", False), (">=8.0", False),
    ("~8.0", False), ("8.*", False), (">=8.1,<9.0", False), ("8.1 - 8.3", False), ("^8.0 || ^9.0", False),
    (">7", True), ("!=8.0", True), ("*", True), ("nonsense", True), ("^8.1@dev", False)])
def test_version_constraints(wanted, below):
    assert files.allows_php_below_8(wanted) is below


UNREAD = {
    "PATH-001": f"readfile('p/' . {GET}['f']);",
    "DESER-001": "unserialize($d);",
    "PHP-UPL-001": "move_uploaded_file($t, 'u/' . $n);",
    "SSRF-001": "curl_init($u);",
    "REDIRECT-001": "header('Location: ' . $u);",
    "PHP-INJ-004": "extract($_REQUEST);",
    "PHP-INJ-003": "ldap_search($l, $b, $f);",
    "PHP-RES-002": "preg_match($p, $s);",
    "PHP-CMP-001": "if ($password == $row) {}",
    "XML-001": "$d->loadXML($x, LIBXML_NOENT);",
    "SORT-001": "$q->orderBy($s);",
    "SQLI-001": "mysqli_query($c, 'SELECT ' . $a);",
    "CMD-001": "exec('ls ' . $a);",
    "PHP-INJ-001": "eval($code);",
    "PHP-INJ-002": "include $page;",
}


@pytest.mark.parametrize("rule, line", UNREAD.items(), ids=UNREAD)
def test_unread_code_gets_line_patterns(tmp_path, rule, line):
    code = "function broken() {\n " + line + "\n $a = ;\n}\n"
    hits = [(f.confidence, f.line) for f in scan(tmp_path, code)[0] if f.check_id == rule]
    assert hits == [("REVIEW", 3)]


def test_patterns_skip_comments_strings_html_and_readable_code(tmp_path):
    code = ("<p>unserialize($x) include $y</p>\n<?php\n"
            "function broken() {\n // unserialize($x); include $y;\n $s = 'exec($c); extract($d)';\n /* eval($e); */\n"
            " $t = \"readfile($f)\";\n $a = ;\n}\nfunction fine() { readfile(__DIR__ . '/a'); }\n")
    assert scan(tmp_path, code, raw=True)[0] == []


def test_texts(tmp_path):
    (f,) = scan(tmp_path, f"$r = {API};\n\nunserialize($r);\n", "^8.2")[0]
    assert f.check_id == "PHP-CONSUME-001" and "reply" in f.description and "Request data" not in f.description
    (f,) = scan(tmp_path, f"readfile({GET}['f']);\n", "^8.2")[0]
    assert "$_GET['f']" in f.description and "readfile()" in f.description


def test_whole_unknown_values_are_counted(tmp_path):
    findings, notes = scan(tmp_path, "function f($p, $u) {\n readfile($p);\n curl_init($u);\n}\n", "^8.2")
    assert findings == []
    assert any("2 " in n and "a.php:3" in n and "a.php:4" in n and "PATH-001" in n for n in notes)


ROWS = {
    "PATH-001": ("A01", "A01", None), "PHP-UPL-001": ("A06", "A04", None), "DESER-001": ("A08", "A08", None),
    "SSRF-001": ("A01", "A10", "API7"), "XML-001": ("A02", "A05", "API8"), "REDIRECT-001": ("A01", "A01", None),
    "PHP-INJ-003": ("A05", "A03", "API8"), "PHP-INJ-004": ("A05", "A03", "API8"),
    "PHP-INJ-005": ("A05", "A03", "API8"), "PHP-CMP-001": ("A07", "A07", "API2"),
    "PHP-LOG-001": ("A09", "A09", None), "PHP-RES-002": ("A06", "A04", "API4"),
    "PHP-CONSUME-001": (None, None, "API10"), "SORT-001": ("A05", "A03", "API8"),
}


@pytest.mark.parametrize("rule", ROWS)
def test_owasp_rows(rule):
    tags = owasp_for(rule, api_surface=True)
    web25, web21, api = ROWS[rule]
    for key, code in (("2025", web25), ("2021", web21), ("api2023", api)):
        assert code is None or tags[key].startswith(code), (key, tags)


# ---------------------------------------------------------------- after the Task 5 review
# (rule, code, "certain" | "review" | "quiet"). Each correct form stands beside an unsafe twin that stays certain.

BAG = "$request->all()"
MONGO = "$m = new MongoDB\\Client; $users = $m->db->users; "
ENUM = "enum S: string { case A = 'a'; }\n"

FIXES = {
    # 1. options of cURL that name other options as well
    "curl options, others after": ("SSRF-001", f"curl_setopt_array($c, [CURLOPT_URL => {GET}['u'], "
                                   "CURLOPT_RETURNTRANSFER => true]);", "certain"),
    "curl options, others before": ("SSRF-001", f"$o = [CURLOPT_HEADER => 0, CURLOPT_URL => {GET}['u']]; "
                                    "curl_setopt_array($c, $o);", "certain"),
    "curl options, built up": ("SSRF-001", f"$o = [CURLOPT_HEADER => 0]; $o[CURLOPT_URL] = {GET}['u']; "
                               "curl_setopt_array($c, $o);", "certain"),
    "curl options, constant address": ("SSRF-001", "curl_setopt_array($c, [CURLOPT_URL => 'https://a.example/', "
                                       f"CURLOPT_POSTFIELDS => {POST}['b']]);", "quiet"),
    "curl options, added with +=": ("SSRF-001", f"$o = [CURLOPT_HEADER => 0]; $o += [CURLOPT_URL => {GET}['u']]; "
                                    "curl_setopt_array($c, $o);", "certain"),
    "curl options, += keeps the first": ("SSRF-001", "$o = [CURLOPT_URL => 'https://a.example/']; "
                                         f"$o += [CURLOPT_URL => {GET}['u']]; curl_setopt_array($c, $o);", "quiet"),
    "curl options, += on unknown": ("SSRF-001", f"$o = $base; $o += [CURLOPT_URL => {GET}['u']]; "
                                    "curl_setopt_array($c, $o);", "review"),
    "curl options over defaults": ("SSRF-001", f"curl_setopt_array($c, $base + [CURLOPT_URL => {GET}['u']]);",
                                   "review"),
    "the last class list wins": ("DESER-001", f"unserialize({GET}['a'], ['allowed_classes' => false, "
                                 "'allowed_classes' => true]);", "certain"),
    "the last class list is none": ("DESER-001", f"unserialize({GET}['a'], ['allowed_classes' => true, "
                                    "'allowed_classes' => false]);", "quiet"),
    # 2. an uploaded file, and its tmp_name, is a path that the server made
    "upload object": ("PATH-001", "$h = fopen($request->file('csv'), 'r');", "quiet"),
    "upload object, facade": ("PATH-001", "$rows = file(Request::file('csv'));", "quiet"),
    "upload object, no SSRF": ("SSRF-001", "file_get_contents($request->file('csv'));", "quiet"),
    "upload objects in a loop": ("PATH-001", "foreach ($request->file('p') as $f) { readfile($f); }", "quiet"),
    "tmp_name in a loop": ("PATH-001", f"foreach ({FILES} as $f) {{ readfile($f['tmp_name']); }}", "quiet"),
    "tmp_name of one": ("PATH-001", f"$f = {FILES}['a']; unlink($f['tmp_name']);", "quiet"),
    "client name of one": ("PATH-001", f"$f = {FILES}['a']; unlink('t/' . $f['name']);", "certain"),
    "client name in a loop": ("PATH-001", f"foreach ({FILES} as $f) {{ unlink('t/' . $f['name']); }}", "certain"),
    "name beside tmp_name": ("PATH-001", f"readfile({NAME});", "certain"),
    "client name of an object": ("PATH-001", "readfile('u/' . $request->file('a')->getClientOriginalName());",
                                 "certain"),
    "client path, not an upload": ("PATH-001", "fopen($request->input('csv'), 'r');", "certain"),
    "upload or a client path": ("PATH-001", "$f = $x ? $request->file('a') : $request->input('p'); readfile($f);",
                                "certain"),
    # 3. an address after a base that the program set
    "unknown base": ("REDIRECT-001", f"header('Location: ' . BASE_URL . '/item.php?id=' . {GET}['id']);", "review"),
    "unknown base, request": ("SSRF-001", f"curl_init($config['api'] . \"/u?id={{{GET}['id']}}\");", "review"),
    "base in a property": ("SSRF-001", "class A { private $url; function __construct() { $this->url = config('a'); }\n"
                           " function f($request) { Http::get($this->url . '/x/' . $request->id); } }", "review"),
    "unknown base, no separator": ("SSRF-001", f"curl_init($base . {GET}['p']);", "review"),
    "two written bases, one without a slash": ("SSRF-001", "$b = $x ? 'https://a.example/' : 'https://b.example'; "
                                               f"curl_init($b . {GET}['p']);", "certain"),
    "base from the client": ("SSRF-001", f"curl_init({GET}['base'] . '/x?id=1');", "certain"),
    "base from the client or set": ("SSRF-001", f"$b = {GET}['b'] ?: config('a'); curl_init($b . '/x');", "certain"),
    "constant base, no separator": ("SSRF-001", f"const BASE = 'https://a.example'; curl_init(BASE . {GET}['p']);",
                                    "certain"),
    # 4. comparisons
    "cmp md5": ("PHP-CMP-001", f"if ($_{'COOKIE'}['auth'] == md5($user . $salt)) {{}}", "certain"),
    "cmp sha1": ("PHP-CMP-001", f"if (sha1({GET}['k']) == $stored) {{}}", "certain"),
    "cmp bearer": ("PHP-CMP-001", "if ($request->bearerToken() != env('API_TOKEN')) {}", "certain"),
    "cmp header": ("PHP-CMP-001", "if ($request->header('X-Api-Key') == config('services.api_key')) {}", "certain"),
    "cmp setting": ("PHP-CMP-001", "if ($given == config('app.token')) {}", "review"),
    "cmp other setting": ("PHP-CMP-001", "if ($request->header('X-Mode') == config('app.mode')) {}", "quiet"),
    "cmp other digest": ("PHP-CMP-001", "if (md5_file($a) == md5_file($b)) {}", "quiet"),
    # 5. certain on correct code
    "pathinfo filename": ("PATH-001", f"$n = pathinfo({GET}['f'], PATHINFO_FILENAME); readfile(\"d/$n.txt\");",
                          "review"),
    "pathinfo basename": ("PATH-001", f"$n = pathinfo({GET}['f'])['basename']; readfile('d/' . $n);", "review"),
    "pathinfo dirname": ("PATH-001", f"$n = pathinfo({GET}['f'])['dirname']; readfile($n . '/a.txt');", "certain"),
    "pathinfo dirname flag": ("PATH-001", f"readfile(pathinfo({GET}['f'], PATHINFO_DIRNAME) . '/a.txt');",
                              "certain"),
    "parse_url": ("REDIRECT-001", f"header('Location: ' . parse_url({GET}['u'], PHP_URL_PATH));", "review"),
    "parse_url into a path": ("PATH-001", f"readfile('d' . parse_url({GET}['u'], PHP_URL_PATH));", "certain"),
    "collection find": ("PHP-INJ-003", "$u = $userCollection->find($request->input('id'));", "review"),
    "mongo find": ("PHP-INJ-003", MONGO + "$users->find($request->input('id'));", "certain"),
    "enum tryFrom": ("SORT-001", ENUM + f"$s = S::tryFrom({GET}['s']); $q->orderBy($s?->value ?? 'a');", "review"),
    "value beside tryFrom": ("SORT-001", ENUM + f"$s = S::tryFrom({GET}['s']); $q->orderBy({GET}['s']);",
                             "certain"),
    "log the request": ("PHP-LOG-001", f"Log::debug({BAG});", "quiet"),
    "log a part of the request": ("PHP-LOG-001", "Log::info($request->only('a'));", "quiet"),
    "log a superglobal": ("PHP-LOG-001", f"Log::debug({POST});", "quiet"),
    "log one value": ("PHP-LOG-001", "Log::debug($request->input('q'));", "certain"),
    "log one of all": ("PHP-LOG-001", f"Log::info('x ' . {BAG}['q']);", "certain"),
    # 6. uses that were silent
    "File delete": ("PATH-001", f"File::delete('u/' . {GET}['n']);", "certain"),
    "File put": ("PATH-001", "File::put('u/' . $request->n, 'x');", "certain"),
    "File get": ("PATH-001", "use Illuminate\\Support\\Facades\\File; echo File::get('u/' . $request->n);",
                 "certain"),
    "File of the project": ("PATH-001", "class File { static function get($n) { return 1; } }\n"
                            f"File::get({GET}['n']);", "quiet"),
    "info()": ("PHP-LOG-001", "info('q ' . $request->q);", "certain"),
    "info() with context": ("PHP-LOG-001", "info('q', ['q' => $request->q]);", "quiet"),
    "LIBXML added": ("XML-001", f"$o = 0; $o |= LIBXML_NOENT; $d->loadXML({POST}['x'], $o);", "certain"),
    "LIBXML not added": ("XML-001", f"$o = 0; $o |= LIBXML_NONET; $d->loadXML({POST}['x'], $o);", "quiet"),
    "intended": ("REDIRECT-001", "return redirect()->intended($request->input('n'));", "certain"),
    "intended constant": ("REDIRECT-001", "return redirect()->intended('/home');", "quiet"),
    "redirectTo": ("REDIRECT-001", "return Response::redirectTo($request->input('n'));", "certain"),
    "latest of a builder": ("SORT-001", "User::query()->latest($request->input('by'))->get();", "certain"),
    "latest of something": ("SORT-001", "$q->latest($request->input('by'));", "review"),
    "groupBy of a builder": ("SORT-001", "DB::table('t')->groupBy($request->input('g'))->get();", "certain"),
    "groupBy of a collection": ("SORT-001", "collect($rows)->groupBy($request->input('g'));", "review"),
    "latest constant": ("SORT-001", "User::query()->latest('created_at');", "quiet"),
    # 7. checks only for what they have to do with, and only when they leave
    "strpos then SQL": ("SQLI-001", f"$id = {GET}['a']; if (strpos($id, 'x') !== false) die(); "
                        "mysql_query('select ' . $id);", "certain"),
    "contains then eval": ("PHP-INJ-001", f"$c = {GET}['a']; if (str_contains($c, ';')) die(); eval($c);",
                           "certain"),
    "basename compared then include": ("PHP-INJ-002", f"$b = basename({GET}['a']); if ($b != 'x.php') die(); "
                                       f"include {GET}['a'];", "certain"),
    "trim compared then SQL": ("SQLI-001", f"$n = trim({GET}['a']); if ($n === '') die(); "
                               f"mysql_query('select ' . {GET}['a']);", "certain"),
    "url() in a command": ("CMD-001", f"shell_exec('curl ' . url('/a/' . {GET}['a']));", "certain"),
    "starts with, leaving": ("SSRF-001", f"$u = {GET}['u']; if (!str_starts_with($u, 'https://a.example/')) die(); "
                             "curl_init($u);", "review"),
    "starts with, inside": ("SSRF-001", f"$u = {GET}['u']; if (str_starts_with($u, 'https://a.example/')) "
                            "{ curl_init($u); }", "review"),
    "starts with, not leaving": ("SSRF-001", f"$u = {GET}['u']; if (!str_starts_with($u, 'https://a.example/')) "
                                 "{ $log = 1; } curl_init($u);", "certain"),
    "dots, leaving": ("PATH-001", f"$f = {GET}['f']; if (strpos($f, '..') !== false) die(); readfile('d/' . $f);",
                      "review"),
    "dots, not leaving": ("PATH-001", f"$f = {GET}['f']; if (strpos($f, '..') !== false) {{ $log = 1; }} "
                          "readfile('d/' . $f);", "certain"),
    "basename, leaving": ("PATH-001", f"$f = {GET}['f']; if (basename($f) != $f) die(); readfile('d/' . $f);",
                          "review"),
    "basename, not leaving": ("PATH-001", f"$f = {GET}['f']; if (basename($f) != $f) {{ $log = 1; }} "
                              "readfile('d/' . $f);", "certain"),
    "starts with in a ternary": ("PATH-001", f"$f = {GET}['f']; $x = str_starts_with($f, 'a') ? 1 : 2; "
                                 "readfile($f);", "certain"),
    "picked from a list, with a default": ("PHP-INJ-002", f"$l = in_array({GET}['l'] ?? '', ['en'], true) "
                                           f"? {GET}['l'] : 'en'; require \"lang/$l.php\";", "review"),
    # 10. forms added after the review
    "redirect path": ("REDIRECT-001", "return redirect('/users/' . $request->id);", "quiet"),
    "redirect interpolated": ("REDIRECT-001", "return redirect(\"/posts/{$request->id}\");", "quiet"),
    "redirect file and query": ("REDIRECT-001", f"header('Location: index.php?page=' . urlencode({GET}['p']));",
                                "quiet"),
    "redirect one slash only": ("REDIRECT-001", f"return redirect('/' . {GET}['x']);", "certain"),
    "redirect two slashes": ("REDIRECT-001", f"header('Location: //' . {GET}['x']);", "certain"),
    "redirect slash backslash": ("REDIRECT-001", f"header('Location: /\\\\' . {GET}['x']);", "certain"),
    "redirect slash tab": ("REDIRECT-001", f"header(\"Location: /\\t\" . {GET}['x']);", "certain"),
    "redirect slash, part, slash": ("REDIRECT-001", f"header('Location: /' . {GET}['x'] . '/home');", "certain"),
    "redirect file without query": ("REDIRECT-001", f"header('Location: view.php' . {GET}['x']);", "review"),
    "redirect name and query": ("REDIRECT-001", f"header('Location: javascript:a.b?' . {GET}['x']);", "certain"),
    "route with an id": ("REDIRECT-001", "return redirect(route('p', $request->input('id')));", "quiet"),
    "route not absolute": ("REDIRECT-001", "return redirect(route('p', $request->input('id'), false));", "review"),
    "route named by the client": ("REDIRECT-001", "return redirect(route($request->input('r')));", "certain"),
    "url() of a path": ("REDIRECT-001", "return redirect(url('/users/' . $request->id));", "quiet"),
    "url() of one slash": ("REDIRECT-001", "return redirect(url('/' . $request->id));", "certain"),
    "base_uri, relative": ("SSRF-001", "$c = new \\GuzzleHttp\\Client(['base_uri' => config('a')]); "
                           "$c->get('users/' . $request->id);", "quiet"),
    "base_uri, given whole": ("SSRF-001", "$c = new \\GuzzleHttp\\Client(['base_uri' => config('a')]); "
                              "$c->get($request->input('u'));", "certain"),
    "baseUrl, relative": ("SSRF-001", "Http::baseUrl(config('a'))->withToken('t')->get('u/' . $request->id);",
                          "quiet"),
    "uuid and client extension": ("PHP-UPL-001", "$f = $request->file('a'); "
                                  "$f->storeAs('p', Str::uuid() . '.' . $f->getClientOriginalExtension());",
                                  "certain"),
    "record field": ("PATH-001", "$row = $db->find($request->id); readfile('f/' . $row['path']);", "quiet"),
    "record property": ("PATH-001", "$d = Document::findOrFail($request->id); Storage::download($d->path);",
                        "quiet"),
    "model parameter": ("PATH-001", "use App\\Models\\Doc; function f(Doc $d) { readfile('f/' . $d->path); }",
                        "quiet"),
    "fetched row": ("PATH-001", "$row = mysqli_fetch_assoc($r); readfile('f/' . $row['path']);", "quiet"),
    "dated name": ("PATH-001", "fopen('e/report_' . date('Ymd') . '.csv', 'w');", "quiet"),
    "date of a client format": ("PATH-001", f"fopen('e/' . date({GET}['f']), 'w');", "certain"),
    "record and client": ("PATH-001", f"$row = $db->find(1); readfile($row['dir'] . {GET}['f']);", "certain"),
    "what a find gives, whole": ("PATH-001", f"readfile('d/' . $finder->find({GET}['f']));", "certain"),
    "first of client data": ("PATH-001", f"$x = collect({GET})->first(); readfile('d/' . $x);", "certain"),
}


@pytest.mark.parametrize("rule, code, want", FIXES.values(), ids=FIXES)
def test_after_review(tmp_path, rule, code, want):
    got = {confidence for _, confidence, _ in found(tmp_path, code + "\n", rule)}
    assert got == {"certain": {None}, "review": {"REVIEW"}, "quiet": set()}[want]


def test_record_paths_are_counted(tmp_path):
    findings, notes = scan(tmp_path, "$row = $db->find(1);\nreadfile('f/' . $row['path']);\n", "^8.2")
    assert findings == [] and any("a.php:3 (PATH-001)" in n for n in notes)


def test_unknown_log_messages_and_phar_paths_are_counted(tmp_path):
    findings, notes = scan(tmp_path, "function f($m, $p) {\n error_log('m ' . $m);\n file_exists($p);\n}\n", "^7.4")
    assert findings == []
    (note,) = [n for n in notes if "got no finding" in n]
    assert "a.php:3 (PHP-LOG-001)" in note and "a.php:4 (DESER-001)" in note and note.startswith("2 ")


def test_one_call_is_counted_once(tmp_path):
    notes = scan(tmp_path, "function f($p) {\n readfile($p);\n}\n", "^7.4")[1]
    (note,) = [n for n in notes if "got no finding" in n]
    assert note.startswith("1 ") and note.count("a.php:3") == 1


def test_one_finding_for_a_line_from_both_readings(tmp_path):
    code = f"$z = new ZipArchive; $z->open({TMP}); $z->extractTo({POST}['d']);"
    assert len([f for f in scan(tmp_path, code)[0] if f.check_id == "PATH-001"]) == 1


def test_review_texts(tmp_path):
    (f,) = scan(tmp_path, f"if (strcmp({POST}['password'], $password) == 0) {{}}\n")[0]
    assert "0e1" not in f.description and "NULL" in f.description
    (f,) = scan(tmp_path, f"file_exists({GET}['f']);\n", "^7.4")[0]
    assert "after a check" not in f.description
    (f,) = scan(tmp_path, f"readfile('p/' . preg_replace('/x/', '', {GET}['f']));\n")[0]
    assert "after a check, change or call" in f.description


def test_xpath_on_an_object_of_unknown_class(tmp_path):
    for code in (f"$this->xpath->query(\"//u[@n='\" . {GET}['n'] . \"']\");",
                 f"function f($x) {{ $x->query(\"//u[@n='\" . {GET}['n'] . \"']\"); }}"):
        ids = [f.check_id for f in scan(tmp_path, code + "\n")[0]]
        assert ids == ["PHP-INJ-003"], code
    assert [f.check_id for f in scan(tmp_path, f"$x->query('select ' . {GET}['n']);\n")[0]] == ["SQLI-001"]


# An extension that is guessed from the content of an upload can be "php".
_UP = "$f = $request->file('a'); "
GUESSED = {
    "hashName": (_UP + "$f->storeAs('a', $f->hashName());", "review"),
    "extension": (_UP + "$f->storeAs('p', Str::uuid() . '.' . $f->extension());", "review"),
    "guessExtension, lowered": (_UP + "$e = strtolower($f->guessExtension()); $f->move('up', md5('x') . '.' . $e);",
                                "review"),
    "extension alone": (_UP + "$f->storeAs('p', $f->extension());", "review"),
    "extension checked": (_UP + "$e = $f->extension(); if (!in_array($e, ['png', 'jpg'], true)) abort(422); "
                          "$f->storeAs('p', Str::uuid() . '.' . $e);", "quiet"),
    "extension checked loosely": (_UP + "$e = $f->extension(); if (!in_array($e, ['png'])) abort(422); "
                                  "$f->storeAs('p', Str::uuid() . '.' . $e);", "review"),
    "constant extension": (_UP + "$f->storeAs('p', Str::uuid() . '.png');", "quiet"),
    "path that is only read": (_UP + "Storage::delete('a/' . $f->hashName());", "quiet"),
}


@pytest.mark.parametrize("code, want", GUESSED.values(), ids=GUESSED)
def test_guessed_extension(tmp_path, code, want):
    rules = ("PHP-UPL-001", "PATH-001")
    got = [f for f in scan(tmp_path, code + "\n", "^8.2")[0] if f.check_id in rules]
    assert [f.confidence for f in got] == {"review": ["REVIEW"], "quiet": []}[want]
    assert all("guessed from" in f.description and "php" in f.description for f in got)
