"""Python JWT, password hashing, session and timing rules (checks/py/rules_session.py)."""
from __future__ import annotations

import pytest

from pytaint import run

J = "import jwt\n"
JOSE = "from jose import jwt\n"


def scan(tmp_path, source, check_id, name="app.py", framework="generic"):
    return [f for f in run(tmp_path, {name: source}, framework) if f.check_id == check_id]


def verdicts(found):
    return sorted((f.severity, f.confidence or "") for f in found)


def fn(body, head=J, args="token, key"):
    return head + f"def f({args}):\n" + "".join(f"    {line}\n" for line in body.split("\n"))


HIGH = [("high", "")]
MED = [("medium", "")]
REVIEW = [("medium", "REVIEW")]
LOW_REVIEW = [("low", "REVIEW")]

# -- PY-SESS-001 -----------------------------------------------------------------------------

POS_001 = [
    (fn("return jwt.decode(token, key, algorithms=['HS256'], verify=False)"), HIGH),
    (fn("return jwt.decode(token, options={'verify_signature': False})"), HIGH),
    (fn("return jwt.decode(token, key, ['HS256'], {'verify_signature': False})"), HIGH),
    (fn("return jwt.decode(token, options=dict(verify_signature=False))"), HIGH),
    (fn("return jwt.decode(token, key, options={'verify_signature': False})", JOSE), HIGH),
    ("from jwt import decode\n" + fn("return decode(token, key, verify=False)", ""), HIGH),
    (fn("return jwt.PyJWT().decode(token, key, algorithms=['none'])"), HIGH),
    ("from jwt import PyJWT\ncodec = PyJWT()\n" + fn("return codec.decode(token, key, algorithms=['none'])", ""), HIGH),
    (fn("return jwt.decode(token, key, algorithms='none')"), HIGH),
    (fn("return jwt.decode(token, key)"), MED),
    (fn("return jwt.decode(token, key, algorithms=None)"), MED),
    (fn("return jwt.decode(token, key)", JOSE), MED),
    (fn("return jwt.decode(token, key, algorithms=['HS256'], options={'verify_exp': False})"), MED),
    (fn("return jwt.decode(token, key, algorithms=['HS256'], options={'verify_aud': False})", JOSE), MED),
    (fn("return jwt.decode(token, key, algorithms=settings.ALGS)"), REVIEW),
    (fn("return jwt.decode(token, key, algorithms=[settings.ALG])"), REVIEW),
    (fn("return jwt.decode(token, key, algorithms=algs)", args="token, key, algs"), REVIEW),
    (fn("return jwt.decode(token, key, algorithms=['HS256'], options=opts)", args="token, key, opts"), REVIEW),
    (fn("return jwt.decode(token, key, algorithms=['HS256'], options=build())"), REVIEW),
    (fn("return jwt.decode(token, key, algorithms=['HS256'], options={**base})"), REVIEW),
    (fn("opts = {}\nharden(opts)\nreturn jwt.decode(token, key, algorithms=['HS256'], options=opts)"), REVIEW),
    (fn("return jwt.decode(token, key, algorithms=['HS256'], options={'verify_signature': flag})",
        args="token, key, flag"), REVIEW),
    (fn("return jwt.decode(token, key, **kw)", args="token, key, **kw"), REVIEW),
    (fn("return jwt.decode(token, key, algorithms=['HS256'], **kw)", args="token, key, **kw"), REVIEW),
    (fn("kw = {'verify': False}\nreturn jwt.decode(token, key, algorithms=['HS256'], **kw)"), HIGH),
    (fn("o = {'verify_signature': True}\nif debug:\n    o['verify_signature'] = False\n"
        "return jwt.decode(token, key, algorithms=['HS256'], options=o)"), HIGH),
    (fn("o = {}\no.update({'verify_exp': False})\nreturn jwt.decode(token, key, algorithms=['HS256'], options=o)"),
     MED),
    ("OPTS = {'verify_signature': False}\n" + J + fn("return jwt.decode(token, key, options=OPTS)", ""), HIGH),
    (J + "from functools import partial\nloose = partial(jwt.decode, options={'verify_signature': False})\n", HIGH),
    (J + "read = jwt.decode\n" + fn("return read(token, key, verify=False)", ""), HIGH),
    ("from jwt import *\n" + fn("return decode(token, key, verify=False)", ""), HIGH),
    (fn("return jwt.decode_complete(token, options={'verify_signature': False})"), HIGH),
    (fn("return jwt.decode_complete(token, key)"), MED),
    (J + "class S:\n    def __init__(self):\n        self.codec = jwt.PyJWT()\n    def f(self, t):\n"
         "        return self.codec.decode(t, verify=False)\n", HIGH),
    (fn("o = {}\np = o\np['verify_signature'] = False\n"
        "return jwt.decode(token, key, algorithms=['HS256'], options=o)"), REVIEW),
    (fn("return jwt.get_unverified_claims(token)", JOSE), REVIEW),
    (fn("return jwt.get_unverified_header(token)['kid']", JOSE), REVIEW),
    (fn("return jwt.get_unverified_header(token)"), REVIEW),
    ("from jose import jws\n" + fn("return jws.get_unverified_claims(token)", ""), REVIEW),
    ("from jose import jws\n" + fn("return jws.verify(token, key, ['HS256'], verify=False)", ""), HIGH),
    ("from authlib.jose import JsonWebToken\njwt = JsonWebToken(['HS256', 'none'])\n", HIGH),
    ("from authlib.jose import JsonWebToken\njwt = JsonWebToken(['None'])\n", HIGH),
    ("from authlib.jose import JsonWebToken\n" + fn("return JsonWebToken(algs)", "", "algs"), REVIEW),
]

NEG_001 = [
    fn("return jwt.decode(token, key, algorithms=['HS256'])"),
    fn("return jwt.decode(token, key, ['HS256'], audience='a')"),
    fn("return jwt.decode(token, key, algorithms=['HS256', 'RS256'], options={'require': ['exp']})"),
    fn("return jwt.decode(token, key, algorithms=['HS256'], options={'verify_signature': True, 'verify_exp': True})"),
    "import jwt\nALGORITHM = 'HS256'\n" + fn("return jwt.decode(token, key, algorithms=[ALGORITHM])", ""),
    fn("return jwt.decode(token, key, algorithms=[os.getenv('JWT_ALG', 'HS256')])", "import os\n" + J),
    fn("return jwt.decode(token, key, algorithms='HS256')", JOSE),
    "from authlib.jose import JsonWebToken\njwt = JsonWebToken(['RS256'])\n",
    "def f(token, jwt):\n    return jwt.decode(token)\n",  # not imported: not the library
    "from app.tokens import jwt\n" + fn("return jwt.decode(token)", ""),
    fn("return token.decode('utf-8')"),
]


@pytest.mark.parametrize("src,want", POS_001)
def test_sess001_positive(tmp_path, src, want):
    assert verdicts(scan(tmp_path, src, "PY-SESS-001")) == want


@pytest.mark.parametrize("src", NEG_001)
def test_sess001_negative(tmp_path, src):
    assert scan(tmp_path, src, "PY-SESS-001") == []


def test_options_dict_variable(tmp_path):
    src = fn("options = {}\noptions['verify_signature'] = False\nreturn jwt.decode(token, key, options=options)")
    hit = scan(tmp_path, src, "PY-SESS-001")
    assert verdicts(hit) == HIGH and hit[0].line == 5


@pytest.mark.parametrize("src", [
    fn("h = jwt.get_unverified_header(token)\nreturn jwt.decode(token, key, algorithms=[h['alg']])"),
    fn("return jwt.decode(token, key, algorithms=[jwt.get_unverified_header(token).get('alg')])"),
    fn("alg = jwt.get_unverified_header(token)['alg']\nalgs = [alg]\nreturn jwt.decode(token, key, algorithms=algs)"),
    fn("h = jwt.get_unverified_header(token)\nreturn jwt.decode(token, key, algorithms=h['alg'])", JOSE),
])
def test_alg_from_unverified_header(tmp_path, src):
    found = scan(tmp_path, src, "PY-SESS-001")
    assert ("high", "") in verdicts(found)


@pytest.mark.parametrize("alg", ["none", "None", "NONE", "nOnE"])
def test_none_algorithm_any_case(tmp_path, alg):
    src = fn(f"return jwt.decode(token, key, algorithms=['HS256', '{alg}'])")
    assert verdicts(scan(tmp_path, src, "PY-SESS-001")) == HIGH


@pytest.mark.parametrize("src", [
    fn("c = jwt.get_unverified_claims(token)\nreturn jwt.decode(token, c['iss'], algorithms=['HS256'])", JOSE),
    fn("kid = jwt.get_unverified_header(token)['kid']\nreturn jwt.decode(token, keys[kid], algorithms=['RS256'])"),
    fn("data = jwt.decode(token, key, algorithms=['HS256'])\nh = jwt.get_unverified_header(token)\nreturn data, h"),
    fn("if token:\n    h = jwt.get_unverified_header(token)\n    return jwt.decode(token, k[h['kid']], algorithms=['RS256'])"),
    fn("try:\n    h = jwt.get_unverified_header(token)\n    return jwt.decode(token, k[h['kid']], algorithms=['RS256'])\n"
       "except jwt.PyJWTError:\n    return None"),
])
def test_unverified_peek_then_verified_decode_is_clean(tmp_path, src):
    assert scan(tmp_path, src, "PY-SESS-001") == []


@pytest.mark.parametrize("body", [
    # another token
    "c = jwt.get_unverified_claims(token)\njwt.decode(other, key, algorithms=['HS256'])\nreturn c",
    # rebound in between
    "c = jwt.get_unverified_claims(token)\ntoken = other\njwt.decode(token, key, algorithms=['HS256'])\nreturn c",
    # one branch only
    "c = jwt.get_unverified_claims(token)\nif other:\n    jwt.decode(token, key, algorithms=['HS256'])\nreturn c",
    # a way out before the verification
    "c = jwt.get_unverified_claims(token)\nif c['admin']:\n    return c\njwt.decode(token, key, algorithms=['HS256'])",
    # failure swallowed
    "c = jwt.get_unverified_claims(token)\ntry:\n    jwt.decode(token, key, algorithms=['HS256'])\n"
    "except Exception:\n    pass\nreturn c",
    # the later decode does not verify
    "c = jwt.get_unverified_claims(token)\njwt.decode(token, key, options={'verify_signature': False})\nreturn c",
])
def test_unverified_peek_without_covering_decode(tmp_path, body):
    found = scan(tmp_path, fn(body, JOSE, "token, key, other"), "PY-SESS-001")
    assert ("medium", "REVIEW") in verdicts(found)


# -- PY-SESS-002 -----------------------------------------------------------------------------

H = "import hashlib\n"
HREVIEW = [("high", "REVIEW")]

POS_002 = [
    *[(H + f"def f(password):\n    return hashlib.{a}(password).hexdigest()\n", HIGH)
      for a in ("md5", "sha1", "sha224", "sha256", "sha384", "sha512", "blake2b", "blake2s")],
    (H + "def f(u):\n    return hashlib.sha256(u.passwd.encode('utf-8'))\n", HIGH),
    (H + "def f(req):\n    return hashlib.sha256(req.form['password'].encode())\n", HIGH),
    (H + "def f(req):\n    return hashlib.sha256(req.form.get('pwd').encode())\n", HIGH),
    (H + "def f(form):\n    return hashlib.sha256(form.password.data.encode())\n", HIGH),
    (H + "def f(passphrase):\n    return hashlib.sha512(passphrase)\n", HIGH),
    (H + "def f(old_pwd):\n    return hashlib.sha256(data=old_pwd)\n", HIGH),
    (H + "def f(password):\n    return hashlib.new('sha256', password)\n", HIGH),
    (H + "def f(password):\n    h = hashlib.sha256()\n    h.update(password.encode())\n    return h.hexdigest()\n", HIGH),
    (H + "def f(password):\n    return hashlib.new(ALG, password)\n", HREVIEW),
    ("from hashlib import sha256\ndef f(password):\n    return sha256(password)\n", HIGH),
    (H + "def f(user, raw):\n    user.password = hashlib.sha256(raw.encode()).hexdigest()\n", HREVIEW),
    (H + "def hash_password(raw):\n    return hashlib.sha256(raw.encode()).hexdigest()\n", HREVIEW),
    (H + "def digest(s):\n    return hashlib.sha256(s).hexdigest()\ndef f(password):\n    return digest(password)\n", HIGH),
    (H + "def f(password, salt):\n    return hashlib.pbkdf2_hmac('sha256', password, salt, 1000)\n", MED),
    (H + "N = 99999\ndef f(p, salt):\n    return hashlib.pbkdf2_hmac('sha256', p, salt, iterations=N)\n", MED),
    (H + "def f(p, salt, n):\n    return hashlib.pbkdf2_hmac('sha256', p, salt, n)\n", LOW_REVIEW),
]

NEG_002 = [
    H + "def f(body):\n    return hashlib.sha256(body).hexdigest()\n",
    H + "def f(password_reset_token):\n    return hashlib.sha256(password_reset_token.encode())\n",
    H + "def f(cwd):\n    return hashlib.sha256(cwd.encode())\n",
    H + "def f(password):\n    return hashlib.sha256(str(len(password)).encode())\n",
    H + "def f(password, salt):\n    return hashlib.pbkdf2_hmac('sha256', password, salt, 600000)\n",
    H + "def f(password, salt):\n    return hashlib.pbkdf2_hmac('sha1', password, salt, 100000)\n",
    H + "def f(password, salt):\n    return hashlib.scrypt(password, salt=salt, n=16384, r=8, p=1)\n",
    "def f(password):\n    return hashlib.sha256(password)\n",  # not imported
]


@pytest.mark.parametrize("src,want", POS_002)
def test_sess002_positive(tmp_path, src, want):
    assert verdicts(scan(tmp_path, src, "PY-SESS-002")) == want


@pytest.mark.parametrize("src", NEG_002)
def test_sess002_negative(tmp_path, src):
    assert scan(tmp_path, src, "PY-SESS-002") == []


@pytest.mark.parametrize("src", [
    H + "def f(password, salt):\n    data = salt + password\n    raw = data.encode()\n"
        "    return hashlib.sha256(raw).hexdigest()\n",
    H + "def f(password, salt):\n    data = salt\n    data += password\n    return hashlib.sha256(data.encode())\n",
    H + "def f(user_password, salt):\n    return hashlib.sha512(f'{salt}:{user_password}'.encode())\n",
    H + "def f(password, salt):\n    return hashlib.sha256(''.join([salt, password]).encode())\n",
])
def test_password_through_locals_and_salt(tmp_path, src):
    assert verdicts(scan(tmp_path, src, "PY-SESS-002")) == HIGH


@pytest.mark.parametrize("src", [
    H + "def store(user, password):\n    user.password = hashlib.md5(password).hexdigest()\n",
    H + "def sign(password):\n    return hashlib.md5(password).hexdigest()\n",
    H + "def make_token(user):\n    token = hashlib.sha1(user.password).hexdigest()\n    return token\n",
])
def test_password_hash_is_reported_once(tmp_path, src):
    found = run(tmp_path, {"app.py": src}, "generic")
    assert len([f for f in found if f.check_id in ("PY-CRY-001", "PY-SESS-002")]) == 1


# -- PY-SESS-003 -----------------------------------------------------------------------------


def enc(body, head=J, args="uid, key"):
    return fn(body, head, args)


POS_003 = [
    (enc("return jwt.encode({'sub': uid}, key)"), MED),
    (enc("return jwt.encode({'sub': uid}, key)", JOSE), MED),
    (enc("return jwt.encode(payload={'sub': uid}, key=key)"), MED),
    (enc("return jwt.encode(claims={'sub': uid}, key=key)", JOSE), MED),
    (enc("return jwt.encode(dict(sub=uid), key)"), MED),
    (enc("p = {'sub': uid}\nreturn jwt.encode(p, key)"), MED),
    (enc("p = {'sub': uid}\nt = jwt.encode(p, key)\np['exp'] = 1\nreturn t"), MED),
    (enc("p = {'sub': uid, 'exp': 1}\ndel p['exp']\nreturn jwt.encode(p, key)"), MED),
    (enc("p = {'sub': uid}\nif uid:\n    p['exp'] = 1\nreturn jwt.encode(p, key)"), REVIEW),
    (enc("p = {'sub': uid, 'exp': 1}\nif uid:\n    p = {'sub': uid}\nreturn jwt.encode(p, key)"), REVIEW),
    (enc("return jwt.encode(uid, key)"), LOW_REVIEW),
    (enc("return jwt.encode(build(uid), key)"), LOW_REVIEW),
    (enc("p = {**uid}\nreturn jwt.encode(p, key)"), LOW_REVIEW),
    (enc("p = {'sub': uid}\nstamp(p)\nreturn jwt.encode(p, key)"), LOW_REVIEW),
    (enc("p = {'sub': uid}\np.update(extra)\nreturn jwt.encode(p, key)", args="uid, key, extra"), LOW_REVIEW),
    (enc("p = uid.copy()\nreturn jwt.encode(p, key)"), LOW_REVIEW),
]

NEG_003 = [
    enc("return jwt.encode({'sub': uid, 'exp': 1}, key)"),
    enc("return jwt.encode(dict(sub=uid, exp=1), key)"),
    enc("p = {'sub': uid}\np.update({'exp': 1})\nreturn jwt.encode(p, key)"),
    enc("p = {'sub': uid}\np.update(exp=1)\nreturn jwt.encode(p, key)"),
    enc("p = uid.copy()\nif key:\n    e = 1\nelse:\n    e = 2\np.update({'exp': e})\nreturn jwt.encode(p, key)"),
    enc("p = {'sub': uid}\nif key:\n    p['exp'] = 1\nelse:\n    p['exp'] = 2\nreturn jwt.encode(p, key)"),
    enc("base = {'exp': 1}\np = {**base, 'sub': uid}\nreturn jwt.encode(p, key)"),
    enc("p = {'exp': 1}\nq = p.copy()\nreturn jwt.encode(q, key)"),
    "def f(x, jwt):\n    return jwt.encode({'sub': x})\n",
]


@pytest.mark.parametrize("src,want", POS_003)
def test_sess003_positive(tmp_path, src, want):
    assert verdicts(scan(tmp_path, src, "PY-SESS-003")) == want


@pytest.mark.parametrize("src", NEG_003)
def test_sess003_negative(tmp_path, src):
    assert scan(tmp_path, src, "PY-SESS-003") == []


def test_exp_added_after_payload(tmp_path):
    src = enc("p = {'sub': uid}\np['exp'] = now() + delta\nreturn jwt.encode(p, key)")
    assert scan(tmp_path, src, "PY-SESS-003") == []


# -- PY-SESS-004 -----------------------------------------------------------------------------

F = "from flask import session\n"

POS_004 = [
    F + "def login(u):\n    session['user_id'] = u.id\n",
    F + "def do_signin(u):\n    session['uid'] = u.id\n",
    F + "def sign_in(u):\n    session['account'] = u.id\n",
    F + "def authenticate(u):\n    session['auth_user'] = u.id\n",
    F + "def login(u):\n    session['logged_in'] = True\n",
    F + "def login(u):\n    session.update({'user_id': u.id})\n",
    "import flask\ndef login(u):\n    flask.session['user'] = u\n",
    F + "def login(data):\n    for k, v in data.items():\n        session[k] = v\n",
    F + "def post(u, pw):\n    if check_password_hash(u.hash, pw):\n        session['user_id'] = u.id\n",
    F + "def post(u, pw):\n    if u.password == pw:\n        session['user_id'] = u.id\n",
    F + "def post(u, password):\n    if bcrypt.checkpw(password, u.hash):\n        session['user_id'] = u.id\n",
    F + "def login(u):\n    if u:\n        session.clear()\n    session['user_id'] = u.id\n",
    F + "def login(u):\n    cart.clear()\n    session['user_id'] = u.id\n",
]

NEG_004 = [
    F + "def login(u):\n    session.clear()\n    session['user_id'] = u.id\n",
    F + "def login(u):\n    session.regenerate()\n    session['user_id'] = u.id\n",
    F + "def login(u):\n    if u:\n        session.clear()\n        session['user_id'] = u.id\n",
    F + "def login(u):\n    session['theme'] = 'dark'\n",
    F + "THEME_KEY = os.environ['K']\ndef login(u):\n    session[THEME_KEY] = 'dark'\n",
    F + "def profile(u):\n    session['user_id'] = u.id\n",
    F + "def logout():\n    session['user_id'] = None\n",
    "from flask_login import login_user\ndef login(u):\n    login_user(u)\n",
    "from django.contrib.auth import login\ndef signin(request, u):\n    login(request, u)\n",
    "def login(request, u):\n    request.session['user_id'] = u.id\n",
    "def login(u, session):\n    session['user_id'] = u.id\n",
]


@pytest.mark.parametrize("src", POS_004)
def test_sess004_positive(tmp_path, src):
    assert verdicts(scan(tmp_path, src, "PY-SESS-004")) == REVIEW


@pytest.mark.parametrize("src", NEG_004)
def test_sess004_negative(tmp_path, src):
    assert scan(tmp_path, src, "PY-SESS-004") == []


def test_clear_after_store_is_still_flagged(tmp_path):
    src = F + "def login(u):\n    session['user_id'] = u.id\n    session.clear()\n"
    assert verdicts(scan(tmp_path, src, "PY-SESS-004")) == REVIEW


# -- PY-SESS-005 -----------------------------------------------------------------------------


def cond(expr, args="a, request, user"):
    return f"def f({args}):\n    if {expr}:\n        return 1\n"


POS_005 = [
    cond("a.token == request.args['t']"),
    cond("request.headers.get('X-Api-Key') == a"),
    cond("request.headers['X-Signature'] != a"),
    cond("a == user.secret"),
    cond("user.api_key == a"),
    cond("user.apikey == a"),
    cond("a != user.csrf_token"),
    cond("user.otp == a"),
    cond("x == 1 and user.hmac == a"),
    "def f(a, token):\n    return token == a\n",
    "def f(a, token):\n    assert token == a\n",
    "def f(a, digest):\n    while digest != a:\n        pass\n",
    "def f(a, token):\n    ok = token == a\n    if ok:\n        return 1\n",
    "def f(a, token):\n    return 1 if token == a else 2\n",
    "class A:\n    def f(self, a):\n        self.ok = self.token == a\n        return self.ok\n",
    "import hmac\ndef f(k, m, given):\n    if hmac.new(k, m, 'sha256').hexdigest() == given:\n        return 1\n",
    "import hmac\ndef f(k, m, given):\n    expected = hmac.new(k, m, 'sha256').hexdigest()\n    return expected == given\n",
    "def f(body, given):\n    return compute_signature(body) == given\n",
    "import os\ndef f(given):\n    return given == os.environ['API_KEY']\n",
]

NEG_005 = [
    cond("a.token_type == 'access'"),
    cond("a.token is None"),
    cond("a.token == None"),
    cond("a.token == ''"),
    cond("len(a.token) == 0"),
    cond("user.token_count != 0"),
    cond("user.token_id == a"),
    cond("user.secret_name == a"),
    cond("user.otp_status == a"),
    cond("user.csrf_enabled == True"),
    cond("user.id == a.user_id"),
    cond("a.tokenizer == request"),
    cond("a.token == user.token_type"),
    "import hmac\ndef f(a, token):\n    if hmac.compare_digest(token, a):\n        return 1\n",
    "import hmac\ndef f(a, token):\n    return hmac.compare_digest(token, a) != 1\n",
    "def f(a, token):\n    print(token == a)\n",
    "import hashlib\ndef f(data, expected):\n    return hashlib.sha256(data).hexdigest() == expected\n",
]


@pytest.mark.parametrize("src", POS_005)
def test_sess005_positive(tmp_path, src):
    assert verdicts(scan(tmp_path, src, "PY-SESS-005")) == MED


@pytest.mark.parametrize("src", NEG_005)
def test_sess005_negative(tmp_path, src):
    assert scan(tmp_path, src, "PY-SESS-005") == []


def test_token_type_compare_is_clean(tmp_path):
    src = "def f(claims, token_type):\n    if token_type == 'access' or claims['token_type'] != 'refresh':\n        return 1\n"
    assert scan(tmp_path, src, "PY-SESS-005") == []


def test_test_modules_are_not_scanned(tmp_path):
    src = fn("return jwt.decode(token, key, verify=False)")
    assert scan(tmp_path, src, "PY-SESS-001", name="tests/test_x.py") == []
