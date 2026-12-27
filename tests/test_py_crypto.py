"""Python secrets, crypto and TLS code rules (checks/py/rules_crypto.py)."""
from __future__ import annotations

import pytest

from pytaint import run
from checks.py import rules_crypto

_IDS = ("PY-CRY-001", "PY-CRY-002", "PY-CRY-003", "PY-CRY-004", "PY-CRY-005", "PY-CRY-006")


def scan(tmp_path, source, name="app.py", framework="generic"):
    return run(tmp_path, {name: source}, framework)


def of(found, check_id):
    return [f for f in found if f.check_id == check_id]


def secrets_of(found):
    return [f for f in found if f.check_id.startswith("SECRET-")]


# -- PY-CRY-001 ------------------------------------------------------------------------------

POS_001 = [
    "import hashlib\ndef make_token(u):\n    return hashlib.md5(u).hexdigest()\n",
    "import hashlib\ntoken = hashlib.sha1(b'x').hexdigest()\n",
    "import hashlib\ndef f(secret):\n    return hashlib.new('SHA-1', secret).digest()\n",
    "from cryptography.hazmat.primitives import hashes\ndef sign(d):\n    return hashes.SHA1()\n",
    "from Crypto.Hash import MD5\ndef check_signature(d):\n    return MD5.new(d)\n",
    "from Crypto.Hash import SHA\ndef auth(d):\n    return SHA.new(d)\n",
    "import hashlib\ndef f(user):\n    return {'token': hashlib.md5(user).hexdigest()}\n",
    "import hashlib\ndef f(data):\n    h = hashlib.md5()\n    h.update(data.api_key)\n    return h\n",
    "import hashlib\ndef f(user):\n    create(reset_code=hashlib.md5(user).hexdigest())\n",
    "import hashlib\nclass OTP:\n    def make(self, x):\n        return hashlib.md5(x).hexdigest()\n",
    "import hashlib\nh = hashlib.md5\ndef make_token(u):\n    return h(u)\n",
]
NEG_001 = [
    "import hashlib\ndef make_etag(body):\n    return hashlib.md5(body).hexdigest()\n",
    "import hashlib\nchecksum = hashlib.sha1(open('f', 'rb').read()).hexdigest()\n",
    "import hashlib\ndef make_token(u):\n    return hashlib.sha256(u).hexdigest()\n",
    "def make_token(u):\n    return hashlib.md5(u)\n",  # not imported: not the library
    "import hashlib\ndef store(user, password):\n    user.password = hashlib.md5(password).hexdigest()\n",
]


@pytest.mark.parametrize("src", POS_001)
def test_cry001_positive(tmp_path, src):
    hits = of(scan(tmp_path, src), "PY-CRY-001")
    assert [(f.severity, f.confidence) for f in hits] == [("medium", None)]


@pytest.mark.parametrize("src", NEG_001)
def test_cry001_negative(tmp_path, src):
    assert of(scan(tmp_path, src), "PY-CRY-001") == []


@pytest.mark.parametrize("src", [
    "import hmac\ndef f(k, m):\n    return hmac.new(k, m, 'sha1')\n",
    "import hmac, hashlib\ndef f(k, m):\n    return hmac.new(k, m, digestmod=hashlib.md5)\n",
])
def test_cry001_hmac_is_low(tmp_path, src):
    assert [f.severity for f in of(scan(tmp_path, src), "PY-CRY-001")] == ["low"]


def test_cry001_unreadable_digest_is_review(tmp_path):
    hits = of(scan(tmp_path, "import hashlib\ndef make_token(alg, u):\n    return hashlib.new(alg, u)\n"), "PY-CRY-001")
    assert [f.confidence for f in hits] == ["REVIEW"]


def test_usedforsecurity_false(tmp_path):
    src = "import hashlib\ndef make_token(u):\n    return hashlib.md5(u, usedforsecurity=False).hexdigest()\n"
    assert of(scan(tmp_path, src), "PY-CRY-001") == []


def test_md5_cache_key_is_clean(tmp_path):
    src = ("import hashlib\ndef cache_key(url):\n    key = hashlib.md5(url.encode()).hexdigest()\n"
           "    return key\n")
    assert of(scan(tmp_path, src), "PY-CRY-001") == []


def test_name_segments_not_substrings(tmp_path):
    src = ("import hashlib, random\ndef encode_barcode(design, author):\n"
           "    assignment = hashlib.md5(design).hexdigest()\n    return random.choice(author)\n")
    found = scan(tmp_path, src)
    assert of(found, "PY-CRY-001") == [] and of(found, "PY-CRY-002") == []
    for name in ("encode", "decode", "barcode", "design", "assign", "author", "presale"):
        assert not rules_crypto.security_name(name), name
    for name in ("csrfToken", "api_key", "APIKey", "apikeys", "password_reset", "verification_code", "oauth_state",
                 "signature", "otp", "invite", "salt", "nonce", "session_id"):
        assert rules_crypto.security_name(name), name


def test_aliases_and_from_imports(tmp_path):
    src = ("from hashlib import md5 as digest\nimport numpy as np\nfrom random import choice\n"
           "def make_token(u):\n    a = digest(u)\n    b = choice('abc')\n    c = np.random.randint(9)\n")
    found = scan(tmp_path, src)
    assert [f.line for f in of(found, "PY-CRY-001")] == [5]
    assert sorted(f.line for f in of(found, "PY-CRY-002")) == [6, 7]


# -- PY-CRY-002 ------------------------------------------------------------------------------

@pytest.mark.parametrize("src", [
    "import random\ndef make_otp():\n    return random.randint(0, 999999)\n",
    "import random\nsession_id = ''.join(random.choice('ab') for _ in range(9))\n",
    "import random\ndef f():\n    otp = ''\n    for _ in range(6):\n        otp += str(random.randrange(10))\n",
    "from random import *\ndef reset_token():\n    return randint(1, 9)\n",
    "import random\ndef make_token():\n    return random.Random().choice('ab')\n",
])
def test_cry002_positive(tmp_path, src):
    hits = of(scan(tmp_path, src), "PY-CRY-002")
    assert hits and {f.severity for f in hits} == {"medium"}


@pytest.mark.parametrize("src", [
    "import random, time\ndef backoff():\n    time.sleep(random.uniform(0, 1))\n",
    "import random\ndef sample_rows(rows):\n    return random.sample(rows, 5)\n",
    "import secrets\ndef make_token():\n    return secrets.choice('ab')\n",
    "import random\ndef make_token():\n    return random.SystemRandom().choice('ab')\n",
    "from secrets import choice\ndef make_token():\n    return choice('ab')\n",
    "import random, time\ndef refresh_token():\n    time.sleep(random.random())\n",
])
def test_cry002_negative(tmp_path, src):
    assert of(scan(tmp_path, src), "PY-CRY-002") == []


# -- PY-CRY-003 ------------------------------------------------------------------------------

_C = "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n"
_P = "from Crypto.Cipher import AES, DES, DES3, ARC4, ARC2, Blowfish\n"


@pytest.mark.parametrize("src", [
    _C + "def f(k):\n    return algorithms.TripleDES(k)\n",
    _C + "def f(k):\n    return algorithms.ARC4(k)\n",
    _C + "def f(k):\n    return algorithms.Blowfish(k)\n",
    _C + "def f(k):\n    return algorithms.IDEA(k)\n",
    _C + "def f(k):\n    return algorithms.CAST5(k)\n",
    _C + "def f(k):\n    return algorithms.SEED(k)\n",
    _C + "def f():\n    return modes.ECB()\n",
    _P + "def f(k):\n    return DES.new(k, DES.MODE_CBC)\n",
    _P + "def f(k):\n    return DES3.new(k, DES3.MODE_CBC)\n",
    _P + "def f(k):\n    return ARC4.new(k)\n",
    _P + "def f(k):\n    return ARC2.new(k, ARC2.MODE_CBC)\n",
    _P + "def f(k):\n    return Blowfish.new(k, Blowfish.MODE_CBC)\n",
    _P + "def f(k):\n    return AES.new(k, AES.MODE_ECB)\n",
    _P + "def f(k):\n    return AES.new(k, mode=AES.MODE_ECB)\n",
    _P + "MODE = AES.MODE_ECB\ndef f(k):\n    return AES.new(k, MODE)\n",
    _P + "def f(k):\n    return AES.new(k, 1)\n",
    "from Cryptodome.Cipher import AES\ndef f(k):\n    return AES.new(k, AES.MODE_ECB)\n",
])
def test_cry003_positive(tmp_path, src):
    assert [(f.severity, f.confidence) for f in of(scan(tmp_path, src), "PY-CRY-003")] == [("high", None)]


@pytest.mark.parametrize("src", [
    _C + "def f(k, iv):\n    return Cipher(algorithms.AES(k), modes.GCM(iv))\n",
    _P + "def f(k):\n    return AES.new(k, AES.MODE_GCM)\n",
    _P + "def f(k, flag):\n    return AES.new(k, AES.MODE_GCM if flag else AES.MODE_CBC)\n",
])
def test_cry003_negative(tmp_path, src):
    assert of(scan(tmp_path, src), "PY-CRY-003") == []


@pytest.mark.parametrize("src", [
    _P + "def f(k, mode):\n    return AES.new(k, mode)\n",
    _P + "def f(k, cfg):\n    return AES.new(k, cfg.MODE)\n",
    _P + "def f(k, a):\n    return AES.new(*a)\n",
])
def test_cry003_unreadable_mode_is_review(tmp_path, src):
    assert [f.confidence for f in of(scan(tmp_path, src), "PY-CRY-003")] == ["REVIEW"]


# -- PY-CRY-004 ------------------------------------------------------------------------------

_A = ("from cryptography.fernet import Fernet\n"
      "from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305\n")


@pytest.mark.parametrize("src", [
    _A + "def f():\n    return Fernet(b'c29tZS1rZXktbWF0ZXJpYWwtMzItYnl0ZXMtbG9uZyE=')\n",
    _A + "KEY = b'0' * 32\ndef f():\n    return AESGCM(KEY)\n",
    _A + "def f():\n    return ChaCha20Poly1305(bytes(32))\n",
    _A + "import os\ndef f():\n    return Fernet(os.getenv('K', 'abcdefgh').encode())\n",
    _A + "import base64\ndef f():\n    return AESGCM(base64.b64decode('AAAAAAAAAAAAAAAAAAAAAA=='))\n",
    _A + "def f(k, d):\n    return AESGCM(k).encrypt(b'000000000000', d, None)\n",
    _C + "def f():\n    return modes.CBC(b'0000000000000000')\n",
    _C + "def f():\n    return modes.CTR(bytes(16))\n",
    _C + "def f():\n    return modes.GCM(b'\\x00' * 12)\n",
    _C + "def f():\n    return algorithms.AES(b'0123456789abcdef')\n",
    _P + "def f():\n    return AES.new(b'0123456789abcdef', AES.MODE_GCM)\n",
    _P + "def f(k):\n    return AES.new(k, AES.MODE_CBC, b'0000000000000000')\n",
    _P + "def f(k):\n    return AES.new(k, AES.MODE_CBC, iv=b'0000000000000000')\n",
    _P + "def f(k):\n    return AES.new(k, AES.MODE_CTR, nonce=b'0000')\n",
])
def test_cry004_positive(tmp_path, src):
    assert [(f.severity, f.confidence) for f in of(scan(tmp_path, src), "PY-CRY-004")] == [("high", None)]


@pytest.mark.parametrize("src", [
    "import hashlib\ndef f(p):\n    return hashlib.pbkdf2_hmac('sha256', p, b'pepper', 100000)\n",
    "import hashlib\ndef f(p):\n    return hashlib.scrypt(p, salt=b'pepper', n=2, r=8, p=1)\n",
    "from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC\ndef f(a):\n"
    "    return PBKDF2HMAC(algorithm=a, length=32, salt=b'pepper', iterations=1)\n",
])
def test_cry004_constant_salt_is_medium(tmp_path, src):
    assert [f.severity for f in of(scan(tmp_path, src), "PY-CRY-004")] == ["medium"]


@pytest.mark.parametrize("src", [
    _A + "def f():\n    return Fernet(Fernet.generate_key())\n",
    _A + "import os\ndef f():\n    return Fernet(os.environ['K'])\n",
    _A + "def f(key, d):\n    return Fernet(key).encrypt(b'payload')\n",
    _A + "import os\ndef f(k, d):\n    return AESGCM(k).encrypt(os.urandom(12), d, None)\n",
    _C + "import os\ndef f():\n    iv = os.urandom(16)\n    return modes.CBC(iv)\n",
    "import hashlib, os\ndef f(p):\n    return hashlib.pbkdf2_hmac('sha256', p, os.urandom(16), 100000)\n",
])
def test_cry004_negative(tmp_path, src):
    assert of(scan(tmp_path, src), "PY-CRY-004") == []


def test_cry004_constant_fallback_is_review(tmp_path):
    src = _A + "import os\ndef f():\n    key = os.getenv('K')\n    if not key:\n        key = 'abcdefgh'\n    return Fernet(key)\n"
    assert [f.confidence for f in of(scan(tmp_path, src), "PY-CRY-004")] == ["REVIEW"]


# -- PY-CRY-005 ------------------------------------------------------------------------------

_R = "from cryptography.hazmat.primitives.asymmetric import rsa, dsa, padding\n"


@pytest.mark.parametrize("src,severity", [
    (_R + "k = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n", "high"),
    (_R + "k = rsa.generate_private_key(65537, 1024)\n", "high"),
    (_R + "k = dsa.generate_private_key(1024)\n", "high"),
    ("from Crypto.PublicKey import RSA\nk = RSA.generate(1024)\n", "high"),
    ("from Crypto.PublicKey import DSA\nk = DSA.generate(1024)\n", "high"),
    ("import rsa\nk = rsa.newkeys(512)\n", "high"),
    (_R + "def f(k, d):\n    return k.encrypt(d, padding.PKCS1v15())\n", "medium"),
    (_R + "def f(k, d):\n    p = padding.PKCS1v15()\n    return k.decrypt(d, p)\n", "medium"),
    ("from Crypto.Cipher import PKCS1_v1_5\ndef f(k):\n    return PKCS1_v1_5.new(k)\n", "medium"),
])
def test_cry005_positive(tmp_path, src, severity):
    assert [(f.severity, f.confidence) for f in of(scan(tmp_path, src), "PY-CRY-005")] == [(severity, None)]


@pytest.mark.parametrize("src", [
    _R + "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
    "from Crypto.PublicKey import RSA\nk = RSA.generate(4096)\n",
    _R + "def f(k, d, h):\n    return k.sign(d, padding.PKCS1v15(), h)\n",
    "from Crypto.Signature import PKCS1_v1_5\ndef f(k):\n    return PKCS1_v1_5.new(k)\n",
])
def test_cry005_negative(tmp_path, src):
    assert of(scan(tmp_path, src), "PY-CRY-005") == []


def test_cry005_unreadable_size_is_review(tmp_path):
    src = "from Crypto.PublicKey import RSA\ndef f(bits):\n    return RSA.generate(bits)\n"
    assert [f.confidence for f in of(scan(tmp_path, src), "PY-CRY-005")] == ["REVIEW"]


# -- PY-CRY-006 ------------------------------------------------------------------------------

@pytest.mark.parametrize("src", [
    "import requests\nrequests.get('https://x', verify=False)\n",
    "import httpx\nc = httpx.Client(verify=False)\n",
    "import httpx\nc = httpx.AsyncClient(verify=0)\n",
    "import requests\ndef f(url):\n    s = requests.Session()\n    s.verify = False\n",
    "def f(session, url):\n    session.post(url, verify=False)\n",
    "import requests\nrequests.get('https://x', **{'verify': False})\n",
    "import requests\nOPTS = {'verify': False}\nrequests.get('https://x', **OPTS)\n",
    "import requests\nV = False\nrequests.get('https://x', verify=V)\n",
    "import requests\nfrom functools import partial\nget = partial(requests.get, verify=False)\n",
    "import aiohttp\nc = aiohttp.TCPConnector(ssl=False)\n",
    "import aiohttp\nasync def f(session):\n    await session.get('https://x', verify_ssl=False)\n",
    "import urllib3\nhttp = urllib3.PoolManager(cert_reqs='CERT_NONE')\n",
    "import ssl\nctx = ssl._create_unverified_context()\n",
    "import ssl\nssl._create_default_https_context = ssl._create_unverified_context\n",
    "import ssl\ndef f(ctx):\n    ctx.verify_mode = ssl.CERT_NONE\n",
    "def f(ctx):\n    ctx.check_hostname = False\n",
    "from ssl import CERT_NONE\nimport redis\nr = redis.Redis(ssl_cert_reqs=CERT_NONE)\n",
])
def test_cry006_positive(tmp_path, src):
    assert [(f.severity, f.confidence) for f in of(scan(tmp_path, src), "PY-CRY-006")] == [("high", None)]


@pytest.mark.parametrize("src", [
    "import paramiko\ndef f(c):\n    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())\n",
    "from paramiko import WarningPolicy\ndef f(c):\n    c.set_missing_host_key_policy(WarningPolicy)\n",
])
def test_cry006_paramiko_is_medium(tmp_path, src):
    assert [f.severity for f in of(scan(tmp_path, src), "PY-CRY-006")] == ["medium"]


@pytest.mark.parametrize("src", [
    "import requests\nrequests.get('https://x', verify=True)\n",
    "import requests\nrequests.get('https://x', verify='/etc/ssl/ca.pem')\n",
    "import requests, os\nrequests.get('https://x', verify=os.environ['CA'])\n",
    "import requests, os\nrequests.get('https://x', verify=os.getenv('CA'))  if False else None\n",
    "import requests, certifi\nrequests.get('https://x', verify=certifi.where())\n",
    "import httpx, ssl\nctx = ssl.create_default_context()\nc = httpx.Client(verify=ctx)\n",
    "import jwt\ndef f(t):\n    return jwt.decode(t, verify=False)\n",
    "import ssl\ndef f(ctx):\n    return ctx.verify_mode == ssl.CERT_NONE\n",
    "def f(user):\n    user.verify = False\n",
    "import paramiko\ndef f(c):\n    c.set_missing_host_key_policy(paramiko.RejectPolicy())\n",
])
def test_cry006_negative(tmp_path, src):
    assert of(scan(tmp_path, src), "PY-CRY-006") == []


@pytest.mark.parametrize("src", [
    "import requests\ndef f(url, verify=True):\n    requests.get(url, verify=verify)\n",
    "import requests\nfrom conf import settings\nrequests.get('https://x', verify=settings.CA)\n",
    "def f(self, url):\n    self.session.get(url, verify=self.verify)\n",
    "import urllib3\ndef f(level):\n    return urllib3.PoolManager(cert_reqs=level)\n",
    "def f(ctx, m):\n    ctx.verify_mode = m\n",
])
def test_cry006_unreadable_is_review(tmp_path, src):
    assert [f.confidence for f in of(scan(tmp_path, src), "PY-CRY-006")] == ["REVIEW"]


@pytest.mark.parametrize("expr,flagged", [
    ("os.getenv('VERIFY', 'false')", True),
    ("os.getenv('VERIFY', 'False').lower() == 'true'", True),
    ("os.environ.get('VERIFY', False)", True),
    ("os.getenv('VERIFY', 'true').lower() != 'false'", False),
    ("os.getenv('VERIFY', True)", False),
])
def test_verify_env_default_false(tmp_path, expr, flagged):
    src = f"import os, requests\nrequests.get('https://x', verify={expr})\n"
    hits = of(scan(tmp_path, src), "PY-CRY-006")
    assert [f.severity for f in hits] == (["high"] if flagged else [])


# -- secrets ---------------------------------------------------------------------------------

_KEY = "SECRET_KEY = 'k9#fQ2!vLm8zR4tWp6yB'\n"


def test_secret_in_dev_file_is_one_severity_lower(tmp_path):
    src = "AWS = 'AKIAQWERTYUIOPASDFGH'\nDB_PASSWORD = 'changeme'\nAPI_TOKEN = 'dummy'\n"
    found = run(tmp_path, {"prod.py": src, "settings_dev.py": src, "tests/test_a.py": src}, "generic")
    by_file = {}
    for f in secrets_of(found):
        by_file.setdefault(f.file, []).append((f.check_id, f.severity, f.line))
    assert sorted(by_file["prod.py"]) == [("SECRET-001", "high", 1), ("SECRET-006", "high", 2)]
    assert by_file["settings_dev.py"] == [("SECRET-001", "medium", 1)]
    assert by_file["tests/test_a.py"] == [("SECRET-001", "medium", 1)]


def test_dev_secret_key_placeholder_is_quiet(tmp_path):
    src = "SECRET_KEY = 'dev-secret'\n"
    assert secrets_of(run(tmp_path, {"settings_local.py": src, "conftest.py": src}, "generic")) == []


@pytest.mark.parametrize("value", ["changeme", "xxx", "dev-secret", "test", "example", "dummy", "<your-secret>"])
def test_shipping_placeholder_secret_key(tmp_path, value):
    found = secrets_of(scan(tmp_path, f"SECRET_KEY = '{value}'\n", "settings.py"))
    assert [(f.check_id, f.severity, f.confidence) for f in found] == [("SECRET-006", "high", None)]


@pytest.mark.parametrize("src", [
    "import os\nSECRET_KEY = os.environ.get('SECRET_KEY', 'k9fQ2vLm8zR4tWp6yB')\n",
    "import os\nSECRET_KEY = os.getenv('SECRET_KEY') or 'k9fQ2vLm8zR4tWp6yB'\n",
    "import os\napp.secret_key = os.getenv('K', 'k9fQ2vLm8zR4tWp6yB')\n",
    "import os\napp.config['SECRET_KEY'] = os.getenv('K', 'k9fQ2vLm8zR4tWp6yB')\n",
    "app.config.update(SECRET_KEY=b'k9fQ2vLm8zR4tWp6yB')\n",
    "import os\napp.config.from_mapping({'SECRET_KEY': os.getenv('K', 'k9fQ2vLm8zR4tWp6yB')})\n",
    "import os\napp.config.setdefault('SECRET_KEY', os.getenv('K', 'k9fQ2vLm8zR4tWp6yB'))\n",
    "_D = 'k9fQ2vLm8zR4tWp6yB'\nclass Config:\n    SECRET_KEY = _D\n",
])
def test_env_default_secret_key(tmp_path, src):
    found = secrets_of(scan(tmp_path, src, "config.py"))
    assert [(f.check_id, f.severity, f.confidence) for f in found] == [("SECRET-005", "high", None)]


@pytest.mark.parametrize("src", [
    "import os\nSECRET_KEY = os.environ['SECRET_KEY']\n",
    "import os\nSECRET_KEY = os.getenv('SECRET_KEY')\n",
    "import os\nSECRET_KEY = os.urandom(32)\n",
    "from django.core.management.utils import get_random_secret_key\nSECRET_KEY = get_random_secret_key()\n",
])
def test_secret_key_from_elsewhere_is_clean(tmp_path, src):
    assert secrets_of(scan(tmp_path, src, "settings.py")) == []


def test_secret_key_literal_replaces_the_shared_review_hit(tmp_path):
    found = secrets_of(scan(tmp_path, _KEY, "settings.py"))
    assert [(f.check_id, f.severity, f.confidence) for f in found] == [("SECRET-005", "high", None)]


@pytest.mark.parametrize("src", [
    "SECRET_KEY = 'k3y-v@lue-9fQ2vLm8zR4tWp6yB'\n",
    "SECRET_KEY = 'django-insecure-k9fQ2vLm8zR4tWp6yB'\n",
    "app.config['SECRET_KEY'] = 'k9fQ2vLm8zR4tWp6yB'\n",
])
def test_secret_key_literal_is_one_certain_high(tmp_path, src):
    found = secrets_of(scan(tmp_path, src, "settings.py"))
    assert [(f.check_id, f.severity, f.confidence) for f in found] == [("SECRET-005", "high", None)]


@pytest.mark.parametrize("src", [
    "ENV = {'SECRET_KEY': 'DJANGO_SECRET_KEY'}\n",
    "SECRET_KEY = 'APP_SECRET'\n",
])
def test_secret_key_naming_an_env_variable_is_a_review_item(tmp_path, src):
    assert [(f.check_id, f.severity, f.confidence) for f in secrets_of(scan(tmp_path, src))] \
        == [("SECRET-005", "low", "REVIEW")]


def test_env_variable_name_does_not_hide_another_secret_on_the_line(tmp_path):
    src = "ENV = {'SECRET_KEY': 'DJANGO_SECRET_KEY', 'DB_PASSWORD': 'k9fQ2vLm8zR4'}\n"
    assert [f.check_id for f in secrets_of(scan(tmp_path, src))] == ["SECRET-005"]


@pytest.mark.parametrize("name", ["runtests.py", "conftest.py", "docs/conf.py", "docs/example/app.py"])
def test_test_runner_and_docs_files_are_dev_files(tmp_path, name):
    src = "from django.conf import settings\nsettings.configure(SECRET_KEY='fake-key')\n"
    found = secrets_of(run(tmp_path, {name: src}, "generic"))
    assert [(f.check_id, f.severity, f.confidence) for f in found] == [("SECRET-005", "medium", None)]


def test_unparsed_file_is_scanned_once(tmp_path):
    found = secrets_of(scan(tmp_path, "def (:\nAWS = 'AKIAQWERTYUIOPASDFGH'\n"))
    assert [f.check_id for f in found] == ["SECRET-001"]


_LAMBDA = ("AWS = 'AKIAQWERTYUIOPASDFGH'\nSECRET_KEY = 'changeme'\nDB_PASSWORD = 'k9fQ2vLm8zR4'\n"
           "def lambda_handler(event, context):\n    return 1\n")


@pytest.mark.parametrize("framework", ["lambda", "both"])
def test_secret_not_duplicated_with_lambda_scan(tmp_path, framework):
    from pytaint import run_results
    frameworks = ["lambda"] if framework == "lambda" else ["flask", "lambda"]
    results = run_results(tmp_path, {"fn.py": _LAMBDA}, frameworks)
    found = sorted((f.line, f.check_id) for r in results for f in secrets_of(r.findings))
    assert found == [(1, "SECRET-001"), (2, "SECRET-006"), (3, "SECRET-005")]


def test_secret_in_lambda_test_file_keeps_the_lowered_severity(tmp_path):
    found = run(tmp_path, {"tests/fn.py": _LAMBDA}, "lambda")
    assert [f.severity for f in of(found, "SECRET-001")] == ["medium"]


def test_lambda_ids_win_over_web_crypto_ids(tmp_path):
    src = ("import hashlib, random\ndef lambda_handler(event, context):\n"
           "    token = hashlib.md5(b'x').hexdigest()\n    otp = random.randint(1, 9)\n")
    found = run(tmp_path, {"fn.py": src}, "lambda")
    assert sorted(f.line for f in of(found, "LMB-010")) == [3, 4]
    assert of(found, "PY-CRY-001") == [] and of(found, "PY-CRY-002") == []


def test_crypto_rules_skip_test_modules(tmp_path):
    src = "import requests\nrequests.get('https://x', verify=False)\n"
    assert of(run(tmp_path, {"tests/test_x.py": src}, "generic"), "PY-CRY-006") == []


def test_rules_registered_and_do_not_crash(tmp_path):
    from checks.py import rules
    for fn in (rules_crypto.secret_scan, rules_crypto.crypto_calls, rules_crypto.tls_calls):
        assert fn in rules.CODE_RULES


# -- indirect forms --------------------------------------------------------------------------

@pytest.mark.parametrize("src,check_id,confidence", [
    ("import requests\ndef f(u):\n    kw = {}\n    kw['verify'] = False\n    requests.get(u, **kw)\n", "PY-CRY-006", None),
    ("import random\ndef gen():\n    otp = []\n    otp.append(random.choice('0'))\n", "PY-CRY-002", None),
    ("import random\ndef gen():\n    x = random.randint(1, 2)\n    otp = x\n", "PY-CRY-002", None),
    ("from cryptography.fernet import Fernet\nclass A:\n    KEY = b'abcabcabc'\n    def f(self):\n"
     "        return Fernet(self.KEY)\n", "PY-CRY-004", "REVIEW"),
])
def test_indirect_forms(tmp_path, src, check_id, confidence):
    assert [f.confidence for f in of(scan(tmp_path, src), check_id)] == [confidence]


@pytest.mark.parametrize("src,hits", [
    ("import hashlib\ndef make_token(user, ts):\n    return hashlib.sha1(user.password + ts).hexdigest()\n", 0),  # PY-SESS-002 (high) has it
    ("import hashlib\ndef check_login(user, password):\n    return hashlib.md5(password).hexdigest() == user.h\n", 0),
    ("import hashlib\ndef reset_password(user, password):\n    user.password = hashlib.md5(password).hexdigest()\n", 0),
])
def test_password_hashing_is_left_to_the_session_rule(tmp_path, src, hits):
    assert len(of(scan(tmp_path, src), "PY-CRY-001")) == hits


def test_class_body_binding_is_read(tmp_path):
    src = "import requests\nclass C:\n    OPTS = {'verify': False}\n    r = requests.get('u', **OPTS)\n"
    assert len(of(scan(tmp_path, src), "PY-CRY-006")) == 1


# -- fix round 1: constants through a hash or an encoder ---------------------------------------

_H = ("import base64, binascii, hashlib\nfrom Crypto.Cipher import AES\n"
      "from cryptography.fernet import Fernet\n")


@pytest.mark.parametrize("src", [
    _H + "KEY = hashlib.sha256(b'my secret passphrase').digest()\ndef enc(d):\n"
    "    return AES.new(KEY, AES.MODE_GCM).encrypt(d)\n",
    _H + "f = Fernet(base64.urlsafe_b64encode(b'0123456789abcdef0123456789abcdef'))\n",
    _H + "f = Fernet(base64.urlsafe_b64encode(hashlib.sha256(b'pass').digest()))\n",
    _H + "def f():\n    h = hashlib.sha256()\n    h.update(b'pass')\n    return AES.new(h.digest(), AES.MODE_GCM)\n",
    _H + "f = AES.new(hashlib.new('sha256', b'pass').hexdigest()[:32].encode(), AES.MODE_GCM)\n",
    _H + "f = AES.new(binascii.hexlify(b'0123456789abcdef'), AES.MODE_GCM)\n",
    _H + "f = Fernet(base64.b64encode(b'0123456789abcdef0123456789abcdef'))\n",
])
def test_cry004_constant_through_hash_or_encoder(tmp_path, src):
    assert [(f.severity, f.confidence) for f in of(scan(tmp_path, src), "PY-CRY-004")] == [("high", None)]


@pytest.mark.parametrize("src", [
    _H + "def f(p):\n    return AES.new(hashlib.sha256(p).digest(), AES.MODE_GCM)\n",
    _H + "def f(p):\n    h = hashlib.sha256(b'pepper')\n    h.update(p)\n    return AES.new(h.digest(), AES.MODE_GCM)\n",
    _H + "def f(p):\n    h = hashlib.sha256()\n    h.update(p)\n    return AES.new(h.digest(), AES.MODE_GCM)\n",
    _H + "import os\nf = Fernet(base64.urlsafe_b64encode(os.urandom(32)))\n",
])
def test_cry004_hash_of_input_is_not_constant(tmp_path, src):
    assert of(scan(tmp_path, src), "PY-CRY-004") == []


# -- fix round 1: wrappers, checksums, sampling ------------------------------------------------

_WRAP = ("import random, string\ndef random_string(n):\n"
         "    return ''.join(random.choice(string.ascii_letters) for _ in range(n))\n")


@pytest.mark.parametrize("src,check_id,line,caller", [
    (_WRAP + "def make_reset(user):\n    user.reset_token = random_string(32)\n", "PY-CRY-002", 3, "make_reset"),
    ("import hashlib\ndef md5hex(s):\n    return hashlib.md5(s.encode()).hexdigest()\n"
     "def make_token(u):\n    return md5hex(u.email)\n", "PY-CRY-001", 3, "make_token"),
    ("import hashlib\ndef digest(s):\n    h = hashlib.sha1()\n    h.update(s)\n    out = h.hexdigest()\n    return out\n"
     "token = digest(b'x')\n", "PY-CRY-001", 3, "module level"),
    ("import random\nclass A:\n    def pick(self):\n        n = random.randint(1, 9)\n        return n\n"
     "    def make_otp(self):\n        return self.pick()\n", "PY-CRY-002", 4, "make_otp"),
    ("import random\ndef f(user):\n    def digits():\n        return random.randint(1, 9)\n    user.otp = digits()\n",
     "PY-CRY-002", 4, "f"),
])
def test_wrapper_callers_give_the_context(tmp_path, src, check_id, line, caller):
    hits = of(scan(tmp_path, src), check_id)
    assert [(f.severity, f.confidence, f.line) for f in hits] == [("medium", None, line)]
    assert caller in hits[0].description


def test_wrapper_caller_in_another_module(tmp_path):
    found = run(tmp_path, {"util.py": _WRAP, "views.py": "from util import random_string\n"
                           "def f(user):\n    user.reset_token = random_string(32)\n"}, "generic")
    assert [(f.file, f.line) for f in of(found, "PY-CRY-002")] == [("util.py", 3)]


@pytest.mark.parametrize("src", [
    _WRAP + "def save(f):\n    filename = random_string(8) + '.png'\n",
    "import hashlib\ndef md5hex(s):\n    return hashlib.md5(s).hexdigest()\n"
    "def check_login(user, password):\n    return md5hex(password) == user.h\n",
    "import random, time\ndef jitter():\n    return random.random()\ndef refresh_token():\n    time.sleep(jitter())\n",
    _WRAP,
])
def test_wrapper_without_security_use_is_clean(tmp_path, src):
    found = scan(tmp_path, src)
    assert of(found, "PY-CRY-001") == [] and of(found, "PY-CRY-002") == []


@pytest.mark.parametrize("src", [
    "import hashlib\ndef verify_checksum(path, expected):\n    return hashlib.md5(open(path,'rb').read()).hexdigest() == expected\n",
    "import hashlib\ndef verify_download(data, md5sum):\n    return hashlib.md5(data).hexdigest() == md5sum\n",
    "import hashlib\ndef cache_key(tokens):\n    return hashlib.md5(' '.join(tokens).encode()).hexdigest()\n",
    "import hashlib\ndef file_md5(p):\n    return hashlib.md5(p).hexdigest()\ndef verify(a):\n    return file_md5(a)\n",
])
def test_cry001_non_security_digest_is_review_low(tmp_path, src):
    assert [(f.severity, f.confidence) for f in of(scan(tmp_path, src), "PY-CRY-001")] == [("low", "REVIEW")]


@pytest.mark.parametrize("src", [
    "import hashlib\ndef make_token(u):\n    return hashlib.md5(u).hexdigest()\n",
    "import hashlib\ndef f(path):\n    signature = hashlib.md5(path.cache).hexdigest()\n",
    "import hashlib\ndef cache_entry(u):\n    token = hashlib.md5(u).hexdigest()\n",
])
def test_cry001_security_target_stays_medium(tmp_path, src):
    assert [(f.severity, f.confidence) for f in of(scan(tmp_path, src), "PY-CRY-001")] == [("medium", None)]


@pytest.mark.parametrize("src", [
    "import random\ndef pick_quote(session):\n    return random.choice(session.query(Quote).all())\n",
    "import random\ndef pick_quote(self):\n    return random.choices(self.session.query(Quote).filter(x).all())\n",
    "import random\ndef fake_status():\n    return random.choice(STATUS_CODES)\n",
])
def test_sampling_data_is_not_context(tmp_path, src):
    assert of(scan(tmp_path, src), "PY-CRY-002") == []


def test_sampling_security_named_data_is_review_low(tmp_path):
    src = "import random\ndef augment(tokens):\n    random.shuffle(tokens)\n    return random.sample(tokens, 3)\n"
    assert [(f.line, f.severity, f.confidence) for f in of(scan(tmp_path, src), "PY-CRY-002")] \
        == [(3, "low", "REVIEW"), (4, "low", "REVIEW")]


@pytest.mark.parametrize("src", [
    "import random\nfrom string import digits\notp = random.choice(digits)\n",
    "import random\ndef generate_token(a):\n    return ''.join(random.sample(a, 32))\n",
    "import random\ndef f(a):\n    password = ''.join(random.sample(a, 8))\n",
    "import random\ndef f():\n    return random.choice(PASSWORD_CHARS)\n",
    "import random\ndef f(user):\n    return random.choice(user.get_tokens())\n",
])
def test_sampling_in_context_is_flagged(tmp_path, src):
    assert [f.severity for f in of(scan(tmp_path, src), "PY-CRY-002")] == ["medium"]


# -- fix round 1: aiohttp-style ssl=False and keyword AEAD nonce -------------------------------

@pytest.mark.parametrize("src", [
    "async def f(session, url):\n    await session.get(url, ssl=False)\n",
    "async def f(self, url):\n    await self.client.post(url, verify_ssl=False)\n",
])
def test_cry006_session_without_an_aiohttp_import(tmp_path, src):
    assert [(f.severity, f.confidence) for f in of(scan(tmp_path, src), "PY-CRY-006")] == [("high", None)]


def test_cry006_ssl_keyword_on_another_receiver_is_clean(tmp_path):
    assert of(scan(tmp_path, "def f(cache, k):\n    cache.get(k, ssl=False)\n"), "PY-CRY-006") == []


def test_cry004_keyword_aead_nonce(tmp_path):
    src = _A + ("def f(k, d):\n    return AESGCM(k).encrypt(nonce=b'000000000000', data=d, "
                "associated_data=None)\n")
    assert [(f.severity, f.confidence) for f in of(scan(tmp_path, src), "PY-CRY-004")] == [("high", None)]


# -- fix round 1: the Lambda id keeps the stronger verdict -------------------------------------

def test_lambda_id_takes_the_web_severity_and_confidence(tmp_path):
    src = ("import hashlib, random\ndef lambda_handler(event, context):\n"
           "    token = hashlib.md5(str(random.random()).encode()).hexdigest()\n    return token\n")
    found = run(tmp_path, {"fn.py": src}, "lambda")
    assert [(f.severity, f.confidence, f.line) for f in of(found, "LMB-010")] == [("medium", None, 3)]
    assert of(found, "PY-CRY-001") == [] and of(found, "PY-CRY-002") == []
