"""No full secret can be read in the HTML report. All secrets here are invented and joined from pieces at run time."""
from __future__ import annotations

import ast
import html
import json
import re
import sys
import time
from pathlib import Path

import pytest

import main as cli
from core.html_report import render_html
from core.models import EntryPoint, Finding, Route, ScanResult
from core.report import print_console, write_json
from core.sarif_report import write_sarif
from core.secret_masking import Masker, hide_in_source, mask

ROOT = Path(__file__).resolve().parents[1]

# invented values, each with its own letters so that a piece of one is never a piece of another
S = "Zq7v" + "Lm2x" + "Rt9k" + "Wp4n" + "Hd6s"
S2 = "Bx3f" + "Jc8u" + "Ye1o" + "Ga5i"
S3 = "Nk4d" + "Vs7h" + "Qe2w" + "Tz9m"
SHORT = "k9" + "Qz"
MID = "Ru5t" + "Ab3x" + "Cv8n"
AWS = "AK" + "IA" + "Q7RM2XPLW9KD4TNE"
GH = "gh" + "p_" + "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0fL9xR2"
GLPAT = "gl" + "pat-" + "xY7wQ2mN9kL4pR8sT1vB"
SLACK = "xo" + "xb-" + "1122334455-Qw9Er8Ty7Ui6Op5"
JWT = "ey" + "J" + "hbGciOiJIUzI1NiJ9" + "." + "ey" + "J" + "zdWIiOiJxdWlldCJ9" + "." + "Kd8sLq2mZx7cVb4n"
GOOGLE = "AI" + "za" + "SyD4f8Gh2Jk6Lm0Np3Qr7St1Uv5Wx9Yz2A"
STRIPE = "sk" + "_live_" + "4eC39HqLyjWTr9xQ2mZb"
BEGIN = "-----BEGIN " + "PRIVATE KEY-----"
END = "-----END " + "PRIVATE KEY-----"
BODY = ["MIIEvQ" + "IBADANBgkqhkiG9w0BAQEFAAS" + "q8Lm2XpR7tZk4Wn9Vb3Cd6Fh",
        "Ht5Gs1" + "Jd7Kf2Lr9Mn4Pq8Ws3Xz6Cv1Bn5Ma0Qw2Er4Ty6Ui8Op1As3Df",
        "Zu8Iw3" + "Ek5Rn7Tm9Yb2Uv4Ic6Ol0Pz8Ax1Sc3Dv5Fb7Gn9Hm2Jq4Kt6"]


def _visible(page: str) -> str:
    """The page as a reader sees it: tags stripped (pygments splits a string into spans), entities resolved."""
    return html.unescape(re.sub(r"<[^<>]*>", "", page))


def assert_hidden(page: str, *secrets: str) -> None:
    forms = [page, html.unescape(page), _visible(page)]
    forms += [f.replace('\\"', '"').replace("\\\\", "\\").replace("\\u0027", "'") for f in forms]
    lowered = [f.lower() for f in forms]
    for secret in secrets:
        allowed = 4 if len(secret) >= 16 else 2 if len(secret) >= 12 else 0
        pieces = [secret]
        if len(secret) >= 12:
            rest = secret[allowed:]
            pieces += [rest[i:i + 8] for i in range(0, max(1, len(rest) - 7))]
        for piece in pieces:
            for form in {piece, html.escape(piece), json.dumps(piece)[1:-1]}:
                for text in lowered:
                    assert form.lower() not in text, f"{piece!r} of {secret[:4]}... is readable"


def project(tmp_path: Path, files: dict) -> Path:
    root = tmp_path / "proj"
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    return root


def finding(file, line, check_id="SECRET-005", title="Hardcoded credential-looking value", desc="Rotate it.", **kw):
    return Finding(check_id=check_id, severity="high", title=title, description=desc, file=file, line=line, **kw)


def report(root: Path, findings, routes=(), language="python", entry_points=()) -> str:
    result = ScanResult(language=language, framework="x", routes=list(routes), findings=list(findings),
                        entry_points=list(entry_points))
    return render_html([result], root)


def show(tmp_path, name, text, line=1, check_id="XX-001", title="Something to check", **kw) -> str:
    """One file and one finding whose id says nothing about secrets: what the recognisers alone hide."""
    root = project(tmp_path, {name: text})
    return report(root, [finding(name, line, check_id, title, **kw)])


def test_mask_never_shows_the_length():
    assert mask(S) == S[:4] + "****"
    assert mask(MID) == MID[:2] + "****"
    assert mask("abcdefghijk") == "****"
    assert mask(SHORT) == "****"


ONE_LINERS = [
    ("a.py", 'password = "@S@"'),
    ("a.py", "DB_PASSWORD = '@S@'"),
    ("a.py", 'password: str = "@S@"'),
    ("a.py", 'password = b"@S@"'),
    ("a.py", 'password = r"""@S@"""'),
    ("a.py", "password = 'a\\'@S@'"),
    ("a.py", 'password = "it\'s @S@"'),
    ("a.py", 'password = os.environ.get("DB_PASSWORD", "@S@")'),
    ("a.py", 'password = os.getenv("DB_PASSWORD") or "@S@"'),
    ("a.yml", "image: registry:@S@@r.example.com/x:latest"),
    ("a.sql", "EXEC p(q => 'begin login(''app'', password => ''@S@''); end;');"),
    ("a.sql", "EXECUTE IMMEDIATE 'ALTER USER x IDENTIFIED BY ''@S@''';"),
    ("a.sql", "EXEC('CREATE LOGIN x WITH PASSWORD = ''@S@''');"),
    ("A.vb", 'Dim s = "<add key=""Password"" value=""@S@"" />"'),
    ("A.cs", 'var s = "<add key=\\"Password\\" value=\\"@S@\\" />";'),
    ("A.vb", 'Dim s = "{""password"": ""@S@""}"'),
    ("a.js", "app.use(basicAuth({ users: { admin: '@S@' } }));"),
    ("a.py", 'conn = connect(user="u", password="@S@")'),
    ("a.py", 'config["password"] = "@S@"'),
    ("a.py", 'if password == "@S@":'),
    ("a.py", 'if "@S@" == password:'),
    ("a.py", '# old password = "@S@"'),
    ("a.py", "# don't keep password = '@S@'"),
    ("A.java", 'private static final String PASSWORD = "@S@";'),
    ("A.java", 'ds.setPassword("@S@");'),
    ("A.java", 'props.put("password", "@S@");'),
    ("A.java", 'System.setProperty("javax.net.ssl.keyStorePassword", "@S@");'),
    ("A.java", 'if ("@S@".equals(password)) {'),
    ("a.go", 'password := "@S@"'),
    ("a.go", "apiKey := `@S@`"),
    ("a.go", 'var dbPassword string = "@S@"'),
    ("a.js", "const apiKey = '@S@';"),
    ("a.js", "const secret = process.env.SECRET || '@S@';"),
    ("a.js", "const c = { password: `@S@` };"),
    ("a.js", "const x = ok ? password : '@S@';"),
    ("a.ts", 'const token: string = "@S@";'),
    ("a.php", "define('DB_PASSWORD', '@S@');"),
    ("a.php", "$config = ['password' => '@S@'];"),
    ("a.php", "$this->password = '@S@';"),
    ("a.rb", "config = { :password => '@S@' }"),
    ("a.rb", "config.secret_key_base = %q{@S@}"),
    ("a.rb", "connect(password: '@S@')"),
    ("a.cs", 'var password = @"@S@""x";'),
    ("a.cs", 'string ApiKey = $"@S@";'),
    ("a.vb", 'Dim password As String = "@S@"'),
    ("a.sql", "CREATE LOGIN app WITH PASSWORD = N'@S@';"),
    ("a.sql", "CREATE USER app IDENTIFIED BY @S@;"),
    ("a.sql", 'ALTER USER app IDENTIFIED BY "@S@";'),
    ("a.sql", "CREATE CREDENTIAL c WITH IDENTITY = 'x', SECRET = 'a''@S@';"),
    ("a.sql", "CREATE ROLE app WITH LOGIN PASSWORD '@S@';"),
    ("a.pks", "v_password VARCHAR2(30) := q'[@S@]';"),
    ("a.tf", 'password = "@S@"'),
    ("a.yml", "DB_PASSWORD: @S@"),
    ("a.yml", "  password: '@S@'"),
    ("a.yaml", "  - api_key=@S@"),
    (".gitlab-ci.yml", "  SECRET_TOKEN: @S@"),
    ("a.properties", "spring.datasource.password=@S@"),
    ("a.ini", "secret = @S@"),
    ("a.toml", 'token = "@S@"'),
    ("run.sh", "export DB_PASSWORD=@S@"),
    ("run.sh", "PGPASSWORD=@S@ psql -h db"),
    ("run.sh", "PGPASSWORD='@S@' psql -h db"),
    ("Dockerfile", "ENV DB_PASSWORD @S@"),
    ("run.sh", "mytool --password @S@ --verbose"),
    ("run.sh", "mytool --password=@S@"),
    ("run.sh", "mytool --token '@S@'"),
    ("run.sh", "openssl rsa -passout pass:@S@ -in k"),
    ("run.sh", 'terraform apply -var "db_password=@S@"'),
    ("run.sh", "curl -u admin:@S@ https://h/x"),
    ("run.sh", "curl --user admin:@S@ https://h/x"),
    ("run.sh", "mysql -u root -p@S@ db"),
    ("run.sh", "sshpass -p @S@ ssh host"),
    ("a.xml", "<password>@S@</password>"),
    ("a.xml", "<db.password><![CDATA[@S@]]></db.password>"),
    ("web.config", '<add key="DbPassword" value="@S@" />'),
    ("web.config", '<add value="@S@" key="DbPassword" />'),
    ("a.xml", '<property name="password" value="@S@"/>'),
    ("a.xml", '<entry key="password">@S@</entry>'),
    ("a.xml", '<user name="x" password="@S@"/>'),
    ("a.html", '<input type="password" value="@S@">'),
    ("a.py", 'cs = "Server=db;User Id=u;Password=@S@;Timeout=3"'),
    ("a.py", 'cs = "Driver=x;Pwd=@S@"'),
    ("a.py", 'cs = "DefaultEndpointsProtocol=https;AccountKey=@S@;EndpointSuffix=x"'),
    ("a.py", 'cs = "Endpoint=sb://h/;SharedAccessKeyName=r;SharedAccessKey=@S@"'),
    ("a.js", 'const u = "postgres://app:@S@@db.internal:5432/x";'),
    ("a.js", 'const u = "redis://:@S@@cache:6379";'),
    ("a.js", 'const u = "https://@S@@git.example.org/x.git";'),
    ("a.py", 'body = "{\\"password\\": \\"@S@\\"}"'),
    ("a.py", "body = '{\"client_secret\": \"@S@\"}'"),
    ('a.py', 'if password in ("@S@", "other"):'),
    ('a.py', 'headers = {"Authorization": "Bearer @S@"}'),
    ('a.py', 'db = connect("host=h user=u password=@S@")'),
    ('a.py', 'r = get(url, auth=("bob", "@S@"))'),
    ('a.py', 'mac = hmac.new(b"@S@", msg)'),
    ('a.py', 'IV = b"@S@"'),
    ('a.py', 'SIGNING_KEY = "@S@"'),
    ('A.java', '@Value("${db.password:@S@}") String dbPassword;'),
    ('A.java', 'c = DriverManager.getConnection(url, "root", "@S@");'),
    ('a.cs', 'public string Password { get; set; } = "@S@";'),
    ('a.js', "const t = jwt.sign(payload, '@S@');"),
    ('a.php', "$pdo = new PDO($dsn, 'root', '@S@');"),
    ('a.sql', "DECLARE @Password nvarchar(50) = N'@S@';"),
    ('a.tf', 'variable "db_password" {\n  default = "@S@"\n}'),
    ('a.yml', 'password:\n  @S@'),
    ('a.yml', '{password: @S@}'),
    ('a.yml', 'args: [--password, @S@]'),
    ('a.properties', 'password @S@'),
    ('run.sh', 'echo "@S@" | docker login -u x --password-stdin'),
    ('run.sh', 'docker login -p @S@ reg'),
    ('run.sh', "curl -H 'X-Api-Key: @S@' x"),
    ('run.sh', 'password=${1:-@S@}'),
    ('a.ps1', '$s = ConvertTo-SecureString "@S@" -AsPlainText -Force'),
    ('Makefile', 'DB_PASSWORD := @S@'),
]


@pytest.mark.parametrize("name,template", ONE_LINERS, ids=lambda v: v)
def test_one_line(tmp_path, name, template):
    page = show(tmp_path, name, "first\n" + template.replace("@S@", S) + "\nlast\n", line=2)
    assert_hidden(page, S)
    assert f"{name}:2" in page or template.count("\n")
    assert "****" in page


@pytest.mark.parametrize("literal", [SHORT, MID, "x1", "a b c"])
def test_short_values_are_hidden_too(tmp_path, literal):
    page = show(tmp_path, "a.py", f'password = "{literal}"\n')
    assert f'"{literal}"' not in _visible(page) and "password" in _visible(page)


@pytest.mark.parametrize("token", [AWS, GH, GLPAT, SLACK, JWT, GOOGLE, STRIPE], ids=lambda t: t[:4])
def test_known_tokens_anywhere(tmp_path, token):
    page = show(tmp_path, "a.py", f'x = call("{token}")  # {token}\n', desc=f"found {token} here")
    assert_hidden(page, token)
    assert token[:6] not in _visible(page)


MULTI_LINE = [
    ("a.py", 'password = (\n    "@S@"\n)\n'),
    ("a.py", 'password =\n    "@S@"\n'),
    ("a.py", 'password = """\n@S@\n@T@\n"""\n'),
    ("a.py", 'password = ("@S@"\n            "@T@")\n'),
    ("a.js", "const password = '@S@' +\n  '@T@';\n"),
    ("a.rb", "password = <<~EOS\n  @S@\n  @T@\nEOS\n"),
    ("a.php", "$password = <<<EOT\n@S@\n@T@\nEOT;\n"),
    ("a.yml", "password: |\n  @S@\n  @T@\nother: 1\n"),
    ("a.yml", "env:\n  - name: DB_PASSWORD\n    value: @S@\n"),
    ("a.yml", "passwords:\n  - @S@\n  - @T@\n"),
    ("a.xml", "<password>\n  @S@\n</password>\n"),
    ("a.xml", '<property name="password">\n  <value>@S@</value>\n</property>\n'),
    ("a.java", 'char[] password = new String("@S@")\n    .toCharArray();\n'),
]


@pytest.mark.parametrize("name,template", MULTI_LINE, ids=lambda v: v)
def test_multi_line_values(tmp_path, name, template):
    text = template.replace("@S@", S).replace("@T@", S2)
    for line in range(1, text.count("\n") + 1):
        page = show(tmp_path / str(line), name, text, line=line)
        assert_hidden(page, S, S2)


@pytest.mark.parametrize("name,text", [
    ("k.pem", "\n".join([BEGIN, *BODY, END]) + "\n"),
    ("a.py", 'KEY = """' + "\n".join([BEGIN, *BODY, END]) + '"""\n'),
    ("a.py", 'KEY = "' + "\\n".join([BEGIN, *BODY, END]) + '"\n'),
    ("a.js", "const k = '" + BEGIN + "\\n' +\n" + "".join(f"  '{b}\\n' +\n" for b in BODY) + f"  '{END}';\n"),
    ("a.go", "var k = `" + "\n".join([BEGIN, *BODY]) + "\n"),
], ids=["file", "triple", "escaped", "joined", "no-end"])
def test_private_keys(tmp_path, name, text):
    for line in range(1, text.count("\n") + 1):
        page = show(tmp_path / str(line), name, text, line=line)
        assert_hidden(page, *BODY)


def test_private_key_window_in_the_middle_of_a_long_block(tmp_path):
    body = [f"{i:03d}" + BODY[0] for i in range(300)]
    page = show(tmp_path, "k.pem", "\n".join([BEGIN, *body, END, "after = 1"]), line=150)
    assert_hidden(page, *body[145:155])


def test_certificates_and_public_keys_are_not_hidden(tmp_path):
    text = "-----BEGIN CERTIFICATE-----\n" + BODY[0] + "\n-----END CERTIFICATE-----\n"
    assert BODY[0] in _visible(show(tmp_path, "c.pem", text))


def test_references_stay_readable(tmp_path):
    text = ('password = os.environ["DB_PASSWORD"]\n'
            'token = os.getenv("API_TOKEN")\n'
            'secret_key = "${SECRET_KEY}"\n'
            'api_key = settings.API_KEY\n'
            'token_ttl = "3600"\n'
            'password_url = "/account/reset"\n'
            'if not token: raise ValueError("no header")\n'
            'password = request.form["password"]\n'
            'AUTH_PASSWORD_VALIDATORS = [{"NAME": "django.contrib.auth.password_validation.MinimumLength"}]\n')
    root = project(tmp_path, {"a.py": text})
    routes = [Route("/a", ["GET"], "h", "a.py", 1, source_start_line=1, source_end_line=9)]
    assert "****" not in report(root, [], routes)


def test_secret_reaches_other_places(tmp_path):
    root = project(tmp_path, {
        "settings.py": f'password = "{S}"\nother = 1\n',
        "b.py": f'x = 1\nlog("{S}")\nurl = "{S.lower()}"\ncut = "{S[:11]}..."\n',
    })
    first = finding("settings.py", 1, desc=f"The value {S} is committed.")
    other = finding("b.py", 3, "XX-001", f"Value {S} seen, also {S[:12]}...", f"and {S.upper()}")
    routes = [Route(f"/r/{S}", ["GET"], f"h_{S}", "b.py", 1, source_start_line=1, source_end_line=4)]
    entry = EntryPoint("Scheduled", f"cron {S}", "job", "b.py", 1, source_start_line=1, source_end_line=4)
    result = ScanResult(language="python", framework="x", routes=routes, findings=[other, first],
                        entry_points=[entry], notes=[f"note {S}"], analysis_gaps=[("b.py", 1, f"gap {S}")],
                        framework_version=f"1 {S}", framework_version_label="v",
                        framework_version_source=("b.py", 1, f"desc {S}"), global_auth_source=("b.py", 1, f"g {S}"))
    result.degraded = f"degraded {S}"
    page = render_html([result], root)
    assert_hidden(page, S)
    assert "settings.py:1" in page and "password" in page and "vscode://file/" in page


def test_neighbour_lines_of_another_finding(tmp_path):
    root = project(tmp_path, {"a.py": f'x = 1\nk = make("{S}")\ny = 2\n'})
    strict = finding("a.py", 2)
    near = finding("a.py", 3, "XX-001", "Look")
    assert_hidden(report(root, [near, strict]), S)
    assert_hidden(report(root, [strict, near]), S)


STRICT = [
    ("A.java", 'SecretKeySpec k = new SecretKeySpec("@S@".getBytes("UTF-8"), "AES");', "JC-006"),
    ("A.java", 'ks.load(in, "@S@".toCharArray());', "JC-013"),
    ("A.cs", 'var k = Encoding.UTF8.GetBytes("@S@");', "DNL-CRY-004"),
    ("a.go", 'store := sessions.NewCookieStore([]byte("@S@"))', "GO-SESS-002"),
    ("a.py", 'cipher = AES.new(b"@S@", AES.MODE_GCM)', "PY-CRY-004"),
    ("a.go", 'c := login("app", "@S@")', "GO-SEC-001"),
    ("a.sql", "x := UTL_HTTP.SET_AUTHENTICATION(req, 'app', '@S@');", "PLSQL-CRED-003"),
    ("a.sql", "OPEN SYMMETRIC KEY k DECRYPTION BY PASSWORD = '@S@';", "TSQL-CRYPTO-003"),
    ("a.tf", 'resource "aws_ssm_parameter" "p" {\n  name  = "/app/cfg"\n  value = "@S@"\n}', "TF-SEC-001"),
    ("a.py", 'boto3.client("s3",\n    aws_secret_access_key="@S@")', "LMB-014"),
    ("a.java", 'Foo f = new Foo(\n    "app",\n    "@S@");', "NEW-001"),
]


@pytest.mark.parametrize("name,template,check_id", STRICT, ids=lambda v: v)
def test_finding_driven(tmp_path, name, template, check_id):
    root = project(tmp_path, {name: template.replace("@S@", S) + "\n", "other.py": f'note("{S}")\n'})
    title = "Hardcoded password" if check_id == "NEW-001" else "Look"
    page = report(root, [finding(name, 1, check_id, title),
                         finding("other.py", 1, "XX-001", "Look", f"saw {S}")])
    assert_hidden(page, S)
    assert f"{name}:1" in page


@pytest.mark.parametrize("template", [
    "byte[] key = new byte[] { @N@ };", "var iv = []byte{ @N@ }", "key = bytes([@N@])",
    "byte[] key = {\n    @N@\n};",
])
def test_byte_arrays(tmp_path, template):
    numbers = "0x51, 0x62, 0x73, 0x14, 0x25, 0x36"
    page = show(tmp_path, "A.java", template.replace("@N@", numbers) + "\n", check_id="JC-006")
    assert "0x73" not in _visible(page)


def test_strict_line_with_nothing_to_recognise(tmp_path):
    page = show(tmp_path, "a.conf", f"login app {S}\n", check_id="SECRET-005")
    assert_hidden(page, S)


def test_strict_references_are_left(tmp_path):
    text = 'resource "aws_secretsmanager_secret_version" "v" {\n  secret_string = var.db\n}\n'
    assert "****" not in show(tmp_path, "a.tf", text, check_id="TF-SEC-003")
    assert "****" not in show(tmp_path / "b", "a.sql", "ALTER LOGIN sa ENABLE;\n", check_id="TSQL-CFG-003")


def test_short_value_in_its_own_finding_text_only(tmp_path):
    fixed = "These are tried first (admin, changeit)."
    root = project(tmp_path, {"a.py": f'password = "{SHORT}"\nsecret = "admin"\n'})
    page = report(root, [finding("a.py", 1, desc=f"value {SHORT} is weak"),
                         finding("a.py", 2, "SECRET-006", "Default / well-known credential", fixed)])
    assert SHORT not in _visible(page)
    assert fixed in _visible(page)


def test_a_key_named_in_the_statement_is_found_elsewhere_in_the_file(tmp_path):
    text = f'material = 1\nkey_bytes = b"{S}"\n\n\n\n\n\ncipher = AES.new(key_bytes, AES.MODE_GCM)\n'
    page = show(tmp_path, "a.py", text, line=8, check_id="PY-CRY-004", desc="Static key.")
    root = tmp_path / "proj"
    assert_hidden(report(root, [finding("a.py", 8, "PY-CRY-004", "Static key"),
                                finding("a.py", 2, "XX-001", "Look")]), S)
    assert "key_bytes" in _visible(page)


def test_value_in_another_escaping(tmp_path):
    value = S[:8] + '"' + S[8:]
    escaped = value.replace('"', '\\"')
    root = project(tmp_path, {"a.py": f'password = "{escaped}"\n'})
    page = report(root, [finding("a.py", 1, desc=f"value {value} here")])
    assert_hidden(page, value, S)


def test_route_and_entry_point_blocks(tmp_path):
    lines = ["def h():"] + ["    pass"] * 100 + [f'    password = "{S}"', '    token = """', S2, '"""']
    root = project(tmp_path, {"v.py": "\n".join(lines)})
    routes = [Route("/a", ["GET"], "h", "v.py", 1, source_start_line=1, source_end_line=len(lines))]
    entry = EntryPoint("Scheduled", "", "h", "v.py", 1, source_start_line=103, source_end_line=len(lines))
    assert_hidden(report(root, [], routes, entry_points=[entry]), S, S2)


def test_dotenv_value_in_texts(tmp_path):
    root = project(tmp_path, {".env": f"DB_PASSWORD={S}\n"})
    assert_hidden(report(root, [finding(".env", 1, desc=f"value {S}")]), S)


def test_setup_py_replacement_still_works(tmp_path):
    page = show(tmp_path, "setup.py", f'url = "https://u:{S}@pypi.example.org/x"\nsetup()\n')
    assert "line not shown" in page
    assert_hidden(page, S)


def test_file_names_and_links_are_not_masked(tmp_path):
    name = "src/token=abc/password_reset.py"
    root = project(tmp_path, {"src/password.py": "x = 1\n"})
    result = ScanResult(language="python", framework="x", findings=[finding("src/password.py", 1, "XX-001", "Look")],
                        analysis_gaps=[(name, 3, "why")])
    page = render_html([result], root)
    assert name in page and "src/password.py:1" in page


def test_dotnet_web_config(tmp_path):
    text = ('<configuration>\n  <connectionStrings>\n'
            f'    <add name="Main" connectionString="Server=db;Database=x;User Id=a;Password={S};" />\n'
            '  </connectionStrings>\n  <system.web>\n'
            f'    <machineKey validationKey="{S2}"\n      decryptionKey="{S3}" validation="SHA1" />\n'
            '  </system.web>\n</configuration>\n')
    root = project(tmp_path, {"web.config": text})
    page = report(root, [finding("web.config", 3, "DNL-SEC-001", "Password in connection string"),
                         finding("web.config", 6, "DNL-INT-002", "Hard-coded machineKey")])
    assert_hidden(page, S, S2, S3)
    assert "validationKey" in _visible(page)


def test_a_secret_split_by_pygments_escapes(tmp_path):
    value = "Zq7vLm2x\\n" + "Rt9kWp4n\\t" + "Hd6sBx3f"
    page = show(tmp_path, "a.py", f'password = "{value}"\n')
    assert_hidden(page, "Rt9kWp4n", "Hd6sBx3f")


def test_two_renders_do_not_leak(tmp_path):
    WORDS_ONLY = "plainly-ordinary-wording"      # told by its name only
    first = project(tmp_path / "1", {"a.py": f'password = "{WORDS_ONLY}"\n'})
    assert_hidden(report(first, [finding("a.py", 1)]), WORDS_ONLY)
    second = project(tmp_path / "2", {"a.py": "x = 1\n"})
    assert WORDS_ONLY in report(second, [finding("a.py", 1, "XX-001", "Look", f"word {WORDS_ONLY}")])


def test_scan_objects_and_other_outputs_are_unchanged(tmp_path, capsys):
    root = project(tmp_path, {"a.py": f'password = "{S}"\n'})
    result = ScanResult(language="python", framework="x",
                        findings=[finding("a.py", 1, desc=f"value {S}")],
                        routes=[Route(f"/{S}", ["GET"], "h", "a.py", 1)], notes=[S])

    def snapshot():
        write_json([result], tmp_path / "o.json")
        write_sarif([result], tmp_path / "o.sarif")
        print_console([result])
        return (repr(result), (tmp_path / "o.json").read_bytes(), (tmp_path / "o.sarif").read_bytes(),
                capsys.readouterr().out)

    before = snapshot()
    page = render_html([result], root)
    assert snapshot() == before
    assert_hidden(page, S)
    sarif = json.loads(re.search(r"const SARIF_DATA = (.*);\n", page).group(1))
    location = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == "a.py"


def test_real_scan_of_each_language(tmp_path, monkeypatch, capsys):
    root = project(tmp_path, {
        "app/views.py": f'from flask import Flask\napp = Flask(__name__)\nSECRET_KEY = "{S}"\n'
                        f'app.secret_key = "{S}"\n\n@app.route("/a")\ndef a():\n    password = "{S2}"\n'
                        '    return password\n',
        "requirements.txt": "flask==3.0.0\n",
        "infra/main.tf": f'provider "aws" {{\n  secret_key = "{S3}"\n}}\n',
        "deploy.sh": f"#!/bin/sh\nexport DB_PASSWORD={MID}\nmytool --password {S2}\n",
        ".gitlab-ci.yml": f"variables:\n  DB_PASSWORD: {S}\n  GL: {GLPAT}\n",
        "db/u.sql": f"CREATE LOGIN app WITH PASSWORD = N'{S3}';\nGO\n",
        "web/server.js": "const express = require('express');\nconst app = express();\n"
                         f"const secret = '{S}';\napp.get('/a', (req, res) => res.send(secret));\n",
        "web/package.json": '{"dependencies": {"express": "4.0.0"}}\n',
        "site/index.php": f"<?php\n$db_password = '{S2}';\necho $_GET['a'];\n",
    })
    out = tmp_path / "out.html"
    monkeypatch.setattr(sys, "argv", ["main.py", str(root), "--html", str(out), "--json", str(tmp_path / "o.json"),
                                      "--allow-degraded"])
    assert cli.main() in (0, 3)
    assert "SECRET-00" in (tmp_path / "o.json").read_text(encoding="utf-8")
    assert_hidden(out.read_text(encoding="utf-8"), S, S2, S3, MID, GLPAT)


ORDINARY = {
    "a.py": ('from flask import request\n\n\n@app.route("/reset/<token>")\ndef reset_password(token: str, kind="x"):\n'
             '    if not token:\n        raise InvalidTokenError("Token has expired")\n'
             '    password = request.form.get("password", "")\n'
             '    user = find_by_token(token)\n    user.set_password(password)\n'
             '    log.info("password changed for %s", user.id)\n'
             '    return render_template("reset_password.html", form=form)\n'),
    "B.java": ('public class B {\n  @PostMapping("/login")\n  public String login(@RequestParam String password) {\n'
               '    String token = tokenService.issue(password);\n    return "redirect:/home";\n  }\n}\n'),
    "c.js": ("app.post('/login', async (req, res) => {\n  const { username, password } = req.body;\n"
             "  if (!password) return res.status(400).send('missing');\n"
             "  const token = jwt.sign({ id: user.id }, process.env.JWT_SECRET, { expiresIn: '1h' });\n"
             "  res.json({ token });\n});\n"),
    "d.sql": "SELECT id, password_hash FROM users WHERE name = @name;\nUPDATE users SET token = NULL;\n",
    "e.yml": "db:\n  password: ${DB_PASSWORD}\n  host: db.internal\n  token_ttl: 3600\n",
}


def test_ordinary_code_renders_as_before(tmp_path, monkeypatch):
    root = project(tmp_path, ORDINARY)
    findings = [finding(name, 3, "XX-001", "Password compared", "Store a hash of the password, not the password.")
                for name in ORDINARY]
    routes = [Route("/reset/<token>", ["POST"], "reset_password", name, 1, source_start_line=1,
                    source_end_line=ORDINARY[name].count("\n")) for name in ORDINARY]
    result = ScanResult(language="python", framework="x", findings=findings, routes=routes)

    def plain(page):
        return re.sub(r"generated [0-9: -]+", "", page)

    masked = plain(render_html([result], root))
    monkeypatch.setattr(Masker, "text", lambda self, text, words=(): text)
    monkeypatch.setattr(Masker, "lines", lambda self, path, name, lines, start, end: lines[start - 1:end])
    assert masked == plain(render_html([result], root))


def test_rule_texts_are_not_garbled():
    """No fixed title or description of any rule is changed by the recognisers."""
    masker, changed = Masker(), []
    for folder in ("checks", "core", "languages"):
        for path in sorted((ROOT / folder).rglob("*.py")):
            if path.name == "secret_masking.py":
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"))
            docstrings = {id(n.value) for n in ast.walk(tree) if isinstance(n, ast.Expr)}
            for node in ast.walk(tree):
                if id(node) not in docstrings and isinstance(node, ast.Constant) and isinstance(node.value, str) and " " in node.value \
                        and len(node.value) > 30 and node.value[:1].isupper() and "\n" not in node.value \
                        and masker.text(node.value) != node.value:
                    changed.append(f"{path.name}:{node.lineno}: {masker.text(node.value)[:120]}")
    assert not changed, "\n".join(changed)


@pytest.mark.parametrize("unit", [
    "password=", 'password="', "password(", "a.", "://", "://a:", "<a ", "<password ", "eyJ", "eyJa.", "-",
    "--password ", "Password=;", "password password ", '"password", ', "IDENTIFIED BY ", "{1,2,3,", "'", '\\"',
    BEGIN, "passwordpasswordpassword", " ", "secret:", "password={", "KEY=", "A_", "password=${", "auth=(",
    "echo ", " password=x host=", "jwt.sign(", "Bearer ", "docker login ", 'variable "a" {', '{ "Password", ', '{ a, password = "x", ',
    '{ // \n', '{ "Password", "x" /* ',
], ids=lambda u: repr(u[:12]))
def test_long_lines_are_linear(tmp_path, unit):
    line = (unit * (200_000 // len(unit) + 1))[:200_000]
    root = project(tmp_path, {"a.py": line + "\n", "a.yml": line + "\n"})
    start = time.perf_counter()
    report(root, [finding("a.py", 1), finding("a.yml", 1, desc=line)])
    assert time.perf_counter() - start < 20


@pytest.mark.parametrize("unit", ["/* a */", "{ /* a */", '{ "Password", "x" /* a */ '])
def test_long_lines_of_comments_are_linear(unit):
    # in memory: Windows can take many seconds to open a file of nothing but comments
    line = (unit * (200_000 // len(unit) + 1))[:200_000]
    start = time.perf_counter()
    hide_in_source(line, "a.cs")
    assert time.perf_counter() - start < 20


# ── three kinds of secret: letters and digits, symbols, and a word-like one ──
KINDS = {"mixed": "Kj4p" + "Xw8n" + "Ra2v" + "Tb6y" + "Lm3q",
         "symbols": "Gv7$" + "mQ{2%" + "rN<8@" + "wH/5z" + "Ld9c",
         "words": "correct-" + "horse-" + "battery"}
LD, SYM, WORDS = KINDS.values()


def _cases(rows):
    return [pytest.param(*row, kind, id=f"{row[0]}|{row[1][:40]}|{kind}") for row in rows for kind in KINDS]


# told by a name, a call or a command: no finding needed
NAMED = [(f"{name}", template) for name, template in [
    ("a.py", 'dbpass = "@S@"'), ("a.py", 'dbPass = "@S@"'), ("a.py", 'userPass = "@S@"'), ("a.py", 'userpw = "@S@"'),
    ("a.py", 'SMTPPass = "@S@"'), ("a.py", 'DBPASS = "@S@"'), ("a.php", "$dbpass = '@S@';"),
    ("web.config", '<add key="SmtpPass" value="@S@"/>'), ("a.py", 'creds = ("admin", "@S@")'), ("a.py", 'cred = "@S@"'),
    ("a.py", 'license_key = "@S@"'), ("a.py", 'hmac_key = "@S@"'), ("a.py", "d = {'SIGNING_KEY': '@S@'}"),
    ("a.php", "define('AUTH_SALT', '@S@');"), ("a.php", 'define("LOGGED_IN_KEY", \'@S@\');'),
    ("a.ts", "const password2: string | undefined = '@S@';"), ("a.js", "const r = secret ? '@S@' : other;"),
    ("a.js", "const r = secret ? other : '@S@';"),
    # comments and texts
    ("a.py", "# password: @S@"), ("a.py", "# DB_PASSWORD=@S@"), ("a.js", "// passwd: @S@"),
    ("a.js", "/* DB_PASSWORD=@S@ */"), ("a.vb", "' password: @S@"), ("a.sh", "# password: @S@"),
    ("a.py", 'y = "password: @S@"'), ("A.java", 'String t = """\n  password=@S@\n  """;'),
    ("a.py", "# the admin password is @S@"),
    # connection strings and addresses
    ("a.go", 'db := open("mysql", "root:@S@@tcp(127.0.0.1:3306)/db")'),
    ("a.py", 'r = "redis-host:6380,password=@S@,ssl=True"'),
    ("web.config", '<add key="Redis" value="h:6380,password=@S@,ssl=True" />'),
    ("A.java", 'c = open("jdbc:oracle:thin:scott/@S@@//h:1521/x");'),
    ("a.sql", "SELECT * FROM OPENROWSET('SQLNCLI','h';'sa';'@S@', 'select 1');"),
    ("a.py", 'u = "postgresql://app:@S@@db.example.com/x"'),
    ("a.py", 'u = "https://acc.blob.example.net/c?sv=2020&sig=@S@&x=1"'),
    # command lines
    ("run.sh", "sqlplus scott/@S@@orcl"), ("a.sql", "CONNECT scott/@S@@orcl"), ("a.sql", "CONN sys/@S@ AS SYSDBA"),
    ("run.sh", "sqlcmd -S x -U sa -P @S@"), ("run.sh", "bcp db out f -U sa -P '@S@'"),
    ("run.sh", "ldapsearch -D cn=a -w @S@ -b x"), ("run.sh", "redis-cli -a @S@ ping"), ("run.sh", "mongo -u a -p @S@ db"),
    ("run.sh", "openssl enc -aes-128-ecb -k @S@ -in a"), ("run.sh", "openssl enc -K @S@ -in a"),
    ("run.sh", "zip -P @S@ a.zip b"), ("run.sh", "7z a -p@S@ a.7z b"), ("run.sh", "htpasswd -b f bob @S@"),
    ("run.sh", "useradd -p @S@ bob"), ("run.sh", "smbclient //h/s -U bob%@S@"),
    ("a.sql", "EXEC xp_cmdshell 'net use \\\\h\\s @S@ /user:a';"), ("run.sh", 'echo "@S@" | sudo -S ls'),
    ("run.sh", "vault login @S@"), ("run.sh", "aws configure set aws_secret_access_key @S@"),
    ("run.sh", 'read -r PASSWORD <<< "@S@"'), ("run.sh", "PASSWORD=(@S@ other)"), ("run.sh", "PASSWORD=ab\\ @S@"),
    ("run.sh", "terraform apply -var 'dbpass=@S@' -auto-approve"),
    ("a.py", 'run(["mysql", "-u", "root", "-p@S@", "db"])'), ("a.py", 'run(["curl", "-u", "bob:@S@", "http://x"])'),
    # calls
    ("A.java", 'PBEKeySpec s = new PBEKeySpec("@S@".toCharArray(), salt, 1000, 256);'),
    ("A.java", 'b.signWith(SignatureAlgorithm.HS256, "@S@");'), ("A.java", 'Algorithm a = Algorithm.HMAC256("@S@");'),
    ("A.java", 'Key k = Keys.hmacShaKeyFor("@S@".getBytes());'), ("A.java", 'byte[] key = "@S@".getBytes(UTF_8);'),
    ("A.java", 'byte[] k3 = hexToBytes("@S@");'), ("A.java", 'ds.setUserPass("@S@");'), ("A.java", 'c.setKey("@S@");'),
    ("a.go", 'var jwtKey = []byte("@S@")'), ("a.go", 'm := hmac.New(sha256.New, []byte("@S@"))'),
    ("a.go", 'f := func(t *jwt.Token) (any, error) { return []byte("@S@"), nil }'),
    ("a.go", 'if subtle.ConstantTimeCompare([]byte(p), []byte("@S@")) == 1 {'),
    ("A.cs", 'var k = new SymmetricSecurityKey(Encoding.UTF8.GetBytes("@S@"));'),
    ("A.cs", 'var p = new Rfc2898DeriveBytes("@S@", salt);'), ("A.cs", 'aes.Key = Encoding.UTF8.GetBytes("@S@");'),
    ("A.cs", 'FormsAuthentication.Authenticate("bob", "@S@");'), ("A.cs", 'Membership.ValidateUser("admin", "@S@");'),
    ("a.php", "$m = new mysqli('h', 'root', '@S@', 'db');"), ("a.php", "ftp_login($c, 'bob', '@S@');"),
    ("a.php", "ldap_bind($l, 'cn=admin', '@S@');"), ("a.php", "curl_setopt($ch, CURLOPT_USERPWD, 'bob:@S@');"),
    ("a.php", "$t = JWT::encode($p, '@S@', 'HS256');"), ("a.php", "JWT::decode($t, new Key('@S@', 'HS256'));"),
    ("a.rb", "JWT.encode(p, '@S@', 'HS256')"), ("a.rb", "OpenSSL::HMAC.hexdigest('SHA256', '@S@', x)"),
    ("a.rb", "c.key = '@S@'"), ("a.rb", "y = ENV.fetch('DB_PASSWORD') { '@S@' }"),
    ("a.rb", "authenticate_or_request_with_http_basic { |u, p| u == 'admin' && p == '@S@' }"),
    ("a.py", 'login("admin", "@S@")'), ("a.py", 'c = pymysql.connect("h", "root", "@S@", "db")'),
    ("a.py", 'ssh.connect("h", 22, "u", "@S@")'), ("a.py", 'server.login(u, "@S@")'),
    ("a.py", 'setattr(o, "password", "@S@")'), ("a.py", 's = URLSafeSerializer("@S@")'),
    ("a.py", 'key = base64.b64decode("@S@")'), ("a.js", "app.use(cookieParser('@S@'));"),
    ("a.js", "const key = Buffer.from('@S@', 'utf8');"), ("a.py", "c = dict([('password', '@S@')])"),
    ("a.pkb", "g_secret VARCHAR2(30)\n     := '@S@';"),
    ("a.sql", "INSERT INTO users (name, password) VALUES ('admin', '@S@');"),
    ("a.sql", "ALTER USER sys IDENTIFIED BY abc REPLACE @S@;"), ("a.sql", "DEFINE pw = @S@"),
    ("a.sql", "UTL_HTTP.SET_AUTHENTICATION(r, 'bob', '@S@');"), ("a.sql", "l_key := HEXTORAW('@S@');"),
    ("a.tf", 'variable "secret_list" {\n  default = ["@S@"]\n}'),
    (".gitlab-ci.yml", "variables:\n  TOKEN:\n    value: @S@\n"),
    (".gitlab-ci.yml", "variables:\n  TOKEN: {value: @S@}\n"),
]]


@pytest.mark.parametrize("name,template,kind", _cases(NAMED))
def test_named_forms(tmp_path, name, template, kind):
    secret = KINDS[kind]
    page = show(tmp_path, name, "first\n" + template.replace("@S@", secret) + "\nlast\n", line=2)
    assert_hidden(page, secret)
    assert "****" in _visible(page) or "line not shown" in page


# the flagged statement of a rule that reports a literal: nothing there is a stand-in
FLAGGED = [
    ("a.py", 'password = "{@S@}"', "SECRET-005"), ("a.py", 'password = "$@S@"', "SECRET-005"),
    ("a.py", 'password = "%@S@"', "SECRET-005"), ("a.py", 'password = "<@S@>"', "SECRET-005"),
    ("a.py", 'password = "@S@${VAR}"', "SECRET-005"), ("A.cs", 'string Password = "$@S@";', "DNL-SEC-003"),
    ("a.yml", 'DB_SECRET: "{@S@}"', "GL-008"), ("a.go", 'const apiSecret = "$@S@"', "GO-SEC-001"),
    ("a.go", 'var password = `{"a":"@S@"}`', "GO-SEC-001"), ("a.sql", "CREATE LOGIN a WITH PASSWORD = '$@S@';", "TSQL-CRED-001"),
    ("a.tf", 'resource "x" "y" {\n  secret_string = "{\\"p\\":\\"@S@\\"}"\n}', "TF-SEC-003"),
    ("a.tf", 'secret_string = <<EOT\n{"p":"@S@"}\nEOT', "TF-SEC-003"),
    ("a.py", 'x = make("@S@")', "SECRET-005"),
    ("a.sql", "CREATE LOGIN a WITH\nPASSWORD\n=\n'@S@';\nGO", "TSQL-CRED-001"),
    ("a.sql", "CREATE CREDENTIAL c WITH IDENTITY = 'a',\n  SECRET\n    = '@S@';", "TSQL-CRED-001"),
    ("a.sql", "CREATE MASTER KEY\nENCRYPTION BY\nPASSWORD\n=\n'@S@';", "TSQL-CRED-001"),
    ("a.pkb", "g_thing VARCHAR2(30)\n     := '@S@';", "PLSQL-CRED-001"),
    ("a.py", 'value = (\n    # why\n    "@S@"\n)', "SECRET-005"),
]


@pytest.mark.parametrize("name,template,check_id,kind", _cases(FLAGGED))
def test_flagged_statement_fails_closed(tmp_path, name, template, check_id, kind):
    secret = KINDS[kind]
    root = project(tmp_path, {name: template.replace("@S@", secret) + "\n"})
    assert_hidden(report(root, [finding(name, 1, check_id, "Look")]), secret)


@pytest.mark.parametrize("name,line", [
    ("a.py", 'password = "${DB_PASSWORD}"'), ("run.sh", 'PASSWORD="$(DB_PASSWORD)"'),
    ("a.yml", 'password: "{{ db_password }}"'), ("a.tf", 'password = "${var.db_password}"'),
])
def test_one_reference_stays(tmp_path, name, line):
    assert "****" not in show(tmp_path, name, line + "\n", check_id="SECRET-005")


@pytest.mark.parametrize("files,line,check_id", [
    ({"A.java": 'class A {\n  static final String K = "@S@";\n\n\n\n\n\n  void a() { new SecretKeySpec(K.getBytes(), "AES"); }\n}\n'}, 8, "JC-006"),
    ({"A.java": 'class A {\n  static final byte[] KB = "@S@".getBytes();\n\n\n\n\n\n  void a() { new SecretKeySpec(KB, "AES"); }\n}\n'}, 8, "JC-006"),
    ({"a.go": 'var hk = []byte("@S@")\n\n\n\n\n\nvar store = sessions.NewCookieStore(hk)\n'}, 7, "GO-SESS-002"),
    ({"a.go": 'func f() {\n\n\n\n\n\n  k := "@S@"\n  aes.NewCipher([]byte(k)) }\n'}, 8, "GO-CRY-004"),
    ({"a.py": 'K = b"@S@"\n\n\n\n\n\nc = AES.new(K, AES.MODE_GCM)\n'}, 7, "PY-CRY-004"),
    ({"a.go": "func q() { aes.NewCipher([]byte(farKey)) }\n", "b.go": 'const farKey = "@S@"\n'}, 1, "GO-CRY-004"),
], ids=["K", "KB", "hk", "k", "py-K", "other-file"])
@pytest.mark.parametrize("kind", KINDS)
def test_the_constant_a_flagged_statement_uses(tmp_path, files, line, check_id, kind):
    secret = KINDS[kind]
    root = project(tmp_path, {name: text.replace("@S@", secret) for name, text in files.items()})
    first, *rest = files
    findings = [finding(first, line, check_id, "Look")] + [finding(name, 1, "XX-001", "Look") for name in rest]
    assert_hidden(report(root, findings), secret)


# the safety net: no name, no rule, only the look of the value
@pytest.mark.parametrize("name,template", [
    ("a.py", 'x = f("@S@")'), ("a.py", 'x = f("say \\"@S@\\" now")'), ("a.py", "x = 1  # @S@"),
    ("a.sql", "EXEC p 'it''s @S@';"), ("a.sql", "GRANT @S@ TO x;"), ("run.sh", "./tool @S@"), ("a.conf", "login app @S@"),
    ("a.md", "Run it with @S@ please."), ("a.yml", "args: [x, @S@]"),
])
@pytest.mark.parametrize("secret", [LD, "Gv7q$mQ2x{%rN8<w^Hz5Ld9c!Tb4",
                                    "0123456789abcdef" + "fedcba98765432100f1e", "q83vEjRWeJCrzeHqSNFZkAbQwErT",
                                    "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYzz12KEYab"],
                         ids=["mixed", "symbols", "hex", "base64", "slashed"])
def test_a_random_looking_value_is_hidden_anywhere(tmp_path, name, template, secret):
    page = show(tmp_path, name, "first\n" + template.replace("@S@", secret) + "\nlast\n", line=2)
    assert_hidden(page, secret)
    text = Masker().text(f"found {secret} there")
    assert secret[4:12] not in text


@pytest.mark.parametrize("text", [
    "image: python@sha256:" + "0123456789abcdef" * 4, '"integrity": "sha512-q83vEjRWeJCrzeHqSNFZkAbQwErT9x+Ab3Cd5Ef7Gh9Ij=="',
    "      - uses: actions/checkout@" + "8f4b7f84864484a7bf31766abe9204da3cbe65b3",
    "when: 2024-01-31T12:45:09.123Z and 20240131T124509Z", "version 4.17.21-beta.3 and v2.0.0rc1",
    "id 550e8400-e29b-41d4-a716-446655440000", "color: #1f6feb and #ff00aa11",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "ECDHE-RSA-AES256-GCM-SHA384 and SHA256withRSA",
    "see CVE-2021-44228 and GHSA-jfh8-c2jp-5v3q", "src/main/java/com/example/OAuth2LoginController.java",
    "PBKDF2WithHmacSHA256, sha256WithRSAEncryption, utf8mb4_unicode_ci, Base64UrlEncoder", "SELECT * FROM users WHERE id = 1",
    "getElementById /api/v1/users/{id} ^[a-zA-Z0-9_]{8,20}$", "<a href=\"/static/js/app.min.js?v=20240131\">",
    "js-tokens: 4.0.0", "FIRST_SUPERUSER_PASSWORD: ${FIRST_SUPERUSER_PASSWORD:?Variable not set}",
    "Revision ID: 1a31ce608336 and MustInt64s", "integrity: sha512-9H6YdfkcK/uOnY/K7/aA2xpzaAgkQn37yzWUMRK7OaPOqOpGS1+n0H5hxT9AUw9EsSjPW8SVyMJwYRtWs3X3ug==}",
    "passenger = compass(bypass, passed, passthrough, primary_key='id', foreign_key='user_id', cache_key='users')",
])
def test_ordinary_values_stay(tmp_path, text):
    assert Masker().text(text) == text
    root = project(tmp_path, {"a.yml": text + "\n", "a.py": f"x = {text!r}\n"})
    routes = [Route("/a", ["GET"], "h", name, 1, source_start_line=1, source_end_line=1) for name in ("a.yml", "a.py")]
    assert "****" not in report(root, [], routes)


def test_names_of_fields_and_settings_stay(tmp_path):
    root = project(tmp_path, {
        "a.py": "user.save(update_fields=['password'])\nPASSWORD = 'Password'\nPASSWORD_RESET = 'password_reset'\n",
        "a.yml": "permissions:\n  id-token: write\n  secrets: inherit\n"})
    routes = [Route("/a", ["GET"], "h", name, 1, source_start_line=1, source_end_line=3) for name in ("a.py", "a.yml")]
    assert "****" not in report(root, [], routes)


def test_a_named_private_key_mark_hides_nothing_else(tmp_path):
    root = project(tmp_path, {
        "a.py": f'MARK = "{BEGIN}"\ndef load(text):\n    return loadPrivateKeyFromPemString(text)\n'
                "    return eval(text)\n",
        "b.py": "def other(text):\n    return eval(text)\n",
    })
    routes = [Route("/a", ["GET"], "h", name, 1, source_start_line=1, source_end_line=4) for name in ("a.py", "b.py")]
    assert "****" not in report(root, [finding("a.py", 4, "XX-001", "Look"), finding("b.py", 2, "XX-001", "Look")],
                                routes)


def test_names_stay_when_a_value_is_hidden_elsewhere(tmp_path):
    root = project(tmp_path, {"a.py": f'putenv("DB_PASSWORD={LD}")\nDB_PASSWORD = env()\nx = "DB_PASSWORD="\n',
                              "web.config": f'<add key="SmtpPassword" value="{WORDS}" />\n'})
    routes = [Route("/a", ["GET"], "h", "a.py", 1, source_start_line=1, source_end_line=3)]
    page = report(root, [finding("a.py", 1), finding("web.config", 1, "DNL-SEC-002", "Look")], routes)
    assert_hidden(page, LD, WORDS)
    assert "DB_PASSWORD" in _visible(page) and "SmtpPassword" in _visible(page)


# 4,000 within twice the limit of 2,000 keeps the check that the time grows with the number, not with its square
@pytest.mark.parametrize("count", [2000, 4000])
def test_many_flagged_secrets_render_quickly(tmp_path, count):
    values = [f"Kq{n:05d}Zx{n * 7919:07d}Pw" for n in range(count)]
    root = project(tmp_path, {"a.py": "".join(f'password_{n} = "{v}"\n' for n, v in enumerate(values))})
    findings = [finding("a.py", n + 1) for n in range(count)]
    start = time.perf_counter()
    page = report(root, findings)
    assert time.perf_counter() - start < 10
    assert not any(v[4:12] in page for v in values[::97])


# ── a defining statement, however the constant is written ───────────────────
DEFINED = [
    ("a.py", 'K = b"ab" + b"@S@"', "c = AES.new(K, AES.MODE_ECB)", "PY-CRY-004"),
    ("a.py", 'K = os.environ.get("APP_K", "@S@").encode()', "c = AES.new(K, AES.MODE_ECB)", "PY-CRY-004"),
    ("a.py", 'K = base64.b64decode("@S@")', "c = AES.new(K, AES.MODE_ECB)", "PY-CRY-004"),
    ("a.py", 'K = (\n    b"@S@")', "c = AES.new(K, AES.MODE_ECB)", "PY-CRY-004"),
    ("a.py", 'CFG = {"k": b"@S@"}', 'c = AES.new(CFG["k"], AES.MODE_ECB)', "PY-CRY-004"),
    ("a.py", 'CFG["k"] = b"@S@"', 'c = AES.new(CFG["k"], AES.MODE_ECB)', "PY-CRY-004"),
    ("a.js", 'const cfg = {\n  k: "@S@",\n};', "const c = crypto.createCipheriv(alg, cfg.k, iv);", "SECRET-005"),
    ("A.java", 'static final String K = "ab" + "@S@";', 'x = new SecretKeySpec(K.getBytes(), "AES");', "JC-006"),
    ("A.java", 'static final String K =\n    "@S@";', 'x = new SecretKeySpec(K.getBytes(), "AES");', "JC-006"),
    ("A.cs", 'static readonly byte[] KF = Encoding.UTF8.GetBytes("@S@");', "d.Key = KF;", "DNL-CRY-004"),
    ("a.go", 'var nk = []byte("@S@")', "c, _ := aes.NewCipher(nk)", "GO-CRY-004"),
]


@pytest.mark.parametrize("name,definition,use,check_id", DEFINED, ids=[d[1][:30] for d in DEFINED])
@pytest.mark.parametrize("secret", [LD, WORDS, "sunflower" + "garden"], ids=["mixed", "words", "plain"])
def test_the_whole_defining_statement_is_hidden(tmp_path, name, definition, use, check_id, secret):
    text = definition.replace("@S@", secret) + "\n" + "\n" * 8 + use + "\n"
    line = text.count("\n")
    page = show(tmp_path, name, text, line=1, check_id="XX-001")          # the definition is shown
    root = project(tmp_path, {name: text})
    for page in (report(root, [finding(name, line, check_id, "Look"), finding(name, 1, "XX-001", "Look")]),):
        assert_hidden(page, secret)


NUMBERS = [
    ("A.java", "byte[] K = {@N@};", 'x = new SecretKeySpec(K, "AES");', "JC-006"),
    ("A.java", "byte[] K = new byte[] {@N@};", 'x = new SecretKeySpec(K, "AES");', "JC-006"),
    ("a.go", "var nk = []byte{@N@}", "c, _ := aes.NewCipher(nk)", "GO-CRY-004"),
    ("a.py", "K = bytes([@N@])", "c = AES.new(K, AES.MODE_ECB)", "PY-CRY-004"),
    ("a.py", "K = [\n    @N@,\n]", "c = AES.new(bytes(K), AES.MODE_ECB)", "PY-CRY-004"),
    ("a.py", "", "c = AES.new(bytes([@N@]), AES.MODE_ECB)", "PY-CRY-004"),
]


@pytest.mark.parametrize("name,definition,use,check_id", NUMBERS, ids=[d[1][:25] or d[2][:25] for d in NUMBERS])
@pytest.mark.parametrize("numbers", ["231, 233", "231, 233, 235, 237, 239"], ids=["two", "five"])
def test_number_arrays_are_hidden(tmp_path, name, definition, use, check_id, numbers):
    text = (definition + "\n" + "\n" * 8 + use + "\n").replace("@N@", numbers)
    line = text.count("\n")
    root = project(tmp_path, {name: text})
    page = report(root, [finding(name, line, check_id, "Look"), finding(name, 1, "XX-001", "Look")])
    assert "231, 233" not in _visible(page)


# ── a login in an address, whatever follows the "@" ─────────────────────────
@pytest.mark.parametrize("name,template", [
    ("a.py", 'u = "mysql://app:@S@@%s/db" % h'), ("a.py", 'u = "mysql://app:@S@@%s:%d/db" % (h, p)'),
    ("a.go", 'u := fmt.Sprintf("postgres://app:@S@@%s:%d/db", h, p)'), ("a.py", 'u = "mysql://app:@S@@" + host'),
    ("a.rb", 'u = "postgres://app:@S@@#{host}/db"'), ("a.py", 'u = "redis://:@S@@{}:6379".format(h)'),
    ("a.py", 'u = "amqp://app:@S@@"'), ("a.js", 'const u = "mongodb://app:@S@@${host}/db";'),
    ("a.py", 'u = "https://@S@:x-oauth-basic@github.com/a/b"'), ("a.py", 'u = "https://@S@:@github.com/a/b"'),
    ("a.py", 'u = "https://@S@:${UNSET}@github.com/a/b"'),
    (".gitlab-ci.yml", "image: bob:@S@@registry.example.com/x/y"),
    ("a.txt", "pull bob:@S@@registry.example.com:5000/x/y:1.2"),
])
@pytest.mark.parametrize("secret", [LD, WORDS, "sunflower" + "garden"], ids=["mixed", "words", "plain"])
def test_url_password_whatever_follows(tmp_path, name, template, secret):
    assert_hidden(show(tmp_path, name, template.replace("@S@", secret) + "\n"), secret)


@pytest.mark.parametrize("token", [LD, "onlylettersbutlong" + "enough"], ids=["random", "long"])
def test_token_before_a_password(tmp_path, token):
    assert_hidden(show(tmp_path, "a.py", f'u = "https://{token}:pw@github.com/a"\n'), token)


# ── NAME=value in a comment or a string is a setting ────────────────────────
@pytest.mark.parametrize("name,template", [
    ("a.py", "# DB_PASSWORD=@S@"), ("a.py", "# password: @S@"), ("a.tf", "# password: @S@"),
    ("run.sh", "# password: @S@"), ("a.js", "// password: @S@"), ("a.js", "/* DB_PASSWORD=@S@ */"),
    ("a.js", "// DB_PASS=@S@"), ("A.java", "// passwd: @S@"), ("A.cs", "// pwd: @S@"), ("a.php", "// pass: @S@"),
    ("a.vb", "' password: @S@"), ("a.py", 'x = "password: @S@"'), ("A.java", 'String t = """\n  password=@S@\n  """;'),
    ("a.py", '# password: "@S@"'), ("a.py", '"""\n    DB_PASSWORD=@S@\n"""'),
])
@pytest.mark.parametrize("secret", ["sunflower" + "garden", "tiger", WORDS], ids=["long", "short", "words"])
def test_a_commented_setting(tmp_path, name, template, secret):
    page = show(tmp_path, name, template.replace("@S@", secret) + "\n")
    assert secret not in _visible(page)


@pytest.mark.parametrize("line", [
    "# password: the user's password", "# token: string", ":param password: ..", "# password: str",
    "# secret: required", "# password: optional", "# token: none", "# password: hidden",
    "# password: Password", "# token: SecretStr", ":param password: Password",
    'q = "SELECT * FROM t WHERE password = :password"', 'm = "password: %s"', "# password: see the vault",
])
def test_prose_about_a_secret_stays(tmp_path, line):
    assert "****" not in show(tmp_path, "a.py", line + "\n")


# ── a rule merged into another finding ──────────────────────────────────────
@pytest.mark.parametrize("secret", [LD, "sunflower" + "garden"], ids=["mixed", "plain"])
def test_a_merged_secret_rule_counts(tmp_path, secret):
    text = f"x := DBMS_CRYPTO.ENCRYPT(l, DBMS_CRYPTO.DES_CBC_PKCS5, UTL_RAW.CAST_TO_RAW('{secret}'));\n"
    root = project(tmp_path, {"a.pkb": text})
    title = "Weak cipher  [also matched: PLSQL-CRYPTO-002, PLSQL-CRYPTO-004]"
    assert_hidden(report(root, [finding("a.pkb", 1, "PLSQL-CRYPTO-001", title)]), secret)


# ── paths and names stay readable ───────────────────────────────────────────
PATHS = ["/orders/export", "/account/signin", "/admin/users", "/api/customers"]


def _routes(name):
    return [Route(p, ["GET", "DELETE"], "handler", name, 1, source_start_line=1, source_end_line=1) for p in PATHS]


@pytest.mark.parametrize("name,text,line,check_id", [
    ("a.py", 'def f(x):\n    return AES.new(KW, AES.MODE_ECB).encrypt(x)\n\n@app.route("/orders/export", '
             'methods=["GET", "DELETE"])\ndef g():\n    logging.info("orders sunflower")\n', 2, "PY-CRY-004"),
    ("a.go", 'func f() {\n\taes.NewCipher(kw)\n\tlog.Printf("orders sunflower")\n}\n', 2, "GO-CRY-004"),
    ("a.py", 'C = {\n    "password": "sunflowergarden",\n    "login_page": "/account/signin",\n'
             '    "admin_page": "/admin/users",\n    "note": "orders sunflower",\n}\n', 2, "SECRET-005"),
    ("a.py", 'path = "/api/customers"\nrequests.post(path, json={"password": "sunflowergarden"})\n'
             'note = "orders sunflower"\n', 2, "SECRET-005"),
], ids=["runs-on", "go", "dict-entry", "used-name"])
def test_paths_stay_readable(tmp_path, name, text, line, check_id):
    root = project(tmp_path, {name: text, "r.py": "".join(f'@app.route("{p}", methods=["GET", "DELETE"])\n'
                                                         for p in PATHS)})
    page = report(root, [finding(name, line, check_id, "Look", desc="Route POST /account/signin looks like a login"),
                         finding(name, text.count("\n"), "XX-001", "Look")],
                  _routes("r.py"))
    visible = _visible(page)
    for path in PATHS:
        assert path in visible
    assert "DELETE" in visible
    if "orders sunflower" in text:
        assert "orders sunflower" in visible


def test_a_literal_of_a_flagged_statement_is_hidden_there_only(tmp_path):
    root = project(tmp_path, {"a.py": 'x = connect("/admin/users", "GET", "HmacSHA256", "localhost", "sunflowergarden")\n',
                              "b.py": 'y = ["/admin/users", "GET", "HmacSHA256", "localhost"]\nz = "sunflowergarden"\n'})
    routes = [Route("/admin/users", ["GET"], "h", "b.py", 1, source_start_line=1, source_end_line=2)]
    page = report(root, [finding("a.py", 1, "SECRET-005", "Look")], routes)
    visible = _visible(page)
    assert "sunflowergarden" not in visible
    for kept in ("/admin/users", "GET", "HmacSHA256", "localhost"):
        assert kept in visible


def test_a_flagged_entry_in_a_large_dict(tmp_path):
    text = "C = {\n" + "".join(f'    "password{n}": "Kq{n:05d}Zxsunflower",\n' for n in range(4000)) + "}\n"
    root = project(tmp_path, {"a.py": text})
    start = time.perf_counter()
    page = report(root, [finding("a.py", n + 2) for n in range(4000)])
    assert time.perf_counter() - start < 40
    assert "Kq00097Z" not in page


# ── small table entries ─────────────────────────────────────────────────────
@pytest.mark.parametrize("name,line", [
    ("a.py", 'pswd = "@S@"'), ("a.py", 'passcode = "@S@"'), ("a.py", 'priv_key = "@S@"'),
    ("a.py", 'stripe_key = "@S@"'), ("a.py", 'subscription_key = "@S@"'), ("run.sh", "curl -H 'PRIVATE-TOKEN: @S@' x"),
    ("run.sh", "curl -H 'X-Auth-Token: @S@' x"), ("run.sh", "curl -H 'Authorization: Bearer @S@' x"),
])
def test_more_names_and_headers(tmp_path, name, line):
    assert_hidden(show(tmp_path, name, line.replace("@S@", WORDS) + "\n"), WORDS)


def test_a_bearer_of_plain_letters(tmp_path):
    secret = "penelolo" + "furelefi"
    assert_hidden(show(tmp_path, "a.py", 'h = {"Authorization": "Bearer ' + secret + '"}\n'), secret)


def test_hide_login_with_semicolons():
    from core.secret_masking import hide_login
    assert WORDS not in hide_login("https://h/x?a=1;private_token=" + WORDS)


# ── fallbacks, several names on a line, further names, comments, setting names ──

VALUES = ["sunflower" + "garden", "Autumn" + "2042!", "Hq8z" + "Kd3w" + "Vn5x"]


def _each(rows):
    return pytest.mark.parametrize("name,template", rows, ids=[f"{n}:{t[:60]}" for n, t in rows])


def _hidden_in_source(name, template):
    for value in VALUES:
        out = hide_in_source(template.replace("@V@", value), name)
        assert value.lower() not in out.lower(), out


FALLBACKS = [
    ("a.py", 'app.config["MAIL_PASSWORD"] = os.getenv("MAIL_PASSWORD") or "@V@"'),
    ("a.py", '    "PASSWORD": os.getenv("DB_PASSWORD") or "@V@",'),
    ("a.py", 'DATABASES = {"default": {"USER": "app", "PASSWORD": os.getenv("P") or "@V@"}}'),
    ("a.py", 'app.config["SECRET_KEY"] = os.environ.get("K", "@V@")'),
    ("a.py", 'app.config["SECRET_KEY"] = os.getenv("K") or "@V@"'),
    ("a.py", 'cfg["password"] = str("@V@")'),
    ("a.py", '{"password": base64.b64decode("@V@")}'),
    ("a.py", '{"password": x if x else "@V@"}'),
    ("a.py", 'x = os.getenv("DB_PASSWORD") or "@V@"'),
    ("a.py", 'x = os.environ["DB_PASSWORD"] or "@V@"'),
    ("a.py", 'x = os.environ.get("DB_PASSWORD") or str("@V@")'),
    ("a.py", 'connect(passwd=os.getenv("DB_PASSWORD") or "@V@")'),
    ("a.php", "    'password' => getenv('DB_PASSWORD') ?: '@V@',"),
    ("a.php", "$cfg['password'] = getenv('X') ?: '@V@';"),
    ("a.php", "'password' => base64_decode('@V@'),"),
    ("a.php", "$p = getenv('DB_PASSWORD') ?: '@V@';"),
    ("a.php", "$p = $_ENV['DB_PASSWORD'] ?? '@V@';"),
    ("a.php", "$p = getenv('DB_PASSWORD') ? getenv('DB_PASSWORD') : '@V@';"),
    ("a.js", "{ password: process.env.DB_PASSWORD || '@V@' }"),
    ("a.js", '{"password": process.env.P ?? "@V@"}'),
    ("a.js", "const x = process.env['DB_PASSWORD'] || '@V@';"),
    ("a.js", "const x = process.env.DB_PASSWORD ?? '@V@';"),
    ("a.js", "obj.password = input || '@V@';"),
    ("a.rb", "cfg['password'] = ENV['X'] || '@V@'"),
    ("a.rb", "x = ENV['DB_PASSWORD'] || '@V@'"),
    ("a.rb", ":password => ENV['X'] || '@V@',"),
    ("a.rb", "x = ENV.fetch('DB_PASSWORD') { '@V@' }"),
    ("A.cs", 'x["Password"] = cfg["P"] ?? "@V@";'),
    ("A.cs", 'var x = Environment.GetEnvironmentVariable("DB_PASSWORD") ?? "@V@";'),
    ("A.java", 'String p = Optional.ofNullable(System.getenv("DB_PASSWORD")).orElse("@V@");'),
    ("A.java", 'String x = Optional.ofNullable(System.getenv("DB_PASSWORD")).orElseGet(() -> "@V@");'),
    ("A.java", 'String x = env.getOrDefault("DB_PASSWORD", "@V@");'),
    ("A.java", 'cfg.password = map.getOrDefault(k, "@V@");'),
    ("a.rs", 'let x = env::var("DB_PASSWORD").unwrap_or("@V@".into());'),
    ("a.go", 'password := getEnv("DB_PASSWORD", "@V@")'),
    ("a.go", 'x := cmp.Or(os.Getenv("DB_PASSWORD"), "@V@")'),
]


@_each(FALLBACKS)
def test_a_fallback_of_a_secret_is_hidden(name, template):
    _hidden_in_source(name, template)


def test_the_looked_up_name_stays_readable():
    for name, line in [("a.py", 'app.config["MAIL_PASSWORD"] = os.getenv("MAIL_PASSWORD") or "zzqqjj"'),
                       ("a.php", "$p = getenv('DB_PASSWORD') ?: 'zzqqjj';")]:
        out = hide_in_source(line, name)
        assert "PASSWORD" in out and "zzqqjj" not in out and out.count("PASSWORD") == line.count("PASSWORD")


PAIRS = [
    ("a.py", 'user, password = "bob", "@V@"'),
    ("a.py", 'db_password, db_user = "@V@", "app"'),
    ("a.py", '(user, password) = ("bob", "@V@")'),
    ("a.py", 'self.user, self.password = "bob", "@V@"'),
    ("a.py", 'user, password = "bob", str("@V@")'),
    ("a.py", 'user, password = load("bob", "@V@")'),
    ("a.py", 'host, user, password = "h", "@V@"'),
    ("a.go", 'user, password := "bob", "@V@"'),
    ("a.go", 'var user, password = "bob", "@V@"'),
    ("a.rb", "user, password = 'bob', '@V@'"),
    ("a.js", "const [user, password] = ['bob', '@V@'];"),
    ("a.js", "[user, password] = ['bob', '@V@'];"),
    ("a.php", "[$user, $password] = ['bob', '@V@'];"),
    ("a.php", "list($user, $password) = array('bob', '@V@');"),
    ("A.cs", 'var (user, password) = ("bob", "@V@");'),
    ("A.cs", '(user, password) = ("bob", "@V@");'),
]


@_each(PAIRS)
def test_names_given_values_together(name, template):
    _hidden_in_source(name, template)


def test_the_other_values_of_a_tuple_stay():
    out = hide_in_source('user, password, host = "bobby", "zzqqjj", "db.example.com"', "a.py")
    assert "bobby" in out and "db.example.com" in out and "zzqqjj" not in out


CHAINS = [
    ("k.py", 'raw = "@V@"\nkey = raw.encode("utf-8")\nAES.new(key, AES.MODE_CBC, iv)\n', 3, "PY-CRY-004"),
    ("k.py", 'phrase = "@V@"\nkey = hashlib.sha256(phrase.encode()).digest()\nAES.new(key, AES.MODE_CBC, iv)\n', 3,
     "PY-CRY-004"),
    ("k.py", 'a = "@V@"\nb = a\nc = b\nd = c\nAES.new(d, AES.MODE_ECB)\n', 5, "PY-CRY-004"),
    ("k.py", 'K, V2 = b"@V@", b"x"\nAES.new(K, AES.MODE_ECB)\n', 2, "PY-CRY-004"),
    ("k.py", 'V2, K = b"x", b"@V@"\nAES.new(K, AES.MODE_ECB)\n', 2, "PY-CRY-004"),
    ("k.py", 'K = b""\nK += b"@V@"\nAES.new(K, AES.MODE_ECB)\n', 3, "PY-CRY-004"),
    ("K.cs", 'public string Key { get; } = "@V@";\nvar k = Encoding.UTF8.GetBytes(Key);\n', 2, "DNL-CRY-004"),
    ("K.java", 'String a = "x", raw = "@V@";\nbyte[] k = raw.getBytes();\nnew SecretKeySpec(k, "AES");\n', 3, "JC-006"),
    ("k.go", 'raw := "@V@"\nkey := []byte(raw)\nblock, _ := aes.NewCipher(key)\n', 3, "GO-CRY-004"),
    ("k.js", 'const raw = "@V@";\nconst key = Buffer.from(raw);\ncrypto.createCipheriv("aes-256-cbc", key, iv);\n', 3,
     "JC-006"),
]


@pytest.mark.parametrize("name,source,line,check_id", CHAINS, ids=[c[1][:50] for c in CHAINS])
def test_a_secret_reached_through_further_names(tmp_path, name, source, line, check_id):
    for n, value in enumerate(VALUES):
        root = project(tmp_path / str(n), {name: source.replace("@V@", value)})
        assert_hidden(report(root, [finding(name, line, check_id, "Static key")]), value)


def test_parameters_and_common_words_are_not_followed(tmp_path):
    source = ('request = "plainone"\nraw = "plaintwo"\n\ndef a(raw):\n    key = raw.encode() + request.key\n'
              '    return AES.new(key, AES.MODE_ECB)\n')
    page = _visible(report(project(tmp_path, {"k.py": source, "u.py": "x = 1\n"}),
                           [finding("k.py", 6, "PY-CRY-004", "Static key"), finding("k.py", 1, "XX-001", "Look"),
                            finding("k.py", 2, "XX-001", "Look")]))
    assert "plainone" in page and "plaintwo" in page


def test_names_that_loop_and_many_definitions_end_quickly(tmp_path):
    source = "a = b\nb = a\n" + "".join(f"b = a + c{i}\nc{i} = a + b\n" for i in range(3000)) + "AES.new(a)\n"
    start = time.perf_counter()
    report(project(tmp_path, {"k.py": source}), [finding("k.py", 6003, "PY-CRY-004", "Static key")])
    assert time.perf_counter() - start < 20


COMMENTS = [
    ("a.py", "# old password: @V@ (changed in May)"),
    ("a.py", "# api_key: @V@, region: eu"),
    ("a.py", "# password: @V@; rotate"),
    ("a.py", "# password: @V@ - old"),
    ("a.py", "# TODO remove: token=@V@ before release"),
    ("a.py", "# set password=@V@ for tests"),
    ("a.py", '"""Use password=@V@ for tests"""'),
    ("a.js", "// Use password=@V@ for tests"),
    ("a.js", 'log("try password=@V@ on staging");'),
    ("A.java", "/* secret: @V@ (prod) */"),
    ("a.rb", "# token: @V@, expires soon"),
    ("a.go", "// password=@V@ for the lab"),
    ("a.php", "// password: @V@ (old one)"),
    ("A.cs", "// note: password=@V@ here"),
]


@_each(COMMENTS)
def test_a_secret_in_a_comment_with_words_after_it(name, template):
    _hidden_in_source(name, template)


@pytest.mark.parametrize("line", [
    "# password: the user's password", "# token: string, optional", "# password: required, min 8",
    ":param password: hashed, never stored", "# :param password: hashed, never stored",
    "# secret: see the vault for it", "# token: optional. Defaults to none",
])
def test_prose_with_words_after_stays(line):
    assert hide_in_source(line, "a.py") == line


SETTING_NAMES = [
    ("a.py", "t = jwt.encode(x, app.config['SECRET_KEY'], algorithm='HS256')"),
    ("a.py", "SECRET_KEY = os.environ['SECRET_KEY']"),
    ("a.py", 'secret = os.getenv("SECRET_KEY")'),
    ("a.py", "password = config('database.password')"),
    ("a.php", "$db = new PDO($d, getenv('DB_USER'), getenv('DB_PASSWORD'));"),
    ("a.php", "$c = mysqli_connect('h', getenv('DB_USER'), getenv('DB_PASSWORD'));"),
    ("a.php", "$password = env('DB_PASSWORD');"),
    ("A.java", 'DriverManager.getConnection(url, user, System.getenv("DB_PASSWORD"));'),
    ("A.java", 'String password = props.getProperty("db.password");'),
    ("a.rb", "JWT.encode(x, ENV['JWT_SECRET'])"),
    ("a.go", 'r.SetBasicAuth("u", os.Getenv("API_TOKEN"))'),
    ("a.js", "jwt.sign(p, process.env['JWT_SECRET']);"),
    ("A.cs", 'var c = new NetworkCredential(user, Environment.GetEnvironmentVariable("SMTP_PASSWORD"));'),
    ("a.py", 'DATABASES = {"PASSWORD": os.environ["DB_PASSWORD"], "USER": env("DB_USER")}'),
    ("a.py", '{"token": config["API_TOKEN"]}'),
]


@_each(SETTING_NAMES)
def test_the_name_of_a_setting_is_not_a_secret(tmp_path, name, template):
    assert hide_in_source(template, name) == template
    words = re.findall(r"[A-Z]{2,}_[A-Z_]+|database\.password|db\.password", template)
    other = f"{words[0]} is read here\n" if words else "nothing\n"
    root = project(tmp_path, {name: template + "\n" + other})
    page = _visible(report(root, [finding(name, 1, "XX-001", "Something to check")]))
    assert template in page and other.strip() in page
    page = _visible(report(root, [finding(name, 1, "SECRET-005", "Hardcoded SECRET_KEY")]))
    # the rule hides the other literals of its line: the names stay
    assert "Hardcoded SECRET_KEY" in page and other.strip() in page and all(w in page for w in words)


def test_a_default_after_the_name_of_a_setting_is_a_secret():
    for name, line in [("a.py", "x = jwt.encode(p, config('SECRET_KEY', 'zzqqjj'))"),
                       ("a.php", "$x = env('DB_PASSWORD', 'zzqqjj');")]:
        out = hide_in_source(line, name)
        assert "zzqqjj" not in out and ("SECRET_KEY" in out or "DB_PASSWORD" in out)


@pytest.mark.parametrize("line", [
    'raise ValidationError({"token": ValidationError("Missing the value.", code=1)})',
    '{"password": forms.ValidationError("Invalid password")}',
    '    id, token, error_field_name="id", qs=None\n) -> None:',
    'def f(user, password, label="Sign in"):',
])
def test_messages_and_argument_lists_stay(line):
    assert hide_in_source(line, "a.py") == line


# a default in a list of names is not "a, b = x, y"; a C# dictionary entry names its value
DEFAULTS_AND_ENTRIES = [
    ("a.js", 'const { user, password = "@V@", host = "localhost" } = process.env;'),
    ("a.js", "const { user, password = '@V@', port = 5432 } = opts;"),
    ("a.js", 'let u2, dbPassword = "@V@", port = "5432";'),
    ("a.js", 'let user, password = "@V@", port;'),
    ("a.js", 'const f = ({ name, secret = "@V@", region = "eu" }) => name;'),
    ("a.js", 'function open({ user, password = "@V@", host = "localhost" }) {}'),
    ("a.js", 'const { token, user, password = "@V@", port = 1, region } = opts;'),
    ("a.ts", 'function open(\n  user, password = "@V@", port = 1\n) {}'),
    ("a.py", 'connect(\n    host, db_pass="@V@", port="5432"\n)'),
    ("a.py", 'def f(\n    host, password="@V@", port=5432):\n    pass'),
    ("a.php", "function f(\n  $user, $password = '@V@', $port = 1\n) {}"),
    ("a.rb", "def f(\n  user, password = '@V@', port = 1\n)\nend"),
    ("a.go", 'var (\n\tuser, password = "bobby", "@V@"\n)'),
    ("a.cs", 'var d = new Dictionary<string, string> { { "User", "bobby" }, { "Password", "@V@" } };'),
    ("a.cs", 'var d = new Dictionary<string, string>\n{\n    { "Password", Environment.GetEnvironmentVariable("P") ?? "@V@" },\n};'),
    ("a.cs", 'var d = new Dictionary<string, string>\n{\n    { "User", "bobby" },\n    { "Db:Password", "@V@" }\n};'),
    ("a.cs", 'var d = new Dictionary<string, string>\n{\n    { "User", "bobby" }, // the user\n    { "Password", "@V@" },\n};\nvar n = "x";'),
    ("a.cs", 'var d = new Dictionary<string, string>\n{\n    // database\n    // main one\n    { "Password", "@V@" },\n};\nvar n = "x";'),
    ("a.cs", 'var d = new Dictionary<string, string>\n{\n    /* db */ { "Password", "@V@" },\n};\nvar n = "x";'),
    ("a.cs", 'var d = new Dictionary<string, string>\n{\n    #if DEBUG\n    { "Password", "@V@" },\n#endif\n};\nvar n = "x";'),
    ("a.cs", 'var d = new Dictionary<string, string>\n{\n    { "User", "bobby" },\n    #region db\n    { "Password", "@V@" },\n    #endregion\n};\nvar n = "x";'),
    ("a.cs", 'var d = new Dictionary<string, string>\n{\n    { "Password", "@V@" /* prod */ },\n};\nvar n = "x";'),
]


@pytest.mark.parametrize("name, template", DEFAULTS_AND_ENTRIES)
def test_a_default_among_names_and_a_dictionary_entry_are_hidden(name, template):
    for value in ("sunflowergarden", "Autumn2042!", S):
        out = hide_in_source(template.replace("@V@", value), name)
        assert value not in out and ("assword" in out or "ass=" in out or "secret" in out), (value, out)


@pytest.mark.parametrize("name, line", [
    ("a.py", 'user, password = "bobby", "sunflowergarden"'), ("a.go", 'user, password := "bobby", "sunflowergarden"'),
    ("a.js", 'const [user, password] = ["bobby", "sunflowergarden"];'),
])
def test_the_user_name_beside_a_password_stays_readable(name, line):
    out = hide_in_source(line, name)
    assert "bobby" in out and "sunflowergarden" not in out


@pytest.mark.parametrize("name, line", [
    ("A.java", 'String[] names = {"password", "tokens", "username"};'), ("A.java", 'String[] names = {"password", "tokens"};'),
    ("a.cs", 'var names = new[] { "Password", "UserName" };'), ("a.js", "const { user, password, port = 5432 } = opts;"),
    ("a.cs", 'var d = new Dictionary<string, int> { { "PasswordLength", 12 }, { "Password", Length } };'),
])
def test_lists_of_names_stay_readable(name, line):
    assert hide_in_source(line, name) == line


def test_a_default_among_names_is_hidden_in_the_page(tmp_path):
    page = show(tmp_path, "a.js", 'const { user, password = "sunflowergarden", port = 5432 } = opts;\n')
    assert "sunflowergarden" not in page and "5432" in page


# ── forms that came with the Java rules: a stored password in Spring settings, a header compared with a key ──
COMPARED_AND_STORED = [
    ("application.properties", "spring.security.user.password={noop}@V@"),
    ("application.properties", "spring.security.user.password = {plain}@V@"),
    ("application.yml", "spring:\n  security:\n    user:\n      password: {noop}@V@"),
    ("application.yml", "spring:\n  security:\n    user:\n      password: \"{noop}@V@\""),
    ("A.java", 'if (!"@V@".equals(q.getHeader("X-Api-Key"))) { return; }'),
    ("A.java", 'if (!q.getHeader("X-Api-Key").equals("@V@")) { return; }'),
    ("A.java", 'if ("@V@".equalsIgnoreCase(request.getParameter("token"))) { return; }'),
    ("A.java", 'if (q.getHeader("X-Gateway-Secret").equalsIgnoreCase("@V@")) { return; }'),
    ("a.js", 'if (req.headers["x-api-key"] !== "@V@") return;'),
    ("a.js", "if ('@V@' === req.get('x-api-key')) next();"),
    ("a.py", 'if request.headers["X-Api-Key"] != "@V@":\n    abort(401)'),
    ("a.py", 'if "@V@" == request.headers.get("X-Api-Key"):\n    pass'),
    ("a.rb", "return head(401) unless request.headers['X-Api-Key'] == '@V@'"),
    # the lookup reached through a call, a cast, "$" or "->"
    ("A.java", 'if (!"@V@".equals(request.getHeaders().getFirst("X-Api-Key"))) { return; }'),
    ("A.java", 'if (!"@V@".equals(((HttpServletRequest) req).getHeader("X-Api-Key"))) { return; }'),
    ("a.php", "<?php if ('@V@' !== $_SERVER['HTTP_X_API_KEY']) { die(); }"),
    ("a.php", "<?php if ('@V@' !== $request->header('X-Api-Key')) { die(); }"),
    # something between the lookup and the comparison
    ("A.java", 'if (!q.getHeader("X-Api-Key").trim().equals("@V@")) { return; }'),
    ("A.java", 'if (!q.getHeader("X-Api-Key")\n        .equals("@V@")) { return; }'),
    ("a.cs", 'if (Request.Headers["X-Api-Key"].ToString() != "@V@") return;'),
    ("a.cs", 'if (!Request.Headers["X-Api-Key"].Equals("@V@")) return;'),
    ("a.py", "if request.headers.get('X-Api-Key', '') != '@V@':\n    abort(401)"),
    ("a.php", "<?php if (($_SERVER['HTTP_X_API_KEY'] ?? '') !== '@V@') { die(); }"),
]


@pytest.mark.parametrize("name, template", COMPARED_AND_STORED)
def test_a_stored_password_and_a_compared_key_are_hidden(name, template):
    for value in ("sunflowergarden", "Autumn2042!", S):
        out = hide_in_source(template.replace("@V@", value), name)
        assert value not in out, (value, out)
        assert re.search(r"(?i)password|key|token|secret", out), out


@pytest.mark.parametrize("name, line", [
    ("A.java", 'if ("admin".equals(q.getHeader("X-Role"))) { return; }'),
    ("A.java", 'if (q.getParameter("mode").equals("full")) { return; }'),
    ("a.js", 'if (req.headers["content-type"] === "application/json") next();'),
    ("A.java", 'if ("admin".equals(request.getHeaders().getFirst("X-Role"))) { return; }'),
    ("a.cs", 'if (Request.Headers["X-Mode"].ToString() != "full") return;'),
    ("a.py", "if request.headers.get('X-Mode', '') != 'full':\n    pass"),
    ("application.properties", "app.template={name}suffix"),
    ("application.properties", "spring.security.user.password=${DB_PASSWORD}"),
    ("application.yml", "password: {}"),
])
def test_other_comparisons_and_settings_stay_readable(name, line):
    assert hide_in_source(line, name) == line


@pytest.mark.parametrize("code", [
    'class A {\n  void c(H http) { http.rememberMe(r -> r.key("sunflowergarden")); }\n}\n',
    'class A {\n  static final String RM = "sunflowergarden";\n  int a;\n  void c(H http) { http.rememberMe(r -> r.key(RM)); }\n}\n',
])
def test_a_reported_remember_me_key_is_hidden_with_its_constant(tmp_path, code):
    line = next(i for i, t in enumerate(code.split("\n"), 1) if "rememberMe" in t)
    root = project(tmp_path, {"A.java": code})
    page = report(root, [finding("A.java", line, check_id="JAVA-SESS-002", title="Remember-me key is written in the code",
                                 desc="The remember-me key is a constant in the source.")], language="java")
    assert "sunflowergarden" not in page and "rememberMe" in page


@pytest.mark.parametrize("key, constant", [('"sunflowergarden"', ""), ("RM", '  static final String RM = "sunflowergarden";\n')])
def test_a_remember_me_key_on_its_own_line_is_hidden_and_the_chain_stays_readable(tmp_path, key, constant):
    code = ("class A {\n" + constant + '  int a;\n  void c(H http) {\n    http.antMatchers("/admin/**").hasRole("ADMIN").and().rememberMe()\n'
            "        .tokenValiditySeconds(99)\n        .key(" + key + ");\n  }\n}\n")
    line = next(i for i, t in enumerate(code.split("\n"), 1) if "rememberMe" in t)
    root = project(tmp_path, {"A.java": code})
    page = report(root, [finding("A.java", line, check_id="JAVA-SESS-002", title="Remember-me key is written in the code",
                                 desc="The remember-me key is a constant in the source.")], language="java")
    assert "sunflowergarden" not in page and "/admin/**" in page and "ADMIN" in page


@pytest.mark.parametrize("unit", ['"x".equals(a().b("token")) ', 'a["token"].trim() ', "a('token', '') ", "rememberMe ",
                                  'getHeader("X-Api-Key") == "x" ', '"x" == a("token") ', "password={a}", "a.a.a.", '("token")'])
def test_long_lines_of_comparisons_are_linear(unit):
    line = (unit * (200_000 // len(unit) + 1))[:200_000]
    start = time.perf_counter()
    hide_in_source(line, "a.java")
    hide_in_source(line, "a.properties")
    assert time.perf_counter() - start < 20
