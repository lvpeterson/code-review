"""JAVA-SEC-001, JAVA-CRY-003 and JAVA-CRY-004 (checks/javaengine/rules_secrets.py)."""
import pytest

from checks.javaengine import rules_secrets
from javaengine_util import fresh_model, write_tree

REAL = "Zq8#vT2!mKd9xLp4"          # looks like a credential, matches no token format
LONG = "k3Jd9sLq0Pz7Xc2Vb8Nm4Rt6Yh1Ug5Ws-Ae3Fo7Ij9Tk2"   # 48 bytes

PROPS = "src/main/resources/application.properties"


def scan(root, files):
    write_tree(root, files)
    return rules_secrets.check(fresh_model(root), [])


def java(body="", fields="", imports="", head=""):
    return {"src/main/java/app/A.java":
            f"package app;\n{imports}\n{head}\nclass A {{\n{fields}\nvoid run(String p) {{\n{body}\n}}\n}}\n"}


def got(findings, check_id=None):
    return [(f.check_id, f.confidence) for f in findings if check_id in (None, f.check_id)]


# -- JAVA-SEC-001, config ---------------------------------------------------

def test_config_password_is_certain_and_masked(tmp_path):
    (f,) = scan(tmp_path, {PROPS: f"spring.datasource.password={REAL}\n"})
    assert (f.check_id, f.confidence, f.severity, f.line) == ("JAVA-SEC-001", None, "high", 1)
    assert REAL not in f.title + f.description and "Zq" in f.description and REAL[:3] not in f.description


def test_config_yaml_client_secret(tmp_path):
    (f,) = scan(tmp_path, {"src/main/resources/application.yml":
                           f"oauth:\n  client:\n    client-secret: {REAL}\n"})
    assert (f.confidence, f.line) == (None, 3)


@pytest.mark.parametrize("line", [
    "spring.datasource.password=${DB_PASSWORD}",
    "spring.datasource.password=",
    "app.secret={cipher}AQB9b0Lk",
    "app.secret=ENC(9b0LkZq8vT2)",
    "app.secret=vault://secret/data/app",
    "app.password-parameter=password",
    "app.token-expiration=3600000",
    "app.secret-name=prod/db/main",
    "app.token.header=Authorization",
    "app.password.encoder=org.example.security.Encoder9",
    "app.token-url=/oauth/token",
    "error.password=Password must not be empty",
    "app.api-key=#{T(x.Y).key()}",
    "app.secret=@secret.value@",
])
def test_config_values_that_are_no_secret(tmp_path, line):
    assert scan(tmp_path, {PROPS: line + "\n"}) == []


@pytest.mark.parametrize("line", [
    "spring.datasource.password=changeme", "spring.datasource.password=root", "app.secret=your-secret-here",
    "app.password=<password>", "app.api-key=test-api-key", "app.client-secret=abcdefghijklmnopqrstuvwxyz",
    "app.login-password=123456", "spring.datasource.password=${DB_PASSWORD:s3cr3tPass}",
])
def test_config_samples_and_defaults_are_review(tmp_path, line):
    assert got(scan(tmp_path, {PROPS: line + "\n"})) == [("JAVA-SEC-001", "REVIEW")]


def test_config_dev_profile_is_review_one_lower(tmp_path):
    (f,) = scan(tmp_path, {"src/main/resources/application-dev.properties": f"app.password={REAL}\n"})
    assert (f.confidence, f.severity) == ("REVIEW", "medium")


def test_config_profile_made_active_by_the_base_file_counts_as_default(tmp_path):
    (f,) = scan(tmp_path, {
        PROPS: "spring.profiles.active=maindb\n",
        "src/main/resources/application-maindb.properties": f"app.password={REAL}\n"})
    assert f.confidence is None


def test_config_value_that_production_replaces_is_review(tmp_path):
    (f,) = scan(tmp_path, {PROPS: f"app.password={REAL}\n",
                           "src/main/resources/application-prod.properties": "app.password=${PW}\n"})
    assert f.confidence == "REVIEW"


def test_config_url_with_credentials(tmp_path):
    (f,) = scan(tmp_path, {PROPS: f"spring.data.mongodb.uri=mongodb://svc:Zq8vT2mKd9@db.internal.acme.io/x\n"})
    assert f.check_id == "JAVA-SEC-001" and f.confidence is None and "Zq8vT2mKd9" not in f.description


def test_config_known_token_under_any_name(tmp_path):
    (f,) = scan(tmp_path, {PROPS: "app.thing=ghp_" + "a1B2" * 9 + "\n"})
    assert f.confidence is None


# -- JAVA-SEC-001, code -----------------------------------------------------

@pytest.mark.parametrize("body,fields,imports", [
    ("", f'static final String API_KEY = "{REAL}";', ""),
    (f'String dbPassword = "{REAL}";', "", ""),
    (f'ds.setPassword("{REAL}");', "", ""),
    (f'DriverManager.getConnection(p, "sa", "{REAL}");', "", "import java.sql.DriverManager;"),
    (f'DriverManager.getConnection(p, "sa", X);', f'static final String X = "{REAL}";',
     "import java.sql.DriverManager;"),
    (f'new UsernamePasswordCredentials("u", "{REAL}");', "",
     "import org.apache.http.auth.UsernamePasswordCredentials;"),
    (f'User.withUsername("u").password("{{noop}}{REAL}").build();', "",
     "import org.springframework.security.core.userdetails.User;"),
    (f'headers.setBasicAuth("u", "{REAL}");', "", ""),
    (f'this.secret = "{REAL}";', "String secret;", ""),
])
def test_code_literal_credentials(tmp_path, body, fields, imports):
    findings = scan(tmp_path, java(body, fields, imports))
    assert got(findings) == [("JAVA-SEC-001", None)]
    assert REAL not in findings[0].description


@pytest.mark.parametrize("body,fields", [
    ("", 'static final String PASSWORD = "password";'),
    ("", 'static final String CSRF_TOKEN = "csrf_token";'),
    ("", 'static final String X_CSRF_TOKEN = "X-CSRF-Token";'),
    ("", 'static final String PASSWORD_PATTERN = "^(?=.*[0-9]).{8,}$";'),
    ("", 'static final String PASSWORD_ERROR = "Password must not be empty";'),
    ("", 'static final String PASSWORD_MESSAGE = "bad";'),
    ("", 'static final String REFRESH_TOKEN = "refreshToken";'),
    ('String tokenType = "Bearer";', ""),
    ('String password = System.getenv("PASSWORD");', ""),
    ('ds.setPassword(p);', ""),
    ('String password = "";', ""),
])
def test_code_look_alikes(tmp_path, body, fields):
    assert scan(tmp_path, java(body, fields)) == []


@pytest.mark.parametrize("body", [
    'String password = "changeme";',
    'if ("Adm1n#Back".equals(password)) {}',
    'params.put("password", "Zq8vT2mKd9");',
])
def test_code_uncertain(tmp_path, body):
    assert got(scan(tmp_path, java(body))) == [("JAVA-SEC-001", "REVIEW")]


@pytest.mark.parametrize("body,fields", [
    ("", '@Value("${app.password:s3cr3tPass}") String password;'),
    ('String s = System.getenv().getOrDefault("DB_PASSWORD", "s3cr3tPass");', ""),
    ('String s = System.getProperty("app.secret", "s3cr3tPass");', ""),
    ('String s = Optional.ofNullable(System.getenv("API_TOKEN")).orElse("s3cr3tPass1");', ""),
])
def test_literal_defaults_are_review(tmp_path, body, fields):
    assert got(scan(tmp_path, java(body, fields))) == [("JAVA-SEC-001", "REVIEW")]


def test_value_without_default_is_nothing(tmp_path):
    assert scan(tmp_path, java("", '@Value("${app.password}") String password;')) == []


def test_annotation_attribute(tmp_path):
    findings = scan(tmp_path, java(head=f'@DataSourceDefinition(name = "x", password = "{REAL}")'))
    assert got(findings) == [("JAVA-SEC-001", None)]


def test_a_constant_that_names_itself_is_reported_where_it_is_used(tmp_path):
    findings = scan(tmp_path, java("ds.setPassword(PASSWORD);", 'static final String PASSWORD = "password";'))
    assert got(findings) == [("JAVA-SEC-001", "REVIEW")]


def test_masked_value_is_no_secret(tmp_path):
    assert scan(tmp_path, java('user.setPassword("******");')) == []


def test_shiro_cipher_key(tmp_path):
    assert got(scan(tmp_path, {PROPS: f"shiro.cookie.cipherKey={REAL}\n"})) == [("JAVA-SEC-001", None)]


def test_crypto_family_places_are_left_to_it(tmp_path):
    imports = "import javax.crypto.spec.SecretKeySpec;"
    assert scan(tmp_path, java('new SecretKeySpec("abc".getBytes(), "HmacSHA256");', "", imports)) == []
    assert scan(tmp_path, java(f'String secretKey = "{REAL}"; new SecretKeySpec(secretKey.getBytes(), "AES");',
                               "", imports)) == []


# -- JAVA-CRY-004 -----------------------------------------------------------

JWT = "import com.auth0.jwt.algorithms.Algorithm;\nimport io.jsonwebtoken.Jwts;\n" \
      "import io.jsonwebtoken.SignatureAlgorithm;\nimport io.jsonwebtoken.security.Keys;"


@pytest.mark.parametrize("body,fields", [
    ('Algorithm.HMAC256("shortkey");', ""),
    (f'Algorithm.HMAC256("{LONG}");', ""),
    ('Keys.hmacShaKeyFor("shortkey".getBytes());', ""),
    ('Algorithm.HMAC256(SECRET);', 'static final String SECRET = "shortkey";'),
    ('Algorithm.HMAC256(secret);', 'private String secret = "shortkey";'),
    ('String key = "shortkey"; Jwts.builder().signWith(SignatureAlgorithm.HS256, key);', ""),
])
def test_literal_signing_key_is_one_certain_finding(tmp_path, body, fields):
    assert got(scan(tmp_path, java(body, fields, JWT))) == [("JAVA-CRY-004", None)]


def test_jjwt_string_key_is_base64_decoded(tmp_path):
    (f,) = scan(tmp_path, java(f'Jwts.parser().setSigningKey("{"abcd" * 8}");', "", JWT))
    assert "24 bytes" in f.description


def test_signing_key_of_an_unknown_library_is_review(tmp_path):
    assert got(scan(tmp_path, java('x.signWith("shortkey");'))) == [("JAVA-CRY-004", "REVIEW")]


def test_signing_key_from_the_environment_is_nothing(tmp_path):
    assert scan(tmp_path, java('Algorithm.HMAC256(System.getenv("K"));', "", JWT)) == []


FIELD = '@Value("${app.jwt.secret}") String secret;'


def test_short_config_key_used_to_sign(tmp_path):
    findings = scan(tmp_path, {PROPS: "app.jwt.secret=Zq8vT2mKd9\n",
                               **java("Algorithm.HMAC256(secret);", FIELD, JWT)})
    (f,) = findings
    assert (f.check_id, f.confidence, f.file, f.line) == ("JAVA-CRY-004", None, PROPS, 1)


def test_long_config_key_is_only_a_hardcoded_secret(tmp_path):
    findings = scan(tmp_path, {PROPS: f"app.jwt.secret={LONG}\n",
                               **java("Algorithm.HMAC256(secret);", FIELD, JWT)})
    assert got(findings) == [("JAVA-SEC-001", None)]


def test_config_key_from_the_environment_is_nothing(tmp_path):
    assert scan(tmp_path, {PROPS: "app.jwt.secret=${JWT}\n",
                           **java("Algorithm.HMAC256(secret);", FIELD, JWT)}) == []


def test_short_jwt_key_with_no_sink_found_keeps_the_certain_secret(tmp_path):
    (f,) = scan(tmp_path, {PROPS: "app.jwt.secret=Zq8vT2mKd9\n"})
    assert (f.check_id, f.confidence) == ("JAVA-SEC-001", None) and "32" in f.description
    assert got(scan(tmp_path, {PROPS: "app.jwt.secret=mySecretKey\n"})) == [("JAVA-CRY-004", "REVIEW")]


# -- JAVA-CRY-003 -----------------------------------------------------------

HTTP = "http://api.acme-corp.io/v1"


@pytest.mark.parametrize("body", [
    f'client.get().uri("{HTTP}").header("Authorization", p).retrieve();',
    f'HttpHeaders h = new HttpHeaders(); h.setBearerAuth(p); rest.exchange("{HTTP}", GET, new HttpEntity<>(h), String.class);',
    f'HttpPost post = new HttpPost("{HTTP}"); post.setHeader("Authorization", p);',
    f'String url = "{HTTP}"; Request r = new Request.Builder().url(url).addHeader("Authorization", p).build();',
    'rest.getForObject("http://svc:Zq8vT2@api.acme-corp.io/x", String.class);',
    f'form.add("password", p); rest.postForObject("{HTTP}", form, String.class);',
])
def test_credentials_over_http(tmp_path, body):
    findings = scan(tmp_path, java(body))
    assert got(findings, "JAVA-CRY-003") == [("JAVA-CRY-003", "REVIEW")]
    assert "Zq8vT2" not in findings[0].description


@pytest.mark.parametrize("body", [
    f'rest.getForObject("{HTTP}", String.class);',
    'client.get().uri("https://api.acme-corp.io").header("Authorization", p);',
    'client.get().uri("http://localhost:8080/x").header("Authorization", p);',
    'client.get().uri("http://127.0.0.1/x").header("Authorization", p);',
    f'client.get().uri("{HTTP}").header("Accept", p);',
    'client.get().uri(p).header("Authorization", p);',
])
def test_no_credentials_over_http(tmp_path, body):
    assert scan(tmp_path, java(body)) == []


@pytest.mark.parametrize("imported,body", [
    ("kong.unirest.Unirest",
     f'Unirest.get("http://geo.acme-corp.io/ip").asString();\nUnirest.get("https://api.acme-corp.io").header("Authorization", p).asString();'),
    ("", f'client.get().uri("https://api.acme-corp.io").header("Authorization", p).bodyValue(new Order.Builder().url("{HTTP}").build());'),
    ("", f'client.get().uri("{HTTP}").header("Authorization", p).retrieve();'),
])
def test_plain_http_is_never_certain(tmp_path, imported, body):
    (f,) = scan(tmp_path, java(body, imports=f"import {imported};" if imported else ""))
    assert (f.check_id, f.confidence, f.severity) == ("JAVA-CRY-003", "REVIEW", "high")


INSIDE = 'client.get().uri("http://auth-service/x").header("Authorization", p).retrieve()'
PUBLIC = f'client.get().uri("{HTTP}").header("Authorization", p).retrieve()'


@pytest.mark.parametrize("body", [
    f"var r = dev ? {INSIDE} : {PUBLIC};",
    f"var r = dev ? {PUBLIC} : {INSIDE};",
    f"{INSIDE}; {PUBLIC};",
    f"{PUBLIC}; {INSIDE};",
    'var r = dev ? rest.getForObject("http://svc:Zq8vT2mKd9@auth-service/x", String.class) : '
    'rest.getForObject("http://svc:Zq8vT2mKd9@api.acme-corp.io/v1", String.class);',
])
def test_the_public_host_of_a_line_is_the_one_reported(tmp_path, body):
    (f,) = [f for f in scan(tmp_path, java(body)) if f.check_id == "JAVA-CRY-003"]
    assert (f.confidence, f.severity) == ("REVIEW", "high") and "http://api.acme-corp.io" in f.description


def test_the_proven_address_of_a_line_is_the_one_reported(tmp_path):
    body = f'audit.note("http://docs.acme-corp.io/help"); {PUBLIC};'
    findings = [f for f in scan(tmp_path, java(body)) if f.check_id == "JAVA-CRY-003"]
    assert len(findings) == 1 and "http://api.acme-corp.io" in findings[0].description


def test_container_name_is_review_low(tmp_path):
    (f,) = scan(tmp_path, java('client.get().uri("http://auth-service/x").header("Authorization", p);'))
    assert (f.check_id, f.confidence, f.severity) == ("JAVA-CRY-003", "REVIEW", "low")


def test_unlinked_url_and_credentials_in_one_method_are_review(tmp_path):
    body = f'a.getForObject("{HTTP}", String.class); b.setBearerAuth(p);'
    assert got(scan(tmp_path, java(body))) == [("JAVA-CRY-003", "REVIEW")]


# -- wiring -----------------------------------------------------------------

def test_ids_are_mapped_and_registered():
    from core.owasp_web import owasp_for
    from languages.java import engine_analyzers

    assert "A07" in owasp_for("JAVA-SEC-001", True)["2025"]
    assert "A04" in owasp_for("JAVA-CRY-003")["2025"] and "A04" in owasp_for("JAVA-CRY-004")["2025"]
    assert any(name == "rules_secrets" for name, _, _ in engine_analyzers.RULE_MODULES)


def test_the_crypto_family_repeat_is_dropped_only_where_a_finding_covers_it():
    from core.models import Finding, ScanResult
    from enumerator import _drop_repeated_java_secrets

    def f(check_id, line):
        return Finding(check_id=check_id, severity="high", title="t", description="d", file="A.java", line=line)

    mine = f("JAVA-SEC-001", 3)
    mine.covers = frozenset({"SECRET-005"})
    java_r = ScanResult(language="java", framework="java", routes=[], findings=[mine, f("JAVA-SEC-001", 4)])
    crypto_r = ScanResult(language="crypto", framework="java", routes=[],
                          findings=[f("SECRET-005", 3), f("SECRET-006", 3), f("SECRET-005", 4), f("JC-006", 3)])
    _drop_repeated_java_secrets([java_r, crypto_r])
    assert [(x.check_id, x.line) for x in crypto_r.findings] == [("SECRET-006", 3), ("SECRET-005", 4), ("JC-006", 3)]


# -- review round 1 ---------------------------------------------------------

AKIA = "AKIA" + "Q7RT2MZX9PLK4WVN"
GHP = "ghp_" + "a1B2" * 9
BCRYPT = "$2a$10$" + "dXJ3SW6G7P50lGmMkkmwe.20cQQubK3.HZWzG3YB1tlRy.fqvM/BG"


@pytest.mark.parametrize("name,value", [
    ("WRONG_PASSWORD", "AUTH-001"), ("INVALID_PASSWORD", "error.login.incorrect"), ("EXPIRED_TOKEN", "ERR-4012"),
    ("REGEX_PASSWORD", "^[a-zA-Z0-9]{6,20}$"), ("CHANGE_PASSWORD", "account/change"), ("RESET_PASSWORD", "reset.html"),
    ("PERM_RESET_PASSWORD", "system:user:resetPwd"), ("COLUMN_PASSWORD", "usr_pwd"),
    ("BAD_CREDENTIALS", "auth.bad.login"), ("INVALID_CREDENTIALS", "INVALID_LOGIN"), ("INVALID_TOKEN", "AUTH_1002"),
    ("UPDATE_PASSWORD", "User.updatePwd"), ("REDIS_TOKEN", "login:tok2:%s"), ("GET_TOKEN", "api/v1/login"),
])
def test_constants_that_describe_a_secret_are_never_certain(tmp_path, name, value):
    assert got(scan(tmp_path, java(fields=f'static final String {name} = "{value}";'))) == [("JAVA-SEC-001", "REVIEW")]


@pytest.mark.parametrize("name", ["RESET_PASSWORD", "WRONG_PASSWORD", "DEFAULT_RESET_PASSWORD"])
def test_a_real_value_under_a_describing_name_is_review(tmp_path, name):
    assert got(scan(tmp_path, java(fields=f'static final String {name} = "{REAL}";'))) == [("JAVA-SEC-001", "REVIEW")]


@pytest.mark.parametrize("body,fields", [
    ("", f'static final String ACCESS_KEY = "{AKIA}";'),
    ("", f'static final String GH = "{GHP}";'),
    (f'GitHub.connectUsingOAuth("{GHP}");', ""),
    (f'new BasicAWSCredentials("{AKIA}", "{LONG[:40]}");', ""),
    ('DriverManager.getConnection("jdbc:mysql://db.acme.io/x?user=a&password=Zq8vT2mKd9");', ""),
    ("", 'static final String URL = "jdbc:mysql://db.acme.io/x?user=a&password=Zq8vT2mKd9";'),
    ('MongoClients.create("mongodb://svc:Zq8vT2mKd9@db.acme.io/x");', ""),
])
def test_provider_keys_and_connection_strings_by_value(tmp_path, body, fields):
    findings = scan(tmp_path, java(body, fields))
    assert got(findings) == [("JAVA-SEC-001", None)]
    for secret in (AKIA, GHP, "Zq8vT2mKd9", LONG[:40]):
        assert secret not in findings[0].description


@pytest.mark.parametrize("body", [
    'String u = "jdbc:mysql://db.acme.io/x?user=a&password=" + p;',
    'String u = String.format("mongodb://%s:%s@db/x", p, p);',
    'String u = "redis://user:{password}@db.acme.io";',
])
def test_connection_strings_without_a_password(tmp_path, body):
    assert scan(tmp_path, java(body)) == []


def test_bytes_of_an_unqualified_call_do_not_crash(tmp_path):
    findings = scan(tmp_path, java("byte[] b = getBytes(); x.setSecret(b); Algorithm.HMAC256(b);", imports=JWT))
    assert findings == []


@pytest.mark.parametrize("files", [
    {PROPS: f"spring.security.user.password={{bcrypt}}{BCRYPT}\n"},
    java(f'User.withUsername("u").password("{{bcrypt}}{BCRYPT}").build();',
         imports="import org.springframework.security.core.userdetails.User;"),
])
def test_a_password_hash_is_review(tmp_path, files):
    (f,) = scan(tmp_path, files)
    assert f.confidence == "REVIEW" and "hash" in f.description and "can use it" not in f.description


@pytest.mark.parametrize("line", [
    "app.password=$ecretPass12",
    "app.client-secret=k3Jd9sLq0Pz7Xc2Vb8Nm4Rt6Yh1Ug5W_",
    "app.client-secret=k3Jd9sLq0Pz7Xc2Vb8Nm4Rt6Yh1Ug5W.",
    "app.jwt.token-secret-key=/k3Jd9sLq0Pz7Xc2Vb8Nm4Rt6Yh1Ug5Ws",
    "app.password=correct horse battery staple",
    "app.password=${A:${B:Zq8vT2mKd9}}",
    "mongo.uri=mongodb://${U:app}:${P:Zq8vT2mKd9}@db.acme.io/x",
    "db.pass=Zq8vT2mKd9",
])
def test_config_values_once_dropped(tmp_path, line):
    findings = scan(tmp_path, {PROPS: line + "\n"})
    assert [f.check_id for f in findings] == ["JAVA-SEC-001"]


@pytest.mark.parametrize("line", ["app.password=$DB_PASSWORD", "app.password=${A:${B}}",
                                  "mongo.uri=mongodb://${U}:${P}@db.acme.io/x", "jwt.private-key=certs/key.pem"])
def test_config_references_stay_quiet(tmp_path, line):
    assert scan(tmp_path, {PROPS: line + "\n"}) == []


def test_only_a_keystore_call_leaves_a_password_to_the_crypto_family(tmp_path):
    body = f'String password = "{REAL}"; vault.load("x", password.toCharArray());'
    assert got(scan(tmp_path, java(body))) == [("JAVA-SEC-001", None)]
    body = f'String password = "{REAL}"; KeyStore ks = KeyStore.getInstance("PKCS12"); ks.load(in, password.toCharArray());'
    assert scan(tmp_path / "b", java(body, imports="import java.security.KeyStore;")) == []


def test_plain_http_and_a_secret_on_one_line_are_both_reported(tmp_path):
    body = f'client.get().uri("{HTTP}").header("Authorization", "Bearer {LONG}").retrieve();'
    assert sorted(got(scan(tmp_path, java(body)))) == [("JAVA-CRY-003", "REVIEW"), ("JAVA-SEC-001", None)]


@pytest.mark.parametrize("fields,head", [
    (f'private String secret = "{LONG}"; public void setSecret(String s) {{ this.secret = s; }}',
     '@ConfigurationProperties("jwt")'),
    (f'private String secret = "{LONG}"; A(String s) {{ this.secret = s; }}', ""),
])
def test_a_replaced_initial_value_is_review(tmp_path, fields, head):
    findings = scan(tmp_path, java("Algorithm.HMAC256(secret);", fields, JWT, head))
    assert findings and {f.confidence for f in findings} == {"REVIEW"}


def test_an_at_sign_in_a_url_password_is_not_printed(tmp_path):
    findings = scan(tmp_path, java('rest.getForObject("http://svc:Zq8v@T2mKd9@api.acme-corp.io/x", String.class);'))
    assert ("JAVA-CRY-003", "REVIEW") in got(findings)
    text = " ".join(f.description for f in findings)
    assert "T2mKd9" not in text and "http://api.acme-corp.io" in text


@pytest.mark.parametrize("body,fields,imports,confidence", [
    (f'String password = System.getenv("P") != null ? System.getenv("P") : "{REAL}";', "", "", "REVIEW"),
    (f'props.setProperty("password", "{REAL}");', "", "", "REVIEW"),
    (f'Map.of("password", "{REAL}");', "", "import java.util.Map;", "REVIEW"),
    ("", f'String getPassword() {{ return "{REAL}"; }}', "", "REVIEW"),
    (f'new PasswordAuthentication("a", "{REAL}");', "", "import javax.mail.PasswordAuthentication;", None),
])
def test_other_places_a_password_is_written(tmp_path, body, fields, imports, confidence):
    assert got(scan(tmp_path, java(body, fields, imports))) == [("JAVA-SEC-001", confidence)]


@pytest.mark.parametrize("body", [
    'post.setHeader("SOAPAction", "http://tempuri.org/GetData"); post.setHeader("Authorization", p);',
    'form.add("redirect_uri", "http://app.acme.io/cb"); form.add("client_secret", p);',
    'client.post().uri("https://a.acme.io").header("Origin", "http://app.acme.io").header("Authorization", p);',
    'QName q = new QName("http://tempuri.org/", "x"); post.setHeader("Authorization", p);',
])
def test_http_text_that_is_not_the_request_url(tmp_path, body):
    assert got(scan(tmp_path, java(body)), "JAVA-CRY-003") == []


@pytest.mark.parametrize("body", [
    'RestTemplate rest = new RestTemplate(); String n = rest.getForObject("http://public.acme.io/f", String.class); '
    'HttpHeaders h = new HttpHeaders(); h.setBearerAuth(p); '
    'rest.exchange("https://api.acme.io/v1", GET, new HttpEntity<>(h), String.class);',
    'client.get().uri("http://public.acme.io/f").retrieve(); '
    'client.get().uri("https://api.acme.io/v1").header("Authorization", p).retrieve();',
])
def test_two_requests_of_one_client_are_at_most_review(tmp_path, body):
    assert got(scan(tmp_path, java(body)), "JAVA-CRY-003") in ([], [("JAVA-CRY-003", "REVIEW")])


def test_many_urls_stay_quick(tmp_path):
    import time

    body = "\n".join(f'c{i}.get().uri("{HTTP}/{i}").retrieve(); d{i}.header("Authorization", p);' for i in range(1200))
    write_tree(tmp_path, java(body))
    model = fresh_model(tmp_path)
    start = time.time()
    rules_secrets.check(model, [])
    assert time.time() - start < 2.0


def _secret_lines(root, source):
    """(line, SECRET-* id) pairs that a whole scan would drop, for one Java file."""
    findings = scan(root, {"src/main/java/app/A.java": source})
    return {(f.line, i) for f in findings for i in getattr(f, "covers", ())}


def test_only_a_repeat_of_the_same_secret_that_is_as_strong_is_covered(tmp_path):
    covered = _secret_lines(tmp_path, "\n".join([
        "package app;",
        "class A {",
        'static final String DB_PASSWORD = "changeit";',                                  # 3: ours is weaker
        f'void a(B b) {{ b.accessKeyId("{AKIA}").password("changeme"); }}',               # 4: another secret
        f'void b(java.util.Map m) {{ m.put("token", "{GHP}"); }}',                        # 5
        f'static final String API_KEY = System.getenv().getOrDefault("API_KEY", "{GHP}");',  # 6
        f'static final String SECRET_KEY = "{REAL}";',                                    # 7
        "}"]))
    assert (3, "SECRET-006") not in covered and (4, "SECRET-006") not in covered
    assert {(4, "SECRET-001"), (5, "SECRET-003"), (6, "SECRET-003"), (7, "SECRET-005")} <= covered


def test_the_token_patterns_are_the_ones_meant():
    assert [r.id[-1] for r in (*rules_secrets._BY_VALUE, rules_secrets._AWS_SECRET)] == ["1", "2", "3", "4"]


# -- what is certain, what is REVIEW and what is nothing --------------------

C, R, N = "certain", "REVIEW", None
RANDOM = "k3Jd9sLq0Pz7Xc2Vb8Nm4Rt6Yh1Ug5Ws"
GHP, AKIA = "ghp_" + "a1B2" * 9, "AKIA" + "Q7RT2MZX9PLK4WVN"
PEM = "-----BEGIN " + "PRIVATE KEY-----"
BCRYPT_ID = "{bcrypt}$2a$10$" + "abcdeFGHIJ" * 5 + "abc"

# a name with a dot or a lower-case start is a setting; an upper-case one is a Java constant
TABLE = [
    # real passwords under normal names
    ("DB_PASSWORD", "Tr0ub4dor.&3-x", C), ("DB_PASSWORD", "my-S3cret/pass", C),
    ("spring.datasource.password", "Acme.Prod.2024", C), ("spring.datasource.password", "Summer/2024/x", C),
    ("spring.datasource.password", "Welcome123_", C), ("spring.datasource.password", "Oracle123.", C),
    ("DB_PASSWORD", "Acme2024-", C), ("DB_PASSWORD", "Hunter2:", C), ("DB_PASSWORD", "P@ss.w0rd", C),
    ("app.password", "$ecretPass12", R), ("app.secret", "prod:db:", R), ("app.password", "${A:${B:Zq8#vT2!mKd9}}", R), ("DB_PASS", REAL, C),
    ("db.pass", REAL, C), ("app.client-secret", RANDOM + "_", C), ("jwt.secret", "/" + RANDOM, C),
    # doubtful: a key, code or path
    ("spring.datasource.password", "acme-prod-db", R), ("spring.datasource.password", "blue.horse.stable", R),
    ("spring.datasource.password", "prod_db_pwd", R), ("DB_PASSWORD", "/Zq8vT2mKd9", R),
    ("DB_PASSWORD", "/opt.Secret9", R), ("DB_PASSWORD", "Zq8v.html", R), ("spring.datasource.password", "s3cr3t.key", R),
    ("DB_PASSWORD", "ACME-2024", R), ("WRONG_PASSWORD", "AUTH-001", R), ("INVALID_PASSWORD", "error.login.incorrect", R),
    ("BAD_CREDENTIALS", "auth.bad.login", R), ("INVALID_CREDENTIALS", "INVALID_LOGIN", R),
    ("REGEX_PASSWORD", "^[a-zA-Z0-9]{6,20}$", R), ("CHANGE_PASSWORD", "account/change", R),
    ("EXPIRED_TOKEN", "ERR-4012", R), ("INVALID_TOKEN", "AUTH_1002", R), ("UPDATE_PASSWORD", "User.updatePwd", R),
    ("REDIS_TOKEN", "login:tok2:%s", R), ("RESET_PASSWORD", "reset.html", R),
    ("PERM_RESET_PASSWORD", "system:user:resetPwd", R), ("COLUMN_PASSWORD", "usr_pwd", R),
    ("NO_PASSWORD", "error.login.nopwd", R), ("WEAK_PASSWORD", "auth.weak", R), ("NEED_PASSWORD", "AUTH_NEEDED", R),
    ("ACCOUNT_PASSWORD", "account/pwd", R), ("GENERATE_TOKEN", "api/v1/login", R), ("DB_PASSWORD", "jdbc.pwd", R),
    ("PASSWORD", "usr_pwd", R), ("LOGIN_PASSWORD", "login.pwd", R), ("USER_PASSWORD", "user:pwd:", R),
    ("PASSWORD", "passwd1", R), ("ADMIN_PASSWORD", "admin", R), ("ROOT_PASSWORD", "root", R),
    # names that describe a credential, with values that may still be one
    ("MESSAGE_BROKER_PASSWORD", REAL, R), ("CACHE_PASSWORD", "Summer123", R), ("CACHE_PASSWORD", "redis-prod", R),
    ("cachePassword", "acmeredis", R), ("PAGE_ACCESS_TOKEN", "EAAB" + RANDOM, R), ("QUERY_API_KEY", RANDOM, R),
    ("app.message-queue-password", "Rabbit123", R), ("app.cache-password", "acmeredis", R),
    # hashes, placeholders and keys
    ("spring.security.user.password", BCRYPT_ID, R), ("SLACK_TOKEN", "xoxb-" + "your-token-here", R),
    ("GH_TOKEN", "ghp_" + "x" * 36, R), ("GH_TOKEN", GHP, C), ("ACCESS_KEY", AKIA, C),
    ("aws.accessKeyId", AKIA, C),
    # nothing: empty, a reference, a key file, a URL, a header text, its own name
    ("DB_PASSWORD", "", N), ("app.password", "${PW}", N), ("jwt.private-key", "certs/private_key.pem", N),
    ("app.jwt.private-key", "keys/app.key", N), ("PEM_HEADER", PEM, N), ("app.private-key", PEM, N),
    ("PASSWORD", "password", N), ("DB_PASSWORD", "******", N), ("PASSWORD_PARAM", "password", N), ("app.url", "http://host:8080?mail=a@b.io", N),
]


def test_table_is_large_enough():
    assert len({(n, v) for n, v, _ in TABLE}) >= 40


@pytest.mark.parametrize("name,value,expected", TABLE)
def test_name_and_value(tmp_path, name, value, expected):
    if name[0].islower() and ("." in name):
        files = {PROPS: f"{name}={value}\n"}
    else:
        files = java(fields=f'static final String {name} = "{value}";')
    findings = scan(tmp_path, files)
    assert [f.confidence or C for f in findings] == ([expected] if expected else [])


@pytest.mark.parametrize("body", [
    f'String k = p.replace("{PEM}", "");', f'if (p.startsWith("{PEM}")) {{}}', f'open("{PEM}\\n" + p);',
    'open("http://host:8080?mail=a@b.io");',
])
def test_header_text_and_port_are_nothing(tmp_path, body):
    assert scan(tmp_path, java(body)) == []


@pytest.mark.parametrize("body", [
    f'open("{PEM}\\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC");',
    f'open("{PEM}\\n"\n + "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC\\n");',
])
def test_key_material_after_the_header(tmp_path, body):
    assert got(scan(tmp_path, java(body))) == [("JAVA-SEC-001", None)]


@pytest.mark.parametrize("body", [
    f'b.password("{REAL}").apiKey("{LONG}");', f'b.token("{GHP}").password("{REAL}");',
    f'b.x("{GHP}").y("{AKIA}");', f'String password = "{REAL}"; String apiKey = "{LONG}";',
])
def test_every_secret_on_a_line_is_named(tmp_path, body):
    (f,) = scan(tmp_path, java(body))
    assert f.confidence is None and "Another secret on this line" in f.description
    assert all(v not in f.description for v in (REAL, LONG, GHP, AKIA))


def test_weaker_value_on_the_line_is_not_covered(tmp_path):
    (f,) = scan(tmp_path, java(f'String apiKey = "{LONG}"; String password = "changeme";'))
    assert f.confidence is None and "'ch...'" in f.description and "SECRET-006" not in f.covers


@pytest.mark.parametrize("url", [
    "jdbc:oracle:thin:scott/Zq8vT2mKd9@//db.acme.io:1521/x", "jdbc:sqlserver://db.acme.io;password=Zq8vT2mKd9",
])
def test_oracle_and_sqlserver_url_passwords(tmp_path, url):
    assert got(scan(tmp_path, java(f'open("{url}");'))) == [("JAVA-SEC-001", None)]


HTTP, HTTPS = "http://public.acme.io/feed", "https://api.acme.io/v1"
BEARER = "HttpHeaders h = new HttpHeaders();\nh.setBearerAuth(p);\n"


@pytest.mark.parametrize("body", [
    f'env.addNamespaceDeclaration("ex", "http://www.acme.com/ws");\nh.addHeader("Authorization", p);\n'
    f'con.call(msg, "{HTTPS}");',
    f'client.get().uri(b -> b.path("/x").queryParam("cb", "http://app.acme.io/cb").build())'
    f'.header("Authorization", p).retrieve();',
    f'Map<String,String> b = new HashMap<>();\nb.put("callback", "http://app.acme.io/cb");\n{BEARER}'
    f'rest.postForObject("{HTTPS}", new HttpEntity<>(b, h), String.class);',
])
def test_http_text_that_is_no_address(tmp_path, body):
    assert scan(tmp_path, java(body)) == []


@pytest.mark.parametrize("body", [
    f'Order dto = new Order();\ndto.setCallbackUrl("http://app.acme.io/cb");\n{BEARER}'
    f'rest.postForObject("{HTTPS}", new HttpEntity<>(dto, h), String.class);',
    f'HttpPost post = new HttpPost("{HTTPS}");\npost.setEntity(new StringEntity("http://tempuri.org/x"));\n'
    f'post.setHeader("Authorization", p);',
])
def test_http_text_on_the_way_is_review(tmp_path, body):
    assert got(scan(tmp_path, java(body))) == [("JAVA-CRY-003", "REVIEW")]


@pytest.mark.parametrize("body", [
    f'URI uri = URI.create("{HTTP}");\n{BEARER}rest.exchange(uri, HttpMethod.GET, new HttpEntity<>(h), String.class);',
    f'URI uri = new URI("{HTTP}");\n{BEARER}rest.exchange(uri, HttpMethod.GET, new HttpEntity<>(h), String.class);',
    f'HttpPost post = new HttpPost("{HTTP}");\npost.setHeader("Authorization", p);',
    f'Request r = new Request.Builder().url("{HTTP}").addHeader("Authorization", p).build();',
    f'HttpRequest r = HttpRequest.newBuilder(URI.create("{HTTP}")).header("Authorization", p).build();',
    f'WebClient w = WebClient.create("{HTTP}");\nw.get().uri("/x").header("Authorization", p).retrieve();',
    f'WebClient w = WebClient.builder().baseUrl("{HTTP}").build();\nw.get().uri("/x").header("Authorization", p)'
    f'.retrieve();',
    f'URL url = new URL("{HTTP}");\nHttpURLConnection c = (HttpURLConnection) url.openConnection();\n'
    f'c.setRequestProperty("Authorization", p);',
])
def test_http_address_of_the_request_is_reported(tmp_path, body):
    assert got(scan(tmp_path, java(body))) == [("JAVA-CRY-003", "REVIEW")]


@pytest.mark.parametrize("url", [
    "mongodb://root:1234@db.acme.io:27017/x", "amqp://app:12345@mq.acme.io", "https://admin:1234@api.acme.io/x",
    "amqp://app:12?x@mq.acme.io", "amqp://app:12#Zq8vT2@mq.acme.io",
])
def test_a_digit_password_in_a_url_is_not_taken_for_a_port(tmp_path, url):
    assert got(scan(tmp_path / "code", java(f'open("{url}");')), "JAVA-SEC-001") == [("JAVA-SEC-001", "REVIEW")]
    assert got(scan(tmp_path / "config", {PROPS: f"app.uri={url}\n"}), "JAVA-SEC-001") == [("JAVA-SEC-001", "REVIEW")]


@pytest.mark.parametrize("name,value", [
    ("CONFIRM_PASSWORD", "confirmPwd"), ("PASSWORD", "userPwd"), ("USER_PASSWORD", "AccountPwd"),
])
def test_a_camel_case_field_name_is_review(tmp_path, name, value):
    assert got(scan(tmp_path, java(fields=f'static final String {name} = "{value}";'))) == [("JAVA-SEC-001", "REVIEW")]


SENT = f'client.post().uri("{HTTPS}").header("Authorization", p)'
DTO = 'Order.builder().url("http://app.acme.io/pic").build()'


@pytest.mark.parametrize("body", [
    f'{SENT}.bodyValue({DTO}).retrieve();',
    f'{SENT}.bodyValue(Order.builder().uri("http://app.acme.io/pic").build()).retrieve();',
    f'Order o = {DTO};\n{SENT}.bodyValue(o).retrieve();',
    f'{SENT}.bodyValue(new Order().url("http://app.acme.io/pic")).retrieve();',
    f'var b = Order.builder();\nb.url("http://app.acme.io/pic");\n{SENT}.bodyValue(b.build()).retrieve();',
])
def test_a_url_field_of_a_body_object_is_not_certain(tmp_path, body):
    assert got(scan(tmp_path, java(body)), "JAVA-CRY-003") in ([], [("JAVA-CRY-003", "REVIEW")])


def test_okhttp_builder_inside_another_call_is_reported(tmp_path):
    body = f'client.newCall(new Request.Builder().url("{HTTP}").header("Authorization", p).build()).execute();'
    assert got(scan(tmp_path, java(body))) == [("JAVA-CRY-003", "REVIEW")]


AUTH = 'c.setRequestProperty("Authorization", p);'
CLIENTS = [
    ("", f'HttpURLConnection c = (HttpURLConnection) URI.create("{HTTP}").toURL().openConnection();\n{AUTH}'),
    ("", f'URL u = URI.create("{HTTP}").toURL();\nHttpURLConnection c = (HttpURLConnection) u.openConnection();\n{AUTH}'),
    ("", f'URI i = new URI("{HTTP}");\nHttpURLConnection c = (HttpURLConnection) i.toURL().openConnection();\n{AUTH}'),
    ("org.springframework.http.RequestEntity",
     f'RequestEntity.get(URI.create("{HTTP}")).header("Authorization", p).build();'),
    ("org.springframework.http.RequestEntity",
     f'RequestEntity.put(new URI("{HTTP}")).header("Authorization", p).body(p);'),
    ("org.apache.http.client.methods.RequestBuilder",
     f'RequestBuilder.get("{HTTP}").addHeader("Authorization", p).build();'),
    ("org.apache.hc.client5.http.fluent.Request", f'Request.get("{HTTP}").addHeader("Authorization", p).execute();'),
    ("org.apache.http.client.fluent.Request", f'Request.Post("{HTTP}").addHeader("Authorization", p).execute();'),
    ("kong.unirest.Unirest", f'Unirest.get("{HTTP}").header("Authorization", p).asString();'),
]


@pytest.mark.parametrize("imported,body", CLIENTS)
def test_more_http_clients(tmp_path, imported, body):
    assert got(scan(tmp_path, java(body, imports=f"import {imported};" if imported else ""))) == \
        [("JAVA-CRY-003", "REVIEW")]


@pytest.mark.parametrize("imported,body", CLIENTS[3:])
def test_an_unproven_http_client_is_review(tmp_path, imported, body):
    assert got(scan(tmp_path, java(body))) == [("JAVA-CRY-003", "REVIEW")]


def test_a_secret_beside_a_crypto_family_key_is_still_named(tmp_path):
    body = f'x.setPassword("{REAL}"); new SecretKeySpec("{LONG}".getBytes(), "AES");'
    (f,) = scan(tmp_path, java(body, imports="import javax.crypto.spec.SecretKeySpec;"))
    assert (f.check_id, f.confidence) == ("JAVA-SEC-001", None)
    assert "'Zq...'" in f.description and "'k3...'" not in f.description


@pytest.mark.parametrize("value", ["a", "1", "#"])
def test_a_one_character_value_is_not_printed(value):
    assert rules_secrets.mask(value) == "'...' (1 characters)"
