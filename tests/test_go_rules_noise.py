"""Noise fixes in GO-SESS-001, GO-SESS-003, GO-SEC-001 and GO-JWT-001. Each noise shape has a test that it is not
reported and a nearby real shape that still is. Facts are built in code; sources are written to a temp dir."""
from pathlib import Path

from languages.go import rules_session
from languages.go.facts import AssignFact, CallFact, CompareFact, CompositeFact, Facts, Function, Value
from languages.go.model import GoModel

JWT5 = "github.com/golang-jwt/jwt/v5"


def V(text, names=None, const=None, type=None, kind="other", span=None):
    return Value(kind=kind, text=text, const=const, items=[], names=names if names is not None else [text], type=type,
                 error_text=False, returns=None, span=span)


def model(tmp_path, *, compares=(), assigns=(), calls=(), composites=(), functions=(), files=None, degraded=None):
    for name, text in (files or {}).items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    facts = Facts(producer="t", go_version=None, calls=list(calls), composites=list(composites),
                  compares=list(compares), assigns=list(assigns), functions={f.id: f for f in functions})
    return GoModel(root=tmp_path, facts=facts, degraded=degraded)


def rule(m, rid):
    return [f for f in rules_session.check_project(m) if f.check_id == rid]


def cmp_(left, right, line=5, file="a.go", op="=="):
    return CompareFact(op=op, left=left, right=right, file=file, line=line, function="f", closure_line=None,
                       resolution="type")


def sess3(tmp_path, left, right, files=None):
    return rule(model(tmp_path, compares=[cmp_(left, right)], files=files), "GO-SESS-003")


IMPORT_HTML = 'package a\n\nimport (\n\t"golang.org/x/net/html"\n)\n\nfunc f() {}\n'


# -- 1. lexer and enum constants ---------------------------------------------------------------------------------
def test_c1_import_qualified_constant_is_not_a_secret(tmp_path):
    ev = V("html.ErrorToken", ["html", "ErrorToken"], const=1, type="golang.org/x/net/html.TokenType")
    assert not sess3(tmp_path, V("tt", ["tt"]), ev, {"a.go": IMPORT_HTML})
    assert not sess3(tmp_path, V("tt", ["tt"]), V("html.ErrorToken", ["html", "ErrorToken"], const=1), {"a.go": IMPORT_HTML})


def test_c1_import_qualified_constant_with_alias_is_not_a_secret(tmp_path):
    src = 'package a\n\nimport h "golang.org/x/net/html"\n'
    ev = V("h.ErrorToken", ["h", "ErrorToken"], const=1, type="golang.org/x/net/html.TokenType")
    assert not sess3(tmp_path, V("tt", ["tt"]), ev, {"a.go": src})


def test_c1_state_kind_name_is_not_a_secret(tmp_path):
    assert not sess3(tmp_path, V("state"), V("descriptorStateAfterToken"))


def test_c1_keep_qualifier_that_is_not_an_import(tmp_path):
    # `html` here is a local variable, not an import: the compare is still reported
    src = "package a\n\nfunc f() {}\n"
    assert sess3(tmp_path, V("x"), V("html.ErrorToken", ["html", "ErrorToken"]), {"a.go": src})


def test_c1_keep_unreadable_source(tmp_path):
    assert sess3(tmp_path, V("x"), V("html.ErrorToken", ["html", "ErrorToken"]))


def test_c1_keep_plain_token_and_adjacent_state_token(tmp_path):
    assert sess3(tmp_path, V("token"), V("other"))
    assert sess3(tmp_path, V("stateToken"), V("other"))


# -- 2. qualifier supplies the secret name -----------------------------------------------------------------------
def test_c2_qualifier_is_not_judged(tmp_path):
    assert not sess3(tmp_path, V("idToken.Subject", ["idToken", "Subject"]), V("userInfo.Subject", ["userInfo", "Subject"]))
    assert not sess3(tmp_path, V("token.DataAtom", ["token", "DataAtom"]), V("atom.Body", ["atom", "Body"]))


def test_c2_keep_last_name_secret(tmp_path):
    assert sess3(tmp_path, V("cfg.APIToken", ["cfg", "APIToken"]), V("x"))
    assert sess3(tmp_path, V("s.token", ["s", "token"]), V("x"))


def test_c2_keep_call_argument_secret(tmp_path):
    assert sess3(tmp_path, V("f(token, n)", ["f", "token", "n"]), V("x"))


# -- 3. ids ------------------------------------------------------------------------------------------------------
def test_c3_id_names_are_not_secrets(tmp_path):
    assert not sess3(tmp_path, V("token.TokenId", ["token", "TokenId"]), V("tokenID"))


def test_c3_keep_id_first_and_hash(tmp_path):
    assert sess3(tmp_path, V("idToken"), V("x"))
    assert sess3(tmp_path, V("pat.TokenHash", ["pat", "TokenHash"]), V("tokenHash"))


# -- 4. password vs confirmation ---------------------------------------------------------------------------------
def test_c4_confirmation_is_not_compared_as_a_secret(tmp_path):
    for other in ("form.PasswordConfirm", "repeatPassword", "passwordRetype", "passwdConfirmation"):
        names = other.split(".") if "." in other else [other]
        assert not sess3(tmp_path, V("form.Password", ["form", "Password"]), V(other, names)), other


def test_c4_keep_stored_password(tmp_path):
    assert sess3(tmp_path, V("password"), V("storedPassword"))


# -- 5. env var name constants -----------------------------------------------------------------------------------
def sec001(tmp_path, name, value):
    a = AssignFact(target=name, scope="package", value=V(f'"{value}"', [], const=value, kind="const"), file="a.go",
                   line=3, function=None, closure_line=None, resolution="type")
    return rule(model(tmp_path, assigns=[a]), "GO-SEC-001")


def test_c5_env_and_flag_names_with_env_like_value_are_dropped(tmp_path):
    assert not sec001(tmp_path, "EnvPassword", "APP_DB_PASS")
    assert not sec001(tmp_path, "FlagSecret", "APP_SECRET")


def test_c5_keep_real_value_and_non_env_names(tmp_path):
    assert sec001(tmp_path, "EnvPassword", "fx-real-looking")
    f = sec001(tmp_path, "dbPassword", "APP_DB_PASS")          # env-like value, name is not Env/Flag: still REVIEW
    assert f and f[0].confidence == "REVIEW"
    assert sec001(tmp_path, "password", "hunter22x")


# -- 7a. descriptive names ---------------------------------------------------------------------------------------
def test_c7_describing_names_are_dropped(tmp_path):
    for n in ("tokenCharacters", "tokenChars", "passwordAlphabet", "secretCharset", "resetPasswordHelp",
              "passwordUsage"):
        assert not sec001(tmp_path, n, "abcdefghijkl0123"), n


def test_c7_keep_secret_names(tmp_path):
    assert sec001(tmp_path, "tokenValue", "abcdefghijkl0123")
    assert sec001(tmp_path, "passwordHash", "abcdefghijkl0123")


# -- 7b. AddCookie -----------------------------------------------------------------------------------------------
def cookie(line, var=None):
    return CompositeFact(pkg="net/http", type_name="Cookie", origin="literal", var=var,
                         fields={"Name": V('"sid"', [], const="sid", kind="const")}, file="a.go", line=line,
                         function="f", closure_line=None, resolution="type")


COOKIES = """package a

func f() {
\treq.AddCookie(&http.Cookie{Name: "sid"})
\thttp.SetCookie(w, &http.Cookie{Name: "sid"})
\tc := &http.Cookie{Name: "sid"}
\treq.AddCookie(
\t\t&http.Cookie{Name: "sid"})
\tother(&http.Cookie{Name: "sid"})
}
"""


def sess1(tmp_path, line, var=None, degraded=None, source=COOKIES):
    m = model(tmp_path, composites=[cookie(line, var)], files={"a.go": source}, degraded=degraded)
    return rule(m, "GO-SESS-001")


def test_c7_add_cookie_literal_is_a_client_cookie(tmp_path):
    assert not sess1(tmp_path, 4)
    assert not sess1(tmp_path, 8)                       # the literal is on the line after `.AddCookie(`
    assert not sess1(tmp_path, 4, degraded="no helper")


def test_c7_keep_set_cookie_variable_and_other_calls(tmp_path):
    assert sess1(tmp_path, 5)
    assert sess1(tmp_path, 6, var="c")
    assert sess1(tmp_path, 9)
    assert sess1(tmp_path, 4, source="package a\n")     # the line holds no AddCookie (stale source): still reported


def test_c7_keep_cookie_assigned_then_added(tmp_path):
    src = "package a\n\nfunc f() {\n\tc := &http.Cookie{Name: \"sid\"}\n\treq.AddCookie(c)\n}\n"
    assert sess1(tmp_path, 4, var="c", source=src)


# -- 6. helper keyfunc -------------------------------------------------------------------------------------------
def parse_call(kf_text, file="a.go", recv="Parser", resolution="type", line=4):
    return CallFact(pkg=JWT5, recv=recv, name="Parse", args=[V("s"), V(kf_text, kind="other")], assigned_to=[],
                    error_ignored=False, in_go=False, deferred=False, file=file, line=line, function="f",
                    closure_line=None, resolution=resolution)


def fn(name, body, file="a.go", receiver=None, start=10):
    return Function(id=f"{file}:{name}", name=name, receiver=receiver, file=file, start_line=start,
                    end_line=start + body.count("\n"), body=body)


SRC_A = f'package a\n\nimport "{JWT5}"\n\nfunc g() {{ p.Parse(s, keyFn(k)) }}\n'
CHECKED = "func keyFn(k []byte) jwt.Keyfunc {\n\treturn func(t *jwt.Token) (any, error) {\n\t\tif t.Method.Alg() != \"HS256\" { return nil, e }\n\t\treturn k, nil\n\t}\n}\n"
UNCHECKED = "func keyFn(k []byte) jwt.Keyfunc {\n\treturn func(t *jwt.Token) (any, error) { return k, nil }\n}\n"


def jwt1(tmp_path, kf, functions, files=None, **kw):
    m = model(tmp_path, calls=[parse_call(kf, **kw)], functions=functions, files=files or {"a.go": SRC_A})
    return rule(m, "GO-JWT-001")


def test_c6_helper_that_checks_method_is_not_reported(tmp_path):
    assert not jwt1(tmp_path, "keyFn(k)", [fn("keyFn", CHECKED)])


def test_c6_keep_helper_without_method_check(tmp_path):
    got = jwt1(tmp_path, "keyFn(k)", [fn("keyFn", UNCHECKED)])
    assert got and got[0].confidence == "REVIEW"


def test_c6_keep_helper_not_found_other_package_or_method(tmp_path):
    assert jwt1(tmp_path, "keyFn(k)", [])
    assert jwt1(tmp_path, "keyFn(k)", [fn("keyFn", CHECKED, file="other/b.go")])
    assert jwt1(tmp_path, "keyFn(k)", [fn("keyFn", CHECKED, receiver="S")])
    assert jwt1(tmp_path, "keyFn(k)", [fn("keyFn", CHECKED), fn("keyFn", UNCHECKED, file="a_test.go")])
    assert jwt1(tmp_path, "keyFn(k).x", [fn("keyFn", CHECKED)])
    assert jwt1(tmp_path, "keyFn", [fn("keyFn", CHECKED)])


def test_c6_comment_only_method_mention_is_not_a_check(tmp_path):
    body = "func keyFn(k []byte) jwt.Keyfunc {\n\t// check t.Method later\n\treturn nil\n}\n"
    assert jwt1(tmp_path, "keyFn(k)", [fn("keyFn", body)])


# -- 8. name-matched parser in a package that imports no jwt ----------------------------------------------------
NO_JWT = "package a\n\nimport \"github.com/yuin/goldmark/parser\"\n\nfunc g() { r := p.Parse(x) }\n"


def md(tmp_path, files, kf="func(t *T) {...}", kind="func", **kw):
    call = parse_call(kf, resolution="name", **kw)
    call.args[1] = V(kf, kind=kind, span=[5, 5] if kind == "func" else None)
    m = model(tmp_path, calls=[call], files=files)
    return rule(m, "GO-JWT-001")


def test_c8_name_matched_parse_without_jwt_import_is_not_reported(tmp_path):
    assert not md(tmp_path, {"a.go": NO_JWT}, kf="ctx", kind="other")


def test_c8_keep_when_a_sibling_file_imports_jwt(tmp_path):
    assert md(tmp_path, {"a.go": NO_JWT, "b.go": f'package a\n\nimport "{JWT5}"\n'})


def test_c8_keep_when_this_file_imports_jwt_or_unreadable(tmp_path):
    assert md(tmp_path, {"a.go": SRC_A})
    assert md(tmp_path, {})


def test_c8_keep_jwt_in_another_directory_is_not_this_package_but_type_matched_is_kept(tmp_path):
    call = parse_call("func(t *T) {...}", resolution="type")
    call.args[1] = V("func(t *T) {...}", kind="func", span=[5, 5])
    m = model(tmp_path, calls=[call], files={"a.go": NO_JWT})
    assert rule(m, "GO-JWT-001")


# -- round 2: noise filters must not hide real findings ----------------------------------------------------------
CFG = 'package a\n\nimport (\n\t"example.com/app/config"\n\t"example.com/app/cfg"\n)\n'


def ch(v):
    return V(v, v.split("."))


def test_n1_unproven_import_qualified_name_is_reported(tmp_path):
    assert sess3(tmp_path, ch("config.AdminSecret"), ch("got"), {"a.go": CFG})
    assert sess3(tmp_path, ch("cfg.APIToken"), ch("t"), {"a.go": CFG})


def test_n1_string_typed_import_qualified_name_is_reported(tmp_path):
    ev = V("config.AdminSecret", ["config", "AdminSecret"], type="string")
    assert sess3(tmp_path, ev, ch("got"), {"a.go": CFG})


def test_n2_confirmation_token_is_reported(tmp_path):
    assert sess3(tmp_path, ch("confirmToken"), ch("token"))
    assert sess3(tmp_path, ch("user.ConfirmationToken"), ch("r.Token"))
    assert sess3(tmp_path, ch("emailConfirmToken"), ch("got"))


def test_n3_generic_last_name_judges_qualifier(tmp_path):
    assert sess3(tmp_path, ch("secret.Value"), ch("x"))
    assert sess3(tmp_path, ch("token.Raw"), ch("x"))
    assert not sess3(tmp_path, ch("idToken.Subject"), ch("x"))
    assert not sess3(tmp_path, ch("token.DataAtom"), ch("x"))


LOG = ("func keyFn(k []byte) jwt.Keyfunc {\n\treturn func(t *jwt.Token) (any, error) {\n"
       "\t\tlog.Printf(\"alg %v\", t.Method.Alg())\n\t\treturn k, nil\n\t}\n}\n")
HTTP = ("func keyFn(r *http.Request) jwt.Keyfunc {\n\tif r.Method == \"GET\" { log.Print() }\n"
        "\treturn func(t *jwt.Token) (any, error) { return k, nil }\n}\n")
ASSERT = ("func keyFn(k []byte) jwt.Keyfunc {\n\treturn func(t *jwt.Token) (interface{}, error) {\n"
          "\t\tif _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok { return nil, e }\n\t\treturn k, nil\n\t}\n}\n")
HDR = ("func keyFn(k []byte) jwt.Keyfunc {\n\treturn func(tok *jwt.Token) (any, error) {\n"
       "\t\tif tok.Header[\"alg\"] != \"HS256\" { return nil, e }\n\t\treturn k, nil\n\t}\n}\n")


def test_n4_method_only_logged_or_on_request_is_reported(tmp_path):
    assert jwt1(tmp_path, "keyFn(k)", [fn("keyFn", LOG)])
    assert jwt1(tmp_path, "keyFn(r)", [fn("keyFn", HTTP)])


def test_n4_comparison_or_assertion_on_token_method_is_a_check(tmp_path):
    assert not jwt1(tmp_path, "keyFn(k)", [fn("keyFn", ASSERT)])
    assert not jwt1(tmp_path, "keyFn(k)", [fn("keyFn", HDR)])


def test_n5_cross_package_parser_and_gopkg_import_are_reported(tmp_path):
    xp = 'package a\n\nimport "example.com/app/auth"\n\nfunc g() { auth.P.Parse(s, auth.KeyFunc) }\n'
    assert md(tmp_path, {"a.go": xp}, kf="auth.KeyFunc", kind="other")
    assert md(tmp_path, {"a.go": xp}, kf="func(t *T) {...}")
    gp = 'package a\n\nimport jwt "gopkg.in/dgrijalva/jwt-go.v3"\n\nfunc g() { r := p.Parse(x) }\n'
    assert md(tmp_path, {"a.go": gp}, kf="ctx", kind="other")


def test_n5_markdown_shape_without_key_argument_is_dropped(tmp_path):
    assert not md(tmp_path, {"a.go": NO_JWT}, kf="ctx", kind="other")
    assert not md(tmp_path, {"a.go": NO_JWT}, kf="reader.Context()", kind="other")


# -- round 3: named secret types, unknown keyfuncs, returned literals, stored hashes -------------------------------
CFG_IMPORT = 'package a\n\nimport (\n\t"example.com/app/config"\n)\n'


def test_m1_named_string_type_from_another_package_is_kept(tmp_path):
    secret = V("config.AdminSecret", ["config", "AdminSecret"], type="example.com/app/config.Secret")
    assert sess3(tmp_path, secret, V("got"), {"a.go": CFG_IMPORT})
    assert sess3(tmp_path, V("got"), secret, {"a.go": CFG_IMPORT})


def test_m1_unresolved_named_type_is_review_and_non_string_const_stays_dropped(tmp_path):
    ev = V("html.ErrorToken", ["html", "ErrorToken"], type="golang.org/x/net/html.TokenType")
    got = sess3(tmp_path, V("tt", ["tt"]), ev, {"a.go": IMPORT_HTML})
    assert got and got[0].confidence == "REVIEW"
    typed = V("html.ErrorToken", ["html", "ErrorToken"], const=1, type="golang.org/x/net/html.TokenType")
    assert not sess3(tmp_path, V("tt", ["tt"]), typed, {"a.go": IMPORT_HTML})


def test_m2_name_matched_parse_with_plain_name_keyfunc_is_kept(tmp_path):
    for kf in ("kf", "lookup", "verifier", "s.lookupSecret", "provider.Verify"):
        assert md(tmp_path, {"a.go": NO_JWT}, kf=kf, kind="other"), kf


def test_m2_name_matched_parse_with_context_literal_or_call_is_dropped(tmp_path):
    for kf in ("ctx", "opts", "options", "reader.Context()", "next()"):
        assert not md(tmp_path, {"a.go": NO_JWT}, kf=kf, kind="other"), kf
    assert not md(tmp_path, {"a.go": NO_JWT}, kf="nil", kind="nil")
    assert not md(tmp_path, {"a.go": NO_JWT}, kf='"x"', kind="const")


TWO_LITERALS = ("func keyFn(k []byte) jwt.Keyfunc {\n\tlog := func(t *jwt.Token) {\n\t\tif t.Method == nil { return }\n\t}\n"
                "\t_ = log\n\treturn func(t *jwt.Token) (any, error) { return k, nil }\n}\n")


def test_m3_check_in_a_literal_that_is_not_returned_does_not_count(tmp_path):
    got = jwt1(tmp_path, "keyFn(k)", [fn("keyFn", TWO_LITERALS)])
    assert got and got[0].confidence == "REVIEW"


def test_m3_returned_literal_that_checks_still_counts(tmp_path):
    assert not jwt1(tmp_path, "keyFn(k)", [fn("keyFn", CHECKED)])
    wrapped = CHECKED.replace("return func", "return jwt.Keyfunc(func").replace("k, nil\n\t}", "k, nil\n\t})")
    assert not jwt1(tmp_path, "keyFn(k)", [fn("keyFn", wrapped)])


def test_m4_confirmation_against_stored_hash_is_kept(tmp_path):
    assert sess3(tmp_path, V("confirmPassword"), V("storedPasswordHash"))
    assert sess3(tmp_path, V("passwordConfirm"), V("user.PasswordHash", ["user", "PasswordHash"]))
    assert sess3(tmp_path, V("confirmPassword"), V("currentPassword"))
    assert not sess3(tmp_path, V("form.Password", ["form", "Password"]), V("form.PasswordConfirm", ["form", "PasswordConfirm"]))
