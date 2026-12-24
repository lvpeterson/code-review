"""GO-ERR-004: an error tested in a switch, and an abort that stops nothing (on ``c.Copy()``, in a new goroutine).

Every middleware has a correct check first (no header -> 401), so a shape that is not seen makes the route look
protected. A switch never gives the proof of a definite finding: ``fail_open`` is None there (medium, REVIEW).
"""
import shutil

import pytest

from languages.go import helper, model
from tests.test_go_failopen import _front, _http_app, _mw
from tests.test_go_failopen_parity import _refs
from tests.test_go_failopen_proof import _gin_stop_app

OPEN, DENIES, BEFORE = ("fail_open", None), ("denies", False), ("unknown", None)
LOG = 'log.Println("auth", err)'
DENY = "c.AbortWithStatus(401)\n\t\treturn"
SET = 'c.Set("u", raw)'


def _sw(tag, *cases):
    return f"switch {tag}{' ' if tag else ''}{{\n" + "".join(f"\t{h}:\n\t\t{b}\n" for h, b in cases) + "\t}"


NE, EQ, DEF = "case err != nil", "case err == nil", "default"

# name -> (statements before the parse, statements that test err, (behaviour, fail_open))
GIN = {
    "swLog": ("", _sw("", (NE, LOG)), OPEN),
    "swLogNext": ("", _sw("", (NE, LOG)) + "\n\tc.Next()", OPEN),
    "swLogDeny": ("", _sw("", (NE, LOG), ('case raw == "x"', DENY)) + "\n\tc.Next()", OPEN),
    "swNextInCase": ("", _sw("", (NE, LOG + "\n\t\tc.Next()"), (DEF, "c.Next()")), OPEN),
    "swDefaultLogs": ("", _sw("", (EQ, SET), (DEF, LOG)) + "\n\tc.Next()", OPEN),
    "swDefaultFirst": ("", _sw("", (DEF, LOG), (EQ, SET)) + "\n\tc.Next()", OPEN),
    "swNilOnly": ("", _sw("", (EQ, SET)) + "\n\tc.Next()", OPEN),
    "swLaterCase": ("", _sw("", (EQ, SET), ('case raw == "x"', LOG), (DEF, DENY)), OPEN),
    "swTrue": ("", _sw("true", (NE, LOG)), OPEN),
    "swList": ("", _sw("", ('case err != nil, raw == "x"', LOG)), OPEN),
    "swAnd": ("", _sw("", ('case err != nil && raw != "x"', DENY)) + "\n\tc.Next()", OPEN),
    "swWrites": ("", _sw("", (NE, 'c.String(401, "bad")')), OPEN),
    "swReturn": ("", _sw("", (NE, "return")), OPEN),
    "swDefaultReturns": ("", _sw("", (EQ, SET), (DEF, "return")), OPEN),
    "swInit": ("", "switch _, err := jwt.Parse(raw, kf); {\n\tcase err != nil:\n\t\t" + LOG + "\n\t}\n\t_ = err", OPEN),
    "swBreak": ("", _sw("", (NE, 'if raw == "x" {\n\t\t\tbreak\n\t\t}\n\t\t' + DENY)), OPEN),
    "swFallLog": ("", _sw("", (NE, "fallthrough"), ('case raw == "x"', LOG)), OPEN),
    "tagDefaultLogs": ("", _sw("err", ("case nil", SET), (DEF, LOG)) + "\n\tc.Next()", OPEN),
    "tagOneLogs": ("", _sw("err", ("case http.ErrNoCookie", LOG), ("case nil", SET), (DEF, DENY)), OPEN),
    "tagNilOnly": ("", _sw("err", ("case nil", SET)) + "\n\tc.Next()", OPEN),
    "tagNilWithOther": ("", _sw("err", ("case nil, http.ErrNoCookie", SET), (DEF, DENY)), OPEN),
    "tagUnwrap": ("", _sw("errors.Unwrap(err)", ("case nil", SET), (DEF, LOG)), OPEN),
    "typeDefaultLogs": ("", _sw("err.(type)", ("case nil", SET), (DEF, LOG)), OPEN),
    "typeCaseReturns": ("", _sw("err.(type)", ("case *http.ProtocolError", "return"), ("case nil", SET), (DEF, DENY)), OPEN),
    "typeBound": ("", _sw("e := err.(type)", ("case nil", SET), (DEF, "log.Println(e)")), OPEN),
    # correct code: nothing may be reported
    "okDeny": ("", _sw("", (NE, DENY)) + "\n\tc.Next()", DENIES),
    "okDenyLog": ("", _sw("", (NE, LOG + "\n\t\t" + DENY), (DEF, SET)) + "\n\tc.Next()", DENIES),
    "okDefaultDenies": ("", _sw("", (EQ, SET), (DEF, DENY)) + "\n\tc.Next()", DENIES),
    "okDefaultFirst": ("", _sw("", (DEF, DENY), (EQ, SET)) + "\n\tc.Next()", DENIES),
    "okAbort500": ("", _sw("", (NE, "c.AbortWithStatus(500)\n\t\treturn")) + "\n\tc.Next()", DENIES),
    "okEveryCase": ("", _sw("", (EQ, SET), ("case errors.Is(err, http.ErrNoCookie)", DENY), (DEF, DENY)), DENIES),
    "okNilTwice": ("", _sw("", ('case err == nil && raw == "x"', SET), (EQ, SET), (DEF, DENY)), DENIES),
    "okFall": ("", _sw("", (NE, LOG + "\n\t\tfallthrough"), ('case raw == "x"', DENY)) + "\n\tc.Next()", DENIES),
    "okBreak": ("", _sw("", (EQ, SET + "\n\t\tbreak"), (DEF, DENY)) + "\n\tc.Next()", DENIES),
    "okTagDeny": ("", _sw("err", ("case nil", SET), ("case http.ErrNoCookie", DENY), (DEF, DENY)), DENIES),
    "okTypeDeny": ("", _sw("err.(type)", ("case nil", SET), (DEF, DENY)), DENIES),
}

RAW401 = 'if len(raw) == 0 {{\n\t\t{}\n\t\treturn\n\t}}'
OKPARSE = "if err != nil {\n\t\t" + DENY + "\n\t}\n\tc.Next()"
# an abort that stops nothing. Where the header is missing the request passes before the check: REVIEW on the route.
# The error branch is a plain if, so a proven lookup error is definite as for any if.
GIN_COPY = {
    "copyCred": (RAW401.format("c.Copy().AbortWithStatus(401)"), OKPARSE, BEFORE),
    "copyVar": (RAW401.format("cp := c.Copy()\n\t\tcp.AbortWithStatusJSON(401, nil)"), OKPARSE, BEFORE),
    "copyShadow": (RAW401.format("c := c.Copy()\n\t\tc.AbortWithStatus(401)"), OKPARSE, BEFORE),
    "goCred": (RAW401.format("go c.AbortWithStatus(401)"), OKPARSE, BEFORE),
    "copyErr": ("", "if err != nil {\n\t\tc.Copy().AbortWithStatus(401)\n\t\treturn\n\t}\n\tc.Next()", ("fail_open", True)),
    "copyErrSwitch": ("", _sw("", (NE, "c.Copy().AbortWithStatus(401)\n\t\treturn")) + "\n\tc.Next()", OPEN),
    "okCopyUnused": ("cp := c.Copy()\n\tgo func() { log.Println(cp.FullPath()) }()", OKPARSE, DENIES),
    "okShadowElsewhere": ('if raw == "z" {\n\t\tc := c.Copy()\n\t\tgo func() { log.Println(c.FullPath()) }()\n\t}', OKPARSE, DENIES),
    "okCopyAndReal": (RAW401.format("c.Copy().AbortWithStatus(401)\n\t\tc.AbortWithStatus(401)"), OKPARSE, DENIES),
}
GIN_ALL = {**GIN, **GIN_COPY}

HDENY = 'http.Error(w, "bad", 401)\n\t\t\treturn'
PARSE = "_, err := jwt.Parse(raw, kf)\n\t\t"
HTTP = {
    "hLog": (_sw("", (NE, "logErr(err)")), OPEN),
    "hDefaultLogs": (_sw("", (EQ, "logErr(nil)"), (DEF, "logErr(err)")), OPEN),
    "hTag": (_sw("err", ("case nil", ""), (DEF, "logErr(err)")), OPEN),
    "hWrites": (_sw("", (NE, 'http.Error(w, "bad", 401)')), OPEN),
    "hOkDeny": (_sw("", (NE, HDENY)), DENIES),
    "hOkDefault": (_sw("err", ("case nil", ""), (DEF, HDENY)), DENIES),
    "hOkReturn": (_sw("", (NE, HDENY), ('case raw == "x"', HDENY)), DENIES),
}


def _http(root):
    _http_app(root, [_mw(n, PARSE + b) for n, (b, _) in HTTP.items()])
    (root / "log.go").write_text("package main\n\nfunc logErr(err error) {}\n", encoding="utf-8")


def _both(root, monkeypatch):
    model.clear_cache()
    producer, helper_refs = _refs(root)
    assert producer == "go-ir"
    model.clear_cache()
    with monkeypatch.context() as mp:
        mp.setattr(helper, "find_go", lambda: None)
        producer, front_refs = _refs(root)
    model.clear_cache()
    assert producer == "frontend_ts"
    return helper_refs, front_refs


def test_front_end_gin(tmp_path):
    _gin_stop_app(tmp_path, GIN_ALL)
    got = _front(tmp_path)
    assert {n: (got[n].behaviour, got[n].fail_open) for n in GIN_ALL} == {n: v[2] for n, v in GIN_ALL.items()}


def test_front_end_http(tmp_path):
    _http(tmp_path)
    got = _front(tmp_path)
    assert {n: (got[n].behaviour, got[n].fail_open) for n in HTTP} == {n: v[1] for n, v in HTTP.items()}


@pytest.mark.needs_go
def test_both_producers_gin(tmp_path, apps, go_helper, monkeypatch):
    from tests.conftest import REPO_ROOT
    shutil.copytree(apps / "gin", tmp_path, dirs_exist_ok=True)
    shutil.copytree(REPO_ROOT / "tests/fixtures/go/failopen_base/vendor/github.com/golang-jwt/jwt/v5",
                    tmp_path / "vendor/github.com/golang-jwt/jwt/v5")
    dep = "github.com/golang-jwt/jwt/v5 v5.2.1"
    with (tmp_path / "go.mod").open("a", encoding="utf-8") as fh:
        fh.write(f"\nrequire {dep}\n")
    with (tmp_path / "vendor" / "modules.txt").open("a", encoding="utf-8") as fh:
        fh.write(f"# {dep}\n## explicit; go 1.26\ngithub.com/golang-jwt/jwt/v5\n")
    _gin_stop_app(tmp_path, GIN_ALL)
    want = {n: v[2] for n, v in GIN_ALL.items()}
    helper_refs, front_refs = _both(tmp_path, monkeypatch)
    assert {n: helper_refs.get(n) for n in want} == want
    assert {n: front_refs.get(n) for n in want} == want


@pytest.mark.needs_go
def test_both_producers_http(tmp_path, go_helper, monkeypatch):
    from tests.conftest import REPO_ROOT
    shutil.copytree(REPO_ROOT / "tests/fixtures/go/failopen_base", tmp_path, dirs_exist_ok=True)
    _http(tmp_path)
    want = {n: v[1] for n, v in HTTP.items()}
    helper_refs, front_refs = _both(tmp_path, monkeypatch)
    assert {n: helper_refs.get(n) for n in want} == want
    assert {n: front_refs.get(n) for n in want} == want
