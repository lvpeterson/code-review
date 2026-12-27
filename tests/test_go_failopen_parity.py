"""GO-ERR-004: the go-ir helper and the degraded front end agree on ``fail_open`` for every shape.

Both producers scan the same generated app (package-level token parse shapes: the front end has no types, so
method calls and a default import name that differs from the path are covered by the helper tests only).
"""
import shutil

import pytest

from languages.go import helper, model
from tests.test_go_failopen import HTTP_HEAD, NOT_PROVEN, PROVEN, _http_app, _mw, NAMES_IN

pytestmark = pytest.mark.needs_go

FALSE_NULL = [
    _mw("errDenies", '_, err := jwt.Parse(raw, kf)\n\t\tif err != nil {\n\t\t\thttp.Error(w, "bad", 401)\n\t\t\treturn\n\t\t}'),
    _mw("errRedirects", '_, err := jwt.Parse(raw, kf)\n\t\tif err != nil {\n\t\t\thttp.Redirect(w, r, "/login", 302)\n\t\t\treturn\n\t\t}'),
]

ALIAS = '''package main

import (
	"net/http"

	jw "github.com/golang-jwt/jwt/v5"
)

func aliased(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := r.Header.Get("Authorization")
		if raw == "" {
			http.Error(w, "no", 401)
			return
		}
		_, err := jw.Parse(raw, kf)
		if err != nil {
			next.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}
'''

EXPECTED = {
    "parseThenNext": ("fail_open", True), "parseNoReturn": ("fail_open", True),
    "errNilSetsUser": ("fail_open", True), "namedParseErr": ("fail_open", True),
    "aliased": ("fail_open", True),
    "helperParse": ("fail_open", None), "optionalCookie": ("fail_open", None), "shadowedErr": ("fail_open", None),
    "errDenies": ("denies", False), "errRedirects": ("denies", False),
}


def _refs(root):
    f = model.prepare(root, True).facts
    out = {}
    for r in f.routes:
        for m in r.middleware:
            out[m.name] = (m.behaviour, m.fail_open)
    return f.producer, out


def test_helper_and_front_end_agree_on_fail_open(tmp_path, apps, go_helper, monkeypatch):
    from tests.conftest import REPO_ROOT
    shutil.copytree(REPO_ROOT / "tests" / "fixtures" / "go" / "failopen_base", tmp_path, dirs_exist_ok=True)
    mws = list(PROVEN.values()) + list(NOT_PROVEN.values()) + FALSE_NULL
    _http_app(tmp_path, mws, extra='\tmux.Handle("/aliased", aliased(http.HandlerFunc(h)))\n')
    (tmp_path / "alias.go").write_text(ALIAS, encoding="utf-8")
    assert set(NAMES_IN(mws)) | {"aliased"} == set(EXPECTED)

    model.clear_cache()
    producer, helper_refs = _refs(tmp_path)
    assert producer == "go-ir"
    model.clear_cache()
    with monkeypatch.context() as mp:
        mp.setattr(helper, "find_go", lambda: None)
        producer, front_refs = _refs(tmp_path)
    model.clear_cache()
    assert producer == "frontend_ts"
    for name, want in EXPECTED.items():
        assert helper_refs.get(name) == want, ("helper", name, helper_refs.get(name))
        assert front_refs.get(name) == want, ("front end", name, front_refs.get(name))
