"""The taint catalog (top-level "taint" in go_tables.json) and its Python reader."""

import json
from pathlib import Path

import pytest

from languages.go.tables import load_tables

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures" / "go"
SCHEMA = json.loads((ROOT / "languages" / "go" / "data" / "facts.schema.json").read_text(encoding="utf-8"))
CLASSES = set(SCHEMA["$defs"]["flow"]["properties"]["class"]["enum"])
CASES = json.loads((FIXTURES / "taint_match_cases.json").read_text(encoding="utf-8"))["cases"]
SIGNATURES = json.loads((FIXTURES / "taint_third_party_signatures.json").read_text(encoding="utf-8"))["entries"]
SPEC_APIS = json.loads((FIXTURES / "taint_spec_apis.json").read_text(encoding="utf-8"))["apis"]

LIST_SECTIONS = ("sources", "sinks", "conversions", "sanitizers", "propagators", "identity", "persist",
                 "serializers")
SECTIONS = LIST_SECTIONS + ("data_access",)
# every class except these two must have a sink or a conversion
NO_SINK_CLASSES = {"object_id", "model_write"}
PARSER_CLEANS = CLASSES - NO_SINK_CLASSES
WHEN = ("always", "string_only", "html_response", "response_writer", "shell_aware", "interface_target",
        "nosql_filter", "location_header", "map_keys", "select_columns")


def taint():
    return load_tables().taint


def rows(section):
    t = taint()
    return t["data_access"]["matchers"] if section == "data_access" else t[section]


def match(section, pkg, recv, name):
    return load_tables().taint_match(section, pkg, recv, name)


def _key(r):
    return (r["pkg"], r["recv"], r["name"])


# ------------------------------------------------------------------ shape

def test_taint_sections_present():
    t = taint()
    assert set(t) - {"$comment"} == set(SECTIONS)
    assert t["data_access"]["repository_prefixes"] == [
        "Get", "Find", "Load", "Fetch", "Read", "Delete", "Remove", "Update"]


def test_every_row_is_a_matcher_with_its_section_fields():
    required = {
        "sources": {"kind", "yields", "key_arg", "object_id"},
        "sinks": {"class", "args", "when"},
        "conversions": {"class"},
        "sanitizers": {"result", "cleans"},
        "propagators": set(),
        "identity": {"yields", "key_arg"},
        "data_access": {"args"},
        "persist": {"args"},
        "serializers": {"args"},
    }
    optional = {"sinks": {"writer_arg", "target_arg", "recv_tainted", "key_arg"}, "identity": {"verified_by"}}
    for sec in SECTIONS:
        assert rows(sec), sec
        for r in rows(sec):
            allowed = {"pkg", "recv", "name", "$comment", "max_major"} | required[sec] | optional.get(sec, set())
            assert {"pkg", "recv", "name"} | required[sec] <= set(r), (sec, r)
            assert set(r) <= allowed, (sec, r, set(r) - allowed)
            assert isinstance(r["pkg"], str) and r["pkg"], (sec, r)
            assert r["recv"] is None or (isinstance(r["recv"], str) and (r["recv"] == "*" or not r["recv"].startswith("*"))), (sec, r)
            assert isinstance(r["name"], str) and r["name"], (sec, r)


def test_field_domains():
    for r in rows("sources"):
        assert r["kind"] in ("request", "outbound"), r
        assert r["yields"] in ("result", "field") or (r["yields"].startswith("arg:") and r["yields"][4:].isdigit()), r
        assert r["key_arg"] is None or isinstance(r["key_arg"], int), r
        assert isinstance(r["object_id"], bool), r
    for r in rows("sinks"):
        assert r["when"] in WHEN, r
        assert isinstance(r["args"], list) and all(isinstance(a, int) and a >= -1 for a in r["args"]), r
        if r["when"] == "interface_target":
            assert isinstance(r.get("target_arg"), int), r
        if "writer_arg" in r:
            assert r["when"] == "response_writer", r
        assert r["args"] or r.get("recv_tainted"), r
    for sec in ("data_access", "persist", "serializers"):
        for r in rows(sec):
            assert r["args"] and all(isinstance(a, int) and a >= -1 for a in r["args"]), (sec, r)
    for r in rows("identity"):
        assert r["yields"] in ("result", "field") or r["yields"].startswith("arg:"), r
    for r in rows("sanitizers"):
        assert isinstance(r["result"], int) and r["result"] >= 0, r


def test_no_duplicate_rows():
    """One row per API in every section; a sink may list an API once per (class, condition), identity once per yields."""
    for sec in SECTIONS:
        keys = [_key(r) + ((r["class"], r["when"]) if sec == "sinks" else (r["yields"],) if sec == "identity" else ())
                for r in rows(sec)]
        dup = {k for k in keys if keys.count(k) > 1}
        assert not dup, (sec, dup)


def test_an_api_with_two_sink_classes_returns_every_row():
    t = load_tables()
    for pkg in ("text/template", "html/template"):
        for recv, name, args in (("Template", "ParseFiles", [-1]), (None, "ParseFiles", [-1]),
                                 ("Template", "ParseGlob", [0]), (None, "ParseGlob", [0]),
                                 ("Template", "ParseFS", [-1]), (None, "ParseFS", [-1])):
            both = t.taint_match_all("sinks", pkg, recv, name)
            assert [r["class"] for r in both] == ["template", "path"], (pkg, recv, name, both)
            assert all(r["args"] == args for r in both)
            assert t.taint_match("sinks", pkg, recv, name) == both[0]
    multi = {(r["pkg"], r["recv"], r["name"]) for r in rows("sinks")
             if sum(1 for q in rows("sinks") if _key(q) == _key(r)) > 1}
    assert {k[2] for k in multi} == {"ParseFiles", "ParseGlob", "ParseFS", "Select"}
    for sec in SECTIONS:
        if sec in ("sinks", "identity"):
            continue
        keys = [_key(r) for r in rows(sec)]
        assert len(keys) == len(set(keys)), sec
    assert t.taint_match_all("sinks", "os", None, "NoSuchFunction") == []
    assert t.taint_match_all("sinks", None, None, "ParseFiles") == []
    with pytest.raises(KeyError):
        t.taint_match_all("nope", "os", None, "Open")


def test_wildcards_only_in_propagators():
    for sec in SECTIONS:
        for r in rows(sec):
            wild = r["name"] == "*" or r["recv"] == "*"
            if sec != "propagators":
                assert not wild, (sec, r)
            elif wild:
                # package-wide, or all methods of one type is not offered
                assert r["name"] == "*" and r["recv"] in ("*", None), r


def test_row_pkg_is_a_plain_import_path():
    for sec in SECTIONS:
        for r in rows(sec):
            assert " " not in r["pkg"] and "*" not in r["pkg"] and not r["pkg"].endswith("/"), (sec, r)


# ------------------------------------------------------------------ classes

def test_every_class_is_a_schema_class():
    used = {r["class"] for r in rows("sinks")} | {r["class"] for r in rows("conversions")}
    used |= {c for r in rows("sanitizers") for c in r["cleans"]}
    assert used <= CLASSES, used - CLASSES


def test_every_class_but_the_object_classes_has_a_sink_or_conversion():
    have = {r["class"] for r in rows("sinks")} | {r["class"] for r in rows("conversions")}
    assert have == CLASSES - NO_SINK_CLASSES, (CLASSES - NO_SINK_CLASSES) ^ have
    assert not {r["class"] for r in rows("sinks")} & NO_SINK_CLASSES


def test_conversion_classes():
    got = {r["name"]: r["class"] for r in rows("conversions") if r["pkg"] == "html/template"}
    assert got == {"HTML": "xss_html", "JS": "xss_context", "JSStr": "xss_context", "URL": "xss_context",
                   "Srcset": "xss_context", "HTMLAttr": "xss_context", "CSS": "xss_context"}
    assert all(r["recv"] is None for r in rows("conversions"))


# ------------------------------------------------------------------ sanitizers

def test_no_sanitizer_cleans_the_object_classes():
    for r in rows("sanitizers"):
        assert not set(r["cleans"]) & NO_SINK_CLASSES, r
        assert r["cleans"] and set(r["cleans"]) <= CLASSES, r


def test_sanitizer_set_is_exactly_the_named_one():
    got = {(r["pkg"], r["recv"], r["name"]): set(r["cleans"]) for r in rows("sanitizers")}
    xss = {"xss_html", "xss_text_template", "xss_write"}
    want = {}
    for n in ("Atoi", "ParseInt", "ParseFloat", "ParseBool"):
        want[("strconv", None, n)] = PARSER_CLEANS
    want[("github.com/google/uuid", None, "Parse")] = PARSER_CLEANS
    want[("html", None, "EscapeString")] = xss
    want[("html/template", None, "HTMLEscapeString")] = xss
    want[("text/template", None, "HTMLEscapeString")] = xss
    want[("net/url", None, "QueryEscape")] = {"ssrf", "redirect"}
    want[("net/url", None, "PathEscape")] = {"ssrf", "redirect"}
    want[("path/filepath", None, "Base")] = {"path"}
    for p in ("github.com/go-ldap/ldap", "gopkg.in/ldap.v3", "gopkg.in/ldap.v2"):
        want[(p, None, "EscapeFilter")] = {"ldap"}
    assert got == want


def test_html_escape_does_not_clean_context_or_template_classes():
    for pkg, name in (("html", "EscapeString"), ("html/template", "HTMLEscapeString"),
                      ("text/template", "HTMLEscapeString")):
        cleans = set(match("sanitizers", pkg, None, name)["cleans"])
        assert "xss_context" not in cleans and "template" not in cleans and "sql" not in cleans
        assert "xss_html" in cleans


def test_url_escapes_clean_only_url_sinks():
    for name in ("QueryEscape", "PathEscape"):
        assert set(match("sanitizers", "net/url", None, name)["cleans"]) == {"ssrf", "redirect"}
    assert "sql" not in match("sanitizers", "net/url", None, "QueryEscape")["cleans"]


@pytest.mark.parametrize("pkg,name", [
    ("path/filepath", "Clean"), ("path/filepath", "Join"), ("path", "Clean"), ("strings", "Replace"),
    ("strings", "ReplaceAll"), ("strings", "NewReplacer"), ("fmt", "Sprintf"), ("net/url", "Parse"),
    ("strings", "TrimSpace"), ("strconv", "Quote"), ("strconv", "ParseUint"), ("github.com/google/uuid", "MustParse"),
    ("path/filepath", "IsLocal"), ("regexp", "MatchString"), ("net/url", "ParseRequestURI"),
])
def test_not_a_sanitizer(pkg, name):
    assert match("sanitizers", pkg, None, name) is None


# ------------------------------------------------------------------ lookups

def _subset(row, expect):
    for k, v in expect.items():
        assert k in row, (k, row)
        assert row[k] == v, (k, row[k], v, row)


def _label(c):
    return "%s:%s:%s.%s" % (c["section"], c["pkg"], c["recv"], c["name"])


@pytest.mark.parametrize("case", CASES, ids=_label)
def test_shared_lookup_cases(case):
    got = match(case["section"], case["pkg"], case["recv"], case["name"])
    if case["expect"] is None:
        assert got is None, got
    else:
        assert got is not None, case
        _subset(got, case["expect"])


@pytest.mark.parametrize("api", SPEC_APIS, ids=lambda a: a["spec"] + "|" + _label(a))
def test_every_spec_api_has_its_row(api):
    got = match(api["section"], api["pkg"], api["recv"], api["name"])
    if api["expect"] and "when" in api["expect"]:
        both = load_tables().taint_match_all(api["section"], api["pkg"], api["recv"], api["name"])
        got = next((r for r in both if r["when"] == api["expect"]["when"]), None)
    if api["expect"] is None:
        assert got is None, got
    else:
        assert got is not None, api["spec"]
        _subset(got, api["expect"])


def test_spec_names_each_section_the_spec_uses():
    assert {a["section"] for a in SPEC_APIS} == set(SECTIONS)


def test_lookup_requires_a_package():
    assert match("sinks", None, "DB", "Query") is None
    assert match("sinks", "", "DB", "Query") is None


def test_unknown_section_is_an_error():
    with pytest.raises(KeyError):
        match("nope", "net/http", None, "Get")


def test_exact_path_wins_over_the_version_less_row():
    exact = match("sinks", "github.com/jackc/pgx/v5", "Conn", "Query")
    loose = match("sinks", "github.com/jackc/pgx", "Conn", "Query")
    assert exact["pkg"] == "github.com/jackc/pgx/v5" and exact["args"] == [1]
    assert loose["pkg"] == "github.com/jackc/pgx" and loose["args"] == [0, 1]
    # a later major with no row of its own falls back to the version-less row
    assert match("sinks", "github.com/jackc/pgx/v9", "Conn", "Query")["args"] == [0, 1]


def test_propagator_wildcards_come_after_exact_rows():
    assert match("propagators", "net/http", None, "NewRequest")["name"] == "NewRequest"
    assert match("propagators", "strings", "Builder", "String")["name"] == "*"
    assert match("propagators", "strings", None, "Split")["recv"] in ("*", None)


def test_by_name_lookup_lists_every_candidate():
    rows_ = load_tables().taint_match_by_name("sinks", "DB", "Exec")
    pkgs = {r["pkg"] for r in rows_}
    assert {"database/sql", "gorm.io/gorm", "github.com/jinzhu/gorm"} <= pkgs
    assert load_tables().taint_match_by_name("sinks", None, "Command")[0]["pkg"] == "os/exec"
    assert load_tables().taint_match_by_name("propagators", None, "Join") == []


# ------------------------------------------------------------------ design rules

def test_lookup_order_never_lets_a_propagator_hide_another_section():
    """Resolve every non-propagator row the way the engine does (source, sink, sanitizer, propagator)."""
    t = load_tables()

    def classify(pkg, recv, name):
        for sec in ("sources", "sinks", "sanitizers", "propagators"):
            if t.taint_match(sec, pkg, recv, name) is not None:
                return sec
        return None

    for sec in ("sources", "sinks", "sanitizers"):
        for r in rows(sec):
            assert classify(r["pkg"], r["recv"], r["name"]) == sec, r


def test_a_wildcard_package_with_a_sink_or_sanitizer_is_resolved_by_order():
    """Packages that are propagators package-wide yet carry sinks or sanitizers (named on purpose)."""
    wild = {r["pkg"] for r in rows("propagators") if r["name"] == "*"}
    both = {r["pkg"] for sec in ("sources", "sinks", "sanitizers") for r in rows(sec)} & wild
    assert both == {"fmt", "io", "io/ioutil", "path/filepath", "net/url", "strconv", "html", "html/template",
                    "text/template", "encoding/gob", "archive/zip", "archive/tar", "mime/multipart",
                    "gopkg.in/yaml.v2", "go.yaml.in/yaml/v2"}, both


def test_object_id_is_only_for_path_parameter_reads():
    allowed = {
        "PathValue", "URLParam", "URLParamFromCtx", "URLParams", "Vars", "Param", "ParamOr", "Params", "ParamValues",
        "DomainParam", "PathParamOr", "UserValue", "UserValueBytes",
        "PathParam", "PathValues", "ByName", "Get", "AllParams", "ParamsInt", "ParamsParser", "BindUri",
        "ShouldBindUri", "URI", "BindPathParams", "BindPathValues"}
    for r in rows("sources"):
        if r["object_id"]:
            assert r["name"] in allowed, r
            if r["name"] == "Get":
                assert r["recv"] == "Params", r
    # the reverse: a header, cookie, query or form read is never an object id source
    for r in rows("sources"):
        if r["name"] in ("Query", "QueryParam", "Cookie", "Cookies", "GetHeader", "FormValue", "PostForm", "Header"):
            assert not r["object_id"], r


def test_bind_style_sources_yield_a_pointee():
    for r in rows("sources"):
        if r["name"].startswith(("Bind", "ShouldBind", "MustBind")) and r["recv"] in ("Context", "DefaultBinder", "Binder"):
            assert r["yields"].startswith("arg:"), r


def test_identity_never_overlaps_a_request_source():
    t = load_tables()
    for r in rows("identity"):
        src = t.taint_match("sources", r["pkg"], r["recv"], r["name"])
        assert src is None, (r, src)
    names = {(r["recv"], r["name"]) for r in rows("identity")}
    for bad in (("Request", "Header"), ("Request", "Cookie"), ("Context", "Query"), ("Context", "Param"),
                ("Context", "GetHeader"), ("Context", "QueryParam"), ("Ctx", "Params"), ("Ctx", "Get")):
        assert bad not in names, bad


def test_both_major_versions_where_plan_one_lists_both():
    assert match("sinks", "github.com/gofiber/fiber/v3", "Ctx", "SendFile") is not None
    assert match("sinks", "github.com/gofiber/fiber/v3", "DefaultCtx", "SendFile") is not None
    assert match("sinks", "github.com/labstack/echo/v5", "Context", "File") is not None


def test_database_sql_has_every_declaring_type():
    for rc in ("DB", "Tx", "Conn"):
        assert match("sinks", "database/sql", rc, "QueryContext") is not None
        assert match("sinks", "database/sql", rc, "PrepareContext") is not None
    for rc in ("DB", "Tx"):
        assert match("sinks", "database/sql", rc, "Prepare")["args"] == [0]
    assert match("sinks", "database/sql", "Stmt", "ExecContext") is None


def test_sqlx_embedded_and_interface_receivers():
    for rc in ("DB", "Tx", "Conn", "Queryer", "Ext", "QueryerContext", "ExtContext"):
        assert any(r["recv"] == rc for r in rows("sinks") if r["pkg"] == "github.com/jmoiron/sqlx"), rc
    # promoted sql.DB methods are matched on the declaring type, not on sqlx.DB
    assert match("sinks", "github.com/jmoiron/sqlx", "DB", "QueryContext") is None
    assert match("sinks", "github.com/jmoiron/sqlx", "DB", "Select")["args"] == [1]
    assert match("sinks", "github.com/jmoiron/sqlx", "DB", "SelectContext")["args"] == [2]


def test_pgx_receivers():
    for p in ("github.com/jackc/pgx/v4", "github.com/jackc/pgx/v5"):
        for rc in ("Conn", "Tx"):
            assert match("sinks", p, rc, "Query")["args"] == [1]
            assert match("sinks", p, rc, "Prepare")["args"] == [2]
        assert match("sinks", p + "/pgxpool", "Pool", "Exec")["args"] == [1]
        assert match("sinks", p + "/pgxpool", "Conn", "Exec")["args"] == [1]
        assert match("sinks", p + "/pgxpool", "Tx", "Exec")["args"] == [1]


def test_placeholder_arguments_are_never_sql_sinks():
    """Only the query text is a sink: no database/sql, sqlx or pgx sink lists the variadic bound arguments."""
    for r in rows("sinks"):
        if r["pkg"] in ("database/sql", "github.com/jmoiron/sqlx", "github.com/jackc/pgx/v5",
                        "github.com/jackc/pgx/v4"):
            assert -1 not in r["args"], r
    for r in rows("sinks"):
        if r["pkg"] in ("gorm.io/gorm", "github.com/jinzhu/gorm") and r["recv"] == "DB" and -1 in r["args"]:
            # T3-j: the variadic arguments of Select (condition select_columns), Omit's column names, and Distinct's
            # column names; Preload lists index 1 (its condition), not -1
            assert r["when"] == "select_columns" and r["name"] == "Select" or r["name"] in ("Omit", "Distinct"), r


def test_gorm_condition_methods_are_string_only_and_raw_exec_are_always():
    for p in ("gorm.io/gorm", "github.com/jinzhu/gorm"):
        for n in ("Raw", "Exec"):
            assert match("sinks", p, "DB", n)["when"] == "always"
        for n in ("Where", "Or", "Not", "Having", "Find", "First", "Order", "Group", "Select", "Joins", "Table"):
            assert match("sinks", p, "DB", n)["when"] == "string_only", n
        assert match("sinks", p, "DB", "Where")["args"] == [0]
        assert match("sinks", p, "DB", "Select")["when"] == "string_only"
        assert match("sinks", p, "DB", "Select")["args"] == [0]
        cols = [r for r in load_tables().taint_match_all("sinks", p, "DB", "Select") if r["when"] == "select_columns"]
        assert len(cols) == 1 and cols[0]["args"] == [-1] and cols[0]["class"] == "sql"
        assert match("sinks", p, "DB", "First")["args"] == [1]


def test_persist_args():
    assert match("persist", "gorm.io/gorm", "DB", "Updates")["args"] == [0]
    assert match("persist", "go.mongodb.org/mongo-driver/v2/mongo", "Collection", "ReplaceOne")["args"] == [2]
    assert match("persist", "github.com/jmoiron/sqlx", "Tx", "NamedExec")["args"] == [1]


def test_wildcard_propagators_cover_the_required_packages():
    t = load_tables()
    for pkg, recv, name in (
            ("strings", None, "ToLower"), ("bytes", "Buffer", "Write"), ("fmt", None, "Sprintf"),
            ("fmt", None, "Sprint"), ("fmt", None, "Append"), ("fmt", None, "Errorf"), ("path", None, "Join"),
            ("path/filepath", None, "Clean"), ("path/filepath", None, "Join"), ("net/url", None, "Parse"),
            ("strconv", None, "Quote"), ("io", None, "ReadAll"), ("bufio", "Reader", "ReadString"),
            ("encoding/json", None, "Unmarshal"), ("encoding/xml", None, "Unmarshal"),
            ("encoding/base64", "Encoding", "DecodeString"), ("encoding/hex", None, "DecodeString"),
            ("errors", None, "New"), ("regexp", "Regexp", "ReplaceAllString"), ("regexp", "Regexp", "FindString"),
            ("slices", None, "Clone"), ("maps", None, "Clone"), ("text/template", None, "HTMLEscaper"),
            ("html/template", None, "JSEscapeString"), ("context", None, "WithValue"), ("context", "Context", "Value"),
            ("strings", "Builder", "WriteString"), ("bytes", "Buffer", "String")):
        assert t.taint_match("propagators", pkg, recv, name) is not None, (pkg, recv, name)


def test_json_keys_are_consistently_ordered():
    """Rows within a section are sorted by (pkg, recv, name)."""
    for sec in SECTIONS:
        keys = [(r["pkg"], r["recv"] or "", r["name"]) for r in rows(sec)]
        assert keys == sorted(keys), sec


# ------------------------------------------------------------------ third-party signatures

def _ev(e):
    return "%s %s %s.%s" % (e["pkg"], e["version"], e["recv"], e["name"])


def _param(e, idx, what):
    """Name of the parameter an index points at; -1 is the variadic parameter."""
    params = e["params"]
    if idx == -1:
        assert e["variadic"], (_ev(e), what, "-1 on a function that is not variadic")
        return params[-1]
    assert 0 <= idx < len(params), (_ev(e), what, "index out of range", idx, params)
    return params[idx]


def _check_expect(e, x):
    sec = x["section"]
    rows_ = load_tables().taint_match_all(sec, e["pkg"], e["recv"], e["name"])
    if "class" in x:
        rows_ = [r for r in rows_ if r.get("class") == x["class"]]
    if sec == "sinks" and "when" in x:
        rows_ = [r for r in rows_ if r["when"] == x["when"]]
    if sec == "identity" and not x.get("absent"):
        rows_ = [r for r in rows_ if (r["yields"].startswith("arg:") if x["yields"] == "arg" else r["yields"] == x["yields"])]
    label = _ev(e) + " " + sec
    if x.get("absent"):
        assert not rows_, (label, rows_)
        return
    assert rows_, "missing row: " + label
    assert len(rows_) == 1, (label, rows_)
    r = rows_[0]
    if sec in ("sinks", "data_access", "persist", "serializers"):
        got = {_param(e, a, "args") for a in r["args"]}
        assert got == set(x["args"]), (label, got, x["args"])
        assert sorted(r["args"]) == sorted(x["pos"]), (label, "exact positions", r["args"], x["pos"])
        if "when" in x:
            assert r["when"] == x["when"], (label, r["when"])
        if "key" in x:
            assert r.get("key_arg") is not None and _param(e, r["key_arg"], "key_arg") == x["key"], (label, r)
        elif sec == "sinks":
            assert r.get("key_arg") is None, (label, r)
    elif sec == "sources":
        assert r["kind"] == x["kind"], (label, r["kind"])
        assert r["object_id"] == x["object_id"], (label, r["object_id"])
        if x["yields"] == "arg":
            assert r["yields"].startswith("arg:"), (label, r["yields"])
            assert _param(e, int(r["yields"][4:]), "yields") == x["target"], (label, r["yields"])
        else:
            assert r["yields"] == x["yields"], (label, r["yields"])
        if "key" in x:
            assert r["key_arg"] is not None and _param(e, r["key_arg"], "key_arg") == x["key"], (label, r)
            assert r["key_arg"] == x["key_pos"], (label, "exact key position", r["key_arg"], x["key_pos"])
        else:
            assert r["key_arg"] is None, (label, r)
        if x["yields"] == "arg":
            assert int(r["yields"][4:]) == x["target_pos"], (label, "exact target position", r["yields"], x["target_pos"])
    elif sec == "identity":
        if x["yields"] == "arg":
            assert r["yields"].startswith("arg:") and _param(e, int(r["yields"][4:]), "yields") == x["target"], (label, r)
        else:
            assert r["yields"] == x["yields"], (label, r)
        assert r.get("verified_by") == x.get("verified_by"), (label, r)
        if x["yields"] == "arg":
            assert int(r["yields"][4:]) == x["target_pos"], (label, "exact claims position", r["yields"], x["target_pos"])
        if "key" in x:
            assert r["key_arg"] is not None and _param(e, r["key_arg"], "key_arg") == x["key"], (label, r)
            assert r["key_arg"] == x["key_pos"], (label, "exact key position", r["key_arg"], x["key_pos"])
    elif sec == "sanitizers":
        assert set(r["cleans"]) == set(x["cleans"]) and r["result"] == x["result"], (label, r)
    else:
        raise AssertionError(sec)
    for field, k in (("writer_arg", "writer"), ("target_arg", "target")):
        if sec == "sinks" and k in x:
            assert _param(e, r[field], field) == x[k], (label, r)
            assert r[field] == x[k + "_pos"], (label, "exact position", field, r[field], x[k + "_pos"])


@pytest.mark.parametrize("entry", SIGNATURES, ids=_ev)
def test_third_party_rows_match_the_documented_signatures(entry):
    for x in entry["expect"]:
        _check_expect(entry, x)


def test_signature_fixture_keeps_the_negative_cases():
    absent_ = {(e["recv"], e["name"], x["section"]) for e in SIGNATURES for x in e["expect"] if x.get("absent")}
    for want in (("Parser", "ParseUnverified", "identity"), (None, "ParseUnverified", "identity"),
                 ("Token", "Claims", "identity"), ("MapClaims", "GetSubject", "identity"),
                 ("RegisteredClaims", "GetIssuer", "identity"), ("Ctx", "Bind", "sources"),
                 ("Bind", "ViewBind", "sources"), ("Ctx", "ViewBind", "sources"), ("Context", "RemoteIP", "sources"),
                 ("Bind", "RespHeader", "sources")):
        assert want in absent_, want
    pkgs = {e["pkg"] for e in SIGNATURES}
    for p in ("github.com/labstack/echo/v4", "github.com/labstack/echo/v5", "github.com/gofiber/fiber/v2",
              "github.com/gofiber/fiber/v3", "github.com/jackc/pgx/v4", "github.com/jackc/pgx/v5/pgxpool",
              "go.mongodb.org/mongo-driver/v2/mongo", "github.com/valyala/fasthttp"):
        assert p in pkgs, p


def test_unverified_jwt_and_claim_getters_are_never_identity():
    verifying = ("Parse", "ParseWithClaims", "Verify", "VerifyRequest", "VerifyToken")
    for r in rows("identity"):
        assert not (r["name"] == "Claims" and r["recv"] == "Token"), r
        assert r["name"] not in ("GetSubject", "GetIssuer", "GetAudience"), r
        assert r["name"] != "ParseUnverified", r
        assert r["name"] != "ExtractClaimsFromToken", r
        jwtauth_ctx = r["pkg"] == "github.com/go-chi/jwtauth" and r["name"] == "FromContext"
        if r["name"] in verifying or jwtauth_ctx:
            assert r.get("verified_by") == "err_or_valid", r
        else:
            assert "verified_by" not in r, r
    # T3-l: a verified parse covers the returned token and, for ParseWithClaims, the claims target too
    for pkg in ("github.com/golang-jwt/jwt", "github.com/dgrijalva/jwt-go"):
        for recv in (None, "Parser"):
            got = {r["yields"] for r in load_tables().taint_match_all("identity", pkg, recv, "ParseWithClaims")}
            assert got == {"result", "arg:1"}, (pkg, recv, got)
            got = {r["yields"] for r in load_tables().taint_match_all("identity", pkg, recv, "Parse")}
            assert got == {"result"}, (pkg, recv, got)


def test_a_version_row_never_loses_a_class_of_the_version_less_row():
    """Exact-version rows replace the version-less ones: they must repeat every class."""
    from languages.go.tables import pkg_candidates
    by = {}
    for r in rows("sinks"):
        by.setdefault((r["pkg"], r["recv"], r["name"]), set()).add(r["class"])
    for (pkg, recv, name), classes in by.items():
        for base in pkg_candidates(pkg)[1:]:
            lost = by.get((base, recv, name), set()) - classes
            assert not lost, (pkg, recv, name, lost)


def test_signature_evidence_labels_use_three_values():
    labels = {e["evidence"] for e in SIGNATURES}
    assert labels == {"docs", "docs-summary", "unverified"}, labels
    # docs only where api-signatures.md marks the API [V] by name
    for e in SIGNATURES:
        if e["evidence"] == "docs":
            assert e["recv"] != "ValueBinder", _ev(e)
            assert "v4/pgxpool" not in e["pkg"], _ev(e)
            if e["pkg"] == "github.com/gofiber/fiber/v3":
                # v3.0.0 interfaces were read in full: Ctx, Req and Res only, never the concrete Default* types
                assert e["recv"] in ("Ctx", "Req", "Res"), _ev(e)
            assert not (e["pkg"] == "github.com/gin-gonic/gin"), _ev(e)


# ------------------------------------------------------------------ max_major (T3-h)

MAX_MAJOR = json.loads((FIXTURES / "taint_max_major_cases.json").read_text(encoding="utf-8"))


def _synthetic_tables():
    from languages.go.tables import Tables, _build_taint_index
    taint = {sec: [] for sec in ("sources", "sinks", "conversions", "sanitizers", "propagators", "identity",
                                 "persist", "serializers")}
    taint.update(MAX_MAJOR["taint"])
    taint["data_access"] = {"matchers": [], "repository_prefixes": []}
    return Tables({}, [], [], frozenset(), frozenset(), frozenset(), frozenset(), taint=taint,
                  _taint_index=_build_taint_index(taint))


@pytest.mark.parametrize("case", MAX_MAJOR["cases"], ids=lambda c: "%s %s.%s" % (c["pkg"], c["recv"], c["name"]))
def test_max_major_limits_version_less_rows(case):
    t = _synthetic_tables()
    got = t.taint_match(case["section"], case["pkg"], case["recv"], case["name"])
    if case["expect"] is None:
        assert got is None, got
    else:
        assert got is not None, case
        assert got["$comment"] == case["expect"], got


def test_max_major_in_the_catalog_limits_fiber():
    for sec in SECTIONS:
        for r in rows(sec):
            if r["pkg"] == "github.com/gofiber/fiber":
                assert r.get("max_major") == 2, (sec, r)
            else:
                assert "max_major" not in r, (sec, r)


# names confirmed missing or changed in fiber v3.0.0 (the Ctx interface read in full), so version-less rows with
# max_major 2 may stay without a /v3 row
FIBER_V3_MISSING = {"AllParams", "ParamsInt", "QueryInt", "QueryBool", "QueryFloat", "BodyParser", "CookieParser",
                    "ParamsParser", "QueryParser", "ReqHeaderParser", "RedirectBack", "RedirectToRoute",
                    "Redirect",   # takes no arguments in v3
                    "Format"}     # takes handlers in v3 (AutoFormat takes the body)
FIBER_ROOT_CLIENT = {"Get", "Post", "Put", "Patch", "Delete", "Head"}


def test_every_fiber_max_major_row_has_a_v3_row():
    """max_major hides a row from v3 apps: the same section and name must exist at /v3 (T3-m)."""
    v3 = {(sec, r["recv"], r["name"]) for sec in SECTIONS for r in rows(sec)
          if r["pkg"] == "github.com/gofiber/fiber/v3"}
    missing = []
    for sec in SECTIONS:
        for r in rows(sec):
            if r["pkg"] != "github.com/gofiber/fiber" or r.get("max_major") != 2:
                continue
            if r["recv"] is None and r["name"] in FIBER_ROOT_CLIENT:
                continue
            if r["recv"] is not None and r["name"] in FIBER_V3_MISSING:
                continue
            if (sec, r["recv"], r["name"]) not in v3:
                missing.append((sec, r["recv"], r["name"]))
    assert not missing, "version-less fiber rows hidden from v3 without a /v3 row: %s" % missing
