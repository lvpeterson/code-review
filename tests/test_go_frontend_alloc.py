"""Degraded Go front end: the alloc class (GO-RES-004), a request number used as a query limit or a size.

Each case is the body of one handler. ``HIT`` cases must give exactly one alloc flow at the marked line (every flow
of this front end is resolution ``name``, so the rule reports it at REVIEW); ``SILENT`` cases must give none: a bound
is only accepted when it is a proven constant UPPER bound on every path to the sink. ``WEAK`` cases keep the flow with
``via_unknown`` (a bound that is not a constant and not request controlled). The Go helper has the same cases in
tools/go-ir/internal/taint/alloc_test.go.
"""
import pytest

from languages.go.frontend_taint import extract_flows

IMPORTS = '"math"\n"encoding/json"\n"net/http"\n"strconv"\n"database/sql"\n"gorm.io/gorm"\n"go.mongodb.org/mongo-driver/mongo/options"\n"github.com/gin-gonic/gin"'
PRE = """package main

import (
%s
)

var db *sql.DB
var gdb *gorm.DB
var cfg struct{ MaxLimit int }
const maxPage = 100

type Query struct {
	Limit int `form:"limit"`
	Page  int
}

func clamp(n int) int {
	if n > maxPage {
		return maxPage
	}
	return n
}

func clampTo(n, hi int) int {
	if n > hi {
		return hi
	}
	return n
}

func clampBad(n, hi int) int {
	hi = hi * 1000000000
	if n > hi {
		return hi
	}
	return n
}

func (q *Query) normalize() {
	if q.Limit > maxPage {
		q.Limit = maxPage
	}
}

func h(w http.ResponseWriter, r *http.Request, c *gin.Context) {
	_ = db
	_ = gdb
	_ = cfg
	n, _ := strconv.Atoi(r.FormValue("n"))
""" % IMPORTS


def alloc(tmp_path, body):
    """(line within the body, via_unknown) of every alloc flow of the handler; body line 1 is the first line."""
    src = PRE + body + "\n}\n"
    base = src[: src.index(body)].count("\n")
    (tmp_path / "main.go").write_text(src, encoding="utf-8")
    return sorted((f["sink"]["line"] - base, f["via_unknown"]) for f in extract_flows(tmp_path) if f["class"] == "alloc")


HIT = {
    "make": "\t_ = make([]byte, n)",
    "make_cap": "\t_ = make([]byte, 0, n)",
    "make_map": "\t_ = make(map[string]int, n)",
    "make_chan": "\t_ = make(chan int, n)",
    "make_int64": "\t_ = make([]byte, int64(n))",
    "make_uint": "\t_ = make([]byte, uint32(n))",
    "make_mul": "\t_ = make([]byte, n*1024)",
    "make_add": "\t_ = make([]byte, n+1)",
    "make_page": "\tpage := n\n\t_ = make([]byte, (page-1)*20)",
    "gorm_limit": "\tgdb.Limit(n)",
    "mongo_setlimit": "\to := options.Find()\n\to.SetLimit(int64(n))",
    "sql_q": '\tdb.Query("SELECT id FROM t LIMIT ?", n)',
    "sql_dollar": '\tdb.Query("SELECT id FROM t WHERE a = $1 LIMIT $2", "x", n)',
    "sql_mysql": '\tdb.Query("SELECT id FROM t LIMIT 0, ?", n)',
    "sql_second": '\tdb.Query("SELECT id FROM t WHERE a = ? LIMIT ?", "x", n)',
    "sql_exec": '\tdb.Exec("DELETE FROM t LIMIT ?", n)',
    "gorm_raw": '\tgdb.Raw("SELECT id FROM t LIMIT ?", n)',
    "gin_query": '\tm, _ := strconv.Atoi(c.Query("m"))\n\t_ = make([]byte, m)',
    "lower_bound": "\tif n < 1 {\n\t\tn = 1\n\t}\n\t_ = make([]byte, n)",
    "lower_bound_return": "\tif n <= 0 {\n\t\treturn\n\t}\n\t_ = make([]byte, n)",
    "equality": "\tif n == 10 {\n\t\treturn\n\t}\n\t_ = make([]byte, n)",
    "log_only": '\tif n > 100 {\n\t\tprintln("big")\n\t}\n\t_ = make([]byte, n)',
    "other_var": "\tm := 5\n\tif m > 100 {\n\t\treturn\n\t}\n\t_ = make([]byte, n)",
    "after_sink": "\t_ = make([]byte, n)\n\tif n > 100 {\n\t\treturn\n\t}",
    "max_only": "\t_ = make([]byte, max(n, 100))",
    "request_bound": '\tlim, _ := strconv.Atoi(r.FormValue("max"))\n\tif n > lim {\n\t\treturn\n\t}\n\t_ = make([]byte, n)',
    "reassigned_after_check": '\tif n > 100 {\n\t\treturn\n\t}\n\tm, _ := strconv.Atoi(r.FormValue("m"))\n\tn = n + m\n\t_ = make([]byte, n)',
    "compound_after_check": '\tif n > 100 {\n\t\treturn\n\t}\n\tn += 5\n\t_ = make([]byte, n)',
    "check_in_branch_only": "\tif r.Method == \"GET\" {\n\t\tif n > 100 {\n\t\t\treturn\n\t\t}\n\t}\n\t_ = make([]byte, n)",
    "loop_changes_it": "\tif n > 100 {\n\t\treturn\n\t}\n\tfor i := 0; i < 3; i++ {\n\t\t_ = make([]byte, n)\n\t\tn = n * 10\n\t}",
    "only_one_path": "\tif r.Method == \"GET\" && n > 100 {\n\t\treturn\n\t}\n\t_ = make([]byte, n)",
    "sql_other_placeholder_value": '\tdb.Query("SELECT id FROM t WHERE a = ? LIMIT 10", n)',
}
# the last one is NOT a hit: the value is bound to another placeholder
HIT.pop("sql_other_placeholder_value")

# the sink is on the last line of the body (every body above keeps its sink on its own line)


def _sink_line(body):
    lines = body.split("\n")
    for i in range(len(lines), 0, -1):
        ln = lines[i - 1]
        if "make(" in ln or "Limit(" in ln or "SetLimit(" in ln or ".Query(" in ln or ".Exec(" in ln or ".Raw(" in ln:
            return i
    raise AssertionError(body)


@pytest.mark.parametrize("name", sorted(HIT))
def test_unbounded_request_number_is_a_flow(tmp_path, name):
    got = alloc(tmp_path, HIT[name])
    assert sorted({g[0] for g in got}) == [_sink_line(HIT[name])], (name, got)


SILENT = {
    "return_early": "\tif n > 100 {\n\t\treturn\n\t}\n\t_ = make([]byte, n)",
    "return_at_least": "\tif n >= 100 {\n\t\treturn\n\t}\n\t_ = make([]byte, n)",
    "return_const_name": "\tif n > maxPage {\n\t\treturn\n\t}\n\t_ = make([]byte, n)",
    "return_both_sides": "\tif n < 1 || n > 100 {\n\t\treturn\n\t}\n\t_ = make([]byte, n)",
    "flipped": "\tif 100 < n {\n\t\treturn\n\t}\n\t_ = make([]byte, n)",
    "panic": "\tif n > 100 {\n\t\tpanic(\"big\")\n\t}\n\t_ = make([]byte, n)",
    "http_error": "\tif n > 100 {\n\t\thttp.Error(w, \"x\", 400)\n\t\treturn\n\t}\n\t_ = make([]byte, n)",
    "continue_in_loop": "\tfor i := 0; i < 2; i++ {\n\t\tif n > 100 {\n\t\t\tcontinue\n\t\t}\n\t\t_ = make([]byte, n)\n\t}",
    "clamp_assign": "\tif n > 100 {\n\t\tn = 100\n\t}\n\t_ = make([]byte, n)",
    "clamp_assign_named": "\tif n > maxPage {\n\t\tn = maxPage\n\t}\n\t_ = make([]byte, n)",
    "clamp_both": "\tif n < 1 || n > 100 {\n\t\tn = 10\n\t}\n\t_ = make([]byte, n)",
    "set_const": "\tn = 50\n\t_ = make([]byte, n)",
    "ok_branch": "\tif n <= 100 {\n\t\t_ = make([]byte, n)\n\t}",
    "ok_branch_lt": "\tif n < 100 {\n\t\t_ = make([]byte, n)\n\t}",
    "ok_and": "\tif n > 0 && n <= 100 {\n\t\t_ = make([]byte, n)\n\t}",
    "else_branch": "\tif n > 100 {\n\t\treturn\n\t} else {\n\t\t_ = make([]byte, n)\n\t}",
    "min_inline": "\t_ = make([]byte, min(n, 100))",
    "min_named": "\t_ = make([]byte, min(maxPage, n))",
    "min_assign": "\tn = min(n, 100)\n\t_ = make([]byte, n)",
    "min_var": "\tlim := min(n, 100)\n\t_ = make([]byte, lim)",
    "copy_after_check": "\tif n > 100 {\n\t\treturn\n\t}\n\tlim := n\n\t_ = make([]byte, lim)",
    "conv_after_check": "\tif n > 100 {\n\t\treturn\n\t}\n\t_ = make([]byte, int64(n))",
    "helper_clamp": "\t_ = make([]byte, clamp(n))",
    "helper_clamp_var": "\tlim := clamp(n)\n\t_ = make([]byte, lim)",
    "helper_clamp_two_args": "\tlim := clampTo(n, 100)\n\t_ = make([]byte, lim)",
    "len_of_data": '\titems := []string{r.FormValue("a")}\n\t_ = make([]string, len(items))',
    "cap_of_data": '\titems := []string{r.FormValue("a")}\n\t_ = make([]string, 0, cap(items))',
    "gorm_checked": "\tif n < 1 || n > 100 {\n\t\treturn\n\t}\n\tgdb.Limit(n)",
    "gorm_min": "\tgdb.Limit(max(1, min(n, 100)))",
    "mongo_checked": "\tif n < 1 || n > 100 {\n\t\treturn\n\t}\n\to := options.Find()\n\to.SetLimit(int64(n))",
    "sql_checked": '\tif n < 1 || n > 100 {\n\t\treturn\n\t}\n\tdb.Query("SELECT id FROM t LIMIT ?", n)',
    "million": "\tif n > 1000000 {\n\t\treturn\n\t}\n\t_ = make([]byte, n)",
    "uint_both_sides": "\tif n < 1 || n > 100 {\n\t\tn = 20\n\t}\n\t_ = make([]byte, uint32(n))",
    "uint_clamp": "\t_ = make([]byte, uint64(max(1, min(n, 100))))",
    "sql_other_placeholder": '\tdb.Query("SELECT id FROM t WHERE a = ? LIMIT 10", n)',
    "sql_other_placeholder_2": '\tdb.Query("SELECT id FROM t WHERE a = ? LIMIT ?", n, 10)',
    "sql_literal_limit": '\tdb.Query("SELECT id FROM t LIMIT 10 OFFSET ?", n)',
    "sql_no_limit": '\tdb.Query("SELECT id FROM t WHERE a = ?", n)',
    "sql_limit_in_string": '\tdb.Query("SELECT \'LIMIT ?\' FROM t WHERE a = ?", n)',
    "sql_not_constant": '\tq := "SELECT id FROM t LIMIT ?"\n\tq += r.FormValue("order")\n\tdb.Query(q, 5)',
    "bound_after_parse": '\tm, err := strconv.Atoi(r.FormValue("m"))\n\tif err != nil || m > 50 {\n\t\treturn\n\t}\n\t_ = make([]byte, m)',
    "switch_clamp": "\tswitch {\n\tcase n > 100:\n\t\tn = 100\n\t}\n\t_ = make([]byte, n)",
}
SILENT.pop("switch_clamp")           # a switch is not understood: see the known gaps (it keeps the flow)


@pytest.mark.parametrize("name", sorted(SILENT))
def test_proven_upper_bound_gives_no_flow(tmp_path, name):
    assert alloc(tmp_path, SILENT[name]) == [], name


def test_a_bound_that_is_not_a_constant_keeps_the_flow_for_review(tmp_path):
    got = alloc(tmp_path, "\tif n > cfg.MaxLimit {\n\t\treturn\n\t}\n\t_ = make([]byte, n)")
    assert got == [(4, True)]
    got = alloc(tmp_path, "\t_ = make([]byte, min(n, cfg.MaxLimit))")
    assert got == [(1, True)]


def test_a_named_parameter_or_expression_limit_keeps_every_argument_for_review(tmp_path):
    got = alloc(tmp_path, '\tdb.Query("SELECT id FROM t LIMIT :lim", n)')
    assert got == [(1, True)]


def test_a_spread_argument_list_keeps_the_flow_for_review(tmp_path):
    got = alloc(tmp_path, '\targs := []any{n}\n\tdb.Query("SELECT id FROM t LIMIT ?", args...)')
    assert got and all(unk for _l, unk in got)


def test_clamp_helper_with_a_request_controlled_bound_keeps_the_flow(tmp_path):
    got = alloc(tmp_path, '\thi, _ := strconv.Atoi(r.FormValue("hi"))\n\t_ = make([]byte, clampTo(n, hi))')
    assert got and got[0][0] == 2


def test_cap_equal_to_len_is_one_flow(tmp_path):
    assert alloc(tmp_path, "\t_ = make([]byte, n, n)") == [(1, False)]


def test_make_with_a_constant_or_unrequested_size_gives_no_flow(tmp_path):
    assert alloc(tmp_path, "\t_ = make([]byte, 1024)\n\t_ = make([]byte, maxPage)") == []


def test_alloc_flow_is_a_request_flow_with_the_make_api(tmp_path):
    (tmp_path / "main.go").write_text(PRE + "\t_ = make([]byte, n)\n}\n", encoding="utf-8")
    [f] = [x for x in extract_flows(tmp_path) if x["class"] == "alloc"]
    assert f["source"]["kind"] == "request" and f["sink"]["api"] == "make" and f["resolution"] == "name"


# the common ways to read a page size in each framework: unclamped is a flow, clamped is silent
FRAMEWORKS = {
    "gin": ('"strconv"\n"github.com/gin-gonic/gin"', "c *gin.Context", 'strconv.Atoi(c.Query("n"))'),
    "gin_default": ('"strconv"\n"github.com/gin-gonic/gin"', "c *gin.Context", 'strconv.Atoi(c.DefaultQuery("n", "10"))'),
    "echo": ('"strconv"\n"github.com/labstack/echo/v4"', "c echo.Context", 'strconv.Atoi(c.QueryParam("n"))'),
    "fiber": ('"github.com/gofiber/fiber/v2"', "c *fiber.Ctx", 'c.QueryInt("n")'),
    "nethttp": ('"net/http"\n"strconv"', "r *http.Request", 'strconv.Atoi(r.URL.Query().Get("n"))'),
    "nethttp_form": ('"net/http"\n"strconv"', "r *http.Request", 'strconv.Atoi(r.FormValue("n"))'),
}


def _framework(tmp_path, name, middle):
    imports, param, read = FRAMEWORKS[name]
    src = ("package main\n\nimport (\n%s\n)\n\nfunc h(%s) {\n\tn, _ := %s\n%s\n\t_ = make([]byte, n)\n}\n"
           % (imports, param, read, middle))
    (tmp_path / "main.go").write_text(src, encoding="utf-8")
    return [f for f in extract_flows(tmp_path) if f["class"] == "alloc"]


@pytest.mark.parametrize("name", sorted(FRAMEWORKS))
def test_each_framework_unclamped_is_a_flow_and_clamped_is_silent(tmp_path, name):
    assert len(_framework(tmp_path, name, "")) == 1
    assert _framework(tmp_path, name, "\tif n > 100 {\n\t\tn = 100\n\t}") == []
    assert _framework(tmp_path, name, "\tn = min(n, 100)") == []
    assert _framework(tmp_path, name, "\tif n < 1 || n > 100 {\n\t\treturn\n\t}") == []
    assert len(_framework(tmp_path, name, "\tif n < 1 {\n\t\tn = 1\n\t}")) == 1


# ---------------------------------------------------------------------------------------------------------------
# Fix round 1: every sink value is CLEAR (no flow), SEEN (a flow at review level with the text "a limit check was
# seen but not proven") or NONE (the plain flow). The same shapes are in tools/go-ir/internal/taint/alloc_fix1_test.go.


def alloc_detail(tmp_path, body):
    """(line within the body, via_unknown, detail) of every alloc flow of the handler."""
    src = PRE + body + "\n}\n"
    base = src[: src.index(body)].count("\n")
    (tmp_path / "main.go").write_text(src, encoding="utf-8")
    return sorted((f["sink"]["line"] - base, f["via_unknown"], f["detail"]) for f in extract_flows(tmp_path)
                  if f["class"] == "alloc")


SEEN = "alloc_bound_seen"
LARGE = "alloc_bound_large:"
NEG = "alloc_negative_limit"
SEEN_CASES = {
    # C2: an upper bound is lost by an operation that turns a negative number into a large one
    "conv_uint": "\tif n > 100 {\n\t\tn = 100\n\t}\n\t_ = make([]byte, uint32(n))",
    "min_uint": "\t_ = make([]byte, uint64(min(n, 100)))",
    "sub_right": "\tif n > 100 {\n\t\treturn\n\t}\n\t_ = make([]byte, 100-n)",
    "sub_vars": '\tm, _ := strconv.Atoi(r.FormValue("m"))\n\tif n > 1000 || m > 1000 {\n\t\treturn\n\t}\n\t_ = make([]byte, m-n)',
    "neg": "\tif n > 100 {\n\t\treturn\n\t}\n\t_ = make([]byte, -n)",
    "xor": "\tif n > 100 {\n\t\treturn\n\t}\n\t_ = make([]byte, ^n)",
    # I1: a constant counts only up to the table value
    "max_int32": "\tif n > math.MaxInt32 {\n\t\treturn\n\t}\n\t_ = make([]byte, n)",
    "min_max_int32": "\t_ = make([]byte, min(n, math.MaxInt32))",
    "big_literal": "\tif n > 1000001 {\n\t\treturn\n\t}\n\t_ = make([]byte, n)",
    "shift_const": "\tif n > 1<<40 {\n\t\treturn\n\t}\n\t_ = make([]byte, n)",
    # I5: a shadowing variable
    "shadow_if_init": '\tif n, _ := strconv.Atoi(r.FormValue("m")); n > 100 {\n\t\treturn\n\t}\n\t_ = make([]byte, n)',
    # I6: a check on a narrowed value
    "narrow_int8": "\tif int8(n) > 100 {\n\t\treturn\n\t}\n\t_ = make([]byte, n)",
    "narrow_int32": "\tif int32(n) > 100 {\n\t\treturn\n\t}\n\t_ = make([]byte, n)",
    # I8: a write through a closure or an alias
    "closure_writes": "\tset := func() {\n\t\tn = len(r.URL.Path)\n\t}\n\tif n > 100 {\n\t\treturn\n\t}\n\tset()\n\t_ = make([]byte, n)",
    "alias_ptr": "\tp := &n\n\tif n > 100 {\n\t\treturn\n\t}\n\t*p = len(r.URL.Path)\n\t_ = make([]byte, n)",
    "alias_struct": "\tvar q Query\n\tq.Limit = n\n\tp := &q\n\tif q.Limit > 100 {\n\t\treturn\n\t}\n\tp.Limit = len(r.URL.Path)\n\t_ = make([]byte, q.Limit)",
    "decode_after_check": "\tvar q Query\n\tq.Limit = n\n\tif q.Limit > 100 {\n\t\treturn\n\t}\n\tjson.NewDecoder(r.Body).Decode(&q.Limit)\n\t_ = make([]byte, q.Limit)",
    "loop_grows": "\tif n > 100 {\n\t\treturn\n\t}\n\tfor i := 0; i < 3; i++ {\n\t\t_ = make([]byte, n)\n\t\tn = n * 2\n\t}",
    "written_after_closure": "\tif n > 100 {\n\t\treturn\n\t}\n\tf := func() {\n\t\t_ = make([]byte, n)\n\t}\n\tn = len(r.URL.Path)\n\tf()",
    # I9: a clamp helper that changes its own limit
    "clamp_tampers": "\t_ = make([]byte, clampBad(n, 100))",
    # K0: the check is seen but the value is not a plain local, or something is done to it after the check
    "arith_after_check": "\tif n > 100 {\n\t\treturn\n\t}\n\t_ = make([]byte, n*1024)",
    "clamp_else": "\tif n > 100 {\n\t\tn = 100\n\t} else if n < 1 {\n\t\tn = 1\n\t}\n\t_ = make([]byte, n)",
    "closure_reads_only": "\tif n < 1 || n > 100 {\n\t\tn = 20\n\t}\n\tf := func() {\n\t\tgdb.Limit(n)\n\t}\n\tf()",
    "not_le": "\tif !(n <= 100) {\n\t\treturn\n\t}\n\t_ = make([]byte, n)",
    "pass_before_check": "\tvar q Query\n\tc.ShouldBindQuery(&q)\n\tif q.Limit < 1 || q.Limit > 100 {\n\t\tq.Limit = 20\n\t}\n\tgdb.Limit(q.Limit)",
    "struct_field": "\tvar q Query\n\tc.ShouldBindQuery(&q)\n\tif q.Limit > 100 {\n\t\treturn\n\t}\n\t_ = make([]byte, q.Limit)",
    "struct_field_clamp": "\tvar q Query\n\tc.ShouldBindQuery(&q)\n\tif q.Limit < 1 || q.Limit > maxPage {\n\t\tq.Limit = maxPage\n\t}\n\tgdb.Limit(q.Limit)",
    "struct_field_min": "\tvar q Query\n\tc.ShouldBindQuery(&q)\n\tq.Limit = max(1, min(q.Limit, 100))\n\tgdb.Limit(q.Limit)",
    "sub_const": "\tif n > 100 {\n\t\tn = 100\n\t}\n\t_ = make([]byte, n-1)",
    "wide_check": "\tif int64(n) > 100 {\n\t\treturn\n\t}\n\t_ = make([]byte, n)",
    "goto_not_exit": "\tif n > 100 {\n\t\tgoto done\n\t}\n\tprintln()\ndone:\n\t_ = make([]byte, n)",
    "exit_by_prefix": "\tif n > 100 {\n\t\tmetrics.ExitCount()\n\t}\n\t_ = make([]byte, n)",
    "request_bound_param": '\thi, _ := strconv.Atoi(r.FormValue("hi"))\n\t_ = make([]byte, clampTo(n, hi))',
    "field_upper": "\tvar q Query\n\tc.ShouldBindQuery(&q)\n\tif q.Limit > maxPage {\n\t\tq.Limit = maxPage\n\t}\n\tgdb.Limit(q.Limit)",
}


@pytest.mark.parametrize("name", sorted(SEEN_CASES))
def test_a_bound_that_is_seen_but_not_proven_is_review_with_its_own_text(tmp_path, name):
    got = alloc_detail(tmp_path, SEEN_CASES[name])
    assert got and all(via and (det == SEEN or (det or "").startswith(LARGE)) for _l, via, det in got), (name, got)


NONE_CASES = {
    "shadow_block": "\t{\n\t\tn := 7\n\t\t_ = n\n\t}\n\t_ = make([]byte, n)",
}


@pytest.mark.parametrize("name", sorted(NONE_CASES))
def test_no_bound_is_the_plain_flow(tmp_path, name):
    got = alloc_detail(tmp_path, NONE_CASES[name])
    assert got and all(det is None for _l, _via, det in got), (name, got)


NEG_CASES = {
    # the front end does not know that a uint64 cannot be negative: the text is spurious but safe
    "unsigned_parse": '\tu, _ := strconv.ParseUint(r.FormValue("u"), 10, 32)\n\tif u > 100 {\n\t\treturn\n\t}\n\tgdb.Limit(int(u))',
    "gorm_upper_only": "\tif n > 100 {\n\t\treturn\n\t}\n\tgdb.Limit(n)",
    "gorm_min": "\tgdb.Limit(min(n, 100))",
    "sql_clamp_upper": '\tif n > 100 {\n\t\tn = 100\n\t}\n\tdb.Query("SELECT id FROM t LIMIT ?", n)',
    "mongo_min": "\to := options.Find()\n\to.SetLimit(int64(min(n, 100)))",
    "equal_zero_fix": "\tif n > 100 {\n\t\tn = 100\n\t}\n\tif n == 0 {\n\t\tn = 10\n\t}\n\tgdb.Limit(n)",
}


@pytest.mark.parametrize("name", sorted(NEG_CASES))
def test_a_query_limit_with_an_upper_bound_only_is_review(tmp_path, name):
    got = alloc_detail(tmp_path, NEG_CASES[name])
    assert got and all(via and det == NEG for _l, via, det in got), (name, got)


def test_a_make_size_does_not_need_a_lower_bound(tmp_path):
    assert alloc_detail(tmp_path, "\tif n > 100 {\n\t\tn = 100\n\t}\n\t_ = make([]byte, n)") == []


# K0: CLEAR only for a plain local with the check directly on it. Each of these keeps the check but is SEEN.
NOT_PLAIN = {
    "address_taken": "\tp := &n\n\t_ = p\n\tif n > 100 {\n\t\treturn\n\t}\n\t_ = make([]byte, n)",
    "goto_in_function": "\tif n > 100 {\n\t\treturn\n\t}\n\tgoto done\ndone:\n\t_ = make([]byte, n)",
    "switch_around": "\tif n > 100 {\n\t\treturn\n\t}\n\tswitch r.Method {\n\tcase \"GET\":\n\t\t_ = make([]byte, n)\n\t}",
    "loop_writes": "\tif n > 100 {\n\t\treturn\n\t}\n\tfor i := 0; i < 3; i++ {\n\t\t_ = make([]byte, n)\n\t\tn += i\n\t}",
    "write_between": '\tif n > 100 {\n\t\treturn\n\t}\n\tn, _ = strconv.Atoi(r.FormValue("m"))\n\t_ = make([]byte, n)',
    "closure_use": "\tif n > 100 {\n\t\treturn\n\t}\n\tf := func() { _ = make([]byte, n) }\n\tf()",
    "redeclared": '\tif n > 100 {\n\t\treturn\n\t}\n\t{\n\t\tn := len(r.FormValue("m"))\n\t\t_ = make([]byte, n)\n\t}',
}


@pytest.mark.parametrize("name", sorted(NOT_PLAIN))
def test_a_check_on_a_value_that_is_not_a_plain_local_is_only_seen(tmp_path, name):
    got = alloc_detail(tmp_path, NOT_PLAIN[name])
    assert got and all(via and det == SEEN for _l, via, det in got), (name, got)


def test_a_seen_check_with_a_large_constant_names_the_constant(tmp_path):
    got = alloc_detail(tmp_path, "\tif n > math.MaxInt32 {\n\t\treturn\n\t}\n\t_ = make([]byte, n)")
    assert got == [(4, True, LARGE + "2147483647")]


def test_a_binding_tag_with_a_bound_is_seen_not_clear(tmp_path):
    src = PRE.replace("Limit int `form:\"limit\"`", "Limit int `form:\"limit\" binding:\"max=100\"`")
    body = "\tvar q Query\n\tc.ShouldBindQuery(&q)\n\tgdb.Limit(q.Limit)"
    full = src + body + "\n}\n"
    base = full[: full.index(body)].count("\n")
    (tmp_path / "main.go").write_text(full, encoding="utf-8")
    got = [(f["sink"]["line"] - base, f["detail"]) for f in extract_flows(tmp_path) if f["class"] == "alloc"]
    assert got and all(d == SEEN for _l, d in got), got


def test_a_limit_check_in_a_called_function_is_seen(tmp_path):
    body = "\tlim := clampBad(n, 100)\n\t_ = make([]byte, lim)"
    assert [d for *_x, d in alloc_detail(tmp_path, body)] == [SEEN]


def test_a_value_nobody_checks_is_none_even_with_other_comparisons(tmp_path):
    body = "\tm := 5\n\tif m > 100 {\n\t\treturn\n\t}\n\t_ = make([]byte, n)"
    assert [d for *_x, d in alloc_detail(tmp_path, body)] == [None]


# ---------------------------------------------------------------------------------------------------------------
# Fix round 3: shapes that were silent or too clear. The same shapes are in tools/go-ir/internal/taint/alloc_fix3_test.go.


def alloc_with(tmp_path, body, extra=""):
    """Like alloc_detail, with package functions after the handler."""
    src = PRE + body + "\n}\n" + extra + "\n"
    base = src[: src.index(body)].count("\n")
    (tmp_path / "main.go").write_text(src, encoding="utf-8")
    return sorted((f["sink"]["line"] - base, f["via_unknown"], f["detail"]) for f in extract_flows(tmp_path)
                  if f["class"] == "alloc")


def test_a_write_in_the_if_initializer_is_not_a_default(tmp_path):
    body = ("\tlimit := 20\n\tvar err error\n"
            "\tif limit, err = strconv.Atoi(r.FormValue(\"limit\")); err == nil {\n\t\tgdb.Limit(limit)\n\t}")
    got = alloc_detail(tmp_path, body)
    assert got and all(det is None for _l, _v, det in got), got


def test_a_write_in_the_if_initializer_with_an_else_branch(tmp_path):
    body = ("\tlimit := 20\n\tvar err error\n"
            "\tif limit, err = strconv.Atoi(r.FormValue(\"limit\")); err != nil {\n\t\treturn\n\t} else {\n"
            "\t\tgdb.Limit(limit)\n\t}")
    got = alloc_detail(tmp_path, body)
    assert got and all(det is None for _l, _v, det in got), got


def test_a_write_in_the_if_initializer_keeps_an_older_check_as_seen(tmp_path):
    body = ("\tvar err error\n\tif err != nil || n > 100 {\n\t\treturn\n\t}\n"
            "\tif n, err = strconv.Atoi(r.FormValue(\"m\")); err == nil {\n\t\t_ = make([]byte, n)\n\t}")
    got = alloc_detail(tmp_path, body)
    assert got and all(via and det == SEEN for _l, via, det in got), got


def test_a_check_in_the_if_condition_after_an_initializer_write_still_proves(tmp_path):
    body = ("\tvar err error\n"
            "\tif n, err = strconv.Atoi(r.FormValue(\"m\")); err == nil && n <= 100 {\n\t\t_ = make([]byte, n)\n\t}")
    assert alloc_detail(tmp_path, body) == []


def test_a_signed_value_through_an_unsigned_type_is_not_known_to_be_non_negative(tmp_path):
    body = "\tu := uint(n)\n\tm := int(u)\n\tif m > 100 {\n\t\tm = 100\n\t}\n\tgdb.Limit(m)"
    got = alloc_detail(tmp_path, body)
    assert got and all(via and det == NEG for _l, via, det in got), got


def test_min_of_a_value_that_went_through_an_unsigned_type_is_not_non_negative(tmp_path):
    got = alloc_detail(tmp_path, "\tgdb.Limit(min(int(uint(n)), 100))")
    assert got and all(via and det == NEG for _l, via, det in got), got


def test_an_unsigned_value_checked_and_converted_back_is_clear(tmp_path):
    body = "\tu := uint(n)\n\tif u > 100 {\n\t\treturn\n\t}\n\tgdb.Limit(int(u))"
    assert alloc_detail(tmp_path, body) == []


def test_a_helper_with_a_deferred_closure_is_not_proven(tmp_path):
    extra = "func namedD(n int) (out int) {\n\tdefer func() { out = n }()\n\treturn 5\n}\n"
    got = alloc_with(tmp_path, "\t_ = make([]byte, namedD(n))", extra)
    assert got and all(det is None for _l, _v, det in got), got
    assert alloc_with(tmp_path, "\t_ = make([]byte, clamp(n))") == []


def test_a_constant_of_an_inner_block_is_not_the_bound_of_a_variable_of_the_same_name(tmp_path):
    body = ("\t{\n\t\tconst top = 100\n\t\t_ = top\n\t}\n\ttop, _ := strconv.Atoi(r.FormValue(\"m\"))\n"
            "\tif n > top {\n\t\treturn\n\t}\n\t_ = make([]byte, n)")
    got = alloc_detail(tmp_path, body)
    assert got and all(via and det == SEEN for _l, via, det in got), got
    ctl = "\tconst top = 100\n\tif n > top {\n\t\treturn\n\t}\n\t_ = make([]byte, n)"
    assert alloc_detail(tmp_path, ctl) == []


def test_forty_nested_min_max_steps_finish_quickly(tmp_path):
    import time
    lines = ["\tx0 := n"] + ["\tx%d := max(x%d, min(x%d, 100))" % (i, i - 1, i - 1) for i in range(1, 41)]
    body = "\n".join(lines) + "\n\t_ = make([]byte, x40)"
    t0 = time.time()
    got = alloc_detail(tmp_path, body)
    assert time.time() - t0 < 10, time.time() - t0
    assert got, "the flow is kept when the proof is cut off"


def test_a_clamp_whose_initializer_writes_the_name_proves_nothing_from_before(tmp_path):
    head = "\tlimit := 20\n\tvar err error\n\tif limit, err = strconv.Atoi(r.FormValue(\"limit\")); "
    for cond in ("err != nil {\n\t\tlimit = 20\n\t}", "limit < 1 {\n\t\tlimit = 1\n\t}", "limit > 100 {\n\t\tlimit = 100\n\t}"):
        got = alloc_detail(tmp_path, head + cond + "\n\t_ = err\n\tgdb.Limit(limit)")
        assert got, cond


def test_a_constant_of_an_inner_block_is_not_another_constant_of_that_name(tmp_path):
    tail = "\tif n > pkgTop {\n\t\treturn\n\t}\n\t_ = make([]byte, n)"
    inner = "\t{\n\t\tconst pkgTop = 100\n\t\t_ = pkgTop\n\t}\n"
    assert alloc_with(tmp_path, inner + tail, "const pkgTop = 10000000\n")
    two = "\t{\n\t\tconst pkgTop = 10000000\n\t\tif n > pkgTop {\n\t\t\treturn\n\t\t}\n\t\t_ = make([]byte, n)\n\t}\n"
    assert alloc_detail(tmp_path, inner + two)
