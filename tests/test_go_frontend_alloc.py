"""Degraded Go front end: the alloc class (GO-RES-004), a request number used as a query limit or a size.

Each case is the body of one handler. ``HIT`` cases must give exactly one alloc flow at the marked line (every flow
of this front end is resolution ``name``, so the rule reports it at REVIEW); ``SILENT`` cases must give none: a bound
is only accepted when it is a proven constant UPPER bound on every path to the sink. ``WEAK`` cases keep the flow with
``via_unknown`` (a bound that is not a constant and not request controlled). The Go helper has the same cases in
tools/go-ir/internal/taint/alloc_test.go.
"""
import pytest

from languages.go.frontend_taint import extract_flows

IMPORTS = '"net/http"\n"strconv"\n"database/sql"\n"gorm.io/gorm"\n"go.mongodb.org/mongo-driver/mongo/options"\n"github.com/gin-gonic/gin"'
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
    "not_le": "\tif !(n <= 100) {\n\t\treturn\n\t}\n\t_ = make([]byte, n)",
    "panic": "\tif n > 100 {\n\t\tpanic(\"big\")\n\t}\n\t_ = make([]byte, n)",
    "http_error": "\tif n > 100 {\n\t\thttp.Error(w, \"x\", 400)\n\t\treturn\n\t}\n\t_ = make([]byte, n)",
    "continue_in_loop": "\tfor i := 0; i < 2; i++ {\n\t\tif n > 100 {\n\t\t\tcontinue\n\t\t}\n\t\t_ = make([]byte, n)\n\t}",
    "clamp_assign": "\tif n > 100 {\n\t\tn = 100\n\t}\n\t_ = make([]byte, n)",
    "clamp_assign_named": "\tif n > maxPage {\n\t\tn = maxPage\n\t}\n\t_ = make([]byte, n)",
    "clamp_both": "\tif n < 1 || n > 100 {\n\t\tn = 10\n\t}\n\t_ = make([]byte, n)",
    "clamp_else": "\tif n > 100 {\n\t\tn = 100\n\t} else if n < 1 {\n\t\tn = 1\n\t}\n\t_ = make([]byte, n)",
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
    "arith_after_check": "\tif n > 100 {\n\t\treturn\n\t}\n\t_ = make([]byte, n*1024)",
    "conv_after_check": "\tif n > 100 {\n\t\treturn\n\t}\n\t_ = make([]byte, int64(n))",
    "helper_clamp": "\t_ = make([]byte, clamp(n))",
    "helper_clamp_var": "\tlim := clamp(n)\n\t_ = make([]byte, lim)",
    "helper_clamp_two_args": "\tlim := clampTo(n, 100)\n\t_ = make([]byte, lim)",
    "len_of_data": '\titems := []string{r.FormValue("a")}\n\t_ = make([]string, len(items))',
    "cap_of_data": '\titems := []string{r.FormValue("a")}\n\t_ = make([]string, 0, cap(items))',
    "gorm_checked": "\tif n > 100 {\n\t\treturn\n\t}\n\tgdb.Limit(n)",
    "gorm_min": "\tgdb.Limit(min(n, 100))",
    "mongo_checked": "\tif n > 100 {\n\t\treturn\n\t}\n\to := options.Find()\n\to.SetLimit(int64(n))",
    "sql_checked": '\tif n > 100 {\n\t\treturn\n\t}\n\tdb.Query("SELECT id FROM t LIMIT ?", n)',
    "sql_other_placeholder": '\tdb.Query("SELECT id FROM t WHERE a = ? LIMIT 10", n)',
    "sql_other_placeholder_2": '\tdb.Query("SELECT id FROM t WHERE a = ? LIMIT ?", n, 10)',
    "sql_literal_limit": '\tdb.Query("SELECT id FROM t LIMIT 10 OFFSET ?", n)',
    "sql_no_limit": '\tdb.Query("SELECT id FROM t WHERE a = ?", n)',
    "sql_limit_in_string": '\tdb.Query("SELECT \'LIMIT ?\' FROM t WHERE a = ?", n)',
    "sql_not_constant": '\tq := "SELECT id FROM t LIMIT ?"\n\tq += r.FormValue("order")\n\tdb.Query(q, 5)',
    "struct_field": "\tvar q Query\n\tc.ShouldBindQuery(&q)\n\tif q.Limit > 100 {\n\t\treturn\n\t}\n\t_ = make([]byte, q.Limit)",
    "struct_field_clamp": "\tvar q Query\n\tc.ShouldBindQuery(&q)\n\tif q.Limit > maxPage {\n\t\tq.Limit = maxPage\n\t}\n\tgdb.Limit(q.Limit)",
    "struct_field_min": "\tvar q Query\n\tc.ShouldBindQuery(&q)\n\tq.Limit = min(q.Limit, 100)\n\tgdb.Limit(q.Limit)",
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
