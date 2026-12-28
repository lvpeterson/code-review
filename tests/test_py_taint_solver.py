from pyfix import make_tree
from checks.py.project import get_project, clear_project_cache
from checks.py.taint import analyze_function, Label

R = frozenset({Label("request", "t")})

def _hits(tmp_path, src, seeds=None, fn="f", req=frozenset()):
    clear_project_cache()
    make_tree(tmp_path, {"m.py": src})
    p = get_project(tmp_path)
    res = analyze_function(p, p.symbols("m")[fn], seeds or {}, lambda s: None, request_params=req)
    return {(h.spec.rule, h.node.lineno, bool(h.labels), h.constant) for h in res.hits}, res

def test_fstring_sql_from_param(tmp_path):
    hits, _ = _hits(tmp_path, "def f(q, cur):\n    cur.execute(f'SELECT {q}')\n", {"q": R})
    assert ("SQLI-001", 2, True, False) in hits

def test_bound_parameter_is_safe(tmp_path):
    hits, _ = _hits(tmp_path, "def f(q, cur):\n    cur.execute('SELECT ?', (q,))\n", {"q": R})
    assert not any(h[0] == "SQLI-001" and h[2] for h in hits)

def test_branch_sanitizer_does_not_clean(tmp_path):
    hits, _ = _hits(tmp_path, "def f(v, cur, c):\n    if c:\n        v = int(v)\n    cur.execute('x' + v)\n", {"v": R})
    assert ("SQLI-001", 4, True, False) in hits

def test_type_sanitizer_cleans(tmp_path):
    hits, _ = _hits(tmp_path, "def f(v, cur):\n    v = int(v)\n    cur.execute('x' + str(v))\n", {"v": R})
    assert not any(h[2] for h in hits)

def test_flask_global_request_source(tmp_path):
    hits, _ = _hits(tmp_path, "import os\nfrom flask import request\ndef f():\n    os.system(request.args['c'])\n")
    assert ("CMD-001", 4, True, False) in hits

def test_django_request_object_attrs(tmp_path):
    hits, _ = _hits(tmp_path, "import pickle\ndef f(request):\n    pickle.loads(request.body)\n", req=frozenset({"request"}))
    assert ("DESER-001", 3, True, False) in hits

def test_unresolved_call_is_conservative(tmp_path):
    hits, _ = _hits(tmp_path, "import os\nfrom ext import norm\ndef f(c):\n    os.system(norm(c))\n", {"c": R})
    assert ("CMD-001", 4, True, False) in hits

def test_constant_argument_flagged_constant(tmp_path):
    hits, _ = _hits(tmp_path, "import os\nCMD = 'ls'\ndef f():\n    os.system(CMD + ' -l')\n")
    assert ("CMD-001", 4, False, True) in hits

def test_upstream_source(tmp_path):
    hits, _ = _hits(tmp_path, "import requests, os\ndef f(u):\n    d = requests.get(u).json()\n    os.system(d['c'])\n")
    assert any(h[0] == "CMD-001" and h[2] for h in hits)

def test_self_store_recorded(tmp_path):
    _, res = _hits(tmp_path, "class C:\n    def f(self, v):\n        self.q = v\n", {"v": R}, fn="C.f")
    assert res.self_stores["q"] == R

# --- additional coverage ---------------------------------------------------

def test_stored_upstream_response(tmp_path):
    src = "import requests, os\ndef f(u):\n    r = requests.get(u)\n    os.system(r.json()['c'])\n"
    hits, _ = _hits(tmp_path, src)
    assert ("CMD-001", 4, True, False) in hits

def test_quote_in_one_branch_does_not_clean(tmp_path):
    src = "import os, shlex\ndef f(v, c):\n    if c:\n        v = shlex.quote(v)\n    os.system('x ' + v)\n"
    hits, _ = _hits(tmp_path, src, {"v": R})
    assert ("CMD-001", 5, True, False) in hits

def test_quote_cleans_cmd_but_not_path(tmp_path):
    src = "import os, shlex\ndef f(v):\n    w = shlex.quote(v)\n    os.system('x ' + w)\n    open(w)\n"
    hits, _ = _hits(tmp_path, src, {"v": R})
    assert not any(h[0] == "CMD-001" for h in hits)
    assert ("PATH-001", 5, True, False) in hits

def test_order_by_only_when_tainted(tmp_path):
    src = "def f(qs, s):\n    qs.order_by(User.name)\n    qs.order_by(s)\n"
    hits, _ = _hits(tmp_path, src, {"s": R})
    assert not any(h[0] == "SORT-001" and h[1] == 2 for h in hits)
    assert ("SORT-001", 3, True, False) in hits

def test_extra_reports_sql_and_order(tmp_path):
    src = "def f(qs, s):\n    qs.extra(where=[s], order_by=[s])\n"
    hits, _ = _hits(tmp_path, src, {"s": R})
    assert ("SQLI-001", 2, True, False) in hits and ("SORT-001", 2, True, False) in hits

def test_review_only_hit_kept(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {"m.py": "def f(c, u):\n    c.get(u)\n"})
    p = get_project(tmp_path)
    res = analyze_function(p, p.symbols("m")["f"], {"u": R}, lambda s: None)
    assert any(h.spec.review_only and h.labels for h in res.hits)

def test_loop_and_unpacking_and_with(tmp_path):
    src = ("import os\ndef f(items, cur):\n    for a, b in items:\n        os.system(b)\n"
           "    with open(items) as fh:\n        os.system(fh.read())\n")
    hits, _ = _hits(tmp_path, src, {"items": R})
    assert ("CMD-001", 4, True, False) in hits and ("CMD-001", 6, True, False) in hits

def test_loop_carried_taint(tmp_path):
    src = "import os\ndef f(v):\n    x = ''\n    for _ in range(3):\n        os.system(x)\n        x = v\n"
    hits, _ = _hits(tmp_path, src, {"v": R})
    assert ("CMD-001", 5, True, False) in hits

def test_comprehension_and_walrus(tmp_path):
    src = "import os\ndef f(v):\n    os.system(' '.join([p for p in v]))\n    if (w := v):\n        os.system(w)\n"
    hits, _ = _hits(tmp_path, src, {"v": R})
    assert ("CMD-001", 3, True, False) in hits and ("CMD-001", 5, True, False) in hits

def test_nested_function_param_binding(tmp_path):
    src = "import os\ndef f(v):\n    def g(a):\n        os.system(a)\n    g(v)\n"
    hits, _ = _hits(tmp_path, src, {"v": R})
    assert ("CMD-001", 4, True, False) in hits

def test_self_attr_read(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {"m.py": "import os\nclass C:\n    def f(self):\n        os.system(self.q)\n"})
    p = get_project(tmp_path)
    res = analyze_function(p, p.symbols("m")["C.f"], {}, lambda s: None, self_taint={"q": R})
    assert any(h.labels for h in res.hits)

def test_summary_none_on_resolved_callee_is_conservative(tmp_path):
    src = "import os\ndef h(x):\n    return x\ndef f(v):\n    os.system(h(v))\n"
    hits, _ = _hits(tmp_path, src, {"v": R})
    assert ("CMD-001", 5, True, False) in hits

def test_const_local_variable(tmp_path):
    src = "import os\ndef f():\n    c = 'ls'\n    os.system(c)\n"
    hits, _ = _hits(tmp_path, src)
    assert ("CMD-001", 4, False, True) in hits

def test_unknown_nonconstant_is_not_constant(tmp_path):
    src = "import os\ndef f():\n    os.system(build())\n"
    hits, res = _hits(tmp_path, src)
    assert ("CMD-001", 3, False, False) in hits
    assert res.unresolved_calls >= 1

def test_local_shadows_global_source(tmp_path):
    src = "import os\nfrom flask import request\ndef f(request):\n    os.system(request.args['c'])\n"
    hits, _ = _hits(tmp_path, src)
    assert not any(h[2] for h in hits)

def test_returns_taint(tmp_path):
    _, res = _hits(tmp_path, "def f(v):\n    return v.strip()\n", {"v": R})
    assert res.returns == R

def test_straight_line_reassign_cleans(tmp_path):
    hits, _ = _hits(tmp_path, "import os\ndef f(v):\n    v = 'ls'\n    os.system(v)\n", {"v": R})
    assert not any(h[2] for h in hits)

def test_try_except_keeps_taint(tmp_path):
    src = "import os\ndef f(v):\n    try:\n        v = int(v)\n    except ValueError:\n        pass\n    os.system('x' + v)\n"
    hits, _ = _hits(tmp_path, src, {"v": R})
    assert ("CMD-001", 7, True, False) in hits

def test_lambda_callback_param_bound(tmp_path):
    src = "import os\ndef f(v, pool):\n    pool.map(lambda a: os.system(a), v)\n"
    hits, _ = _hits(tmp_path, src, {"v": R})
    assert ("CMD-001", 3, True, False) in hits


# --- fix round 1 ---------------------------------------------------------------

def test_list_append_then_subprocess(tmp_path):
    src = "import subprocess\ndef f(v):\n    c = ['ls']\n    c.append(v)\n    subprocess.run(c)\n"
    hits, _ = _hits(tmp_path, src, {"v": R})
    assert ("CMD-001", 5, True, False) in hits

def test_empty_list_append_join(tmp_path):
    src = "import os\ndef f(v):\n    p = []\n    p.append(v)\n    os.system(' '.join(p))\n"
    hits, _ = _hits(tmp_path, src, {"v": R})
    assert ("CMD-001", 5, True, False) in hits

def test_extend_update_setdefault(tmp_path):
    src = ("import os\ndef f(v):\n    p = []\n    p.extend(v)\n    os.system(p)\n"
           "    d = {}\n    d.update(v)\n    os.system(d)\n"
           "    e = {}\n    e.setdefault('a', v)\n    os.system(e)\n")
    hits, _ = _hits(tmp_path, src, {"v": R})
    assert ("CMD-001", 5, True, False) in hits
    assert ("CMD-001", 8, True, False) in hits
    assert ("CMD-001", 11, True, False) in hits

def test_helper_mutation_not_constant(tmp_path):
    src = "import os\nfrom ext import h\ndef f(v):\n    l = ['a']\n    h(l, v)\n    os.system(l)\n"
    hits, _ = _hits(tmp_path, src, {"v": R})
    assert not any(h[0] == "CMD-001" and h[3] for h in hits)

def test_closure_sees_later_assignment(tmp_path):
    src = "import os\ndef f(v):\n    x = ''\n    def g():\n        os.system(x)\n    x = v\n    g()\n"
    hits, _ = _hits(tmp_path, src, {"v": R})
    assert ("CMD-001", 5, True, False) in hits

def test_try_handler_sees_intermediate_state(tmp_path):
    src = "import os\ndef f(v):\n    try:\n        x = v\n        x = 'a'\n    except Exception:\n        os.system(x)\n"
    hits, _ = _hits(tmp_path, src, {"v": R})
    assert ("CMD-001", 7, True, False) in hits

def test_same_named_nested_defs_union(tmp_path):
    src = ("import os\ndef f(v, c):\n    if c:\n        def g(a):\n            os.system(a)\n"
           "    else:\n        def g(a):\n            return a\n    g(v)\n")
    hits, _ = _hits(tmp_path, src, {"v": R})
    assert ("CMD-001", 5, True, False) in hits


def test_model_param_field_narrowing_by_declared_type(tmp_path):
    src = ("from pydantic import BaseModel\nclass B(BaseModel):\n    name: str\n    age: int\n"
           "def f(b: B, cur):\n    cur.execute('x' + b.name)\n    cur.execute('x' + b.age)\n")
    hits, _ = _hits(tmp_path, src, {"b": R})
    assert ("SQLI-001", 6, True, False) in hits and not any(h[1] == 7 and h[2] for h in hits)


def test_self_request_attr_is_request_source(tmp_path):
    src = "class V:\n    def f(self, cur):\n        cur.execute('x' + self.request.GET['q'])\n"
    clear_project_cache()
    make_tree(tmp_path, {"m.py": src})
    p = get_project(tmp_path)
    res = analyze_function(p, p.symbols("m")["V.f"], {}, lambda s: None,
                           request_params=frozenset({"self.request"}))
    assert any(h.labels for h in res.hits)
