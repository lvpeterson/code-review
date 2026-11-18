import os
from pyfix import make_tree
from checks.py.project import get_project, clear_project_cache
from checks.py.taint import analyze_function, Label
from checks.py.summaries import get_summaries

R = frozenset({Label("request", "t")})

def _run(tmp_path, files, mod, fn, seeds):
    clear_project_cache()
    make_tree(tmp_path, files)
    p = get_project(tmp_path)
    cache = get_summaries(p)
    res = analyze_function(p, p.symbols(mod)[fn], seeds, cache.summary)
    return {(h.module, h.node.lineno, h.spec.rule) for h in res.hits if h.labels}, cache

def test_sink_in_other_module_via_helper(tmp_path):
    hits, _ = _run(tmp_path, {
        "repo.py": "def find(cur, name):\n    cur.execute(f\"SELECT * FROM u WHERE n='{name}'\")\n",
        "views.py": "from repo import find\ndef v(cur, n):\n    find(cur, n)\n"}, "views", "v", {"n": R})
    assert ("repo", 2, "SQLI-001") in hits

def test_param_to_return_through_helper(tmp_path):
    hits, _ = _run(tmp_path, {"m.py": "import os\ndef wrap(x):\n    return 'echo ' + x\ndef v(c):\n    os.system(wrap(c))\n"},
                   "m", "v", {"c": R})
    assert ("m", 5, "CMD-001") in hits

def test_service_instance_and_self_attribute(tmp_path):
    hits, _ = _run(tmp_path, {"svc.py":
        "class Svc:\n    def __init__(self, cur):\n        self.cur = cur\n"
        "    def set(self, q):\n        self.q = q\n    def run(self):\n        self.cur.execute('x' + self.q)\n"
        "def v(cur, q):\n    s = Svc(cur)\n    s.set(q)\n    s.run()\n"}, "svc", "v", {"q": R})
    assert ("svc", 7, "SQLI-001") in hits

def test_mutual_recursion_terminates_and_reports(tmp_path):
    hits, _ = _run(tmp_path, {
        "a.py": "from b import g\ndef f(x, n):\n    if n:\n        return g(x, n - 1)\n",
        "b.py": "import os\nfrom a import f\ndef g(x, n):\n    os.system(x)\n    return f(x, n)\n"}, "a", "f", {"x": R})
    assert ("b", 4, "CMD-001") in hits

def test_kwargs_unpacking_is_conservative(tmp_path):
    hits, _ = _run(tmp_path, {"m.py": "import os\ndef h(**kw):\n    os.system(kw['c'])\ndef v(d):\n    h(**d)\n"},
                   "m", "v", {"d": R})
    assert ("m", 3, "CMD-001") in hits

def test_budget_cut_off_note_and_conservative(tmp_path, monkeypatch):
    monkeypatch.setenv("APPSEC_PY_TAINT_MAX_FUNCTIONS", "1")
    hits, cache = _run(tmp_path, {"m.py": "import os\ndef h(x):\n    return x\ndef k(x):\n    return h(x)\ndef v(c):\n    os.system(k(c))\n"},
                       "m", "v", {"c": R})
    assert ("m", 7, "CMD-001") in hits and cache.cut_off and "budget" in cache.cut_off_note()

# --- additional coverage ------------------------------------------------------

def test_param_to_param_mutation(tmp_path):
    hits, _ = _run(tmp_path, {"m.py": "import os\ndef h(l, v):\n    l.append(v)\n"
                              "def f(v):\n    l = ['a']\n    h(l, v)\n    os.system(l)\n"}, "m", "f", {"v": R})
    assert ("m", 7, "CMD-001") in hits

def test_direct_recursion_terminates(tmp_path):
    hits, _ = _run(tmp_path, {"m.py": "import os\ndef r(x, n):\n    if n:\n        return r(x, n - 1)\n    os.system(x)\n"
                              "def v(c):\n    r(c, 3)\n"}, "m", "v", {"c": R})
    assert ("m", 5, "CMD-001") in hits

def test_depends_service_param(tmp_path):
    hits, _ = _run(tmp_path, {"m.py": "from fastapi import Depends\nimport os\n"
                              "class Svc:\n    def go(self, x):\n        os.system(x)\n"
                              "def v(c, s: Svc = Depends(Svc)):\n    s.go(c)\n"}, "m", "v", {"c": R})
    assert ("m", 5, "CMD-001") in hits

def test_depends_without_annotation(tmp_path):
    hits, _ = _run(tmp_path, {"m.py": "from fastapi import Depends\nimport os\n"
                              "class Svc:\n    def go(self, x):\n        os.system(x)\n"
                              "def v(c, s=Depends(Svc)):\n    s.go(c)\n"}, "m", "v", {"c": R})
    assert ("m", 5, "CMD-001") in hits

def test_self_method_and_super_and_class_call(tmp_path):
    src = ("import os\nclass B:\n    def base(self, x):\n        os.system(x)\n"
           "class C(B):\n    def a(self, x):\n        self.b(x)\n    def b(self, x):\n        super().base(x)\n"
           "def v(c):\n    C().a(c)\n"
           "def w(c):\n    B.base(B(), c)\n")
    hits, _ = _run(tmp_path, {"m.py": src}, "m", "v", {"c": R})
    assert ("m", 4, "CMD-001") in hits
    hits, _ = _run(tmp_path, {"m.py": src}, "m", "w", {"c": R})
    assert ("m", 4, "CMD-001") in hits

def test_attribute_typed_by_constructor(tmp_path):
    src = ("import os\nclass Repo:\n    def find(self, x):\n        os.system(x)\n"
           "class Svc:\n    def __init__(self):\n        self.repo = Repo()\n    def get(self, x):\n        self.repo.find(x)\n"
           "def v(c):\n    Svc().get(c)\n")
    hits, _ = _run(tmp_path, {"m.py": src}, "m", "v", {"c": R})
    assert ("m", 4, "CMD-001") in hits

def test_module_level_instance(tmp_path):
    hits, _ = _run(tmp_path, {
        "svc.py": "import os\nclass S:\n    def go(self, x):\n        os.system(x)\nsvc = S()\n",
        "views.py": "from svc import svc\ndef v(c):\n    svc.go(c)\n"}, "views", "v", {"c": R})
    assert ("svc", 4, "CMD-001") in hits

def test_sanitizer_inside_callee_survives_boundary(tmp_path):
    src = ("import os, shlex\ndef clean(x):\n    return shlex.quote(x)\n"
           "def v(c):\n    os.system(clean(c))\n"
           "def w(c):\n    cur.execute(clean(c))\n")
    hits, _ = _run(tmp_path, {"m.py": src}, "m", "v", {"c": R})
    assert ("m", 5, "CMD-001") not in hits
    hits, _ = _run(tmp_path, {"m.py": src}, "m", "w", {"c": R})
    assert ("m", 7, "SQLI-001") in hits

def test_sanitizer_in_caller_before_callee_sink(tmp_path):
    src = ("import os, shlex\ndef run(x):\n    os.system(x)\n"
           "def v(c):\n    run(shlex.quote(c))\n")
    hits, _ = _run(tmp_path, {"m.py": src}, "m", "v", {"c": R})
    assert ("m", 3, "CMD-001") not in hits

def test_class_level_source_in_other_method(tmp_path):
    src = ("import os\nfrom flask import request\nclass C:\n    def load(self):\n        self.q = request.args['q']\n"
           "    def run(self):\n        os.system(self.q)\n")
    clear_project_cache()
    make_tree(tmp_path, {"m.py": src})
    p = get_project(tmp_path)
    cache = get_summaries(p)
    run = p.symbols("m")["C.run"]
    res = analyze_function(p, run, {}, cache.summary, self_taint=cache.self_taint(run))
    assert any(h.labels for h in res.hits)

def test_keyword_arguments_map_to_params(tmp_path):
    hits, _ = _run(tmp_path, {"m.py": "import os\ndef h(a, *, b):\n    os.system(b)\ndef v(c):\n    h('x', b=c)\n"},
                   "m", "v", {"c": R})
    assert ("m", 3, "CMD-001") in hits

def test_constant_argument_does_not_report(tmp_path):
    hits, _ = _run(tmp_path, {"m.py": "import os\ndef h(a):\n    os.system(a)\ndef v(c):\n    h('ls')\n"},
                   "m", "v", {"c": R})
    assert ("m", 3, "CMD-001") not in hits

def test_summary_shape(tmp_path):
    _, cache = _run(tmp_path, {"m.py": "import os\ndef h(a, b):\n    os.system(a)\n    return b\n"},
                    "m", "h", {})
    p = get_project(tmp_path)
    s = cache.summary(p.symbols("m")["h"])
    assert s.param_to_return == frozenset({"p1"})
    assert [ps.param for ps in s.param_sinks] == ["p0"]

def test_self_attribute_flows_through_helper_methods(tmp_path):
    src = ("import os\nclass C:\n    def put(self, q):\n        self.q = q\n"
           "    def go(self):\n        self.fire()\n    def fire(self):\n        os.system(self.q)\n"
           "def v(c):\n    o = C()\n    o.put(c)\n    o.go()\n")
    hits, _ = _run(tmp_path, {"m.py": src}, "m", "v", {"c": R})
    assert ("m", 8, "CMD-001") in hits

def test_zero_budget_stays_conservative(tmp_path, monkeypatch):
    monkeypatch.setenv("APPSEC_PY_TAINT_MAX_FUNCTIONS", "0")
    hits, cache = _run(tmp_path, {"m.py": "import os\ndef w(x):\n    return x\ndef v(c):\n    os.system(w(c))\n"},
                       "m", "v", {"c": R})
    assert ("m", 5, "CMD-001") in hits and cache.cut_off
    assert "0 functions" in cache.cut_off_note()

# --- fix round 1 ---------------------------------------------------------------

def test_deep_linear_chain_is_found(tmp_path):
    n = 500
    lines = ["import os"]
    for i in range(n):
        lines.append(f"def f{i}(x):\n    return f{i + 1}(x)")
    lines.append(f"def f{n}(x):\n    os.system(x)")
    hits, cache = _run(tmp_path, {"m.py": "\n".join(lines) + "\n"}, "m", "f0", {"x": R})
    assert ("m", 1 + 2 * n + 2, "CMD-001") in hits
    assert not cache.failed and cache.failed_note() is None

def _graph_hits(tmp_path):
    n = 2000
    lines = ["import os"]
    for i in range(n):
        back = f"\n    if x:\n        f{i - 50}(x)" if i % 50 == 0 and i else ""
        lines.append(f"def f{i}(x):{back}\n    return f{i + 1}(x)")
    lines.append(f"def f{n}(x):\n    os.system(x)")
    hits, cache = _run(tmp_path, {"m.py": "\n".join(lines) + "\n"}, "m", "f0", {"x": R})
    return hits, cache

def test_large_graph_with_back_edges_is_deterministic(tmp_path):
    h1, c1 = _graph_hits(tmp_path / "a")
    h2, c2 = _graph_hits(tmp_path / "b")
    assert h1 == h2 and len(h1) == 1 and not c1.failed and not c1.non_converged

def test_failed_analysis_is_reported_and_class_stores_conservative(tmp_path, monkeypatch):
    import checks.py.summaries as S
    real = S.analyze_function

    def boom(project, sym, *a, **k):
        if sym.qualname in ("C.load", "g"):
            raise RuntimeError("injected")
        return real(project, sym, *a, **k)

    monkeypatch.setattr(S, "analyze_function", boom)
    src = ("import os\nclass C:\n    def load(self):\n        self.q = 'x'\n"
           "    def run(self):\n        os.system(self.q)\n"
           "def g(x):\n    return x\ndef v(c):\n    os.system(g(c))\n")
    clear_project_cache()
    make_tree(tmp_path, {"m.py": src})
    p = get_project(tmp_path)
    cache = get_summaries(p)
    run = p.symbols("m")["C.run"]
    res = analyze_function(p, run, {}, cache.summary, self_taint=cache.self_taint(run))
    assert any(h.labels for h in res.hits)  # failed method's stores are unknown, not clean
    assert any(l.kind == "unknown" for h in res.hits for l in h.labels)
    res = analyze_function(p, p.symbols("m")["v"], {"c": R}, cache.summary)
    assert any(h.labels for h in res.hits)
    assert "2 Python functions could not be analyzed" in cache.failed_note()

def test_classmethod_via_class_and_cls(tmp_path):
    src = ("import os\nclass S:\n    @classmethod\n    def go(cls, x):\n        os.system(x)\n"
           "    @classmethod\n    def via(cls, x):\n        cls.go(x)\n"
           "    @staticmethod\n    def st(x):\n        os.system(x)\n"
           "def v(c):\n    S.go(c)\ndef w(c):\n    S.via(c)\ndef u(c):\n    S.st(c)\n")
    for fn in ("v", "w", "u"):
        hits, _ = _run(tmp_path, {"m.py": src}, "m", fn, {"c": R})
        assert any(h[2] == "CMD-001" for h in hits), fn

def test_non_converged_cycle_is_noted(tmp_path, monkeypatch):
    import checks.py.summaries as S
    monkeypatch.setattr(S, "_MIN_ITER_CAP", 1)
    monkeypatch.setattr(S, "_ITER_FACTOR", 0)
    src = ("import os\ndef a(x):\n    return b(x)\ndef b(x):\n    return c(x)\ndef c(x):\n    os.system(x)\n    return a(x)\n")
    _, cache = _run(tmp_path, {"m.py": src}, "m", "a", {"x": R})
    assert cache.non_converged and "did not converge" in cache.cut_off_note()
