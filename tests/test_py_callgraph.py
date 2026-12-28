import ast
from pyfix import make_tree
from checks.py.project import get_project, clear_project_cache
from checks.py.callgraph import (callees, resolve_call, call_name, find_method,
                                 class_bases, enclosing_class)

def _p(tmp_path, files):
    clear_project_cache()
    return get_project(make_tree(tmp_path, files))

def test_plain_imported_and_module_attr_calls(tmp_path):
    p = _p(tmp_path, {
        "svc.py": "def load(x):\n    return x\n",
        "h.py": "import svc\nfrom svc import load\ndef helper(): pass\n"
                "def view(v):\n    helper()\n    load(v)\n    svc.load(v)\n",
    })
    names = [(s.module, s.qualname) for s in callees(p, p.symbols("h")["view"])]
    assert names == [("h", "helper"), ("svc", "load")]

def test_self_super_and_inherited_methods(tmp_path):
    p = _p(tmp_path, {"c.py":
        "class Base:\n    def check(self): pass\n    def run(self): pass\n"
        "class Child(Base):\n    def run(self):\n        self.check()\n        super().run()\n"})
    got = [s.qualname for s in callees(p, p.symbols("c")["Child.run"])]
    assert got == ["Base.check", "Base.run"]
    assert find_method(p, p.symbols("c")["Child"], "check").qualname == "Base.check"

def test_class_instantiation_resolves_to_class(tmp_path):
    p = _p(tmp_path, {"c.py": "class Svc:\n    pass\ndef f():\n    Svc()\n"})
    assert [s.qualname for s in callees(p, p.symbols("c")["f"])] == ["Svc"]

def test_unresolved_call_name_is_qualified(tmp_path):
    p = _p(tmp_path, {"m.py": "import jwt as j\ndef f(t):\n    j.decode(t)\n"})
    sym = p.symbols("m")["f"]
    call = next(n for n in ast.walk(sym.node) if isinstance(n, ast.Call))
    assert resolve_call(p, sym, call) is None
    assert call_name(p, sym, call) == "jwt.decode"

def test_recursive_function_terminates(tmp_path):
    p = _p(tmp_path, {"r.py": "def f(n):\n    return f(n - 1)\n"})
    assert [s.qualname for s in callees(p, p.symbols("r")["f"])] == ["f"]

def test_cyclic_inheritance_and_cross_module_bases(tmp_path):
    p = _p(tmp_path, {
        "a.py": "from b import B\nclass A(B):\n    pass\n",
        "b.py": "from a import A\nclass B(A):\n    def go(self): pass\n",
    })
    a = p.symbols("a")["A"]
    assert [s.qualname for s in class_bases(p, a)] == ["B"]
    assert find_method(p, a, "go").qualname == "B.go"
    assert find_method(p, a, "missing") is None

def test_assign_not_callee_and_nested_function_and_enclosing(tmp_path):
    p = _p(tmp_path, {"m.py":
        "X = make()\ndef g(): pass\n"
        "class C:\n    def m(self):\n        X()\n        def inner():\n            g()\n        inner()\n"
        "    @classmethod\n    def k(cls):\n        cls.m(cls)\n"})
    syms = p.symbols("m")
    assert [s.qualname for s in callees(p, syms["C.m"])] == ["g"]
    assert enclosing_class(p, syms["C.m"]).qualname == "C"
    assert enclosing_class(p, syms["g"]) is None
    assert [s.qualname for s in callees(p, syms["C.k"])] == ["C.m"]

def test_non_chain_call_name_empty(tmp_path):
    p = _p(tmp_path, {"m.py": "def f(x):\n    x()()\n    (lambda: 1)()\n"})
    sym = p.symbols("m")["f"]
    calls = [n for n in ast.walk(sym.node) if isinstance(n, ast.Call)]
    assert sorted(call_name(p, sym, c) for c in calls) == ["", "", "x"]
