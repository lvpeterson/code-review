from checks.javaengine.frontend import lower_file
from checks.javaengine import ir

BROKEN = '''package p;
@RestController
class C {
    @GetMapping("/ok")
    public String ok() { return "x"; }
    @GetMapping("/bad")
    public String bad() { return ((( ; }
    @GetMapping("/also-ok")
    public String alsoOk() { return "y"; }
}
'''

def test_error_region_marks_only_overlapping_methods():
    f = lower_file("C.java", BROKEN)
    assert f.parsed and f.error_regions
    by = {m.name: m.partial for m in f.types[0].methods}
    assert by["ok"] is False and by["bad"] is True and by["alsoOk"] is False

def test_garbage_file_is_unparsed_not_raised():
    f = lower_file("G.java", "}}}} this is not java {{{{")
    assert f.parsed is False and f.types == []

def test_overlaps():
    assert ir.overlaps([(5, 7)], 7, 9) and not ir.overlaps([(5, 7)], 8, 9)


def test_regions_merged_sorted_and_synthetics_partial():
    src = '''class D {
    static int X = 1;
    int a() { return 1; }
    int b() { Runnable r = () -> { int q = ((( ; }; return 2; }
    int c() { return 3; }
}
'''
    f = lower_file("D.java", src)
    regs = f.error_regions
    assert regs == sorted(regs)
    assert all(regs[i][1] < regs[i + 1][0] for i in range(len(regs) - 1))
    by = {m.name: m.partial for m in f.types[0].methods}
    assert by.get("a") is False
    assert by.get("b") is True
