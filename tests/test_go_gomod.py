"""Module inventory: go.mod, go.sum, go.work and vendor/modules.txt (text only)."""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from languages.go.gomod import GoModule, Replace, Require, read_modules


def _w(root: Path, rel: str, text: str, newline: str | None = None) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "w", encoding="utf-8", newline=newline) as fh:
        fh.write(text)


def _one(root: Path) -> GoModule:
    mods, notes = read_modules(root)
    assert notes == []
    assert len(mods) == 1
    return mods[0]


def test_single_line_directives(tmp_path):
    _w(tmp_path, "go.mod", (
        "module example.com/app // the app\n\n"
        "go 1.21\n"
        "require github.com/a/b v1.2.3\n"
        "require github.com/c/d v0.1.0 // indirect\n"
        "replace github.com/a/b v1.2.3 => github.com/fork/b v1.2.4\n"
        "replace github.com/c/d => ./local\n"
    ))
    m = _one(tmp_path)
    assert m.rel == "go.mod" and m.path == "example.com/app"
    assert m.go == ("1.21", 3)
    assert m.requires == (
        Require("github.com/a/b", "v1.2.3", 4, False),
        Require("github.com/c/d", "v0.1.0", 5, True),
    )
    assert m.replaces == (
        Replace("github.com/a/b", "v1.2.3", "github.com/fork/b", "v1.2.4", 6, "go.mod"),
        Replace("github.com/c/d", None, "./local", None, 7, "go.mod"),
    )
    assert not m.replaces[0].is_local and m.replaces[1].is_local
    assert m.sums is None and m.vendored is None and not m.in_workspace


def test_blocks_quotes_and_comments(tmp_path):
    _w(tmp_path, "go.mod", (
        'module "example.com/q"\n'
        "go 1.21.3\n"
        "require (\n"
        "\t// a comment line\n"
        "\tgithub.com/a/b v1.0.0\n"
        '\t"github.com/c/d" v2.0.0+incompatible // indirect\n'
        "\t`github.com/e/f` v0.0.0-20220314234659-1baeb1ce4c0b\n"
        ")\n"
        "replace (\n"
        "\tgithub.com/a/b => ../b\n"
        '\tgithub.com/c/d v2.0.0+incompatible => "github.com/x/d" v2.0.1\n'
        ")\n"
        "exclude github.com/a/b v0.9.0\n"
        "retract v1.0.1\n"
    ))
    m = _one(tmp_path)
    assert m.path == "example.com/q"
    assert m.go == ("1.21.3", 2)
    assert [(r.path, r.version, r.line, r.indirect) for r in m.requires] == [
        ("github.com/a/b", "v1.0.0", 5, False),
        ("github.com/c/d", "v2.0.0+incompatible", 6, True),
        ("github.com/e/f", "v0.0.0-20220314234659-1baeb1ce4c0b", 7, False),
    ]
    assert m.replaces[0] == Replace("github.com/a/b", None, "../b", None, 10, "go.mod")
    assert m.replaces[1] == Replace("github.com/c/d", "v2.0.0+incompatible", "github.com/x/d", "v2.0.1", 11, "go.mod")


def test_is_local_forms():
    def rep(new):
        return Replace("a", None, new, None, 1).is_local
    for local in ("./x", "../x", "/abs", "C:/x", "c:\\x", ".", ".."):
        assert rep(local), local
    for remote in ("github.com/x/y", "example.com/.hidden", "d/x"):
        assert not rep(remote), remote


def test_crlf_and_bom_parse_the_same(tmp_path):
    body = "module example.com/a\ngo 1.20\nrequire (\n\tgithub.com/a/b v1.0.0\n)\n"
    _w(tmp_path / "lf", "go.mod", body)
    _w(tmp_path / "crlf", "go.mod", "\ufeff" + body.replace("\n", "\r\n"), newline="")
    lf, crlf = _one(tmp_path / "lf"), _one(tmp_path / "crlf")
    assert (lf.path, lf.go, lf.requires) == (crlf.path, crlf.go, crlf.requires)
    assert crlf.path == "example.com/a" and crlf.requires[0].line == 4


def test_toolchain_forms(tmp_path):
    _w(tmp_path / "a", "go.mod", "module a\ngo 1.21\ntoolchain go1.22.3\n")
    _w(tmp_path / "b", "go.mod", "module b\ngo 1.21\ntoolchain default\n")
    _w(tmp_path / "c", "go.mod", "module c\n")
    mods, notes = read_modules(tmp_path)
    by = {m.rel: m for m in mods}
    assert notes == []
    assert by["a/go.mod"].toolchain == ("1.22.3", 3)
    assert by["b/go.mod"].toolchain is None
    assert by["c/go.mod"].go is None and by["c/go.mod"].toolchain is None


def test_missing_module_directive(tmp_path):
    _w(tmp_path, "go.mod", "go 1.21\n")
    assert _one(tmp_path).path == ""


def test_sorted_and_skipped_dirs(tmp_path):
    for rel in ("z/go.mod", "a/go.mod", "testdata/x/go.mod", "vendor/v/go.mod",
                "node_modules/n/go.mod", "svc/vendor/v/go.mod", ".hidden/go.mod"):
        _w(tmp_path, rel, "module m\n")
    mods, _ = read_modules(tmp_path)
    assert [m.rel for m in mods] == ["a/go.mod", "svc/go.mod"] or [m.rel for m in mods] == ["a/go.mod", "z/go.mod"]
    assert [m.rel for m in mods] == sorted(m.rel for m in mods)
    assert not any("testdata" in m.rel or "vendor" in m.rel or "node_modules" in m.rel for m in mods)


def test_go_sum_line_kinds(tmp_path):
    _w(tmp_path, "go.mod", "module a\n")
    _w(tmp_path, "go.sum", (
        "github.com/a/b v1.0.0 h1:abc=\n"
        "github.com/a/b v1.0.0/go.mod h1:def=\n"
        "github.com/c/d v2.0.0/go.mod h1:ghi=\n"
        "github.com/e/f v1.0.0/go.mod h1:jkl=\n"
        "github.com/e/f v1.0.0 h1:mno=\n"
    ))
    m = _one(tmp_path)
    assert m.sums == {
        ("github.com/a/b", "v1.0.0"): True,
        ("github.com/c/d", "v2.0.0"): False,
        ("github.com/e/f", "v1.0.0"): True,
    }


def test_go_sum_bad_line_gives_note(tmp_path):
    _w(tmp_path, "go.mod", "module a\n")
    _w(tmp_path, "go.sum", "github.com/a/b v1.0.0 h1:abc=\nbroken\n")
    mods, notes = read_modules(tmp_path)
    assert len(notes) == 1 and "go.sum" in notes[0] and "2" in notes[0]
    assert mods[0].sums[("github.com/a/b", "v1.0.0")] is True


def test_vendor_modules_txt(tmp_path):
    _w(tmp_path, "go.mod", "module a\n")
    _w(tmp_path, "vendor/modules.txt", (
        "# github.com/a/b v1.2.3\n"
        "## explicit; go 1.18\n"
        "github.com/a/b\n"
        "# github.com/c/d v1.0.0 => github.com/fork/d v1.0.5\n"
        "## explicit\n"
        "github.com/c/d\n"
        "# github.com/e/f v1.0.0 => ./local\n"
        "github.com/e/f\n"
    ))
    m = _one(tmp_path)
    assert m.vendored["github.com/a/b"] == "v1.2.3"
    assert m.vendored["github.com/c/d"] == "v1.0.5"
    assert m.vendored["github.com/e/f"] == "v1.0.0"
    assert "github.com/fork/d" not in m.vendored


def test_go_work_use_and_block(tmp_path):
    _w(tmp_path, "go.work", "go 1.21\nuse ./a\nuse (\n\t./b\n\t// c\n)\n")
    for d in ("a", "b", "c"):
        _w(tmp_path, f"{d}/go.mod", f"module {d}\n")
    _w(tmp_path, "go.work.sum", "github.com/x/y v1.0.0 h1:abc=\n")
    _w(tmp_path, "a/go.sum", "github.com/a/b v1.0.0/go.mod h1:def=\n")
    mods, notes = read_modules(tmp_path)
    assert notes == []
    by = {m.rel: m for m in mods}
    assert by["a/go.mod"].in_workspace and by["b/go.mod"].in_workspace
    assert not by["c/go.mod"].in_workspace
    assert by["a/go.mod"].sums == {("github.com/a/b", "v1.0.0"): False, ("github.com/x/y", "v1.0.0"): True}
    assert by["b/go.mod"].sums == {("github.com/x/y", "v1.0.0"): True}
    assert by["c/go.mod"].sums is None


def test_go_work_replace_overrides_go_mod(tmp_path):
    _w(tmp_path, "go.work", (
        "go 1.21\nuse ./a\n"
        "replace github.com/a/b v1.0.0 => ./vend/b\n"
        "replace github.com/n/m => github.com/fork/m v1.1.0\n"
    ))
    _w(tmp_path, "a/go.mod", (
        "module a\n"
        "replace github.com/a/b v1.0.0 => github.com/other/b v1.0.1\n"
        "replace github.com/a/b v2.0.0 => github.com/other/b v2.0.1\n"
        "replace github.com/n/m v1.0.0 => github.com/other/m v1.0.0\n"
        "replace github.com/k/k => github.com/kept/k v1.0.0\n"
    ))
    m = _one(tmp_path)
    got = {(r.old, r.old_version): (r.new, r.new_version) for r in m.replaces}
    assert got[("github.com/a/b", "v1.0.0")] == ("./vend/b", None)
    assert got[("github.com/a/b", "v2.0.0")] == ("github.com/other/b", "v2.0.1")
    assert ("github.com/n/m", "v1.0.0") not in got
    assert got[("github.com/n/m", None)] == ("github.com/fork/m", "v1.1.0")
    assert got[("github.com/k/k", None)] == ("github.com/kept/k", "v1.0.0")


def test_go_work_use_outside_root_is_a_note_and_not_followed(tmp_path):
    root = tmp_path / "root"
    _w(root, "go.work", "use ../outside\nuse ./ok\nuse ./missing\n")
    _w(root, "ok/go.mod", "module ok\n")
    _w(tmp_path, "outside/go.mod", "module outside\n")
    mods, notes = read_modules(root)
    assert [m.rel for m in mods] == ["ok/go.mod"] and mods[0].in_workspace
    assert any("outside" in n and "go.work" in n for n in notes)
    assert any("missing" in n for n in notes)


def test_go_work_use_resolves_from_its_own_folder(tmp_path):
    _w(tmp_path, "sub/go.work", "use ./m\n")
    _w(tmp_path, "sub/m/go.mod", "module m\n")
    _w(tmp_path, "m/go.mod", "module other\n")
    mods, notes = read_modules(tmp_path)
    by = {m.rel: m for m in mods}
    assert notes == []
    assert by["sub/m/go.mod"].in_workspace and not by["m/go.mod"].in_workspace


def test_bad_line_in_require_block_gives_note(tmp_path):
    _w(tmp_path, "go.mod", "module a\nrequire (\n\tgithub.com/a/b v1.0.0\n\tjustapath\n\tgithub.com/c/d v1.0.0\n)\n")
    mods, notes = read_modules(tmp_path)
    assert len(notes) == 1 and "go.mod" in notes[0] and "4" in notes[0]
    assert [r.path for r in mods[0].requires] == ["github.com/a/b", "github.com/c/d"]


def test_bad_single_line_replace_and_unterminated_quote(tmp_path):
    _w(tmp_path, "go.mod", 'module a\nreplace github.com/a/b v1.0.0\nrequire "github.com/c/d v1.0.0\n')
    mods, notes = read_modules(tmp_path)
    assert len(notes) == 2 and all("go.mod" in n for n in notes)


def test_unreadable_file_gives_note(tmp_path, monkeypatch):
    _w(tmp_path, "go.mod", "module a\n")
    _w(tmp_path, "b/go.mod", "module b\n")
    real = Path.read_bytes

    def fake(self):
        if self.parent == tmp_path and self.name == "go.mod":
            raise PermissionError("denied")
        return real(self)
    monkeypatch.setattr(Path, "read_bytes", fake)
    mods, notes = read_modules(tmp_path)
    assert [m.rel for m in mods] == ["b/go.mod"]
    assert len(notes) == 1 and "go.mod" in notes[0]


def test_never_executes_anything(tmp_path):
    _w(tmp_path, "go.mod", "module a\nrequire github.com/a/b v1.0.0\n")
    import subprocess
    orig = subprocess.Popen
    subprocess.Popen = lambda *a, **k: (_ for _ in ()).throw(AssertionError("spawned"))
    try:
        read_modules(tmp_path)
    finally:
        subprocess.Popen = orig


# -- links outside the scan root, blocks without a space, replace.file, has_sum_file -------------------------------
def _fake_resolve(monkeypatch, mapping):
    """Make Path.resolve send the listed paths somewhere else, as a symlink would."""
    real = Path.resolve

    def fake(self, *a, **k):
        for src, dst in mapping.items():
            if self == src:
                return dst
        return real(self, *a, **k)
    monkeypatch.setattr(Path, "resolve", fake)


def _spy_reads(monkeypatch):
    seen = []
    real = Path.read_bytes

    def fake(self):
        seen.append(self.as_posix())
        return real(self)
    monkeypatch.setattr(Path, "read_bytes", fake)
    return seen


@pytest.mark.parametrize("name", ["go.mod", "go.sum", "vendor/modules.txt", "go.work.sum"])
def test_linked_file_outside_root_gives_note_and_is_not_read(tmp_path, monkeypatch, name):
    root = tmp_path / "root"
    outside = tmp_path / "outside" / "secret.txt"
    _w(root, "go.mod", "module a\n")
    _w(tmp_path / "outside", "secret.txt", "module evil\n")
    if name == "go.mod":
        (root / "go.mod").unlink()
        _w(root, "x/go.mod", "module x\n")
        target = (root / "x" / "go.mod").resolve()
    else:
        _w(root, name, "github.com/a/b v1.0.0 h1:abc=\n" if name != "vendor/modules.txt" else "# github.com/a/b v1.0.0\n")
        if name == "go.work.sum":
            _w(root, "go.work", "use .\n")
        target = (root / name).resolve()
    _fake_resolve(monkeypatch, {target: outside.resolve()})
    seen = _spy_reads(monkeypatch)
    mods, notes = read_modules(root)
    linked = "x/go.mod" if name == "go.mod" else name
    assert not any(x.endswith(linked) for x in seen), seen
    assert any(name.split("/")[-1] in n and "outside" in n for n in notes), notes
    assert not any(m.path == "evil" for m in mods)


def test_linked_go_work_outside_root_gives_note(tmp_path, monkeypatch):
    root = tmp_path / "root"
    _w(root, "go.mod", "module a\n")
    _w(root, "go.work", "use .\n")
    _w(tmp_path / "outside", "w", "use .\n")
    target = (root / "go.work").resolve()
    _fake_resolve(monkeypatch, {target: (tmp_path / "outside" / "w").resolve()})
    seen = _spy_reads(monkeypatch)
    mods, notes = read_modules(root)
    assert not any(s.endswith("go.work") for s in seen)
    assert any("go.work" in n and "outside" in n for n in notes), notes
    assert not mods[0].in_workspace


def test_real_symlink_outside_root(tmp_path):
    root = tmp_path / "root"
    _w(tmp_path / "outside", "go.mod", "module evil\n")
    root.mkdir()
    try:
        os.symlink(tmp_path / "outside" / "go.mod", root / "go.mod")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not allowed here")
    mods, notes = read_modules(root)
    assert mods == [] and any("go.mod" in n and "outside" in n for n in notes)


def test_blocks_without_a_space(tmp_path):
    _w(tmp_path, "go.mod", (
        "module a\nrequire(\n\tgithub.com/a/b v1.0.0\n)\n"
        "replace(\n\tgithub.com/a/b => ../b\n)\n"))
    _w(tmp_path, "go.work", "use(\n\t.\n)\n")
    m = _one(tmp_path)
    assert [r.path for r in m.requires] == ["github.com/a/b"]
    assert [(r.old, r.new) for r in m.replaces] == [("github.com/a/b", "../b")]
    assert m.in_workspace


def test_work_replace_carries_its_own_file(tmp_path):
    _w(tmp_path, "go.work", "use ./a\nreplace github.com/x/y => ./y\n")
    _w(tmp_path, "a/go.mod", "module a\nreplace github.com/p/q => github.com/f/q v1.0.0\n")
    m = _one(tmp_path)
    by = {r.old: r for r in m.replaces}
    assert by["github.com/x/y"].file == "go.work" and by["github.com/x/y"].line == 2
    assert by["github.com/p/q"].file == "a/go.mod"


def test_has_sum_file_is_not_filled_by_go_work_sum(tmp_path):
    _w(tmp_path, "go.work", "use ./a\nuse ./b\n")
    _w(tmp_path, "go.work.sum", "github.com/x/y v1.0.0 h1:abc=\n")
    _w(tmp_path, "a/go.mod", "module a\n")
    _w(tmp_path, "b/go.mod", "module b\n")
    _w(tmp_path, "b/go.sum", "github.com/x/y v1.0.0 h1:abc=\n")
    mods, _ = read_modules(tmp_path)
    by = {m.rel: m for m in mods}
    assert by["a/go.mod"].sums == {("github.com/x/y", "v1.0.0"): True}
    assert by["a/go.mod"].has_sum_file is False
    assert by["b/go.mod"].has_sum_file is True


def test_unreadable_go_sum_still_counts_as_present(tmp_path, monkeypatch):
    _w(tmp_path, "go.mod", "module a\n")
    _w(tmp_path, "go.sum", "github.com/a/b v1.0.0 h1:abc=\n")
    real = Path.read_bytes

    def fake(self):
        if self.name == "go.sum":
            raise PermissionError("denied")
        return real(self)
    monkeypatch.setattr(Path, "read_bytes", fake)
    mods, notes = read_modules(tmp_path)
    assert mods[0].has_sum_file is True and mods[0].sums is None and len(notes) == 1
