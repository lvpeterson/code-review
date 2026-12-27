"""No path in a scanned Go project reaches a network host: not through the scanner's own reads, and not through
the Go toolchain, which opens `use` and `replace` folders itself. See test_scanned_paths for the guard."""
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from checks import sca
from languages.go import gomod, helper, rules_inventory
from test_scanned_paths import MARK, OTHER_ROOT, guard  # noqa: F401  (guard is a fixture)


def _w(root: Path, rel: str, text: str) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


@pytest.mark.parametrize("ref", OTHER_ROOT)
def test_go_work_use_is_refused_with_a_note(tmp_path, guard, ref):  # noqa: F811
    _w(tmp_path, "go.work", f"go 1.21\nuse `{ref}`\nuse ./a\n")
    _w(tmp_path, "a/go.mod", "module a\n")
    guard()
    mods, notes = gomod.read_modules(tmp_path)
    assert [n for n in notes if n.startswith("go.work:2:") and ref in n and "not followed" in n], notes
    assert [m.in_workspace for m in mods] == [True]


@pytest.mark.parametrize("ref", OTHER_ROOT)
def test_replace_path_is_never_opened(tmp_path, guard, ref):  # noqa: F811
    _w(tmp_path, "go.mod", f"module a\nrequire x.y/z v1.0.0\nreplace x.y/z => `{ref}`\n")
    guard()
    [mod], _notes = gomod.read_modules(tmp_path)
    assert mod.replaces[0].new == ref


@pytest.mark.parametrize("ref", [r for r in OTHER_ROOT if not r.startswith("/")])
def test_folder_named_in_go_code_is_never_opened(tmp_path, guard, monkeypatch, ref):  # noqa: F811
    monkeypatch.setattr(rules_inventory, "_strings", lambda c: [ref])
    monkeypatch.setattr(rules_inventory, "_module", lambda m, f: "")
    name = next(iter(rules_inventory._DIR_MOUNTS))
    guard()
    call = SimpleNamespace(file="main.go", name=name, args=[])
    assert rules_inventory._mount_state(SimpleNamespace(root=tmp_path), call) in ("maybe", "missing")


HOSTILE = [
    f"replace x.y/z => \\\\{MARK}\\share",
    f"replace x.y/z => `//{MARK}/share`",
    f'replace x.y/z => "//{MARK}/share"',
    f'replace x.y/z => "\\\\\\\\{MARK}\\\\share"',
    f'replace x.y/z => "\\x2f\\x2f{MARK}/share"',
    f"replace x.y/z => /\\{MARK}/share",
    f"replace x.y/z => \\\\?\\UNC\\{MARK}\\share",
    f"replace x.y/z => \\??\\UNC\\{MARK}\\share",
    f"replace (\n\tx.y/z => \\\\{MARK}\\share\n)",
]
LOCAL = ["replace x.y/z => ../z", "replace x.y/z => ..\\z", 'replace x.y/z => "..\\\\xz"', "replace x.y/z => /home/me/z",
         "replace x.y/z => a.b/c v1.0.0 // see https://a.b//c", "// \\\\host\\share", "replace x.y/z => ./a?b"]


@pytest.mark.parametrize("line", HOSTILE)
def test_hostile_go_mod_is_found(tmp_path, line):
    _w(tmp_path, "testdata/m/go.mod", f"module a\n{line}\n")
    assert [p.split(":")[0] for p in gomod.network_paths(tmp_path)] == ["testdata/m/go.mod"]


@pytest.mark.parametrize("line", LOCAL)
def test_local_go_mod_is_not_hostile(tmp_path, line):
    _w(tmp_path, "go.mod", f"module a\n{line}\n")
    assert gomod.network_paths(tmp_path) == []


def test_mapped_network_drive_is_found(tmp_path, monkeypatch):
    monkeypatch.setattr(gomod, "drive_is_network", lambda letter: letter == "Z")
    _w(tmp_path, "go.work", "use Z:\\m\n")
    _w(tmp_path, "go.mod", "module a\nreplace x.y/z => C:\\m\n")
    assert gomod.network_paths(tmp_path) == ["go.work:1"]


@pytest.fixture
def go_ready(monkeypatch):
    monkeypatch.setattr(helper, "find_go", lambda: "go")
    monkeypatch.setattr(helper, "go_version", lambda go: (1, 26, 0))
    monkeypatch.setattr(helper, "find_helper", lambda: Path("go-ir"))
    monkeypatch.setattr(helper, "probe", lambda binary: None)


@pytest.mark.parametrize("name,line", [("go.mod", "replace x.y/z =>"), ("go.work", "use")])
def test_the_go_toolchain_is_not_started_on_a_hostile_project(tmp_path, go_ready, name, line):
    _w(tmp_path, "go.mod", "module a\n")
    _w(tmp_path, name, f"module a\n{line} \\\\{MARK}\\share\n")
    with pytest.raises(helper.PreflightError) as ex:
        helper.preflight(tmp_path, False)
    assert f"{name}:2" in str(ex.value) and "--allow-degraded" in str(ex.value)
    out = helper.preflight(tmp_path, True)
    assert out.binary is None and f"{name}:2" in out.reason


def test_the_go_toolchain_still_runs_on_an_ordinary_project(tmp_path, go_ready):
    _w(tmp_path, "go.mod", "module a\nreplace x.y/z => ./z\n")
    assert helper.preflight(tmp_path, False).binary == Path("go-ir")


@pytest.mark.parametrize("name", ["GO.WORK", "Go.Mod"])
def test_file_name_case_does_not_matter(tmp_path, name):
    """On Windows go opens GO.WORK when it looks for go.work."""
    _w(tmp_path, name, f'use "//{MARK}/share"\n')
    assert gomod.network_paths(tmp_path) == [f"{name}:1"]


def test_go_mod_that_cannot_be_read_counts(tmp_path):
    """Go may still be able to read it."""
    (tmp_path / "a" / "go.mod").mkdir(parents=True)     # reading a folder fails
    assert gomod.network_paths(tmp_path) == ["a/go.mod (cannot be read)"]


def test_go_mod_below_a_very_long_path_is_read(tmp_path):
    from core.links import exact
    deep = exact(str(tmp_path.resolve())) + os.sep + "d" * 200 + os.sep + "e" * 200
    os.makedirs(deep)
    with open(deep + os.sep + "go.mod", "w") as f:
        f.write(f"replace a.b/c => \\\\{MARK}\\share\n")
    opened = []
    real = open
    import builtins
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(builtins, "open", lambda p, *a, **k: (opened.append(str(p)), real(p, *a, **k))[1])
        [hit] = gomod.network_paths(tmp_path)
    assert hit.endswith("/go.mod:1")
    if os.name == "nt":
        assert all(p.startswith("\\\\?\\") for p in opened if p.endswith("go.mod"))


@pytest.mark.skipif(os.name != "nt", reason="junctions are a Windows feature")
def test_folders_linked_to_each_other_are_each_visited_once(tmp_path):
    """npm and pnpm workspaces link packages to each other with junctions."""
    import _winapi
    from core import links
    names = "abcde"
    for a in names:
        (tmp_path / a / "node_modules").mkdir(parents=True)
    for a in names:
        for b in names:
            if a != b:
                _winapi.CreateJunction(str(tmp_path / b), str(tmp_path / a / "node_modules" / b))
    assert len(list(links.folders(tmp_path))) == 1 + 2 * len(names)
    assert gomod.network_paths(tmp_path) == []
    assert sca._ignored_settings(tmp_path) == []
