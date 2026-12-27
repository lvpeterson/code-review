"""A link in the scanned tree that leads to a network host stops the scan before anything opens it.

No test makes a link to a host: hostile links are ordinary files whose link text is supplied by `fake_links`, and
the guard fails the test before any filesystem call that is handed a hostile path (they all contain MARK)."""
import os
from pathlib import Path

import pytest

import enumerator
import main
from checks.dnl.helper import PreflightError
from core import links
from test_scanned_paths import MARK, guard  # noqa: F401  (guard is a fixture)

NETWORK = [
    rf"\\{MARK}\share\x",
    f"//{MARK}/share/x",
    rf"\\?\UNC\{MARK}\share\x",
    rf"\??\UNC\{MARK}\share\x",
    rf"\\.\UNC\{MARK}\share",
    rf"\\?\unc\{MARK}\share",
    # Windows retries a link it cannot open with `C:\..` folded away, which leaves \\.\UNC\host
    rf"\\.\C:\..\UNC\{MARK}\share",
    rf"//?/C:/../UNC/{MARK}/share",
    rf"\\?\C:\..\UNC\{MARK}\share",
    rf"\\?\C:\a\.. \..\UNC\{MARK}\share",
    rf"\??\Volume{{1}}\..\UNC\{MARK}\share",
    rf"\\?\GLOBALROOT\Device\Mup\{MARK}\share",
]
# Windows only: an absolute link may be stored as a name in the kernel's own root, which holds several ways to a
# host. The link text does not tell such a name from a folder in the root of the drive, so all are refused.
ROOTED = [rf"\Device\Mup\{MARK}\share", rf"\GLOBAL??\UNC\{MARK}\share", rf"\DosDevices\UNC\{MARK}\share",
          rf"\Dfs\{MARK}\share", rf"/{MARK}/share"]


@pytest.fixture
def fake_links(monkeypatch):
    """fake_links({path: text}): the ordinary file or folder at `path` is seen as a link with that text."""
    real, table = links._link_text, {}

    def text(path, st):
        return table.get(os.path.normcase(path)) or real(path, st)
    monkeypatch.setattr(links, "_link_text", text)

    def add(mapping):
        for path, target in mapping.items():
            path = Path(path).resolve()
            path.parent.mkdir(parents=True, exist_ok=True)
            if not path.exists():
                path.write_text("")
            table[os.path.normcase(str(path))] = target
    return add


@pytest.fixture
def root(tmp_path):
    (tmp_path / "repo" / "src").mkdir(parents=True)
    (tmp_path / "repo" / "src" / "a.py").write_text("x = 1\n")
    return tmp_path / "repo"


@pytest.mark.parametrize("text", NETWORK)
def test_link_to_a_host_is_found_without_touching_it(root, fake_links, guard, text):  # noqa: F811
    fake_links({root / "src" / "l": text})
    guard()
    assert links.network_links(root) == [(os.path.join("src", "l"), text)]


@pytest.mark.parametrize("text", ["a.py", "./a.py", r"..\src\a.py", "missing", "l"])
def test_local_link_is_allowed(root, fake_links, text):
    fake_links({root / "src" / "l": text})
    assert links.network_links(root) == []


@pytest.mark.parametrize("text", ROOTED)
@pytest.mark.parametrize("windows", [True, False])
def test_rooted_link_is_refused_on_windows_only(monkeypatch, text, windows):
    monkeypatch.setattr(links, "_WINDOWS", windows)
    assert links._is_network(text) is windows


def _long(p: Path) -> str:
    return "\\\\?\\" + str(p) if os.name == "nt" else str(p)


@pytest.mark.parametrize("name", ["evil.", "evil ", "d" * 200 + os.sep + "e" * 200])
def test_folder_windows_programs_cannot_name_is_still_checked(root, monkeypatch, name):
    """A trailing dot or space, or a path over 260 characters, needs the \\\\?\\ form to be opened as written."""
    out = Path(os.path.realpath(root.parent)) / "lib"
    deep = str(out) + os.sep + name
    os.makedirs(_long(out) + os.sep + name)
    with open(_long(out) + os.sep + name + os.sep + "n", "w"):
        pass
    top = Path(os.path.realpath(root))
    (top / "j").write_text("")
    real, table = links._link_text, {str(top / "j"): deep, deep + os.sep + "n": rf"\\{MARK}\share"}
    monkeypatch.setattr(links, "_link_text", lambda p, st: table.get(p) or real(p, st))
    seen = []
    for fn in ("scandir", "lstat"):
        monkeypatch.setattr(links.os, fn, lambda p, _f=getattr(os, fn): (seen.append(str(p)), _f(p))[1])
    assert links.network_links(root) == [(deep + os.sep + "n", rf"\\{MARK}\share")]
    if os.name == "nt":
        assert seen and all(p.startswith("\\\\?\\") for p in seen)


def test_folders_that_differ_only_in_case_are_both_checked(root, monkeypatch):
    """Windows folders can be case-sensitive; here two links name one folder in two spellings."""
    listed = []
    real = os.scandir
    monkeypatch.setattr(links.os, "scandir", lambda p: (listed.append(str(p)), real(p))[1])
    top = Path(os.path.realpath(root))
    for n in ("Lib", "lib"):
        (root.parent / n).mkdir(exist_ok=True)
        (top / f"to_{ord(n[0])}").write_text("")
    real_text = links._link_text
    table = {str(top / f"to_{ord(n[0])}"): f"../{n}" for n in ("Lib", "lib")}
    monkeypatch.setattr(links, "_link_text", lambda p, st: table.get(p) or real_text(p, st))
    assert links.network_links(root) == []
    assert {os.path.basename(p) for p in listed} >= {"Lib", "lib"}


@pytest.mark.parametrize("error,stops", [(FileNotFoundError, False), (PermissionError, False), (OSError, True)])
def test_folder_that_cannot_be_listed(root, monkeypatch, error, stops):
    real = os.scandir

    def scandir(p):
        if str(p).endswith("src"):
            raise error("x")
        return real(p)
    monkeypatch.setattr(links.os, "scandir", scandir)
    assert bool(links.network_links(root)) is stops


def test_scan_stops_before_anything_reads_the_tree(root, fake_links, monkeypatch):
    fake_links({root / "l": rf"\\{MARK}\share"})
    for module in enumerator.LANGUAGE_MODULES.values():
        monkeypatch.setattr(module.detector, "detect_language", lambda *_: pytest.fail("detection ran"))
    with pytest.raises(PreflightError) as ex:
        enumerator.enumerate_target(root)
    text = str(ex.value)
    assert rf"l -> \\{MARK}\share" in text and "Remove" in text and "scan again" in text


def test_forced_language_is_checked_too(root, fake_links):
    fake_links({root / "l": rf"\\{MARK}\share"})
    with pytest.raises(PreflightError):
        enumerator.enumerate_target(root, force_language="python", force_framework="flask")


def test_command_line_exits_2(root, fake_links, monkeypatch, capsys):
    fake_links({root / "l": f"//{MARK}/share"})
    monkeypatch.setattr("sys.argv", ["main.py", str(root)])
    assert main.main() == 2
    assert f"l -> //{MARK}/share" in capsys.readouterr().err


def test_link_inside_a_skipped_folder_counts(root, fake_links):
    fake_links({root / "node_modules" / "p" / "l": rf"\\{MARK}\share", root / ".git" / "l": rf"\\{MARK}\share"})
    assert len(links.network_links(root)) == 2


def test_local_link_whose_target_is_a_network_link(root, fake_links, guard):  # noqa: F811
    out = root.parent / "lib"
    fake_links({root / "l": "../lib/next/x.py", out / "next": rf"\\{MARK}\share"})
    guard()
    assert links.network_links(root) == [(str(out.resolve() / "next"), rf"\\{MARK}\share")]


def test_folder_outside_the_root_reached_by_a_link_is_checked(root, fake_links):
    out = root.parent / "lib"
    fake_links({root / "l": "../lib", out / "deep" / "n": rf"\\{MARK}\share"})
    assert links.network_links(root) == [(str(out.resolve() / "deep" / "n"), rf"\\{MARK}\share")]


def test_too_large_outside_folder_stops_the_scan(root, fake_links, monkeypatch):
    out = root.parent / "lib"
    out.mkdir()
    for i in range(5):
        (out / f"{i}.txt").write_text("")
    fake_links({root / "l": "../lib"})
    assert links.network_links(root) == []
    monkeypatch.setattr(links, "_MAX_OUTSIDE", 3)
    [(link, why)] = links.network_links(root)
    assert "too many files to check" in why and link == str(out.resolve())


def test_link_that_cannot_be_read_stops_the_scan(root, fake_links):
    fake_links({root / "l": links.UNREADABLE})
    assert links.network_links(root) == [("l", links.UNREADABLE)]


def test_link_loop_ends(root, fake_links):
    fake_links({root / "a": "b", root / "b": "a"})
    assert links.network_links(root) == []


def test_target_text_cannot_drive_the_terminal(root, fake_links):
    fake_links({root / "l": f"//{MARK}/\x1b[2J"})
    with pytest.raises(PreflightError) as ex:
        enumerator.enumerate_target(root)
    assert "\x1b" not in str(ex.value)


@pytest.mark.parametrize("device,network", [
    (r"\Device\HarddiskVolume3", False),
    (r"\Device\LanmanRedirector\;Z:0000000000012345\host\share", True),
    (r"\Device\Mup\;WebDavRedirector\;Z:01\host\share", True),
    (r"\??\UNC\host\share", True),
    (r"\??\C:\some\folder", False),
    ("", False),
])
def test_mapped_drive_is_told_from_its_device_name(root, fake_links, monkeypatch, device, network):
    names = {"Z": device, "C": r"\Device\HarddiskVolume3"}
    monkeypatch.setattr(links, "_drive_device", lambda letter: names.get(letter.upper(), ""))
    assert links._is_network("Z:\\x") is network
    assert links._is_network(r"\\?\z:\x") is network


# reparse tags: name surrogates are links; OneDrive's are not
@pytest.mark.parametrize("tag,link", [(0xA000000C, True), (0xA0000003, True), (0x9000001A, False), (0x9000701A, False),
                                      (0x9000F01A, False), (0xA000001D, False), (0, False)])
def test_onedrive_entries_are_not_links(tag, link):
    from types import SimpleNamespace
    from core.fsutil import is_link
    assert is_link(SimpleNamespace(st_mode=0o100644, st_reparse_tag=tag)) is link


@pytest.mark.skipif(os.name != "nt", reason="junctions are a Windows feature")
def test_real_junctions(root):
    import _winapi
    out = root.parent / "lib"
    (out / "d").mkdir(parents=True)
    _winapi.CreateJunction(str(out), str(root / "j"))
    _winapi.CreateJunction(str(root), str(root / "src" / "loop"))
    text = links._link_text(str(root / "j"), os.lstat(root / "j"))
    assert text and text.lower().endswith("lib")
    assert links.network_links(root) == []


@pytest.mark.skipif(os.name == "nt", reason="on Windows, creating such a link already looks at its target")
def test_real_symlinks(root):
    os.symlink("a.py", root / "src" / "ok")
    os.symlink(f"//{MARK}/share", root / "src" / "bad")
    assert links.network_links(root) == [("src/bad", f"//{MARK}/share")]


# -- the scan target itself --------------------------------------------------

@pytest.mark.parametrize("below", ["", "sub"])
def test_target_that_is_or_is_under_a_hostile_link(root, fake_links, guard, monkeypatch, capsys, below):  # noqa: F811
    """`main.py clone/src` where the project made `src` a link to a host: stopped before the target is opened."""
    link = Path(os.path.realpath(root)) / MARK
    link.write_text("")
    real = links._link_text
    monkeypatch.setattr(links, "_link_text", lambda p, st: rf"\\{MARK}\share" if p == str(link) else real(p, st))
    lstat = os.lstat
    guard()
    monkeypatch.setattr(links.os, "lstat", lstat)   # reading the link itself is allowed; opening through it is not
    target = link / below if below else link
    monkeypatch.setattr("sys.argv", ["main.py", str(target)])
    assert main.main() == 2
    err = capsys.readouterr().err
    assert rf"{link} -> \\{MARK}\share" in err
    with pytest.raises(PreflightError):
        enumerator.enumerate_target(target)


def test_target_reached_through_a_local_link_still_scans(root, fake_links):
    fake_links({root.parent / "alias": "repo"})
    assert links.target_links(root.parent / "alias") == []
    assert links.target_links(root) == []
    assert links.target_links(root / "missing") == []
