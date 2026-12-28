"""The installed `next` version of one app, read from its lock file, and whether a published middleware
bypass is known to reach it (CVE-2025-29927 and later ones).

`installed()` gives a version only when nothing leaves it in doubt. Anything unexpected -- a second kind of
lock file, an alias, a link, an override that disagrees, a stale or unreadable file -- gives no version and
the reason. The files are data: they are size-limited, links are not followed and nothing is run.
"""
from __future__ import annotations

import fnmatch
import json
import os
import re
import stat
from pathlib import Path
from urllib.parse import unquote, urlsplit

from core.fsutil import is_link

MAX_BYTES = 32 * 1024 * 1024
# The advisories by which a request goes around middleware on ordinary setups, as read on CHECKED
# (affected from, up to the first release without it):
#   CVE-2024-51479  9.5.5 to 14.2.15       path-based checks
#   CVE-2025-29927  12.0.0 to 12.3.5, 13.0.0 to 13.5.9, 14.0.0 to 14.2.25, 15.0.0 to 15.2.3
#   CVE-2026-44575  15.2.0 to 15.5.16, 16.0.0 to 16.2.5   App Router `.rsc` URLs
#   CVE-2026-45109  15.2.0 to 15.5.18, 16.0.0 to 16.2.6   the same with Turbopack
#   CVE-2026-44574  15.4.0 to 15.5.16, 16.0.0 to 16.2.5   dynamic routes
# Those that need a special setup never leave a route protected, so they set no version here but for
# CVE-2026-64642 (`i18n` with one locale, Turbopack), which 16.2.11 also covers: CVE-2026-44573 and
# CVE-2026-64642 need `i18n`, CVE-2026-154809 a matcher with `has` or `missing`.
CHECKED = "2026-12-28"
_FIRST_FIXED = {14: (2, 25), 15: (5, 18), 16: (2, 11)}  # 13.x and older have no release without them
_NO_ADVISORY = 17  # no advisory names this major or a later one
FIXED = (", ".join(f"{major}.{a}.{b}" for major, (a, b) in list(_FIRST_FIXED.items())[:-1])
         + " and {}.{}.{} in their majors, none in 13.x or older, and releases from {}.0.0 have no known bypass "
           "as of {}".format(max(_FIRST_FIXED), *_FIRST_FIXED[max(_FIRST_FIXED)], _NO_ADVISORY, CHECKED))
_VERSION = re.compile(r"(\d+)\.(\d+)\.(\d+)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?", re.ASCII)
_KINDS = {"package-lock.json": "npm", "npm-shrinkwrap.json": "npm", "pnpm-lock.yaml": "pnpm",
          "yarn.lock": "yarn", "bun.lock": "bun", "bun.lockb": "bun"}
_DEPS = ("dependencies", "devDependencies", "optionalDependencies")
_NEXT_KEY = re.compile(r"(?:^|/|>)next(?:@|$)")
_CATALOG = re.compile(r"catalog:[\w.-]*", re.ASCII)


class _Unreadable(Exception):
    pass


def fixed(version: str) -> bool:
    """A release that no listed advisory reaches. A pre-release or build suffix is not shown to be one."""
    m = _VERSION.fullmatch(version)
    if not m or m.group(4) or m.group(5):
        return False
    major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3))
    return major >= _NO_ADVISORY or major in _FIRST_FIXED and (minor, patch) >= _FIRST_FIXED[major]


def unlisted(version: str) -> bool:
    """A release of a major no advisory names: nothing is known against it, which is not a fix."""
    return fixed(version) and int(version.split(".")[0]) >= _NO_ADVISORY


def line_fix(version: str) -> str:
    """What the release line of a plain version offers."""
    major = int(version.split(".")[0])
    if major >= _NO_ADVISORY:
        return f"releases from {_NO_ADVISORY}.0.0 have no known bypass as of {CHECKED}"
    if major not in _FIRST_FIXED:
        return f"{major}.x has no fixed version"
    return "the first fixed version of {0}.x is {0}.{1}.{2}".format(major, *_FIRST_FIXED[major])


def _exact(spec: str) -> str | None:
    """The one version a request names (`14.2.25`, `=14.2.25`), None for anything else."""
    version = spec.removeprefix("=")
    return version if _VERSION.fullmatch(version) else None


def installed(root: Path, app: str) -> tuple[str | None, str]:
    """(version, where it was read) for the app folder `app` below `root`, or (None, why none could be)."""
    try:
        return _installed(Path(root), app)
    except _Unreadable as ex:
        return None, str(ex)
    except Exception as ex:  # odd data must not stop the scan; no version is the safe answer
        return None, f"a file could not be read ({type(ex).__name__})"


# -- files ------------------------------------------------------------------------

def _lstat(path: Path):
    try:
        return os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return None
    except (OSError, ValueError):
        raise _Unreadable(f"{path.name} cannot be checked") from None


def _text(path: Path) -> str | None:
    """The file's text, None when there is none."""
    st = _lstat(path)
    if st is None:
        return None
    if is_link(st) or not stat.S_ISREG(st.st_mode):
        raise _Unreadable(f"{path.name} is a link or not a file")
    try:
        with open(path, "rb") as f:
            raw = f.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise _Unreadable(f"{path.name} is too large")
        return raw.decode("utf-8-sig")
    except (OSError, UnicodeDecodeError):
        raise _Unreadable(f"{path.name} cannot be read") from None


def _json(path: Path) -> dict | None:
    text = _text(path)
    if text is None:
        return None
    try:
        data = json.loads(text)
    except ValueError:
        data = None
    if not isinstance(data, dict):
        raise _Unreadable(f"{path.name} is not a JSON object")
    return data


def _map(data, key) -> dict:
    value = data.get(key, {})
    if not isinstance(value, dict):
        raise _Unreadable(f"`{key}` is not an object")
    return value


# matched against a line without its trailing spaces: no two parts can share a run of spaces
_LINE = re.compile(r"""( *)('(?:[^']|'')*'|"[^"\\]*"|[^\s'"#&*!|>{\[\-?<][^:]*?|-[^\s:][^:]*?):(?: +([^ ].*))?""")


def _scalar(text: str) -> str:
    if text[:1] in ("'", '"'):
        if len(text) < 2 or text[-1] != text[0] or "\\" in text:
            raise _Unreadable("a quoted value could not be read")
        return text[1:-1].replace("''", "'")
    if text[:1] in "&*!|>{[%@`" or " #" in text:
        raise _Unreadable("a YAML value could not be read")
    return text


def _yaml(text: str, wanted: tuple, name: str) -> dict:
    """The top-level keys `wanted` of a block-style YAML mapping. Other sections are skipped; anything else
    unexpected gives up."""
    out, seen, stack, skipping = {}, set(), [], True
    for line in text.replace("\r\n", "\n").split("\n"):
        bare = line.strip()
        if not bare or bare.startswith("#"):
            continue
        indented = line[0] in " \t"
        if skipping and (indented or bare.startswith("- ")):
            continue
        m = _LINE.fullmatch(line.rstrip(" "))
        if not m:
            raise _Unreadable(f"{name} has a line that could not be read")
        indent, key, value = len(m.group(1)), _scalar(m.group(2)), m.group(3)
        if not indent:
            if key in seen:
                raise _Unreadable(f"{name} has `{key}` twice")
            seen.add(key)
            skipping = key not in wanted
            if skipping:
                continue
            stack = [(-1, None, out)]
        while stack[-1][0] >= indent:
            stack.pop()
        _, child, parent = stack[-1]
        if child is None:
            stack[-1] = (stack[-1][0], indent, parent)
        elif child != indent:
            raise _Unreadable(f"{name} is indented unexpectedly")
        if key in parent:
            raise _Unreadable(f"{name} has `{key}` twice")
        if value is None or value == "{}":
            parent[key] = {}
            if value is None:
                stack.append((indent, None, parent[key]))
        else:
            parent[key] = _scalar(value)
            stack.append((indent, -1, {}))  # a scalar has no children
    return out


# -- what package.json says ---------------------------------------------------------

def _overrides(data: dict, out: list, patched: list, depth=0) -> None:
    """Every value an override or resolution gives `next`, and whether something patches it."""
    for key, value in data.items():
        if _NEXT_KEY.search(key):
            if isinstance(value, dict) and depth < 20:
                if "." in value:
                    out.append(value["."])
                _overrides(value, out, patched, depth + 1)
            else:
                out.append(value)
        elif isinstance(value, dict):
            if depth >= 20:
                raise _Unreadable("overrides are nested too deeply")
            _overrides(value, out, patched, depth + 1)


def _patches(data: dict, patched: list) -> None:
    if any(_NEXT_KEY.search(k) for k in data):
        patched.append(True)


def _spec(manifest: dict) -> str | None:
    """What a package.json asks of `next`, None when it does not."""
    specs = [_map(manifest, f)["next"] for f in _DEPS if "next" in _map(manifest, f)]
    if not specs:
        return None
    spec = specs[0]
    if any(s != spec for s in specs) or not isinstance(spec, str) or "/" in spec \
            or ":" in spec and not _CATALOG.fullmatch(spec):
        raise _Unreadable("package.json asks for `next` by an alias, a path, a URL or in two ways")
    return spec


def _project(root: Path, app: str):
    """(folders from the app up to the target root, the app's package folder, its spec for `next`, override
    values for `next`)."""
    parts = app.split("/") if app else []
    folders = [root.joinpath(*parts[:i]) for i in range(len(parts), -1, -1)]
    for folder in folders[:-1]:
        st = _lstat(folder)
        if st is None or is_link(st):
            raise _Unreadable("the app folder is missing or reached through a link")
    package = spec = None
    values: list = []
    patched: list = []
    for folder in folders:
        manifest = _json(folder / "package.json")
        patches = folder / "patches"
        st = _lstat(patches)
        if st is not None:
            try:
                if is_link(st) or any(n.startswith("next+") for n in os.listdir(patches)):
                    patched.append(True)
            except OSError:
                raise _Unreadable("patches/ cannot be read") from None
        workspace = _text(folder / "pnpm-workspace.yaml")
        if workspace is not None:
            found = _yaml(workspace, ("overrides", "patchedDependencies"), "pnpm-workspace.yaml")
            _overrides(_map(found, "overrides"), values, patched)
            _patches(_map(found, "patchedDependencies"), patched)
        if manifest is None:
            continue
        package = package or folder
        spec = spec if spec is not None else _spec(manifest)
        pnpm = _map(manifest, "pnpm")
        for block in (_map(manifest, "overrides"), _map(manifest, "resolutions"), _map(pnpm, "overrides")):
            _overrides(block, values, patched)
        _patches(_map(pnpm, "patchedDependencies"), patched)
    if patched:
        raise _Unreadable("`next` is patched")
    if spec is None:
        raise _Unreadable("no package.json of the app asks for `next`")
    return folders, package, spec, values


# -- lock files -------------------------------------------------------------------
# Each reader gives the version the lock records for the app at `rel` below the lock's folder, None when the
# lock does not list that app.

def _other_scope(url: str) -> bool:
    """Does the path of a tarball URL name `@scope/next`, another package than `next`?"""
    parts = unquote(urlsplit(url).path).split("/")
    return any(a.startswith("@") and b == "next" for a, b in zip(parts, parts[1:]))


def _registry(version, resolved) -> str:
    if not isinstance(version, str) or not _VERSION.fullmatch(version):
        raise _Unreadable("the `next` entry of the lock file is not a plain version")
    if resolved is not None and not (isinstance(resolved, str) and resolved.startswith(("https://", "http://"))
                                     and resolved.split("#")[0].endswith(f"/next-{version}.tgz")
                                     and not _other_scope(resolved)):
        raise _Unreadable("`next` does not come from a registry")
    return version


def _npm_entry(entry) -> str:
    if not isinstance(entry, dict) or entry.get("link") or entry.get("name", "next") != "next":
        raise _Unreadable("the `next` entry of the lock file is a link or an alias")
    return _registry(entry.get("version"), entry.get("resolved"))


def _npm(path: Path, rel: str, specs: set, folder: Path) -> str | None:
    data = _json(path)
    kind = data.get("lockfileVersion")
    if kind == 1:
        if rel:
            return None
        version = _npm_entry(_map(data, "dependencies").get("next"))
        # v1 does not record what was asked for: hold the version against package.json
        for spec in specs:
            m = re.fullmatch(r"([\^~=]?)(\d+)\.(\d+)\.(\d+)", spec, re.ASCII)
            have = _VERSION.fullmatch(version)
            want = tuple(int(x) for x in m.groups()[1:]) if m else None
            got = tuple(int(x) for x in have.groups()[:3])
            keep = {"": 3, "=": 3, "~": 2, "^": 1}[m.group(1)] if m else 0
            if not m or got < want or got[:keep] != want[:keep]:
                raise _Unreadable(f"{path.name} may be older than package.json")
        return version
    if kind not in (2, 3):
        raise _Unreadable(f"{path.name} has an unknown lockfileVersion")
    packages = _map(data, "packages")
    if rel not in packages:
        return None
    own = _map(packages, rel)
    asked = [_map(own, f)["next"] for f in _DEPS if "next" in _map(own, f)]
    if not asked or not all(a in specs for a in asked):
        raise _Unreadable(f"{path.name} records another request for `next` than package.json")
    parts = rel.split("/") if rel else []
    for i in range(len(parts), -1, -1):  # as node looks it up: the nearest node_modules
        key = "/".join([*parts[:i], "node_modules/next"])
        if key in packages:
            version = _npm_entry(packages[key])
            old = _map(data, "dependencies").get("next") if key == "node_modules/next" else None
            if old is not None and _npm_entry(old) != version:
                raise _Unreadable(f"{path.name} gives two versions of `next`")
            return version
    raise _Unreadable(f"{path.name} has no `next` entry for the app")


def _catalog(spec: str, data: dict, folder: Path, version: str) -> None:
    """Give up unless the lock and pnpm-workspace.yaml agree that the catalog `spec` names gave `version`."""
    name = spec.removeprefix("catalog:") or "default"
    text = _text(folder / "pnpm-workspace.yaml")
    workspace = {} if text is None else _yaml(text, ("catalog", "catalogs"), "pnpm-workspace.yaml")
    named = _map(workspace, "catalogs")
    if name == "default" and "catalog" in workspace:
        if "default" in named:
            raise _Unreadable("pnpm-workspace.yaml has two default catalogs")
        entries = _map(workspace, "catalog")
    else:
        entries = _map(named, name)
    wanted = entries.get("next")
    locked = _map(_map(_map(data, "catalogs"), name), "next")
    if not isinstance(wanted, str) or ":" in wanted or "/" in wanted or locked.get("specifier") != wanted or locked.get("version") != version \
            or _exact(wanted) not in (None, version):
        raise _Unreadable("the catalog of the lock file and pnpm-workspace.yaml do not agree on `next`")


def _pnpm(path: Path, rel: str, specs: set, folder: Path) -> str | None:
    text = _text(path)
    catalog = next((s for s in specs if _CATALOG.fullmatch(s)), None)
    data = _yaml(text, ("lockfileVersion", "importers", "specifiers", "overrides", "patchedDependencies", *_DEPS,
                        *(("catalogs",) if catalog else ())), path.name)
    kind = data.get("lockfileVersion")
    if not isinstance(kind, str) or kind.split(".")[0] not in ("5", "6", "7", "9"):
        raise _Unreadable(f"{path.name} has an unknown lockfileVersion")
    values: list = []
    patched: list = []
    _overrides(_map(data, "overrides"), values, patched)
    _patches(_map(data, "patchedDependencies"), patched)
    if patched:
        raise _Unreadable("`next` is patched")
    top = {k: data[k] for k in ("specifiers", *_DEPS) if k in data}
    if "importers" in data:
        if top:
            raise _Unreadable(f"{path.name} has two layouts")
        importers = _map(data, "importers")
    else:
        importers = {".": top}
    if (rel or ".") not in importers:
        return None
    importer = _map(importers, rel or ".")
    versions, asked = set(), set()
    for field in _DEPS:
        deps = _map(importer, field)
        if "next" not in deps:
            continue
        value, spec = deps["next"], _map(importer, "specifiers").get("next")
        if isinstance(value, dict):
            value, spec = value.get("version"), value.get("specifier")
        m = re.fullmatch(r"([^(_]*)(\(.*\)|_.*)?", value) if isinstance(value, str) else None
        if not m or "patch_hash" in value:
            raise _Unreadable(f"the `next` entry of {path.name} could not be read")
        versions.add(_registry(m.group(1), None))
        asked.add(spec)
    if len(versions) != 1:
        raise _Unreadable(f"{path.name} does not give one version of `next` for the app")
    version = versions.pop()
    if not asked <= ({catalog} if catalog else specs) or any(v != version for v in values):
        raise _Unreadable(f"{path.name} records another request for `next` than package.json")
    if catalog:
        _catalog(catalog, data, folder, version)
    return version


def _member(folder: Path, rel: str) -> bool:
    """Does the `workspaces` of the folder's package.json name the folder `rel`?"""
    globs = (_json(folder / "package.json") or {}).get("workspaces", [])
    if isinstance(globs, dict):
        globs = globs.get("packages", [])
    if not isinstance(globs, list) or not all(isinstance(g, str) for g in globs):
        return False

    def matches(glob):
        parts, have = glob.removeprefix("./").strip("/").split("/"), rel.split("/")
        return len(parts) == len(have) and all(map(fnmatch.fnmatchcase, have, parts))

    return any(matches(g) for g in globs if g[:1] != "!") and not any(g[:1] == "!" for g in globs)


def _yarn(path: Path, rel: str, specs: set, folder: Path) -> str | None:
    entries: list = []  # (descriptors, fields)
    for line in _text(path).replace("\r\n", "\n").split("\n"):
        line = line.rstrip(" ")
        if not line.strip() or line.startswith("#"):
            continue
        if line[0] != " ":
            if not line.endswith(":"):
                raise _Unreadable(f"{path.name} has a line that could not be read")
            entries.append(([d.strip().strip('"') for d in line[:-1].split(",")], {}))
            continue
        m = re.fullmatch(r"""  (version|resolved|resolution):? "?([^"]*)"?""", line)
        if m:
            if not entries or m.group(1) in entries[-1][1]:
                raise _Unreadable(f"{path.name} gives a field twice")
            entries[-1][1][m.group(1)] = m.group(2)
        elif line.startswith("\t") or re.match(r"  (?:version|resolved|resolution)(?![\w-])", line):
            raise _Unreadable(f"{path.name} has a line that could not be read")
    berry = any(d == ["__metadata"] for d, _ in entries)
    if rel:
        listed = any(d.endswith("@workspace:" + rel) for ds, _ in entries for d in ds) if berry \
            else _member(folder, rel)
        if not listed:
            return None
    if any(d.startswith("next@patch:") for ds, _ in entries for d in ds):
        raise _Unreadable("`next` is patched")
    wanted = {f"next@{s}" for s in specs} | ({f"next@npm:{s}" for s in specs} if berry else set())
    found = [e for e in entries if wanted & set(e[0])]
    if len(found) != 1:
        raise _Unreadable(f"{path.name} does not have one entry for what package.json asks of `next`")
    descriptors, fields = found[0]
    if not all(re.fullmatch(r"next@(?:npm:)?[^:/@]+", d) for d in descriptors):
        raise _Unreadable(f"the `next` entry of {path.name} is an alias")
    version = _registry(fields.get("version"), None if berry else fields.get("resolved", ""))
    if berry and fields.get("resolution") != f"next@npm:{version}":
        raise _Unreadable("`next` does not come from a registry")
    return version


_READERS = {"npm": _npm, "pnpm": _pnpm, "yarn": _yarn}


def _applied(kind: str, folder: Path, spec: str) -> set:
    """The override values that the tool of the lock in `folder` puts in place of an app's own request for
    `next`. A tool reads them at the lock's folder only; npm records the request as written."""
    if kind == "npm":
        return set()
    manifest = _json(folder / "package.json") or {}
    blocks = [_map(manifest, "resolutions")]
    keys = {"next", f"next@{spec}", f"next@npm:{spec}"}
    if kind == "yarn":
        keys.add("**/next")
    else:
        blocks.append(_map(_map(manifest, "pnpm"), "overrides"))
        text = _text(folder / "pnpm-workspace.yaml")
        if text is not None:
            blocks.append(_map(_yaml(text, ("overrides",), "pnpm-workspace.yaml"), "overrides"))
    return {block[k] for block in blocks for k in keys if isinstance(block.get(k), str)}


def _installed(root: Path, app: str) -> tuple[str, str]:
    folders, package, spec, values = _project(root, app)
    exact = _exact(spec)
    stale = False  # an exact request that neither the version found nor an applied override gives
    found: list = []  # (version, file), nearest first
    locked = False
    for folder in folders:
        names = [n for n in _KINDS if _lstat(folder / n) is not None]
        if not names:
            continue
        locked = True
        kinds = {_KINDS[n] for n in names}
        if len(kinds) > 1 or "bun" in kinds:
            raise _Unreadable(f"{' and '.join(names)}: only one npm, pnpm or yarn lock file can be read")
        if package != folder and folder not in package.parents:
            raise _Unreadable(f"{names[0]} lies below the app's package.json")
        rel = "" if package == folder else package.relative_to(folder).as_posix()
        kind = kinds.pop()
        if _CATALOG.fullmatch(spec) and kind != "pnpm":
            raise _Unreadable(f"{names[0]} cannot say what `{spec}` stands for")
        applied = _applied(kind, folder, spec)
        read = [(_READERS[kind](folder / n, rel, {spec, *applied}, folder), n) for n in names]
        listed = [(v, n) for v, n in read if v is not None]
        stale = stale or any(exact not in (None, v) and v not in applied for v, _ in listed)
        if len(listed) != len(read) and (listed or not found):
            raise _Unreadable(f"{' or '.join(names)} does not list the app")
        found += listed  # a lock further up that does not list the app says nothing about it
    if not locked:
        if not exact:
            raise _Unreadable("there is no lock file and package.json does not ask for exactly one version")
        found.append((exact, "package.json"))
    versions = {v for v, _ in found}
    if len(versions) > 1:
        raise _Unreadable("the lock files give different versions of `next`")
    version, source = found[0]
    if stale:
        raise _Unreadable(f"{source} may be older than package.json")
    if any(v != version for v in values):
        raise _Unreadable("an override or resolution of `next` disagrees")
    return version, source
