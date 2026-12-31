"""JS/TS project model: packages, workspaces, tsconfig files and the source file set.

Model building only; helper/IR wiring happens elsewhere (`ir`, `degraded` and
`cache` are filled in by the engine entry point).
"""
from __future__ import annotations

import fnmatch
import json
import os
import posixpath
import re
from dataclasses import dataclass, field
from pathlib import Path

from core.fsutil import _SKIP_DIRS, is_link, names_other_root, walk
from checks.jsengine.ir import FileIR

SOURCE_EXTS = (".js", ".cjs", ".mjs", ".jsx", ".ts", ".cts", ".mts", ".tsx")
EXCLUDED_DIRS = {
    "node_modules", "dist", "build", "out", ".next", ".nuxt", ".svelte-kit",
    ".output", ".turbo", ".vercel", "coverage", "bower_components", ".git",
} | set(_SKIP_DIRS)

THIRD_PARTY_DIRS = {"node_modules", "bower_components", ".git"}
R_DIR = "generated or third-party dir"
R_MIN = "minified or bundled"
R_BIG = "too large"
MAX_BYTES = 1_000_000
MIN_LINES = 50
LONG_LINE = 10_000
_DEP_KEYS = ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies")
_SRC_INDEX = ("src/index.ts", "src/index.tsx", "src/index.js", "src/index.mjs",
              "index.ts", "index.js")


@dataclass
class Package:
    dir: Path
    rel: str
    name: str | None
    manifest: dict
    deps: set[str]
    workspace: bool


@dataclass
class ProjectModel:
    root: Path
    packages: list[Package] = field(default_factory=list)
    tsconfigs: list[Path] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    excluded: dict[str, int] = field(default_factory=dict)
    first_party_excluded: bool = False  # some excluded source file is not an installed package
    excluded_files: list[str] = field(default_factory=list)  # those files, installed packages apart
    workspace_entries: dict[str, str] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    ir: dict[str, FileIR] = field(default_factory=dict)
    degraded: str | None = None
    cache: dict = field(default_factory=dict)


def _strip_jsonc(text: str) -> str:
    """Remove comments and trailing commas, leaving string contents intact."""
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            out.append(text[i:j + 1])
            i = j + 1
        elif text.startswith("//", i):
            while i < n and text[i] not in "\r\n":
                i += 1
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
        else:
            out.append(c)
            i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def _decode(raw: bytes) -> str:
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("cp1252", errors="replace")


def read_jsonc(path: Path, notes: list[str] | None = None, rel: str | None = None) -> dict:
    """Read JSON with comments/trailing commas/BOM. `{}` on failure, with a note if
    `notes` is a list."""
    try:
        data = json.loads(_strip_jsonc(_decode(path.read_bytes())))
        if isinstance(data, dict):
            return data
        raise ValueError("top-level value is not an object")
    except (OSError, ValueError) as e:
        if notes is not None:
            notes.append(f"{rel or path.name}: invalid JSON ({e}); ignored")
        return {}


def _is_source(name: str) -> bool:
    return name.endswith(SOURCE_EXTS) and not name.endswith(".d.ts")


def _links(folder: str, names: list[str]) -> list[str]:
    """The folders of `names` that are a symlink or junction."""
    out = []
    for d in names:
        try:
            if is_link(os.lstat(os.path.join(folder, d))):
                out.append(d)
        except OSError:
            pass
    return out


def _sources_under(path: Path) -> list[Path]:
    """Links are not entered: a node_modules folder links to the workspace's own packages."""
    out = []
    for folder, dirs, names in walk(path):
        linked = set(_links(folder, dirs))
        dirs[:] = [d for d in dirs if d not in linked]
        out += [Path(folder) / f for f in names if _is_source(f)]
    return out


def _exclusion_reason(path: Path) -> str | None:
    if path.name.endswith((".min.js", ".bundle.js")):
        return R_MIN
    try:
        if path.stat().st_size > MAX_BYTES:
            return R_BIG
        text = _decode(path.read_bytes())
    except OSError:
        return None
    lines = text.splitlines()
    if len(lines) < MIN_LINES and any(len(ln) > LONG_LINE for ln in lines):
        return R_MIN
    return None


def _walk(root: Path, model: ProjectModel) -> tuple[list[Path], list[Path], list[tuple[Path, str]]]:
    """Return (source files, manifest/tsconfig files, folder links as (link, real folder)) outside excluded
    dirs. Each real folder is read once, however many links lead to it."""
    sources: list[Path] = []
    configs: list[Path] = []
    links: list[tuple[Path, str]] = []
    read: set[str] = set()
    for dirpath, dirnames, filenames in walk(root):
        read.add(os.path.realpath(dirpath))
        keep = []
        for d in sorted(dirnames):
            if d in EXCLUDED_DIRS:
                skipped = _sources_under(Path(dirpath) / d)
                n = len(skipped)
                if n and d not in THIRD_PARTY_DIRS:
                    model.first_party_excluded = True
                    model.excluded_files += [_rel(root, p) for p in skipped]
                if n:
                    model.excluded[R_DIR] = model.excluded.get(R_DIR, 0) + n
            else:
                keep.append(d)
        dirnames[:] = keep
        links += [(Path(dirpath) / d, os.path.realpath(os.path.join(dirpath, d))) for d in _links(dirpath, keep)]
        for f in sorted(filenames):
            p = Path(dirpath) / f
            if _is_source(f):
                reason = _exclusion_reason(p)
                if reason:
                    model.excluded[reason] = model.excluded.get(reason, 0) + 1
                    model.first_party_excluded = True
                    model.excluded_files.append(_rel(root, p))
                else:
                    sources.append(p)
            elif f in ("package.json", "jsconfig.json") or (
                    f.startswith("tsconfig") and f.endswith(".json")):
                configs.append(p)
    unread = [_rel(root, link) for link, real in links if real not in read]
    if unread:
        model.first_party_excluded = True
        more = f" and {len(unread) - 10} more" if len(unread) > 10 else ""
        model.notes.append(f"folder links not followed, their files were not read: {', '.join(unread[:10])}{more}")
    return sources, configs, links


def _rel(root: Path, p: Path) -> str:
    try:
        r = p.relative_to(root).as_posix()
    except ValueError:
        r = p.as_posix()
    return "" if r == "." else r


def _yaml_packages(path: Path) -> list[str]:
    out: list[str] = []
    in_block = False
    try:
        lines = _decode(path.read_bytes()).splitlines()
    except OSError:
        return out
    for line in lines:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if re.match(r"^packages\s*:", line):
            in_block = True
            continue
        if in_block:
            m = re.match(r"^\s*-\s*(['\"]?)(.+?)\1\s*(#.*)?$", line)
            if m:
                out.append(m.group(2))
            elif not line[0].isspace():
                in_block = False
    return out


def _workspace_globs(root: Path, manifest: dict, notes: list[str]) -> list[str]:
    globs: list[str] = []
    ws = manifest.get("workspaces")
    if isinstance(ws, dict):
        ws = ws.get("packages")
    if isinstance(ws, list):
        globs += [g for g in ws if isinstance(g, str)]
    pnpm = root / "pnpm-workspace.yaml"
    if pnpm.is_file():
        globs += _yaml_packages(pnpm)
    lerna = root / "lerna.json"
    if lerna.is_file():
        pk = read_jsonc(lerna, notes, "lerna.json").get("packages")
        if isinstance(pk, list):
            globs += [g for g in pk if isinstance(g, str)]
    return globs


def _matches(parts: list[str], pattern: list[str]) -> bool:
    if not pattern:
        return not parts
    if pattern[0] == "**":
        return any(_matches(parts[i:], pattern[1:]) for i in range(len(parts) + 1))
    return bool(parts) and fnmatch.fnmatch(parts[0], pattern[0]) and _matches(parts[1:], pattern[1:])


def _expand(root: Path, globs: list[str], dirs: list[Path], links: list[tuple[Path, str]]) -> set[Path]:
    """The folders of `dirs` (those with a package.json) that the workspace patterns name, by their own path or
    through a link. Matched as text: a search on disk would follow links between packages without end."""
    top = os.path.realpath(root)
    names: dict[Path, list[list[str]]] = {}
    for d in dirs:
        real = d.resolve()
        paths = [_rel(root, d)]
        paths += [posixpath.join(_rel(root, link), Path(os.path.relpath(real, target)).as_posix())
                  for link, target in links if real.is_relative_to(target)]
        names.setdefault(real, []).extend([x for x in posixpath.normpath(p).split("/") if x != "."] for p in paths)
    found: set[Path] = set()
    left_out: set[Path] = set()
    for g in globs:
        neg = g.startswith("!")
        pat = (g[1:] if neg else g).strip()
        if pat.startswith("./"):
            pat = pat[2:]
        if not pat or names_other_root(pat):
            continue
        pat = posixpath.normpath(posixpath.join(Path(top).name, pat))
        first, _, rest = pat.partition("/")
        if first != Path(top).name:
            continue  # outside the scanned folder
        pattern = re.sub(r"(\*\*/)+", "**/", rest).split("/") if rest else []
        hits = {real for real, paths in names.items() if any(_matches(p, pattern) for p in paths)}
        (left_out if neg else found).update(hits)
    return found - left_out


def _first_str(v) -> str | None:
    if isinstance(v, str):
        return v
    if isinstance(v, dict):
        for k in ("import", "require", "default"):
            r = _first_str(v.get(k))
            if r:
                return r
    return None


def _resolve_entry(pdir: Path, candidate: str) -> Path | None:
    cand = candidate[2:] if candidate.startswith("./") else candidate
    if names_other_root(cand):  # judged as text: asking about //host/x would contact the host
        return None
    if cand.endswith(".d.ts"):
        cand = cand[:-5] + ".ts"
    if ":" in cand:  # no file name holds one, and `Q:x` joined on its own (after `dist/`) names a drive
        return None
    parts = Path(cand).parts
    if len(parts) > 1 and parts[0] == "dist":
        stem = Path(*parts[1:]).with_suffix("").as_posix()
        for ext in (".ts", ".tsx", ".js", ".mjs"):
            alt = pdir / "src" / (stem + ext)
            if alt.is_file():
                return alt
    full = pdir / cand
    return full if full.is_file() else None


def _entry_for(pkg: Package) -> Path | None:
    m = pkg.manifest
    exports = m.get("exports")
    cands: list[str] = []
    if isinstance(exports, (str, dict)):
        dot = exports["."] if isinstance(exports, dict) and "." in exports else exports
        e = _first_str(dot)
        if e:
            cands.append(e)
    for key in ("module", "main", "types"):
        if isinstance(m.get(key), str):
            cands.append(m[key])
    for c in cands:
        r = _resolve_entry(pkg.dir, c)
        if r:
            return r
    for c in _SRC_INDEX:
        if (pkg.dir / c).is_file():
            return pkg.dir / c
    return None


def discover(root: Path) -> ProjectModel:
    root = Path(root)
    model = ProjectModel(root=root)
    sources, configs, links = _walk(root, model)

    manifests = [p for p in configs if p.name == "package.json"]
    model.tsconfigs = [p for p in configs if p.name != "package.json"]

    parsed: dict[Path, dict] = {}
    for p in manifests:
        parsed[p.parent] = read_jsonc(p, model.notes, _rel(root, p))

    ws_dirs: set[Path] = set()
    globs = _workspace_globs(root, parsed.get(root, {}), model.notes)
    if globs:
        ws_dirs = _expand(root, globs, list(parsed), links)

    resolved_root = root.resolve()
    for pdir, manifest in sorted(parsed.items(), key=lambda kv: _rel(root, kv[0])):
        name = manifest.get("name")
        deps: set[str] = set()
        for k in _DEP_KEYS:
            if isinstance(manifest.get(k), dict):
                deps |= set(manifest[k])
        rp = pdir.resolve()
        model.packages.append(Package(
            dir=pdir, rel=_rel(root, pdir),
            name=name if isinstance(name, str) else None,
            manifest=manifest, deps=deps,
            workspace=rp in ws_dirs and rp != resolved_root,
        ))

    for pkg in model.packages:
        if pkg.workspace and pkg.name:
            entry = _entry_for(pkg)
            if entry:
                model.workspace_entries[pkg.name] = _rel(root, entry)

    model.files = sorted(_rel(root, p) for p in sources)
    for reason in (R_DIR, R_MIN, R_BIG):
        n = model.excluded.get(reason, 0)
        if n:
            model.notes.append(f"excluded {n} JS/TS files ({reason})")
    return model


def package_of(model: ProjectModel, rel: str) -> Package | None:
    best: Package | None = None
    for pkg in model.packages:
        prefix = pkg.rel
        if prefix == "" or rel == prefix or rel.startswith(prefix + "/"):
            if best is None or len(pkg.rel) > len(best.rel):
                best = pkg
    return best


# -- model preparation ----------------------------------------------------

_MODELS: dict[Path, ProjectModel] = {}


def reset_cache() -> None:
    _MODELS.clear()


def _key(root: Path) -> Path:
    return Path(root).resolve()


def _degrade(model: ProjectModel, reason: str) -> None:
    from checks.jsengine import frontend_ts, helper

    model.degraded = reason
    model.ir = frontend_ts.lower_files(model, list(model.files))
    if reason != helper.DEGRADED_REASON:
        model.notes.append(reason)


def _build(root: Path, node: Path | None, strict: bool) -> ProjectModel:
    """Discover and lower the project. node=None means every file goes through tree-sitter.
    strict: helper failures propagate (preflight run); otherwise they degrade with a note."""
    from checks.jsengine import frontend_ts, helper
    from checks.jsengine.ir import load_response

    model = discover(root)
    if node is None:
        _degrade(model, helper.DEGRADED_REASON)
        return model
    try:
        data = helper.run_ir(node, helper.build_request(model))
        files, failed, not_done = load_response(data)
    except helper.JsPreflightError as ex:
        if strict:
            raise
        _degrade(model, f"TypeScript helper failed ({str(ex).splitlines()[0]}); "
                        "analysed with tree-sitter, findings are REVIEW")
        return model
    except Exception as ex:  # a malformed response is as unusable as a failed run
        if strict:
            raise helper.JsPreflightError(
                f"error: the TypeScript helper returned an unusable response ({type(ex).__name__}: {ex}).\n"
                "Re-run with --allow-degraded to analyse with tree-sitter instead.") from ex
        _degrade(model, f"TypeScript helper output unusable ({type(ex).__name__}); "
                        "analysed with tree-sitter, findings are REVIEW")
        return model
    model.ir = dict(files)
    reasons = {f.get("file"): str(f.get("reason") or "unknown error") for f in failed}
    for rel in not_done:
        reasons.setdefault(rel, "over budget")
    redo = [r for r in model.files if r not in files]
    redo += [r for r in reasons if r not in model.files and r not in files and r not in redo]
    reasons = {r: reasons.get(r, "no result from helper") for r in redo}
    if redo:
        model.ir.update(frontend_ts.lower_files(model, redo))
        for rel in sorted(redo):
            if rel in model.ir and model.ir[rel].broken:
                model.cache.setdefault("js_unread", {})[(rel, model.ir[rel].broken, (
                    "this file has code that could not be read, from this line on or around it; routes, checks "
                    "and data flows in it may be missing"))] = None
            model.notes.append(
                f"{rel}: TypeScript helper could not process this file ({reasons[rel]}); "
                "analysed with tree-sitter, findings are REVIEW")
    return model


def prepare(root: Path, allow_degraded: bool) -> ProjectModel:
    """Preflight the helper (JsPreflightError unless allow_degraded), build and cache the model."""
    from checks.jsengine import helper

    node = helper.preflight(root, allow_degraded)
    model = _build(Path(root), node, strict=node is not None and not allow_degraded)
    _MODELS[_key(root)] = model
    return model


def get_model(root: Path) -> ProjectModel:
    """The prepared model, or one built without preflight: helper when it is installed and
    usable (never installs, never raises), else degraded."""
    key = _key(root)
    if key in _MODELS:
        return _MODELS[key]
    from checks.jsengine import helper

    node = None
    try:
        found = helper.find_node()
        major = helper.node_major(found) if found is not None else None
        if found is not None and major is not None and major >= helper.MIN_NODE_MAJOR \
                and helper.helper_installed():
            node = found
    except Exception:
        node = None
    model = _build(Path(root), node, strict=False)
    _MODELS[key] = model
    return model


def is_review(model: ProjectModel, rel: str) -> bool:
    """True when findings in `rel` must be REVIEW: degraded model or approximate IR."""
    if model.degraded:
        return True
    f = model.ir.get(rel)
    return f is None or bool(f.approx)
